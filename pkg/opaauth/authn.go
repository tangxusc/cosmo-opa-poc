package opaauth

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/wundergraph/cosmo/router/pkg/authentication"
)

// Authenticator handles multi-scheme identity extraction (JWT HS256/RS256, Cosmo built-in auth, API Key, mTLS).
type Authenticator struct {
	jwtSecret    []byte
	rsaPublicKey *rsa.PublicKey
	expectedIss  string
	expectedAud  string
	trustMTLS    bool
	trustXFF     bool
}

func newAuthenticator(cfg *Config) (*Authenticator, error) {
	a := &Authenticator{
		jwtSecret:   []byte(cfg.JWTSecret),
		expectedIss: cfg.ExpectedIssuer,
		expectedAud: cfg.ExpectedAudience,
		trustMTLS:   cfg.TrustProxyMTLS,
		trustXFF:    cfg.TrustForwardedFor,
	}
	if cfg.JWTPublicKeyPEM != "" {
		pub, err := parseRSAPublicKeyPEM(cfg.JWTPublicKeyPEM)
		if err != nil {
			return nil, fmt.Errorf("invalid jwt_public_key_pem: %w", err)
		}
		a.rsaPublicKey = pub
	}
	return a, nil
}

func parseRSAPublicKeyPEM(raw string) (*rsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(raw))
	if block == nil {
		return nil, errors.New("failed to decode PEM block")
	}
	if pub, err := x509.ParsePKIXPublicKey(block.Bytes); err == nil {
		if rsaPub, ok := pub.(*rsa.PublicKey); ok {
			return rsaPub, nil
		}
		return nil, errors.New("PEM public key is not RSA")
	}
	if rsaPub, err := x509.ParsePKCS1PublicKey(block.Bytes); err == nil {
		return rsaPub, nil
	}
	return nil, errors.New("unsupported RSA public key encoding")
}

// ExtractAuth inspects router-native authentication first, then Authorization Bearer JWT,
// X-API-Key, and gateway-verified mTLS headers. Crucially, if an invalid credential is
// presented, AuthError is set and we never silently downgrade to anonymous.
func (a *Authenticator) ExtractAuth(r *http.Request, routerAuth authentication.Authentication) AuthInput {
	// 1. If Cosmo Router built-in authenticator (e.g., JWKS) already authenticated the request.
	if routerAuth != nil && routerAuth.Authenticator() != "" {
		claims := make(map[string]any, len(routerAuth.Claims()))
		for k, v := range routerAuth.Claims() {
			claims[k] = v
		}
		if _, ok := claims["scopes"]; !ok && len(routerAuth.Scopes()) > 0 {
			claims["scopes"] = routerAuth.Scopes()
		}
		return AuthInput{
			AuthType:   "jwt",
			Claims:     claims,
			ProviderID: routerAuth.Authenticator(),
		}
	}

	// 2. Bearer JWT header
	authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	if authHeader != "" {
		parts := strings.SplitN(authHeader, " ", 2)
		if len(parts) != 2 || !strings.EqualFold(parts[0], "bearer") || strings.TrimSpace(parts[1]) == "" {
			return AuthInput{
				AuthType:  "jwt",
				AuthError: "malformed Authorization header; expected 'Bearer <token>'",
			}
		}
		tokenStr := strings.TrimSpace(parts[1])
		claims, err := a.verifyJWT(tokenStr)
		if err != nil {
			return AuthInput{
				AuthType:  "jwt",
				AuthError: err.Error(),
			}
		}
		return AuthInput{
			AuthType: "jwt",
			Claims:   claims,
		}
	}

	// 3. API Key header
	if apiKey := strings.TrimSpace(r.Header.Get("X-API-Key")); apiKey != "" {
		return AuthInput{
			AuthType: "api_key",
			APIKey:   apiKey,
		}
	}

	// 4. Gateway-terminated mTLS headers (only when explicitly trusted!)
	if a.trustMTLS {
		verify := strings.TrimSpace(r.Header.Get("X-Client-Cert-Verify"))
		dn := strings.TrimSpace(r.Header.Get("X-Client-Cert-DN"))
		if verify != "" || dn != "" {
			if !strings.EqualFold(verify, "SUCCESS") {
				return AuthInput{
					AuthType:     "mtls",
					AuthError:    fmt.Sprintf("client certificate verification status is %q", verify),
					MTLSVerified: false,
					MTLSDN:       dn,
				}
			}
			return AuthInput{
				AuthType:     "mtls",
				MTLSVerified: true,
				MTLSDN:       dn,
			}
		}
	}

	return AuthInput{AuthType: "none"}
}

func (a *Authenticator) verifyJWT(tokenStr string) (map[string]any, error) {
	if len(a.jwtSecret) == 0 && a.rsaPublicKey == nil {
		return nil, errors.New("no JWT verification key configured")
	}

	opts := []jwt.ParserOption{
		jwt.WithExpirationRequired(),
		jwt.WithLeeway(5 * time.Second),
	}
	if a.expectedIss != "" {
		opts = append(opts, jwt.WithIssuer(a.expectedIss))
	}
	if a.expectedAud != "" {
		opts = append(opts, jwt.WithAudience(a.expectedAud))
	}

	// Strictly enforce allowed signing algorithms to defeat alg=none and key-confusion attacks.
	validMethods := make([]string, 0, 2)
	if len(a.jwtSecret) > 0 {
		validMethods = append(validMethods, jwt.SigningMethodHS256.Alg())
	}
	if a.rsaPublicKey != nil {
		validMethods = append(validMethods, jwt.SigningMethodRS256.Alg())
	}
	opts = append(opts, jwt.WithValidMethods(validMethods))

	tok, err := jwt.Parse(tokenStr, func(t *jwt.Token) (any, error) {
		switch t.Method.(type) {
		case *jwt.SigningMethodHMAC:
			if len(a.jwtSecret) == 0 {
				return nil, fmt.Errorf("HMAC algorithm %s not permitted", t.Method.Alg())
			}
			return a.jwtSecret, nil
		case *jwt.SigningMethodRSA:
			if a.rsaPublicKey == nil {
				return nil, fmt.Errorf("RSA algorithm %s not permitted", t.Method.Alg())
			}
			return a.rsaPublicKey, nil
		default:
			return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
		}
	}, opts...)
	if err != nil {
		return nil, sanitizeJWTError(err)
	}
	if !tok.Valid {
		return nil, errors.New("token is invalid")
	}

	mapClaims, ok := tok.Claims.(jwt.MapClaims)
	if !ok {
		return nil, errors.New("unsupported JWT claims format")
	}
	out := make(map[string]any, len(mapClaims))
	for k, v := range mapClaims {
		out[k] = v
	}
	return out, nil
}

func sanitizeJWTError(err error) error {
	switch {
	case errors.Is(err, jwt.ErrTokenExpired):
		return errors.New("token is expired")
	case errors.Is(err, jwt.ErrTokenNotValidYet):
		return errors.New("token is not valid yet")
	case errors.Is(err, jwt.ErrTokenSignatureInvalid):
		return errors.New("token signature is invalid")
	case errors.Is(err, jwt.ErrTokenInvalidIssuer):
		return errors.New("token issuer is invalid")
	case errors.Is(err, jwt.ErrTokenInvalidAudience):
		return errors.New("token audience is invalid")
	case errors.Is(err, jwt.ErrTokenMalformed):
		return errors.New("token is malformed")
	default:
		return err
	}
}

// ExtractClientIP returns the caller IP, optionally respecting X-Forwarded-For when behind a trusted proxy.
func (a *Authenticator) ExtractClientIP(r *http.Request) string {
	if a.trustXFF {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			first := strings.TrimSpace(strings.Split(xff, ",")[0])
			if parsed := net.ParseIP(first); parsed != nil {
				return parsed.String()
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			if parsed := net.ParseIP(xri); parsed != nil {
				return parsed.String()
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}

// SanitizedHeaders copies selected policy-relevant headers in lowercase (excluding credentials).
func SanitizedHeaders(r *http.Request) map[string]string {
	interesting := []string{
		"X-Tenant-Id",
		"X-Request-Country",
		"X-Risk-Score",
		"X-Device-Id",
		"X-Client-Version",
		"User-Agent",
	}
	out := make(map[string]string, len(interesting))
	for _, h := range interesting {
		if v := strings.TrimSpace(r.Header.Get(h)); v != "" {
			out[strings.ToLower(h)] = v
		}
	}
	return out
}
