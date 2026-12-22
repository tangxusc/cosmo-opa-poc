package opaauth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"

	"github.com/wundergraph/cosmo/router/core"
)

func writePolicyError(ctx core.RequestContext, d *Decision) {
	status := d.HTTPStatus
	if status == 0 {
		status = http.StatusForbidden
	}
	code := d.Code
	if code == "" {
		if status == http.StatusUnauthorized {
			code = "UNAUTHENTICATED"
		} else {
			code = "FORBIDDEN"
		}
	}
	msg := "Access denied by policy"
	if len(d.Reasons) > 0 {
		msg = strings.Join(d.Reasons, "; ")
	}
	core.WriteResponseError(ctx, core.NewHttpGraphqlError(msg, code, status))
}

func injectVerifiedHeaders(h http.Header, d *Decision, hmacSecret string) {
	h.Set("X-Auth-User", d.Principal.ID)
	h.Set("X-Auth-Tenant", d.Principal.TenantID)
	h.Set("X-Auth-Roles", strings.Join(d.Principal.Roles, ","))
	h.Set("X-Auth-Type", d.Principal.AuthType)
	if len(d.Obligations.Scopes) > 0 {
		h.Set("X-Auth-Scopes", strings.Join(d.Obligations.Scopes, " "))
	}
	if d.DecisionID != "" {
		h.Set("X-OPA-Decision-ID", d.DecisionID)
	}
	if d.PolicyVersion != "" {
		h.Set("X-OPA-Policy-Version", d.PolicyVersion)
	}
	if hmacSecret != "" {
		sig := SignIdentityHeaders(hmacSecret, d.Principal.ID, d.Principal.TenantID, strings.Join(d.Principal.Roles, ","), d.DecisionID)
		h.Set("X-OPA-Signature", sig)
	}
}

// SignIdentityHeaders produces an HMAC-SHA256 signature subgraphs can verify to ensure headers originated from the router.
func SignIdentityHeaders(secret, userID, tenantID, rolesCSV, decisionID string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	fmt.Fprintf(mac, "%s|%s|%s|%s", userID, tenantID, rolesCSV, decisionID)
	return hex.EncodeToString(mac.Sum(nil))
}

func deniedSubgraphResponse(req *http.Request, d *Decision) *http.Response {
	status := d.HTTPStatus
	if status == 0 {
		status = http.StatusForbidden
	}
	msg := "subgraph access denied by policy"
	if len(d.Reasons) > 0 {
		msg = strings.Join(d.Reasons, "; ")
	}
	body := fmt.Sprintf(`{"errors":[{"message":%q,"extensions":{"code":%q,"decision_id":%q}}]}`, msg, d.Code, d.DecisionID)
	return &http.Response{
		StatusCode: status,
		Status:     fmt.Sprintf("%d %s", status, http.StatusText(status)),
		Header: http.Header{
			"Content-Type":      []string{"application/json"},
			"X-OPA-Decision-ID": []string{d.DecisionID},
		},
		Body:          newStringReadCloser(body),
		ContentLength: int64(len(body)),
		Request:       req,
	}
}

type stringReadCloser struct {
	*strings.Reader
}

func (stringReadCloser) Close() error { return nil }

func newStringReadCloser(s string) *stringReadCloser {
	return &stringReadCloser{Reader: strings.NewReader(s)}
}
