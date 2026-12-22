package opaauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

// RemoteEngine evaluates policies against an external OPA HTTP server (/v1/data/...)
// with connection pooling, strict timeouts, and a simple circuit breaker.
type RemoteEngine struct {
	endpoint string
	client   *http.Client

	mu                  sync.Mutex
	consecutiveFailures int
	openUntil           time.Time
	cbThreshold         int
	cbCooldown          time.Duration
}

type opaRemoteRequest struct {
	Input *PolicyInput `json:"input"`
}

type opaRemoteResponse struct {
	Result     json.RawMessage `json:"result"`
	DecisionID string          `json:"decision_id,omitempty"`
}

func NewRemoteEngine(cfg *Config) *RemoteEngine {
	transport := &http.Transport{
		MaxIdleConns:        128,
		MaxIdleConnsPerHost: 64,
		IdleConnTimeout:     90 * time.Second,
	}
	return &RemoteEngine{
		endpoint: cfg.RemoteURL,
		client: &http.Client{
			Transport: transport,
			Timeout:   cfg.evalTimeout,
		},
		cbThreshold: cfg.CircuitBreakerThreshold,
		cbCooldown:  cfg.circuitBreakerCooldown,
	}
}

func (e *RemoteEngine) PolicyEpoch() uint64 {
	// Remote server manages its own policy bundle versions; cache TTL handles freshness.
	return 1
}

func (e *RemoteEngine) allowCall() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.openUntil.IsZero() && time.Now().Before(e.openUntil) {
		return errors.New("opa remote circuit breaker is open")
	}
	return nil
}

func (e *RemoteEngine) recordSuccess() {
	e.mu.Lock()
	e.consecutiveFailures = 0
	e.openUntil = time.Time{}
	e.mu.Unlock()
}

func (e *RemoteEngine) recordFailure() {
	e.mu.Lock()
	e.consecutiveFailures++
	if e.consecutiveFailures >= e.cbThreshold {
		e.openUntil = time.Now().Add(e.cbCooldown)
	}
	e.mu.Unlock()
}

func (e *RemoteEngine) Evaluate(ctx context.Context, input *PolicyInput) (*Decision, error) {
	if err := e.allowCall(); err != nil {
		return nil, err
	}

	body, err := json.Marshal(opaRemoteRequest{Input: input})
	if err != nil {
		return nil, fmt.Errorf("marshal opa request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("create opa http request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := e.client.Do(req)
	if err != nil {
		e.recordFailure()
		return nil, fmt.Errorf("opa remote request failed: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		e.recordFailure()
		return nil, fmt.Errorf("read opa response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		e.recordFailure()
		return nil, fmt.Errorf("opa remote returned status %d: %s", resp.StatusCode, string(respBody))
	}

	var parsed opaRemoteResponse
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		e.recordFailure()
		return nil, fmt.Errorf("decode opa remote response: %w", err)
	}
	if len(parsed.Result) == 0 || string(parsed.Result) == "null" {
		e.recordFailure()
		return nil, errors.New("opa remote returned undefined/empty result")
	}

	var d Decision
	if err := json.Unmarshal(parsed.Result, &d); err != nil {
		e.recordFailure()
		return nil, fmt.Errorf("decode opa decision object: %w", err)
	}
	if parsed.DecisionID != "" {
		d.DecisionID = parsed.DecisionID
	}
	if d.HTTPStatus == 0 {
		if d.Allow {
			d.HTTPStatus = 200
		} else {
			d.HTTPStatus = 403
		}
	}
	e.recordSuccess()
	return &d, nil
}

func (e *RemoteEngine) Close() error {
	e.client.CloseIdleConnections()
	return nil
}
