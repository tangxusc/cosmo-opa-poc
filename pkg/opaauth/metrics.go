package opaauth

import (
	"context"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.uber.org/zap"
)

// Metrics registers bounded-cardinality OTel instruments on Prometheus and OTLP providers.
type Metrics struct {
	promDecisions metric.Int64Counter
	otlpDecisions metric.Int64Counter
	promDuration  metric.Float64Histogram
	otlpDuration  metric.Float64Histogram
	promCacheHits metric.Int64Counter
	promErrors    metric.Int64Counter
	promReloads   metric.Int64Counter
}

func newMetrics(promProvider, otlpProvider metric.MeterProvider) (*Metrics, error) {
	m := &Metrics{}
	if promProvider != nil {
		meter := promProvider.Meter("cosmo.opaauth")
		var err error
		if m.promDecisions, err = meter.Int64Counter("opa_auth_decisions_total"); err != nil {
			return nil, err
		}
		if m.promDuration, err = meter.Float64Histogram("opa_auth_duration_seconds"); err != nil {
			return nil, err
		}
		if m.promCacheHits, err = meter.Int64Counter("opa_auth_cache_hits_total"); err != nil {
			return nil, err
		}
		if m.promErrors, err = meter.Int64Counter("opa_auth_errors_total"); err != nil {
			return nil, err
		}
		if m.promReloads, err = meter.Int64Counter("opa_auth_policy_reloads_total"); err != nil {
			return nil, err
		}
	}
	if otlpProvider != nil {
		meter := otlpProvider.Meter("cosmo.opaauth")
		var err error
		if m.otlpDecisions, err = meter.Int64Counter("opa_auth_decisions_total"); err != nil {
			return nil, err
		}
		if m.otlpDuration, err = meter.Float64Histogram("opa_auth_duration_seconds"); err != nil {
			return nil, err
		}
	}
	return m, nil
}

func (m *Metrics) recordDecision(ctx context.Context, mode, stage string, d *Decision, dur time.Duration) {
	if m == nil {
		return
	}
	outcome := "deny"
	if d.Allow {
		outcome = "allow"
	}
	if d.FailOpen {
		outcome = "fail_open"
	}
	attrs := metric.WithAttributes(
		attribute.String("mode", mode),
		attribute.String("stage", stage),
		attribute.String("outcome", outcome),
		attribute.String("code", d.Code),
	)
	if m.promDecisions != nil {
		m.promDecisions.Add(ctx, 1, attrs)
	}
	if m.otlpDecisions != nil {
		m.otlpDecisions.Add(ctx, 1, attrs)
	}
	sec := dur.Seconds()
	if m.promDuration != nil {
		m.promDuration.Record(ctx, sec, attrs)
	}
	if m.otlpDuration != nil {
		m.otlpDuration.Record(ctx, sec, attrs)
	}
	if d.CacheHit && m.promCacheHits != nil {
		m.promCacheHits.Add(ctx, 1, metric.WithAttributes(attribute.String("stage", stage)))
	}
}

func (m *Metrics) recordError(ctx context.Context, mode, stage, errType string) {
	if m == nil || m.promErrors == nil {
		return
	}
	m.promErrors.Add(ctx, 1, metric.WithAttributes(
		attribute.String("mode", mode),
		attribute.String("stage", stage),
		attribute.String("type", errType),
	))
}

func (m *Metrics) recordReload(ctx context.Context, status string) {
	if m == nil || m.promReloads == nil {
		return
	}
	m.promReloads.Add(ctx, 1, metric.WithAttributes(attribute.String("status", status)))
}

func logAuditDecision(logger *zap.Logger, enabled bool, stage, subgraph string, in *PolicyInput, d *Decision, dryRun bool) {
	if logger == nil || !enabled {
		return
	}
	// Never log raw Authorization header, JWT token, or API key!
	fields := []zap.Field{
		zap.String("event", "opa_auth_decision"),
		zap.String("decision_id", d.DecisionID),
		zap.String("stage", stage),
		zap.Bool("allow", d.Allow),
		zap.Bool("dry_run", dryRun),
		zap.Int("http_status", d.HTTPStatus),
		zap.String("code", d.Code),
		zap.String("policy_version", d.PolicyVersion),
		zap.String("principal_id", d.Principal.ID),
		zap.String("auth_type", d.Principal.AuthType),
		zap.String("tenant_id", d.Principal.TenantID),
		zap.String("operation_name", in.Operation.Name),
		zap.String("operation_type", in.Operation.Type),
		zap.String("operation_sha256", in.Operation.Sha256Hash),
		zap.String("client_ip", in.Request.ClientIP),
		zap.Strings("reasons", d.Reasons),
		zap.Strings("matched_rules", d.MatchedRules),
		zap.Bool("cache_hit", d.CacheHit),
		zap.Bool("audit_required", d.Obligations.Audit),
		zap.String("audit_level", d.Obligations.AuditLevel),
		zap.Bool("cross_tenant_override", d.Obligations.CrossTenantOverride),
		zap.Bool("fail_open", d.FailOpen),
		zap.Int64("duration_us", d.Duration.Microseconds()),
	}
	if subgraph != "" {
		fields = append(fields, zap.String("subgraph", subgraph))
	}
	if !d.Allow || d.FailOpen || d.Obligations.AuditLevel == "CRITICAL" {
		logger.Warn("opa policy decision", fields...)
	} else {
		logger.Info("opa policy decision", fields...)
	}
}
