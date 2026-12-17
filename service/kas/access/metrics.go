package access

import (
	"context"
	"log/slog"

	"github.com/opentdf/platform/lib/ocrypto"
	"github.com/opentdf/platform/service/logger/audit"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

const (
	kasMetricsMeterName = "github.com/opentdf/platform/service/kas/access"
	rewrapMetricName    = "kas.rewrap"

	metricAttrAlgorithm      = "algorithm"
	metricAttrKAOType        = "kao_type"
	metricAttrSessionKeyType = "session_key_type"
	metricAttrOutcome        = "outcome"

	rewrapMetricOutcomeSuccess = "success"
	rewrapMetricOutcomeDenied  = "denied"
	rewrapMetricOutcomeFailure = "failure"
	rewrapMetricOutcomeError   = "error"
)

// normalizeMetricAlgorithm validates a key algorithm against the canonical
// ocrypto.KeyType allowlist so OTLP metric cardinality stays strictly bounded.
func normalizeMetricAlgorithm(alg string) string {
	kt, err := ocrypto.ParseKeyType(alg)
	if err != nil {
		return kaoTypeUnknown
	}
	return string(kt)
}

// normalizeMetricKAOType maps a KAO key_type to a bounded canonical label,
// collapsing empty or unrecognized values to "unknown".
func normalizeMetricKAOType(kaoType string) string {
	normalized := normalizeKAOType(kaoType)
	if normalized == "" {
		return kaoTypeUnknown
	}
	return normalized
}

// normalizeRewrapOutcome maps an audit outcome and failure reason to a closed
// four-value metric outcome: success, denied, failure, or error.
func normalizeRewrapOutcome(result audit.ActionResult, failureReason string) string {
	switch result { //nolint:exhaustive // rewrap only emits success, failure, or error; others map to error
	case audit.ActionResultSuccess:
		return rewrapMetricOutcomeSuccess
	case audit.ActionResultFailure:
		if failureReason == rewrapReasonPolicyDenied {
			return rewrapMetricOutcomeDenied
		}
		return rewrapMetricOutcomeFailure
	case audit.ActionResultError:
		return rewrapMetricOutcomeError
	default:
		return rewrapMetricOutcomeError
	}
}

func (p *Provider) rewrapMetricCounter() metric.Int64Counter {
	p.metricsOnce.Do(func() {
		mp := p.MeterProvider
		if mp == nil {
			mp = otel.GetMeterProvider()
		}
		counter, err := mp.Meter(kasMetricsMeterName).Int64Counter(
			rewrapMetricName,
			metric.WithDescription("KAS rewrap outcomes by wrapping key algorithm, KAO type, client session key type, and outcome."),
			metric.WithUnit("{rewrap}"),
		)
		if err != nil {
			if p.Logger != nil {
				p.Logger.Warn("failed to initialize kas.rewrap metric counter", slog.Any("error", err))
			}
			return
		}
		p.rewrapCounter = counter
	})
	return p.rewrapCounter
}

// recordRewrapMetric increments the kas.rewrap OTLP counter using strictly
// bounded crypto-agility attributes. When no OTLP MeterProvider is configured,
// the global no-op provider makes this a zero-cost no-op.
func (p *Provider) recordRewrapMetric(ctx context.Context, result audit.ActionResult, params audit.RewrapAuditEventParams) {
	counter := p.rewrapMetricCounter()
	if counter == nil {
		return
	}
	counter.Add(ctx, 1, metric.WithAttributes(
		attribute.String(metricAttrAlgorithm, normalizeMetricAlgorithm(params.Algorithm)),
		attribute.String(metricAttrKAOType, normalizeMetricKAOType(params.KAOType)),
		attribute.String(metricAttrSessionKeyType, normalizeMetricAlgorithm(params.SessionKeyType)),
		attribute.String(metricAttrOutcome, normalizeRewrapOutcome(result, params.FailureReason)),
	))
}
