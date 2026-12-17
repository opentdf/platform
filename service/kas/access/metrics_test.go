package access

import (
	"context"
	"log/slog"
	"testing"

	"github.com/opentdf/platform/lib/ocrypto"
	"github.com/opentdf/platform/service/logger"
	"github.com/opentdf/platform/service/logger/audit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

func newMetricsTestLogger() *logger.Logger {
	base := slog.New(slog.DiscardHandler)
	return &logger.Logger{
		Logger: base,
		Audit: audit.CreateAuditLogger(*base, audit.WithProcessor(audit.ProcessorFunc(func(_ context.Context, _ audit.Event) error {
			return nil
		}))),
	}
}

func TestNormalizeMetricAlgorithm(t *testing.T) {
	t.Parallel()

	known := []ocrypto.KeyType{
		ocrypto.RSA2048Key,
		ocrypto.RSA3072Key,
		ocrypto.RSA4096Key,
		ocrypto.EC256Key,
		ocrypto.EC384Key,
		ocrypto.EC521Key,
		ocrypto.MLKEM768Key,
		ocrypto.MLKEM1024Key,
		ocrypto.HybridXWingKey,
		ocrypto.HybridSecp256r1MLKEM768Key,
		ocrypto.HybridSecp384r1MLKEM1024Key,
	}
	for _, kt := range known {
		assert.Equal(t, string(kt), normalizeMetricAlgorithm(string(kt)))
	}

	for _, invalid := range []string{"", "rsa:1024", "arbitrary-caller-input", "ec:unknown"} {
		assert.Equal(t, kaoTypeUnknown, normalizeMetricAlgorithm(invalid))
	}
}

func TestNormalizeMetricKAOType(t *testing.T) {
	t.Parallel()

	for _, valid := range []string{
		kaoTypeWrapped,
		kaoTypeECWrapped,
		kaoTypeRemote,
		kaoTypeMLKEMWrapped,
		kaoTypeHybridWrapped,
		kaoTypeNanoTDF,
	} {
		assert.Equal(t, valid, normalizeMetricKAOType(valid))
	}

	for _, invalid := range []string{"", "custom-type", "wrapped\ninjected"} {
		assert.Equal(t, kaoTypeUnknown, normalizeMetricKAOType(invalid))
	}
}

func TestNormalizeRewrapOutcome(t *testing.T) {
	t.Parallel()

	assert.Equal(t, rewrapMetricOutcomeSuccess, normalizeRewrapOutcome(audit.ActionResultSuccess, ""))
	assert.Equal(t, rewrapMetricOutcomeDenied, normalizeRewrapOutcome(audit.ActionResultFailure, rewrapReasonPolicyDenied))
	assert.Equal(t, rewrapMetricOutcomeFailure, normalizeRewrapOutcome(audit.ActionResultFailure, rewrapReasonKeyNotFound))
	assert.Equal(t, rewrapMetricOutcomeFailure, normalizeRewrapOutcome(audit.ActionResultFailure, rewrapReasonSRTInvalid))
	assert.Equal(t, rewrapMetricOutcomeError, normalizeRewrapOutcome(audit.ActionResultError, rewrapReasonKeyManagerUnavailable))
	assert.Equal(t, rewrapMetricOutcomeError, normalizeRewrapOutcome(audit.ActionResult(99), ""))
}

func collectRewrapMetricPoints(t *testing.T, reader *sdkmetric.ManualReader) []metricdata.DataPoint[int64] {
	t.Helper()

	var rm metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(t.Context(), &rm))

	var points []metricdata.DataPoint[int64]
	for _, sm := range rm.ScopeMetrics {
		if sm.Scope.Name != kasMetricsMeterName {
			continue
		}
		for _, m := range sm.Metrics {
			if m.Name != rewrapMetricName {
				continue
			}
			sum, ok := m.Data.(metricdata.Sum[int64])
			require.True(t, ok, "expected Sum[int64] for %s", rewrapMetricName)
			require.True(t, sum.IsMonotonic, "expected monotonic counter for %s", rewrapMetricName)
			points = append(points, sum.DataPoints...)
		}
	}
	return points
}

func attrMap(set attribute.Set) map[string]string {
	out := make(map[string]string, set.Len())
	iter := set.Iter()
	for iter.Next() {
		kv := iter.Attribute()
		out[string(kv.Key)] = kv.Value.AsString()
	}
	return out
}

func TestRecordRewrapMetric(t *testing.T) {
	t.Parallel()

	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() {
		_ = mp.Shutdown(context.WithoutCancel(t.Context()))
	})

	p := &Provider{
		Logger:        newMetricsTestLogger(),
		MeterProvider: mp,
	}

	ctx := t.Context()

	// Successful ML-KEM rewrap (called twice to verify counter accumulation).
	mlkemParams := audit.RewrapAuditEventParams{
		Algorithm:      string(ocrypto.MLKEM768Key),
		KAOType:        kaoTypeMLKEMWrapped,
		SessionKeyType: string(ocrypto.MLKEM768Key),
	}
	p.recordRewrapAuditEvent(ctx, audit.ActionResultSuccess, mlkemParams)
	p.recordRewrapAuditEvent(ctx, audit.ActionResultSuccess, mlkemParams)

	// Policy denial with resolved RSA-4096 key.
	p.recordRewrapAuditEvent(ctx, audit.ActionResultFailure, audit.RewrapAuditEventParams{
		Algorithm:      string(ocrypto.RSA4096Key),
		KAOType:        kaoTypeWrapped,
		SessionKeyType: string(ocrypto.RSA2048Key),
		FailureReason:  rewrapReasonPolicyDenied,
	})

	// Request-level SRT failure (empty algorithm, KAO type, session key type).
	p.recordRewrapAuditEvent(ctx, audit.ActionResultFailure, audit.RewrapAuditEventParams{
		FailureReason: rewrapReasonSRTInvalid,
	})

	// Key manager error with resolved hybrid key and unrecognized KAO type.
	p.recordRewrapAuditEvent(ctx, audit.ActionResultError, audit.RewrapAuditEventParams{
		Algorithm:      string(ocrypto.HybridXWingKey),
		KAOType:        "bogus-kao-type",
		SessionKeyType: "bogus-session-key",
		FailureReason:  rewrapReasonKeyManagerUnavailable,
	})

	points := collectRewrapMetricPoints(t, reader)
	require.Len(t, points, 4)

	type key struct {
		alg, kao, sess, outcome string
	}
	got := make(map[key]int64, len(points))
	for _, pt := range points {
		attrs := attrMap(pt.Attributes)
		got[key{
			alg:     attrs[metricAttrAlgorithm],
			kao:     attrs[metricAttrKAOType],
			sess:    attrs[metricAttrSessionKeyType],
			outcome: attrs[metricAttrOutcome],
		}] = pt.Value
	}

	assert.Equal(t, int64(2), got[key{"mlkem:768", "mlkem-wrapped", "mlkem:768", "success"}])
	assert.Equal(t, int64(1), got[key{"rsa:4096", "wrapped", "rsa:2048", "denied"}])
	assert.Equal(t, int64(1), got[key{"unknown", "unknown", "unknown", "failure"}])
	assert.Equal(t, int64(1), got[key{"hpqt:xwing", "unknown", "unknown", "error"}])
}

func TestRecordRewrapMetricNilMeterProviderNoop(t *testing.T) {
	t.Parallel()

	p := &Provider{Logger: newMetricsTestLogger()}
	assert.NotPanics(t, func() {
		p.recordRewrapMetric(t.Context(), audit.ActionResultSuccess, audit.RewrapAuditEventParams{
			Algorithm:      string(ocrypto.RSA2048Key),
			KAOType:        kaoTypeWrapped,
			SessionKeyType: string(ocrypto.RSA2048Key),
		})
	})
}
