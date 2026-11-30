package access

import (
	"context"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	connectv2 "connectrpc.com/connect/v2"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/opentdf/platform/lib/ocrypto"
	authzV2 "github.com/opentdf/platform/protocol/go/authorization/v2"
	kaspb "github.com/opentdf/platform/protocol/go/kas"
	otdf "github.com/opentdf/platform/sdk"
	"github.com/opentdf/platform/service/internal/security"
	"github.com/opentdf/platform/service/logger"
	"github.com/opentdf/platform/service/logger/audit"
	ctxAuth "github.com/opentdf/platform/service/pkg/auth"
	"github.com/opentdf/platform/service/pkg/kas/release"
	"github.com/opentdf/platform/service/trust"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// countingKeyManager wraps a real trust.KeyManager to count Decrypt/DeriveKey
// calls and optionally record events into a shared trace slice.
type countingKeyManager struct {
	inner        trust.KeyManager
	decryptCount atomic.Int32
	deriveCount  atomic.Int32
	onDecrypt    func()
}

func (m *countingKeyManager) Name() string { return m.inner.Name() }

func (m *countingKeyManager) Decrypt(ctx context.Context, key trust.KeyDetails, encryptedKey, ephemeralPublicKey []byte) (ocrypto.ProtectedKey, error) {
	m.decryptCount.Add(1)
	if m.onDecrypt != nil {
		m.onDecrypt()
	}
	return m.inner.Decrypt(ctx, key, encryptedKey, ephemeralPublicKey)
}

func (m *countingKeyManager) DeriveKey(ctx context.Context, key trust.KeyDetails, ephemeralPublicKeyBytes []byte, curve elliptic.Curve) (ocrypto.ProtectedKey, error) {
	m.deriveCount.Add(1)
	return m.inner.DeriveKey(ctx, key, ephemeralPublicKeyBytes, curve)
}

func (m *countingKeyManager) GenerateECSessionKey(ctx context.Context, algorithm string) (ocrypto.Encapsulator, error) {
	return m.inner.GenerateECSessionKey(ctx, algorithm)
}

func (m *countingKeyManager) Close() { m.inner.Close() }

type funcReleaseHook struct {
	name   string
	before func(ctx context.Context, r release.Request) (release.Verdict, error)
	after  func(ctx context.Context, r release.Request, released bool)
}

func (h *funcReleaseHook) Name() string { return h.name }

func (h *funcReleaseHook) BeforeRelease(ctx context.Context, r release.Request) (release.Verdict, error) {
	if h.before != nil {
		return h.before(ctx, r)
	}
	return release.Verdict{Allow: true}, nil
}

func (h *funcReleaseHook) AfterRelease(ctx context.Context, r release.Request, released bool) {
	if h.after != nil {
		h.after(ctx, r, released)
	}
}

func newReleaseHookTestProvider(
	t *testing.T,
	decision authzV2.Decision,
	processor audit.ProcessorFunc,
	onDecrypt func(),
) (*Provider, *countingKeyManager) {
	t.Helper()

	privateKeyPath := filepath.Join(t.TempDir(), "kas-private.pem")
	require.NoError(t, os.WriteFile(privateKeyPath, []byte(rsaPrivateAlt), 0o600))
	publicKeyPath := filepath.Join(t.TempDir(), "kas-public.pem")
	require.NoError(t, os.WriteFile(publicKeyPath, []byte(rsaPublicAlt), 0o600))

	cryptoProvider, err := security.NewStandardCrypto(security.StandardConfig{
		Keys: []security.KeyPairInfo{{
			Algorithm:   security.AlgorithmRSA2048,
			KID:         "test-kid",
			Private:     privateKeyPath,
			Certificate: publicKeyPath,
		}},
	})
	require.NoError(t, err)
	t.Cleanup(cryptoProvider.Close)

	inProcessService := security.NewSecurityProviderAdapter(cryptoProvider, []string{"test-kid"}, []string{"test-kid"})
	km := &countingKeyManager{
		inner:     inProcessService,
		onDecrypt: onDecrypt,
	}

	baseLogger := slog.New(slog.DiscardHandler)
	platformLogger := &logger.Logger{
		Logger: baseLogger,
		Audit:  audit.CreateAuditLogger(*baseLogger, audit.WithProcessor(processor)),
	}
	keyDelegator := trust.NewDelegatingKeyService(inProcessService, platformLogger, nil)
	keyDelegator.RegisterKeyManagerCtxWithAlgorithms(inProcessService.Name(), func(context.Context, *trust.KeyManagerFactoryOptions) (trust.KeyManager, error) {
		return km, nil
	}, security.InProcessSupportedAlgorithms)
	keyDelegator.SetDefaultMode(inProcessService.Name(), "", nil)

	provider := &Provider{
		SDK: &otdf.SDK{
			AuthorizationV2: rewrapAuthorizationV2Stub{decision: decision},
		},
		KeyDelegator: keyDelegator,
		Logger:       platformLogger,
		Tracer:       otel.Tracer("release-hook-test"),
		KASConfig: KASConfig{
			Keyring: []CurrentKeyFor{{
				Algorithm: security.AlgorithmRSA2048,
				KID:       "test-kid",
				Legacy:    true,
			}},
		},
	}
	return provider, km
}

func makeDecodedTDF3RewrapRequests(t *testing.T) []*kaspb.UnsignedRewrapRequest_WithPolicyRequest {
	t.Helper()
	requests := makeRewrapRequests(t, fauxPolicyBytes(t), false)
	kao := requests[0].GetKeyAccessObjects()[0].GetKeyAccessObject()
	wrappedKey, err := base64.StdEncoding.DecodeString(string(kao.GetWrappedKey()))
	require.NoError(t, err)
	kao.WrappedKey = wrappedKey
	kao.Kid = "test-kid"
	return requests
}

func TestKeyReleaseHooks_EmptyChainPreservesExistingBehavior(t *testing.T) {
	var events []audit.Event
	provider, km := newReleaseHookTestProvider(t, authzV2.Decision_DECISION_PERMIT, func(_ context.Context, event audit.Event) error {
		events = append(events, event)
		return nil
	}, nil)

	require.Nil(t, provider.KeyReleaseChain())

	requests := makeDecodedTDF3RewrapRequests(t)
	_, results, err := provider.tdf3Rewrap(
		t.Context(),
		requests,
		rsaPublic,
		&entityInfo{Token: "test-token"},
		&AdditionalRewrapContext{},
	)
	require.NoError(t, err)
	assert.Equal(t, int32(1), km.decryptCount.Load())

	kaoRes := results["123"]["123"]
	require.NoError(t, kaoRes.Error)
	require.NotEmpty(t, kaoRes.Encapped)
	require.Len(t, events, 1)
	assert.Equal(t, audit.ActionResultSuccess, events[0].Action.Result)
	assert.Equal(t, true, events[0].EventMetaData["policy_verified"])
}

func TestKeyReleaseHooks_OrderingAndFailClosedOnDeny(t *testing.T) {
	var events []audit.Event
	provider, km := newReleaseHookTestProvider(t, authzV2.Decision_DECISION_PERMIT, func(_ context.Context, event audit.Event) error {
		events = append(events, event)
		return nil
	}, nil)

	var trace []string
	var afterCalled atomic.Int32

	hook1 := &funcReleaseHook{
		name: "hook-1-allow",
		before: func(_ context.Context, _ release.Request) (release.Verdict, error) {
			trace = append(trace, "before:hook-1")
			return release.Verdict{Allow: true}, nil
		},
		after: func(_ context.Context, _ release.Request, _ bool) {
			afterCalled.Add(1)
		},
	}
	hook2 := &funcReleaseHook{
		name: "hook-2-deny",
		before: func(_ context.Context, _ release.Request) (release.Verdict, error) {
			trace = append(trace, "before:hook-2")
			return release.Verdict{Allow: false, Reason: "DESTINATION_NOT_CERTIFIED"}, nil
		},
		after: func(_ context.Context, _ release.Request, _ bool) {
			afterCalled.Add(1)
		},
	}
	hook3 := &funcReleaseHook{
		name: "hook-3-must-not-run",
		before: func(_ context.Context, _ release.Request) (release.Verdict, error) {
			trace = append(trace, "before:hook-3")
			return release.Verdict{Allow: true}, nil
		},
		after: func(_ context.Context, _ release.Request, _ bool) {
			afterCalled.Add(1)
		},
	}

	provider.SetKeyReleaseHooks(hook1, hook2, hook3)

	requests := makeDecodedTDF3RewrapRequests(t)
	_, results, err := provider.tdf3Rewrap(
		t.Context(),
		requests,
		rsaPublic,
		&entityInfo{Token: "test-token"},
		&AdditionalRewrapContext{},
	)
	require.NoError(t, err)

	// Hook 3 must NOT be called and KeyManager.Decrypt must NOT be called.
	assert.Equal(t, []string{"before:hook-1", "before:hook-2"}, trace)
	assert.Equal(t, int32(0), km.decryptCount.Load())
	assert.Equal(t, int32(0), afterCalled.Load())

	kaoRes := results["123"]["123"]
	require.Error(t, kaoRes.Error)
	assert.Equal(t, connectv2.CodePermissionDenied, connectv2.CodeOf(kaoRes.Error))
	assert.Contains(t, kaoRes.Error.Error(), "DESTINATION_NOT_CERTIFIED")
	assert.Empty(t, kaoRes.Encapped)

	require.Len(t, events, 1)
	assert.Equal(t, audit.ActionResultFailure, events[0].Action.Result)
	assert.Equal(t, "DESTINATION_NOT_CERTIFIED", events[0].EventMetaData["failure_reason"])
	assert.Equal(t, false, events[0].EventMetaData["policy_verified"])
	assert.Equal(t, false, events[0].EventMetaData["suspected_tamper"])
}

func TestKeyReleaseHooks_FailClosedOnError(t *testing.T) {
	tests := []struct {
		name            string
		verdictReason   string
		wantAuditReason string
	}{
		{
			name:            "explicit hook error reason AUDIT_UNAVAILABLE",
			verdictReason:   "AUDIT_UNAVAILABLE",
			wantAuditReason: "AUDIT_UNAVAILABLE",
		},
		{
			name:            "default centralized failure reason when empty",
			verdictReason:   "",
			wantAuditReason: rewrapReasonReleaseHookError,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var events []audit.Event
			provider, km := newReleaseHookTestProvider(t, authzV2.Decision_DECISION_PERMIT, func(_ context.Context, event audit.Event) error {
				events = append(events, event)
				return nil
			}, nil)

			provider.SetKeyReleaseHooks(&funcReleaseHook{
				name: "audit-gate",
				before: func(_ context.Context, _ release.Request) (release.Verdict, error) {
					return release.Verdict{Allow: false, Reason: tt.verdictReason}, errors.New("audit pipeline unavailable")
				},
			})

			requests := makeDecodedTDF3RewrapRequests(t)
			_, results, err := provider.tdf3Rewrap(
				t.Context(),
				requests,
				rsaPublic,
				&entityInfo{Token: "test-token"},
				&AdditionalRewrapContext{},
			)
			require.NoError(t, err)
			assert.Equal(t, int32(0), km.decryptCount.Load())

			kaoRes := results["123"]["123"]
			require.Error(t, kaoRes.Error)
			assert.Equal(t, connectv2.CodeInternal, connectv2.CodeOf(kaoRes.Error))
			assert.Contains(t, kaoRes.Error.Error(), tt.wantAuditReason)

			require.Len(t, events, 1)
			assert.Equal(t, audit.ActionResultError, events[0].Action.Result)
			assert.Equal(t, tt.wantAuditReason, events[0].EventMetaData["failure_reason"])
		})
	}
}

func TestKeyReleaseHooks_AllAllowCallsDecryptAndAfterReleaseInOrder(t *testing.T) {
	var events []audit.Event
	var trace []string
	var capturedReq release.Request

	provider, km := newReleaseHookTestProvider(t, authzV2.Decision_DECISION_PERMIT, func(_ context.Context, event audit.Event) error {
		events = append(events, event)
		return nil
	}, func() {
		trace = append(trace, "decrypt")
	})

	tok := jwt.New()
	require.NoError(t, tok.Set(jwt.SubjectKey, "alice@example.com"))

	hook1 := &funcReleaseHook{
		name: "hook-1",
		before: func(_ context.Context, r release.Request) (release.Verdict, error) {
			trace = append(trace, "before:hook-1")
			capturedReq = r
			return release.Verdict{Allow: true}, nil
		},
		after: func(_ context.Context, _ release.Request, released bool) {
			assert.True(t, released)
			trace = append(trace, "after:hook-1")
		},
	}
	hook2 := &funcReleaseHook{
		name: "hook-2",
		before: func(_ context.Context, _ release.Request) (release.Verdict, error) {
			trace = append(trace, "before:hook-2")
			return release.Verdict{Allow: true}, nil
		},
		after: func(_ context.Context, _ release.Request, released bool) {
			assert.True(t, released)
			trace = append(trace, "after:hook-2")
		},
	}

	provider.SetKeyReleaseHooks(hook1, hook2)

	requests := makeDecodedTDF3RewrapRequests(t)
	_, results, err := provider.tdf3Rewrap(
		t.Context(),
		requests,
		rsaPublic,
		&entityInfo{Token: "raw-token", AccessToken: tok},
		&AdditionalRewrapContext{},
	)
	require.NoError(t, err)

	assert.Equal(t, int32(1), km.decryptCount.Load())
	assert.Equal(t, []string{
		"before:hook-1",
		"before:hook-2",
		"decrypt",
		"after:hook-1",
		"after:hook-2",
	}, trace)

	// Verify release.Request fields passed to hooks.
	require.NotNil(t, capturedReq.KAO)
	assert.Equal(t, "123", capturedReq.KAO.GetKeyAccessObjectId())
	require.NotNil(t, capturedReq.Policy)
	assert.Equal(t, "123", capturedReq.Policy.GetId())
	require.NotNil(t, capturedReq.Token)
	assert.Equal(t, "alice@example.com", capturedReq.Token.Subject())
	assert.Equal(t, rsaPublic, capturedReq.ClientPublicKey)
	require.NotNil(t, capturedReq.Decision)
	assert.Equal(t, authzV2.Decision_DECISION_PERMIT, capturedReq.Decision.GetDecision())
	assert.Equal(t, "test-kid", capturedReq.KeyID)

	kaoRes := results["123"]["123"]
	require.NoError(t, kaoRes.Error)
	require.NotEmpty(t, kaoRes.Encapped)
	require.Len(t, events, 1)
	assert.Equal(t, audit.ActionResultSuccess, events[0].Action.Result)
	assert.Equal(t, true, events[0].EventMetaData["policy_verified"])
}

func TestKeyReleaseHooks_UnwrapFailureCallsAfterReleaseFalse(t *testing.T) {
	var events []audit.Event
	var afterStates []bool

	provider, km := newReleaseHookTestProvider(t, authzV2.Decision_DECISION_PERMIT, func(_ context.Context, event audit.Event) error {
		events = append(events, event)
		return nil
	}, nil)

	provider.SetKeyReleaseHooks(
		&funcReleaseHook{
			name: "h1",
			after: func(_ context.Context, _ release.Request, released bool) {
				afterStates = append(afterStates, released)
			},
		},
		&funcReleaseHook{
			name: "h2",
			after: func(_ context.Context, _ release.Request, released bool) {
				afterStates = append(afterStates, released)
			},
		},
	)

	requests := makeDecodedTDF3RewrapRequests(t)
	requests[0].GetKeyAccessObjects()[0].GetKeyAccessObject().WrappedKey = []byte("corrupted-wrapped-key")

	_, results, err := provider.tdf3Rewrap(
		t.Context(),
		requests,
		rsaPublic,
		&entityInfo{Token: "test-token"},
		&AdditionalRewrapContext{},
	)
	require.NoError(t, err)
	assert.Equal(t, int32(1), km.decryptCount.Load())
	assert.Equal(t, []bool{false, false}, afterStates)

	kaoRes := results["123"]["123"]
	require.Error(t, kaoRes.Error)
	require.Len(t, events, 1)
	assert.Equal(t, audit.ActionResultFailure, events[0].Action.Result)
	assert.Equal(t, rewrapReasonDEKDecryptFailed, events[0].EventMetaData["failure_reason"])
	assert.Equal(t, true, events[0].EventMetaData["suspected_tamper"])
}

func TestKeyReleaseHooks_NotCalledOnPDPDeny(t *testing.T) {
	var events []audit.Event
	provider, km := newReleaseHookTestProvider(t, authzV2.Decision_DECISION_DENY, func(_ context.Context, event audit.Event) error {
		events = append(events, event)
		return nil
	}, nil)

	var beforeCalls atomic.Int32
	provider.SetKeyReleaseHooks(&funcReleaseHook{
		name: "should-not-run-on-pdp-deny",
		before: func(_ context.Context, _ release.Request) (release.Verdict, error) {
			beforeCalls.Add(1)
			return release.Verdict{Allow: true}, nil
		},
	})

	requests := makeDecodedTDF3RewrapRequests(t)
	_, results, err := provider.tdf3Rewrap(
		t.Context(),
		requests,
		rsaPublic,
		&entityInfo{Token: "test-token"},
		&AdditionalRewrapContext{},
	)
	require.NoError(t, err)
	assert.Equal(t, int32(0), beforeCalls.Load())
	assert.Equal(t, int32(0), km.decryptCount.Load())

	kaoRes := results["123"]["123"]
	require.Error(t, kaoRes.Error)
	assert.Equal(t, connectv2.CodePermissionDenied, connectv2.CodeOf(kaoRes.Error))

	require.Len(t, events, 1)
	assert.Equal(t, audit.ActionResultFailure, events[0].Action.Result)
	assert.Equal(t, rewrapReasonPolicyDenied, events[0].EventMetaData["failure_reason"])
}

func TestKeyReleaseHooks_PerKAOIsolationPreservesSiblingKAO(t *testing.T) {
	var events []audit.Event
	var afterKAOIDs []string

	provider, km := newReleaseHookTestProvider(t, authzV2.Decision_DECISION_PERMIT, func(_ context.Context, event audit.Event) error {
		events = append(events, event)
		return nil
	}, nil)

	provider.SetKeyReleaseHooks(&funcReleaseHook{
		name: "revocation-check",
		before: func(_ context.Context, r release.Request) (release.Verdict, error) {
			if r.KAO.GetKeyAccessObjectId() == "kao-revoked" {
				return release.Verdict{Allow: false, Reason: "REVOKED"}, nil
			}
			return release.Verdict{Allow: true}, nil
		},
		after: func(_ context.Context, r release.Request, released bool) {
			assert.True(t, released)
			afterKAOIDs = append(afterKAOIDs, r.KAO.GetKeyAccessObjectId())
		},
	})

	requests := makeDecodedTDF3RewrapRequests(t)
	allowedKAO := requests[0].GetKeyAccessObjects()[0]
	allowedKAO.KeyAccessObjectId = "kao-allowed"

	revokedKAO, ok := proto.Clone(allowedKAO).(*kaspb.UnsignedRewrapRequest_WithKeyAccessObject)
	require.True(t, ok)
	revokedKAO.KeyAccessObjectId = "kao-revoked"
	requests[0].KeyAccessObjects = append(requests[0].KeyAccessObjects, revokedKAO)

	_, results, err := provider.tdf3Rewrap(
		t.Context(),
		requests,
		rsaPublic,
		&entityInfo{Token: "test-token"},
		&AdditionalRewrapContext{},
	)
	require.NoError(t, err)

	// Decrypt and AfterRelease ran only for kao-allowed, never for kao-revoked.
	assert.Equal(t, int32(1), km.decryptCount.Load())
	assert.Equal(t, []string{"kao-allowed"}, afterKAOIDs)

	allowedRes := results["123"]["kao-allowed"]
	require.NoError(t, allowedRes.Error)
	assert.NotEmpty(t, allowedRes.Encapped)

	revokedRes := results["123"]["kao-revoked"]
	require.Error(t, revokedRes.Error)
	assert.Equal(t, connectv2.CodePermissionDenied, connectv2.CodeOf(revokedRes.Error))
	assert.Contains(t, revokedRes.Error.Error(), "REVOKED")
	assert.Empty(t, revokedRes.Encapped)

	require.Len(t, events, 2)
	eventsByKAO := make(map[string]audit.Event, 2)
	for _, ev := range events {
		id, idOK := ev.EventMetaData["kao_id"].(string)
		require.True(t, idOK)
		eventsByKAO[id] = ev
	}
	assert.Equal(t, audit.ActionResultSuccess, eventsByKAO["kao-allowed"].Action.Result)
	assert.Equal(t, audit.ActionResultFailure, eventsByKAO["kao-revoked"].Action.Result)
	assert.Equal(t, "REVOKED", eventsByKAO["kao-revoked"].EventMetaData["failure_reason"])
}

// destinationBindingHook is an example KeyReleaseHook that verifies the
// requested ClientPublicKey SHA-256 fingerprint matches a certified destination
// claim ("dest_pub_sha256") in the caller's verified JWT access token.
type destinationBindingHook struct {
	afterReleased []bool
}

func (*destinationBindingHook) Name() string { return "destination-binding" }

func (*destinationBindingHook) BeforeRelease(_ context.Context, r release.Request) (release.Verdict, error) {
	if r.Token == nil {
		return release.Verdict{Allow: false, Reason: "DESTINATION_NOT_CERTIFIED"}, nil
	}
	claimVal, ok := r.Token.Get("dest_pub_sha256")
	if !ok {
		return release.Verdict{Allow: false, Reason: "DESTINATION_NOT_CERTIFIED"}, nil
	}
	expectedFP, ok := claimVal.(string)
	if !ok || expectedFP == "" {
		return release.Verdict{Allow: false, Reason: "DESTINATION_NOT_CERTIFIED"}, nil
	}

	sum := sha256.Sum256([]byte(r.ClientPublicKey))
	actualFP := hex.EncodeToString(sum[:])
	if actualFP != expectedFP {
		return release.Verdict{Allow: false, Reason: "DESTINATION_NOT_CERTIFIED"}, nil
	}
	return release.Verdict{Allow: true}, nil
}

func (h *destinationBindingHook) AfterRelease(_ context.Context, _ release.Request, released bool) {
	h.afterReleased = append(h.afterReleased, released)
}

func TestKeyReleaseHooks_DestinationBindingViaRewrap(t *testing.T) {
	goodSum := sha256.Sum256([]byte(rsaPublic))
	goodFP := hex.EncodeToString(goodSum[:])

	tests := []struct {
		name           string
		claimFP        string
		wantPermit     bool
		wantDecryptCnt int32
		wantAuditRes   audit.ActionResult
		wantReason     string
	}{
		{
			name:           "matching client public key fingerprint allows key release",
			claimFP:        goodFP,
			wantPermit:     true,
			wantDecryptCnt: 1,
			wantAuditRes:   audit.ActionResultSuccess,
		},
		{
			name:           "mismatched client public key fingerprint fails closed before decrypt",
			claimFP:        "0000000000000000000000000000000000000000000000000000000000000000",
			wantPermit:     false,
			wantDecryptCnt: 0,
			wantAuditRes:   audit.ActionResultFailure,
			wantReason:     "DESTINATION_NOT_CERTIFIED",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var events []audit.Event
			provider, km := newReleaseHookTestProvider(t, authzV2.Decision_DECISION_PERMIT, func(_ context.Context, event audit.Event) error {
				events = append(events, event)
				return nil
			}, nil)

			destHook := &destinationBindingHook{}
			provider.SetKeyReleaseHooks(destHook)

			tok := jwt.New()
			require.NoError(t, tok.Set(jwt.SubjectKey, "npe-worker-1"))
			require.NoError(t, tok.Set("dest_pub_sha256", tt.claimFP))

			ctx := ctxAuth.ContextWithAuthNInfo(t.Context(), nil, tok, "signed-access-token")
			unsignedReq := &kaspb.UnsignedRewrapRequest{
				Requests:        makeDecodedTDF3RewrapRequests(t),
				ClientPublicKey: rsaPublic,
			}
			bodyData, err := protojson.Marshal(unsignedReq)
			require.NoError(t, err)
			srtTok := jwt.New()
			require.NoError(t, srtTok.Set("requestBody", string(bodyData)))
			srtBytes, err := jwt.Sign(srtTok, jwt.WithKey(jwa.RS256, entityPrivateKey(t)))
			require.NoError(t, err)

			resp, err := provider.Rewrap(ctx, &kaspb.RewrapRequest{SignedRequestToken: string(srtBytes)})
			require.NoError(t, err)
			require.Len(t, resp.GetResponses(), 1)
			require.Len(t, resp.GetResponses()[0].GetResults(), 1)

			kaoResp := resp.GetResponses()[0].GetResults()[0]
			assert.Equal(t, tt.wantDecryptCnt, km.decryptCount.Load())

			if tt.wantPermit {
				assert.Equal(t, kPermitStatus, kaoResp.GetStatus())
				assert.NotEmpty(t, kaoResp.GetKasWrappedKey())
				assert.Equal(t, []bool{true}, destHook.afterReleased)
			} else {
				assert.Equal(t, kFailedStatus, kaoResp.GetStatus())
				assert.Contains(t, kaoResp.GetError(), "DESTINATION_NOT_CERTIFIED")
				assert.Empty(t, destHook.afterReleased)
			}

			require.Len(t, events, 1)
			assert.Equal(t, tt.wantAuditRes, events[0].Action.Result)
			if tt.wantReason != "" {
				assert.Equal(t, tt.wantReason, events[0].EventMetaData["failure_reason"])
			}
		})
	}
}
