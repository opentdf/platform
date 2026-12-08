package sdk

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"connectrpc.com/connect"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/opentdf/platform/lib/ocrypto"
	kaspb "github.com/opentdf/platform/protocol/go/kas"
	"github.com/opentdf/platform/protocol/go/kas/kasconnect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
)

type sessionTestKAS struct {
	kasconnect.UnimplementedAccessServiceHandler
	t              *testing.T
	keyPair        ocrypto.KeyPair
	pubPEM         string
	privPEM        string
	kid            string
	rejectMLKEM    bool
	rejectErrMsg   string
	mu             sync.Mutex
	seenClientKeys []ocrypto.KeyType
}

func newSessionTestKAS(t *testing.T, keyType ocrypto.KeyType, kid string, rejectMLKEM bool, rejectErrMsg string) (*sessionTestKAS, *httptest.Server) {
	t.Helper()
	kp, err := ocrypto.NewKeyPair(keyType)
	require.NoError(t, err)
	pubPEM, err := kp.PublicKeyInPemFormat()
	require.NoError(t, err)
	privPEM, err := kp.PrivateKeyInPemFormat()
	require.NoError(t, err)

	kas := &sessionTestKAS{
		t:            t,
		keyPair:      kp,
		pubPEM:       pubPEM,
		privPEM:      privPEM,
		kid:          kid,
		rejectMLKEM:  rejectMLKEM,
		rejectErrMsg: rejectErrMsg,
	}
	mux := http.NewServeMux()
	path, h := kasconnect.NewAccessServiceHandler(kas)
	mux.Handle(path, h)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return kas, srv
}

func (k *sessionTestKAS) PublicKey(_ context.Context, _ *connect.Request[kaspb.PublicKeyRequest]) (*connect.Response[kaspb.PublicKeyResponse], error) {
	return connect.NewResponse(&kaspb.PublicKeyResponse{
		PublicKey: k.pubPEM,
		Kid:       k.kid,
	}), nil
}

func (k *sessionTestKAS) Rewrap(_ context.Context, req *connect.Request[kaspb.RewrapRequest]) (*connect.Response[kaspb.RewrapResponse], error) {
	tok, err := jwt.ParseString(req.Msg.GetSignedRequestToken(), jwt.WithVerify(false), jwt.WithValidate(false))
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("parse jwt: %w", err))
	}
	rb, ok := tok.Get("requestBody")
	if !ok {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("missing requestBody"))
	}
	rbStr, ok := rb.(string)
	if !ok {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("requestBody not string"))
	}
	var body kaspb.UnsignedRewrapRequest
	if err := protojson.Unmarshal([]byte(rbStr), &body); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("unmarshal requestBody: %w", err))
	}

	clientPubPEM := body.GetClientPublicKey()
	asymEncrypt, err := ocrypto.FromPublicPEMWithSalt(clientPubPEM, tdfSalt(), nil)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("clientPublicKey parse failure: %w", err))
	}

	clientKeyType := asymEncrypt.KeyType()
	k.mu.Lock()
	k.seenClientKeys = append(k.seenClientKeys, clientKeyType)
	k.mu.Unlock()

	if k.rejectMLKEM && ocrypto.IsMLKEMKeyType(clientKeyType) {
		msg := k.rejectErrMsg
		if msg == "" {
			msg = "clientPublicKey unsupported type"
		}
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New(msg))
	}

	resp := &kaspb.RewrapResponse{}
	if ecEnc, isEC := asymEncrypt.(ocrypto.ECEncryptor); isEC {
		sessionPub, pubErr := ecEnc.PublicKeyInPemFormat()
		if pubErr != nil {
			return nil, connect.NewError(connect.CodeInternal, pubErr)
		}
		resp.SessionPublicKey = sessionPub
	}

	for _, policyReq := range body.GetRequests() {
		polRes := &kaspb.PolicyRewrapResult{PolicyId: policyReq.GetPolicy().GetId()}
		for _, kaoReq := range policyReq.GetKeyAccessObjects() {
			kao := kaoReq.GetKeyAccessObject()
			symKey, unwrapErr := k.unwrapKAOKey(kao)
			if unwrapErr != nil {
				return nil, connect.NewError(connect.CodeInternal, unwrapErr)
			}
			rewrapped, encErr := asymEncrypt.Encrypt(symKey)
			if encErr != nil {
				return nil, connect.NewError(connect.CodeInternal, encErr)
			}
			polRes.Results = append(polRes.Results, &kaspb.KeyAccessRewrapResult{
				KeyAccessObjectId: kaoReq.GetKeyAccessObjectId(),
				Status:            statusPermit,
				Result:            &kaspb.KeyAccessRewrapResult_KasWrappedKey{KasWrappedKey: rewrapped},
			})
		}
		resp.Responses = append(resp.Responses, polRes)
	}

	return connect.NewResponse(resp), nil
}

func (k *sessionTestKAS) seen() []ocrypto.KeyType {
	k.mu.Lock()
	defer k.mu.Unlock()
	out := make([]ocrypto.KeyType, len(k.seenClientKeys))
	copy(out, k.seenClientKeys)
	return out
}

func (k *sessionTestKAS) resetSeen() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.seenClientKeys = nil
}

func (k *sessionTestKAS) unwrapKAOKey(kao *kaspb.KeyAccess) ([]byte, error) {
	wrappedKey := kao.GetWrappedKey()
	switch kao.GetKeyType() {
	case kECWrapped:
		ephPEM := kao.GetEphemeralPublicKey()
		keySize, err := ocrypto.GetECKeySize([]byte(ephPEM))
		if err != nil {
			return nil, err
		}
		mode, err := ocrypto.ECSizeToMode(keySize)
		if err != nil {
			return nil, err
		}
		block, _ := pem.Decode([]byte(ephPEM))
		if block == nil {
			return nil, errors.New("failed to decode ephemeral public key PEM")
		}
		pub, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		ecPub, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return nil, errors.New("not an EC public key")
		}
		compressed, err := ocrypto.CompressedECPublicKey(mode, *ecPub)
		if err != nil {
			return nil, err
		}
		privKey, err := ocrypto.ECPrivateKeyFromPem([]byte(k.privPEM))
		if err != nil {
			return nil, err
		}
		dec, err := ocrypto.NewSaltedECDecryptor(privKey, tdfSalt(), nil)
		if err != nil {
			return nil, err
		}
		return dec.DecryptWithEphemeralKey(wrappedKey, compressed)
	case kWrapped, kHybridWrapped, kMLKEMWrapped:
		dec, err := ocrypto.FromPrivatePEM(k.privPEM)
		if err != nil {
			return nil, err
		}
		return dec.Decrypt(wrappedKey)
	default:
		return nil, fmt.Errorf("unsupported KAO key type %q", kao.GetKeyType())
	}
}

func newSessionTestSDK(t *testing.T, opts ...Option) *SDK {
	t.Helper()
	baseOpts := []Option{
		WithPlatformConfiguration(PlatformConfiguration{
			"idp": map[string]any{
				"issuer":                 "https://example.org",
				"authorization_endpoint": "https://example.org/auth",
				"token_endpoint":         "https://example.org/token",
			},
		}),
		withCustomAccessTokenSource(getTokenSource(t)),
	}
	baseOpts = append(baseOpts, opts...)
	s, err := New("http://localhost:8080", baseOpts...)
	require.NoError(t, err)
	return s
}

func encryptTestTDF(t *testing.T, s *SDK, plaintext []byte, opts ...TDFOption) []byte {
	t.Helper()
	var buf bytes.Buffer
	_, err := s.CreateTDF(&buf, bytes.NewReader(plaintext), opts...)
	require.NoError(t, err)
	return buf.Bytes()
}

func decryptTestTDF(t *testing.T, s *SDK, tdfBytes []byte, opts ...TDFReaderOption) ([]byte, error) {
	t.Helper()
	r, err := s.LoadTDF(bytes.NewReader(tdfBytes), opts...)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

func TestSessionEncryptionMechanism_DefaultMLKEM1024AcrossKAOTypes(t *testing.T) {
	plaintext := []byte("post-quantum default session encryption payload")
	s := newSessionTestSDK(t)

	kaoTypes := []struct {
		name    string
		keyType ocrypto.KeyType
	}{
		{"rsa:2048", ocrypto.RSA2048Key},
		{"ec:secp256r1", ocrypto.EC256Key},
		{"mlkem:768", ocrypto.MLKEM768Key},
		{"mlkem:1024", ocrypto.MLKEM1024Key},
		{"hpqt:xwing", ocrypto.HybridXWingKey},
	}

	for _, tc := range kaoTypes {
		t.Run(tc.name, func(t *testing.T) {
			kas, srv := newSessionTestKAS(t, tc.keyType, "k1", false, "")
			tdfBytes := encryptTestTDF(t, s, plaintext,
				WithAutoconfigure(false),
				WithKasInformation(KASInfo{
					URL:       srv.URL,
					PublicKey: kas.pubPEM,
					KID:       kas.kid,
					Algorithm: string(tc.keyType),
				}),
			)

			out, err := decryptTestTDF(t, s, tdfBytes, WithKasAllowlist([]string{srv.URL}))
			require.NoError(t, err)
			assert.Equal(t, plaintext, out)
			assert.Equal(t, []ocrypto.KeyType{ocrypto.MLKEM1024Key}, kas.seen())
		})
	}
}

func TestSessionEncryptionMechanism_ExplicitOverridesAndPrecedence(t *testing.T) {
	plaintext := []byte("explicit session encryption mechanism test")
	kas, srv := newSessionTestKAS(t, ocrypto.RSA2048Key, "r1", false, "")
	s := newSessionTestSDK(t)

	tdfBytes := encryptTestTDF(t, s, plaintext,
		WithAutoconfigure(false),
		WithKasInformation(KASInfo{
			URL:       srv.URL,
			PublicKey: kas.pubPEM,
			KID:       kas.kid,
			Algorithm: string(ocrypto.RSA2048Key),
		}),
	)

	mechanisms := []ocrypto.KeyType{
		ocrypto.RSA2048Key,
		ocrypto.RSA4096Key,
		ocrypto.EC256Key,
		ocrypto.EC384Key,
		ocrypto.EC521Key,
		ocrypto.MLKEM768Key,
		ocrypto.MLKEM1024Key,
	}
	for _, mech := range mechanisms {
		t.Run("explicit_"+string(mech), func(t *testing.T) {
			kas.resetSeen()
			out, err := decryptTestTDF(t, s, tdfBytes,
				WithKasAllowlist([]string{srv.URL}),
				WithSessionEncryptionMechanism(mech),
			)
			require.NoError(t, err)
			assert.Equal(t, plaintext, out)
			assert.Equal(t, []ocrypto.KeyType{mech}, kas.seen())
		})
	}

	t.Run("deprecated_WithSessionKeyType", func(t *testing.T) {
		kas.resetSeen()
		out, err := decryptTestTDF(t, s, tdfBytes,
			WithKasAllowlist([]string{srv.URL}),
			WithSessionKeyType(ocrypto.RSA4096Key),
		)
		require.NoError(t, err)
		assert.Equal(t, plaintext, out)
		assert.Equal(t, []ocrypto.KeyType{ocrypto.RSA4096Key}, kas.seen())
	})

	t.Run("SDK_WithSessionEncryptionRSA_and_reader_override", func(t *testing.T) {
		rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		sRSA := newSessionTestSDK(t, WithSessionEncryptionRSA(rsaPriv))

		// SDK-level RSA key is used directly with no ML-KEM attempt.
		kas.resetSeen()
		out, err := decryptTestTDF(t, sRSA, tdfBytes, WithKasAllowlist([]string{srv.URL}))
		require.NoError(t, err)
		assert.Equal(t, plaintext, out)
		assert.Equal(t, []ocrypto.KeyType{ocrypto.RSA2048Key}, kas.seen())

		// Reader-level WithSessionEncryptionMechanism overrides SDK-level RSA key.
		kas.resetSeen()
		out, err = decryptTestTDF(t, sRSA, tdfBytes,
			WithKasAllowlist([]string{srv.URL}),
			WithSessionEncryptionMechanism(ocrypto.MLKEM768Key),
		)
		require.NoError(t, err)
		assert.Equal(t, plaintext, out)
		assert.Equal(t, []ocrypto.KeyType{ocrypto.MLKEM768Key}, kas.seen())
	})
}

func TestSessionEncryptionMechanism_MultiKASSplitKeyIndependentFallback(t *testing.T) {
	plaintext := []byte("split-key mixed-KAO multi-KAS fallback payload")
	// KAS A supports ML-KEM; KAS B rejects ML-KEM (simulating older/disabled KAS).
	kasModern, srvModern := newSessionTestKAS(t, ocrypto.MLKEM1024Key, "m2", false, "")
	kasLegacy, srvLegacy := newSessionTestKAS(t, ocrypto.RSA2048Key, "r1", true, "clientPublicKey parse failure")

	s := newSessionTestSDK(t)
	tdfBytes := encryptTestTDF(t, s, plaintext,
		WithAutoconfigure(false),
		func(c *TDFConfig) error {
			c.kaoTemplate = []kaoTpl{
				{
					KAS:       srvModern.URL,
					SplitID:   "split-1",
					kid:       kasModern.kid,
					pem:       kasModern.pubPEM,
					algorithm: ocrypto.MLKEM1024Key,
				},
				{
					KAS:       srvLegacy.URL,
					SplitID:   "split-2",
					kid:       kasLegacy.kid,
					pem:       kasLegacy.pubPEM,
					algorithm: ocrypto.RSA2048Key,
				},
			}
			return nil
		},
	)

	allowlist := []string{srvModern.URL, srvLegacy.URL}

	t.Run("default_omitted_falls_back_only_for_legacy_kas", func(t *testing.T) {
		kasModern.resetSeen()
		kasLegacy.resetSeen()

		out, err := decryptTestTDF(t, s, tdfBytes, WithKasAllowlist(allowlist))
		require.NoError(t, err)
		assert.Equal(t, plaintext, out)
		assert.Equal(t, []ocrypto.KeyType{ocrypto.MLKEM1024Key}, kasModern.seen(), "modern KAS must stay on mlkem:1024")
		assert.Equal(t, []ocrypto.KeyType{ocrypto.MLKEM1024Key, ocrypto.RSA4096Key}, kasLegacy.seen(), "legacy KAS must fall back once to rsa:4096")
	})

	t.Run("explicit_mlkem1024_fails_closed_against_legacy_kas", func(t *testing.T) {
		kasModern.resetSeen()
		kasLegacy.resetSeen()

		_, err := decryptTestTDF(t, s, tdfBytes,
			WithKasAllowlist(allowlist),
			WithSessionEncryptionMechanism(ocrypto.MLKEM1024Key),
		)
		require.Error(t, err)
		assert.Equal(t, []ocrypto.KeyType{ocrypto.MLKEM1024Key}, kasModern.seen())
		assert.Equal(t, []ocrypto.KeyType{ocrypto.MLKEM1024Key}, kasLegacy.seen(), "explicit mlkem:1024 must never fall back")
	})
}

func TestBulkDecrypt_SessionEncryptionMechanismAndFallback(t *testing.T) {
	plaintextA := []byte("bulk payload modern")
	plaintextB := []byte("bulk payload legacy")

	kasModern, srvModern := newSessionTestKAS(t, ocrypto.MLKEM1024Key, "m2", false, "")
	kasLegacy, srvLegacy := newSessionTestKAS(t, ocrypto.RSA2048Key, "r1", true, "clientPublicKey unsupported type")

	s := newSessionTestSDK(t)
	tdfA := encryptTestTDF(t, s, plaintextA,
		WithAutoconfigure(false),
		WithKasInformation(KASInfo{URL: srvModern.URL, PublicKey: kasModern.pubPEM, KID: kasModern.kid, Algorithm: string(ocrypto.MLKEM1024Key)}),
	)
	tdfB := encryptTestTDF(t, s, plaintextB,
		WithAutoconfigure(false),
		WithKasInformation(KASInfo{URL: srvLegacy.URL, PublicKey: kasLegacy.pubPEM, KID: kasLegacy.kid, Algorithm: string(ocrypto.RSA2048Key)}),
	)
	allowlist := []string{srvModern.URL, srvLegacy.URL}

	t.Run("default_mlkem1024_with_per_kas_rsa4096_fallback", func(t *testing.T) {
		kasModern.resetSeen()
		kasLegacy.resetSeen()

		var outA, outB bytes.Buffer
		err := s.BulkDecrypt(t.Context(),
			WithTDFType(Standard),
			WithBulkKasAllowlist(allowlist),
			WithTDF3DecryptOptions(WithKasAllowlist(allowlist)),
			WithTDFs(
				&BulkTDF{Reader: bytes.NewReader(tdfA), Writer: &outA},
				&BulkTDF{Reader: bytes.NewReader(tdfB), Writer: &outB},
			),
		)
		require.NoError(t, err)
		assert.Equal(t, plaintextA, outA.Bytes())
		assert.Equal(t, plaintextB, outB.Bytes())
		assert.Equal(t, []ocrypto.KeyType{ocrypto.MLKEM1024Key}, kasModern.seen())
		assert.Equal(t, []ocrypto.KeyType{ocrypto.MLKEM1024Key, ocrypto.RSA4096Key}, kasLegacy.seen())
	})

	t.Run("explicit_rsa4096_via_TDF3DecryptOptions", func(t *testing.T) {
		kasModern.resetSeen()
		kasLegacy.resetSeen()

		var outA, outB bytes.Buffer
		err := s.BulkDecrypt(t.Context(),
			WithTDFType(Standard),
			WithBulkKasAllowlist(allowlist),
			WithTDF3DecryptOptions(WithKasAllowlist(allowlist), WithSessionEncryptionMechanism(ocrypto.RSA4096Key)),
			WithTDFs(
				&BulkTDF{Reader: bytes.NewReader(tdfA), Writer: &outA},
				&BulkTDF{Reader: bytes.NewReader(tdfB), Writer: &outB},
			),
		)
		require.NoError(t, err)
		assert.Equal(t, plaintextA, outA.Bytes())
		assert.Equal(t, plaintextB, outB.Bytes())
		assert.Equal(t, []ocrypto.KeyType{ocrypto.RSA4096Key}, kasModern.seen())
		assert.Equal(t, []ocrypto.KeyType{ocrypto.RSA4096Key}, kasLegacy.seen())
	})

	t.Run("explicit_mlkem1024_fails_closed_for_legacy_kas", func(t *testing.T) {
		kasLegacy.resetSeen()

		var outB bytes.Buffer
		err := s.BulkDecrypt(t.Context(),
			WithTDFType(Standard),
			WithBulkKasAllowlist(allowlist),
			WithTDF3DecryptOptions(WithKasAllowlist(allowlist), WithSessionEncryptionMechanism(ocrypto.MLKEM1024Key)),
			WithTDFs(&BulkTDF{Reader: bytes.NewReader(tdfB), Writer: &outB}),
		)
		require.Error(t, err)
		assert.Equal(t, []ocrypto.KeyType{ocrypto.MLKEM1024Key}, kasLegacy.seen())
	})

	t.Run("SDK_WithSessionEncryptionRSA_used_directly", func(t *testing.T) {
		kasLegacy.resetSeen()

		rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		sRSA := newSessionTestSDK(t, WithSessionEncryptionRSA(rsaPriv))

		var outB bytes.Buffer
		err = sRSA.BulkDecrypt(t.Context(),
			WithTDFType(Standard),
			WithBulkKasAllowlist(allowlist),
			WithTDF3DecryptOptions(WithKasAllowlist(allowlist)),
			WithTDFs(&BulkTDF{Reader: bytes.NewReader(tdfB), Writer: &outB}),
		)
		require.NoError(t, err)
		assert.Equal(t, plaintextB, outB.Bytes())
		assert.Equal(t, []ocrypto.KeyType{ocrypto.RSA2048Key}, kasLegacy.seen())
	})
}
