package handlers

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/golang-jwt/jwt/v5"
	"github.com/opentdf/platform/lib/ocrypto"
	"github.com/opentdf/platform/protocol/go/kas"
	"github.com/opentdf/platform/protocol/go/kas/kasconnect"
	"github.com/opentdf/platform/protocol/go/policy"
	"github.com/opentdf/platform/sdk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
	"google.golang.org/protobuf/encoding/protojson"
)

// assertionTestKAS only unwraps and rewraps SDK-generated keys. It isolates
// assertion behavior from platform authorization and external test services.
type assertionTestKAS struct {
	kasconnect.UnimplementedAccessServiceHandler
	privatePEM string
}

func (k *assertionTestKAS) Rewrap(_ context.Context, in *connect.Request[kas.RewrapRequest]) (*connect.Response[kas.RewrapResponse], error) {
	claims := jwt.MapClaims{}
	_, _, err := jwt.NewParser().ParseUnverified(in.Msg.GetSignedRequestToken(), claims)
	if err != nil {
		return nil, err
	}
	bodyJSON, ok := claims["requestBody"].(string)
	if !ok {
		return nil, errors.New("missing request body")
	}
	var body kas.UnsignedRewrapRequest
	if err := protojson.Unmarshal([]byte(bodyJSON), &body); err != nil {
		return nil, err
	}
	decryptor, err := ocrypto.FromPrivatePEM(k.privatePEM)
	if err != nil {
		return nil, err
	}
	encryptor, err := ocrypto.FromPublicPEM(body.GetClientPublicKey())
	if err != nil {
		return nil, err
	}
	response := &kas.RewrapResponse{}
	for _, request := range body.GetRequests() {
		result := &kas.PolicyRewrapResult{PolicyId: request.GetPolicy().GetId()}
		for _, key := range request.GetKeyAccessObjects() {
			share, err := decryptor.Decrypt(key.GetKeyAccessObject().GetWrappedKey())
			if err != nil {
				return nil, err
			}
			wrapped, err := encryptor.Encrypt(share)
			if err != nil {
				return nil, err
			}
			result.Results = append(result.Results, &kas.KeyAccessRewrapResult{
				KeyAccessObjectId: key.GetKeyAccessObjectId(), Status: "permit",
				Result: &kas.KeyAccessRewrapResult_KasWrappedKey{KasWrappedKey: wrapped},
			})
		}
		response.Responses = append(response.Responses, result)
	}
	return connect.NewResponse(response), nil
}

func newAssertionTestHandler(t *testing.T) (Handler, *policy.SimpleKasKey) {
	t.Helper()
	pair, err := ocrypto.NewRSAKeyPair(2048)
	require.NoError(t, err)
	privatePEM, err := pair.PrivateKeyInPemFormat()
	require.NoError(t, err)
	publicPEM, err := pair.PublicKeyInPemFormat()
	require.NoError(t, err)
	mux := http.NewServeMux()
	path, handler := kasconnect.NewAccessServiceHandler(&assertionTestKAS{privatePEM: privatePEM})
	mux.Handle(path, handler)
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	client, err := sdk.New(server.URL,
		sdk.WithPlatformConfiguration(sdk.PlatformConfiguration{}),
		sdk.WithOAuthAccessTokenSource(oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "test-token"})),
	)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, client.Close()) })
	return Handler{sdk: client}, &policy.SimpleKasKey{
		KasUri:    server.URL,
		PublicKey: &policy.SimpleKasPublicKey{Algorithm: policy.Algorithm_ALGORITHM_RSA_2048, Kid: "test-key", Pem: publicPEM},
	}
}

func assertionTestTDF(t *testing.T, key *policy.SimpleKasKey, assertions ...sdk.AssertionConfig) []byte {
	t.Helper()
	writer, err := sdk.NewChunkedWriter(t.Context(), sdk.WithChunkedDefaultKAS(key))
	require.NoError(t, err)
	segment, err := writer.WriteSegment(t.Context(), 0, []byte("assertion test plaintext"))
	require.NoError(t, err)
	segmentData, err := io.ReadAll(segment.TDFData)
	require.NoError(t, err)
	final, err := writer.Finalize(t.Context(), sdk.WithChunkedAssertions(assertions))
	require.NoError(t, err)
	return bytes.Join([][]byte{segmentData, final.Data}, nil)
}

func editAssertionTestTDF(t *testing.T, source []byte, entry string, edit func([]byte) []byte) []byte {
	t.Helper()
	reader, err := zip.NewReader(bytes.NewReader(source), int64(len(source)))
	require.NoError(t, err)
	var result bytes.Buffer
	writer := zip.NewWriter(&result)
	for _, file := range reader.File {
		r, err := file.Open()
		require.NoError(t, err)
		data, err := io.ReadAll(r)
		require.NoError(t, err)
		require.NoError(t, r.Close())
		if file.Name == entry {
			data = edit(data)
		}
		w, err := writer.CreateHeader(&zip.FileHeader{Name: file.Name, Method: zip.Store})
		require.NoError(t, err)
		_, err = w.Write(data)
		require.NoError(t, err)
	}
	require.NoError(t, writer.Close())
	return result.Bytes()
}

func TestDecryptAssertionVerificationPolicy(t *testing.T) {
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&bytes.Buffer{}, &slog.HandlerOptions{Level: slog.LevelError})))
	t.Cleanup(func() { slog.SetDefault(previous) })
	h, kasKey := newAssertionTestHandler(t)
	assertion := sdk.AssertionConfig{
		ID: "external", Type: sdk.BaseAssertion, Scope: sdk.PayloadScope,
		Statement:  sdk.Statement{Format: "text", Schema: "text", Value: "original"},
		SigningKey: sdk.AssertionKey{Alg: sdk.AssertionKeyAlgHS256, Key: []byte("external-secret")},
	}
	external := assertionTestTDF(t, kasKey, assertion)
	assertion.SigningKey = sdk.AssertionKey{}
	payloadBound := assertionTestTDF(t, kasKey, assertion)
	noAssertions := assertionTestTDF(t, kasKey)
	changedAssertion := editAssertionTestTDF(t, external, "0.manifest.json", func(data []byte) []byte {
		var manifest sdk.Manifest
		require.NoError(t, json.Unmarshal(data, &manifest))
		manifest.Assertions[0].Statement.Value = "changed"
		result, err := json.Marshal(manifest)
		require.NoError(t, err)
		return result
	})
	changedPayload := editAssertionTestTDF(t, external, "0.payload", func(data []byte) []byte {
		data[len(data)-1] ^= 1
		return data
	})
	validKey := map[string]string{"alg": "HS256", "key": "external-secret"}
	perID := writeKeysFile(t, map[string]any{"keys": map[string]any{"external": validKey}})
	defaultKey := writeKeysFile(t, map[string]any{"defaultKey": validKey})
	wrongKey := writeKeysFile(t, map[string]any{"defaultKey": map[string]string{"alg": "HS256", "key": "wrong-secret"}})
	unrelatedKey := writeKeysFile(t, map[string]any{"keys": map[string]any{"other": validKey}})
	empty := writeKeysFile(t, map[string]any{"keys": map[string]any{}})
	emptyDefault := writeKeysFile(t, map[string]any{"defaultKey": map[string]any{}})

	for _, tc := range []struct {
		name        string
		data        []byte
		opts        DecryptOptions
		wantError   bool
		wantWarning bool
	}{
		{name: "absent keys skip external signature", data: external, wantWarning: true},
		{name: "empty keys skip external signature", data: external, opts: DecryptOptions{AssertionVerificationKeysFile: empty}, wantWarning: true},
		{name: "empty default skips external signature", data: external, opts: DecryptOptions{AssertionVerificationKeysFile: emptyDefault}, wantWarning: true},
		{name: "per-id verifies", data: external, opts: DecryptOptions{AssertionVerificationKeysFile: perID}},
		{name: "default verifies", data: external, opts: DecryptOptions{AssertionVerificationKeysFile: defaultKey}},
		{name: "wrong key rejects", data: external, opts: DecryptOptions{AssertionVerificationKeysFile: wrongKey}, wantError: true},
		{name: "unlisted external assertion rejects", data: external, opts: DecryptOptions{AssertionVerificationKeysFile: unrelatedKey}, wantError: true},
		{name: "explicit enable rejects external signature", data: external, opts: DecryptOptions{EnableAssertionCheck: true}, wantError: true},
		{name: "explicit enable accepts payload key", data: payloadBound, opts: DecryptOptions{EnableAssertionCheck: true}},
		{name: "explicit enable with empty keys accepts payload key", data: payloadBound, opts: DecryptOptions{EnableAssertionCheck: true, AssertionVerificationKeysFile: empty}},
		{name: "explicit enable uses configured key", data: external, opts: DecryptOptions{EnableAssertionCheck: true, AssertionVerificationKeysFile: perID}},
		{name: "explicit disable overrides configured key", data: external, opts: DecryptOptions{DisableAssertionCheck: true, AssertionVerificationKeysFile: wrongKey}},
		{name: "explicit disable overrides enable", data: external, opts: DecryptOptions{DisableAssertionCheck: true, EnableAssertionCheck: true}},
		{name: "changed assertion unchecked", data: changedAssertion, wantWarning: true},
		{name: "changed assertion rejected", data: changedAssertion, opts: DecryptOptions{AssertionVerificationKeysFile: perID}, wantError: true},
		{name: "payload integrity still enforced", data: changedPayload, wantError: true, wantWarning: true},
		{name: "failed init does not warn", data: external, opts: DecryptOptions{KASAllowList: []string{"https://other.kas.invalid"}}, wantError: true},
		{name: "out-of-range offset does not warn", data: external, opts: DecryptOptions{RangeOffset: 1 << 20}, wantError: true},
		{name: "no assertions no warning", data: noAssertions},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stderr, writer, err := os.Pipe()
			require.NoError(t, err)
			previousStderr := os.Stderr
			os.Stderr = writer
			t.Cleanup(func() {
				os.Stderr = previousStderr
				_ = writer.Close()
				_ = stderr.Close()
			})
			var out bytes.Buffer
			if tc.opts.KASAllowList == nil {
				tc.opts.KASAllowList = []string{kasKey.GetKasUri()}
			}
			err = h.Decrypt(t.Context(), &out, bytes.NewReader(tc.data), tc.opts)
			require.NoError(t, writer.Close())
			logs, readErr := io.ReadAll(stderr)
			require.NoError(t, readErr)
			if tc.wantError {
				require.Error(t, err)
				assert.Empty(t, out.String(), "failed verification must not release plaintext")
			} else {
				require.NoError(t, err)
				assert.Equal(t, "assertion test plaintext", out.String())
			}
			warnings := strings.Count(string(logs), "assertion verification skipped")
			if tc.wantWarning {
				assert.Equal(t, 1, warnings)
				assert.Contains(t, string(logs), "assertion contents are untrusted")
			} else {
				assert.Zero(t, warnings)
			}
		})
	}
}
