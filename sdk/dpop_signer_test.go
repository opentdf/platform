package sdk

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	legacy "github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/lestrrat-go/jwx/v3/jwt"
	"github.com/opentdf/platform/sdk/auth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// opaqueSigner deliberately cannot be exported as a JWK private key.
type opaqueSigner struct{ key *ecdsa.PrivateKey }

func (s opaqueSigner) Public() crypto.PublicKey { return &s.key.PublicKey }
func (s opaqueSigner) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.key.Sign(random, digest, opts)
}

func TestDPoPSignerBindsTokenProofAndKASRequest(t *testing.T) {
	raw, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	signer := opaqueSigner{raw}
	pub, err := jwk.Import(signer.Public())
	require.NoError(t, err)
	thumbprint, err := pub.Thumbprint(crypto.SHA256)
	require.NoError(t, err)
	verifyProof := func(proof string) {
		_, err := jwt.Parse([]byte(proof), jwt.WithKey(jwa.ES256(), signer.Public()))
		require.NoError(t, err)
		msg, err := jws.Parse([]byte(proof))
		require.NoError(t, err)
		embedded, ok := msg.Signatures()[0].ProtectedHeaders().JWK()
		require.True(t, ok)
		actual, err := embedded.Thumbprint(crypto.SHA256)
		require.NoError(t, err)
		require.Equal(t, thumbprint, actual)
	}
	proofs := make(chan string, 1)
	authorizations := make(chan string, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proofs <- r.Header.Get("DPoP")
		authorizations <- r.Header.Get("Authorization")
		assert.NoError(t, json.NewEncoder(w).Encode(map[string]any{"access_token": "bound-token", "token_type": "DPoP", "expires_in": 300}))
	}))
	defer server.Close()
	cfg := &config{tokenEndpoint: server.URL}
	WithClientCredentials("client", "secret", nil)(cfg)
	WithDPoPSigner(signer, ES256)(cfg)
	source, resolved, err := buildIDPTokenSource(cfg)
	require.NoError(t, err)
	token, err := source.AccessToken(t.Context(), server.Client())
	require.NoError(t, err)
	require.Equal(t, auth.AccessToken("bound-token"), token)
	verifyProof(<-proofs)
	<-authorizations // Token acquisition uses OAuth client authentication.
	client, err := auth.NewDPoPHTTPClientWithSigner(server.Client(), signer, "ES256", credentialSource(source), server.URL)
	require.NoError(t, err)
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+"/resource", nil)
	require.NoError(t, err)
	response, err := client.Do(request)
	require.NoError(t, err)
	require.NoError(t, response.Body.Close())
	verifyProof(<-proofs)
	require.Equal(t, "DPoP bound-token", <-authorizations)

	proofSource, ok := source.(interface {
		DPoPProof(string, string, string, string) (string, error)
		SignRequest([]byte) ([]byte, error)
	})
	require.True(t, ok)
	proof, err := proofSource.DPoPProof("POST", "https://kas.example/rewrap", string(token), "nonce")
	require.NoError(t, err)
	verifyProof(proof)
	signed, err := proofSource.SignRequest([]byte(`{"requests":[]}`))
	require.NoError(t, err)
	parsed, err := jwt.Parse(signed, jwt.WithKey(jwa.ES256(), signer.Public()))
	require.NoError(t, err)
	var body string
	require.NoError(t, parsed.Get("requestBody", &body))
	require.JSONEq(t, `{"requests":[]}`, body)
	// The internal path never asks for an exportable JWK.
	resolvedSigner, ok := resolved.Signer.(opaqueSigner)
	require.True(t, ok)
	require.Same(t, raw, resolvedSigner.key)
	_, err = source.MakeToken(func(legacy.Key) ([]byte, error) { t.Fatal("opaque key reached legacy callback"); return nil, nil })
	require.ErrorContains(t, err, "exportable private key")
	hash, err := resolved.Public.Thumbprint(crypto.SHA256)
	require.NoError(t, err)
	require.Equal(t, base64.RawURLEncoding.EncodeToString(thumbprint), base64.RawURLEncoding.EncodeToString(hash))
}

func TestDPoPSignerRejectsMismatchedAlgorithm(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	for _, alg := range []SigningAlgorithm{ES384, RS256, "none"} {
		cfg := &config{}
		WithDPoPSigner(key, alg)(cfg)
		_, err := resolveDPoPSigner(cfg)
		require.Error(t, err)
	}
	cfg := &config{}
	WithDPoPSigner(key, ES256)(cfg)
	WithDPoPAlgorithm(ES256)(cfg)
	_, err = resolveDPoPSigner(cfg)
	require.ErrorContains(t, err, "cannot be combined")
}
