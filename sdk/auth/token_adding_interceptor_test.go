package auth

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"connectrpc.com/connect"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/lestrrat-go/jwx/v3/jwt"
	"github.com/opentdf/platform/protocol/go/kas"
	"github.com/opentdf/platform/protocol/go/kas/kasconnect"
	"github.com/opentdf/platform/sdk/httputil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func setupTokenAddingInterceptor(t *testing.T) (TokenAddingInterceptor, jwk.Key) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err, "error generating key")

	key, err := jwk.Import(privateKey)
	require.NoError(t, err, "error getting raw key")

	err = key.Set(jwk.AlgorithmKey, jwa.RS256())
	require.NoError(t, err, "error setting the algorithm on the JWK")

	ts := DPoPFakeTokenSource{
		FakeTokenSource: FakeTokenSource{
			key:         key,
			accessToken: "thisisafakeaccesstoken",
		},
		tokenType: TokenTypeDPoP,
	}

	oo := NewTokenAddingInterceptorWithClient(&ts, httputil.SafeHTTPClientWithTLSConfig(&tls.Config{
		MinVersion: tls.VersionTLS12,
	}))
	return oo, key
}

func checkAccessAndDpopTokens(t *testing.T, accessToken []string, dpopToken []string, key jwk.Key) {
	assert.ElementsMatch(t, accessToken, []string{"DPoP thisisafakeaccesstoken"})
	require.Len(t, dpopToken, 1, "incorrect dpop token headers")
	keyAlg, present := key.Algorithm()
	assert.True(t, present, "key has no algorithm")
	alg, ok := keyAlg.(jwa.SignatureAlgorithm)
	assert.True(t, ok, "got a bad signing algorithm")

	thisDpopToken := dpopToken[0]
	_, err := jws.Verify([]byte(thisDpopToken), jws.WithKey(alg, key))
	require.NoError(t, err, "error verifying signature")

	parsedSignature, _ := jws.Parse([]byte(thisDpopToken))
	require.Len(t, parsedSignature.Signatures(), 1, "incorrect number of signatures")

	sig := parsedSignature.Signatures()[0]
	tokenKey, ok := jwtField(sig.ProtectedHeaders(), "jwk")
	require.True(t, ok, "didn't get jwk token key")
	tkkey, ok := tokenKey.(jwk.Key)
	require.True(t, ok, "wrong type for jwk token key", tokenKey)

	tp, _ := tkkey.Thumbprint(crypto.SHA256)
	ktp, _ := key.Thumbprint(crypto.SHA256)
	assert.Equal(t, tp, ktp, "got the wrong key from the token")

	parsedToken, _ := jwt.ParseInsecure([]byte(thisDpopToken))

	method, ok := jwtField(parsedToken, "htm")
	require.True(t, ok, "error getting htm claim")
	assert.Equal(t, http.MethodPost, method, "got a bad method")

	path, ok := jwtField(parsedToken, "htu")
	require.True(t, ok, "error getting htu claim")
	assert.Equal(t, "/kas.AccessService/PublicKey", path, "got a bad path")

	h := sha256.New()
	h.Write([]byte("thisisafakeaccesstoken"))
	expectedHash := base64.URLEncoding.WithPadding(base64.NoPadding).EncodeToString(h.Sum(nil))

	ath, ok := jwtField(parsedToken, "ath")
	require.True(t, ok, "error getting ath claim")
	assert.Equal(t, expectedHash, ath, "invalid ath claim in token")
}

func TestAddingTokensToOutgoingRequest_Connect(t *testing.T) {
	oo, key := setupTokenAddingInterceptor(t)

	serverConnect := FakeAccessServiceServerConnect{}
	clientConnect, stopC := runConnectServer(&serverConnect, oo)
	defer stopC()
	//nolint:staticcheck // PublicKey remains supported during the deprecation period.
	_, err := clientConnect.PublicKey(t.Context(), connect.NewRequest(&kas.PublicKeyRequest{}))
	require.NoError(t, err, "error making call")

	checkAccessAndDpopTokens(t, serverConnect.accessToken, serverConnect.dpopToken, key)
}

func TestAddingTokensToOutgoingRequest_Connect_BearerToken(t *testing.T) {
	ts := DPoPFakeTokenSource{
		FakeTokenSource: FakeTokenSource{
			accessToken: "thisisafakeaccesstoken",
		},
		tokenType: TokenTypeBearer,
	}
	interceptor := NewTokenAddingInterceptorWithClient(&ts, httputil.SafeHTTPClient())
	serverConnect := FakeAccessServiceServerConnect{}
	clientConnect, stopC := runConnectServer(&serverConnect, interceptor)
	defer stopC()

	//nolint:staticcheck // PublicKey remains supported during the deprecation period.
	_, err := clientConnect.PublicKey(t.Context(), connect.NewRequest(&kas.PublicKeyRequest{}))
	require.NoError(t, err, "error making call")

	assert.Equal(t, []string{"Bearer thisisafakeaccesstoken"}, serverConnect.accessToken)
	assert.Equal(t, []string{""}, serverConnect.dpopToken)
	assert.False(t, ts.makeTokenCalled)
}

func TestAddingTokensToOutgoingRequest_Connect_UsesAtomicCredential(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	key, err := jwk.Import(privateKey)
	require.NoError(t, err)
	require.NoError(t, key.Set(jwk.AlgorithmKey, jwa.RS256()))

	for _, tc := range []struct {
		name              string
		credential        AccessTokenCredential
		wantAuthorization string
		wantDPoP          bool
	}{
		{
			name: "dpop",
			credential: AccessTokenCredential{
				Token: "dpop-access-token",
				Type:  TokenTypeDPoP,
			},
			wantAuthorization: "DPoP dpop-access-token",
			wantDPoP:          true,
		},
		{
			name: "bearer",
			credential: AccessTokenCredential{
				Token: "bearer-access-token",
				Type:  TokenTypeBearer,
			},
			wantAuthorization: "Bearer bearer-access-token",
			wantDPoP:          false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts := AtomicCredentialTokenSource{
				FakeTokenSource: FakeTokenSource{key: key},
				credential:      tc.credential,
			}
			interceptor := NewTokenAddingInterceptorWithClient(&ts, httputil.SafeHTTPClient())
			serverConnect := FakeAccessServiceServerConnect{}
			clientConnect, stopC := runConnectServer(&serverConnect, interceptor)
			defer stopC()

			//nolint:staticcheck // PublicKey remains supported during the deprecation period.
			_, err := clientConnect.PublicKey(t.Context(), connect.NewRequest(&kas.PublicKeyRequest{}))
			require.NoError(t, err)

			assert.Equal(t, []string{tc.wantAuthorization}, serverConnect.accessToken)
			if tc.wantDPoP {
				assert.NotEmpty(t, serverConnect.dpopToken[0])
			} else {
				assert.Equal(t, []string{""}, serverConnect.dpopToken)
				assert.False(t, ts.makeTokenCalled)
			}
		})
	}
}

func Test_InvalidCredentials_DoesNotSendMessage_Connect(t *testing.T) {
	ts := FakeTokenSource{key: nil, accessToken: ""}
	serverConnect := FakeAccessServiceServerConnect{}
	oo := NewTokenAddingInterceptorWithClient(&ts, httputil.SafeHTTPClientWithTLSConfig(&tls.Config{
		MinVersion: tls.VersionTLS12,
	}))

	clientConnect, stopC := runConnectServer(&serverConnect, oo)
	defer stopC()

	//nolint:staticcheck // PublicKey remains supported during the deprecation period.
	_, err := clientConnect.PublicKey(t.Context(), connect.NewRequest(&kas.PublicKeyRequest{}))
	require.Error(t, err, "should not have sent message because the token source returned an error")
}

type FakeAccessServiceServerConnect struct {
	accessToken []string
	dpopToken   []string
	dpopKey     jwk.Key
	kasconnect.UnimplementedAccessServiceHandler
}

func (f *FakeAccessServiceServerConnect) PublicKey(ctx context.Context, req *connect.Request[kas.PublicKeyRequest]) (*connect.Response[kas.PublicKeyResponse], error) {
	f.accessToken = []string{req.Header().Get("Authorization")}
	f.dpopToken = []string{req.Header().Get("DPoP")}
	var ok bool
	f.dpopKey, ok = ctx.Value("dpop-jwk").(jwk.Key)
	if !ok {
		f.dpopKey = nil
	}
	return connect.NewResponse(&kas.PublicKeyResponse{}), nil
}

type FakeTokenSource struct {
	key             jwk.Key
	accessToken     string
	makeTokenCalled bool
}

type DPoPFakeTokenSource struct {
	FakeTokenSource
	tokenType TokenType
}

func (fts *DPoPFakeTokenSource) AccessTokenCredential(ctx context.Context, client *http.Client) (AccessTokenCredential, error) {
	token, err := fts.AccessToken(ctx, client)
	if err != nil {
		return AccessTokenCredential{}, err
	}

	return AccessTokenCredential{Token: token, Type: fts.tokenType}, nil
}

type AtomicCredentialTokenSource struct {
	FakeTokenSource
	credential AccessTokenCredential
}

func (fts *AtomicCredentialTokenSource) AccessToken(context.Context, *http.Client) (AccessToken, error) {
	return "", errors.New("AccessToken must not be called when AccessTokenCredential is available")
}

func (fts *AtomicCredentialTokenSource) AccessTokenCredential(context.Context, *http.Client) (AccessTokenCredential, error) {
	return fts.credential, nil
}

func (fts *FakeTokenSource) AccessToken(context.Context, *http.Client) (AccessToken, error) {
	if fts.accessToken == "" {
		return "", errors.New("no token to provide")
	}
	return AccessToken(fts.accessToken), nil
}

func (fts *FakeTokenSource) MakeToken(f func(jwk.Key) ([]byte, error)) ([]byte, error) {
	fts.makeTokenCalled = true
	if fts.key == nil {
		return nil, errors.New("no such key")
	}
	return f(fts.key)
}

func runConnectServer(
	f *FakeAccessServiceServerConnect, oo TokenAddingInterceptor,
) (kasconnect.AccessServiceClient, func()) {
	mux := http.NewServeMux()
	path, handler := kasconnect.NewAccessServiceHandler(f)
	mux.Handle(path, handler)

	server := httptest.NewServer(mux)

	client := kasconnect.NewAccessServiceClient(
		server.Client(),
		server.URL,
		connect.WithInterceptors(oo.AddCredentialsConnect()),
	)

	return client, func() {
		// Safely close the server
		if server != nil {
			server.Close()
		}
	}
}
