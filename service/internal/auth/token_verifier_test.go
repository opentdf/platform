package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/lestrrat-go/jwx/v3/jwt"
	"github.com/opentdf/platform/service/internal/jwtclaims"
	"github.com/opentdf/platform/service/logger"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type tokenVerifierFixture struct {
	server     *httptest.Server
	privateKey *rsa.PrivateKey
	keyID      string
}

func newTokenVerifierFixture(t *testing.T) *tokenVerifierFixture {
	privateKey, publicKeyJWK := newTokenVerifierKeyPair(t)
	require.NoError(t, publicKeyJWK.Set(jwk.AlgorithmKey, jwa.RS256()))

	return newTokenVerifierFixtureWithPublicKey(t, privateKey, publicKeyJWK)
}

func newTokenVerifierFixtureWithoutPublicKeyAlgorithm(t *testing.T) *tokenVerifierFixture {
	privateKey, publicKeyJWK := newTokenVerifierKeyPair(t)
	require.NoError(t, publicKeyJWK.Remove(jwk.AlgorithmKey))
	_, hasAlgorithm := jwtclaims.Field(publicKeyJWK, jwk.AlgorithmKey)
	require.False(t, hasAlgorithm)

	return newTokenVerifierFixtureWithPublicKey(t, privateKey, publicKeyJWK)
}

func newTokenVerifierKeyPair(t *testing.T) (*rsa.PrivateKey, jwk.Key) {
	t.Helper()

	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	publicKeyJWK, err := jwk.Import(privateKey.PublicKey)
	require.NoError(t, err)
	require.NoError(t, publicKeyJWK.Set(jws.KeyIDKey, "test-key"))

	return privateKey, publicKeyJWK
}

func newTokenVerifierFixtureWithPublicKey(t *testing.T, privateKey *rsa.PrivateKey, publicKeyJWK jwk.Key) *tokenVerifierFixture {
	t.Helper()

	keySet := jwk.NewSet()
	require.NoError(t, keySet.AddKey(publicKeyJWK))

	fixture := &tokenVerifierFixture{
		privateKey: privateKey,
		keyID:      "test-key",
	}

	fixture.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case DiscoveryPath, "/alias" + DiscoveryPath:
			if err := json.NewEncoder(w).Encode(map[string]string{
				"issuer":   fixture.server.URL,
				"jwks_uri": fixture.server.URL + "/jwks",
			}); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
			}
		case "/jwks":
			if err := json.NewEncoder(w).Encode(keySet); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
			}
		default:
			http.NotFound(w, r)
		}
	}))

	t.Cleanup(fixture.server.Close)
	return fixture
}

func (f *tokenVerifierFixture) signToken(t *testing.T, issuer, audience string, signer *rsa.PrivateKey) string {
	t.Helper()

	token := jwt.New()
	now := time.Now()

	require.NoError(t, token.Set(jwt.SubjectKey, "user-123"))
	require.NoError(t, token.Set(jwt.IssuedAtKey, now))
	require.NoError(t, token.Set(jwt.ExpirationKey, now.Add(time.Hour)))
	require.NoError(t, token.Set(jwt.IssuerKey, issuer))
	require.NoError(t, token.Set(jwt.AudienceKey, audience))

	key, err := jwk.Import(signer)
	require.NoError(t, err)

	keyID := f.keyID
	if signer != f.privateKey {
		keyID = "other-key"
	}

	require.NoError(t, key.Set(jws.KeyIDKey, keyID))
	require.NoError(t, key.Set(jwk.AlgorithmKey, jwa.RS256()))

	signedToken, err := jwt.Sign(token, jwt.WithKey(jwa.RS256(), key))
	require.NoError(t, err)

	return string(signedToken)
}

func TestNewTokenVerifier_UsesDiscoveredIssuer(t *testing.T) {
	fixture := newTokenVerifierFixture(t)

	verifier, err := NewTokenVerifier(t.Context(), AuthNConfig{
		Issuer:       fixture.server.URL + "/alias",
		Audience:     "test-audience",
		CacheRefresh: "15m",
		TokenSkew:    time.Minute,
	}, logger.CreateTestLogger())
	require.NoError(t, err)

	assert.Equal(t, fixture.server.URL, verifier.oidcConfiguration.Issuer)

	token := fixture.signToken(t, fixture.server.URL, "test-audience", fixture.privateKey)
	verifiedToken, err := verifier.VerifyAccessToken(t.Context(), token)
	require.NoError(t, err)
	subject, _ := verifiedToken.Subject()
	assert.Equal(t, "user-123", subject)
}

func TestTokenVerifier_VerifyAccessToken(t *testing.T) {
	fixture := newTokenVerifierFixture(t)

	verifier, err := NewTokenVerifier(t.Context(), AuthNConfig{
		Issuer:       fixture.server.URL,
		Audience:     "test-audience",
		CacheRefresh: "15m",
		TokenSkew:    time.Minute,
	}, logger.CreateTestLogger())
	require.NoError(t, err)

	t.Run("valid token", func(t *testing.T) {
		token := fixture.signToken(t, fixture.server.URL, "test-audience", fixture.privateKey)

		verifiedToken, err := verifier.VerifyAccessToken(t.Context(), token)
		require.NoError(t, err)
		subject, _ := verifiedToken.Subject()
		assert.Equal(t, "user-123", subject)
	})

	t.Run("invalid audience", func(t *testing.T) {
		token := fixture.signToken(t, fixture.server.URL, "wrong-audience", fixture.privateKey)

		_, err := verifier.VerifyAccessToken(t.Context(), token)
		require.Error(t, err)
		assert.ErrorContains(t, err, "\"aud\"")
	})

	t.Run("invalid signature", func(t *testing.T) {
		otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)

		token := fixture.signToken(t, fixture.server.URL, "test-audience", otherKey)

		_, err = verifier.VerifyAccessToken(t.Context(), token)
		require.Error(t, err)
	})

	t.Run("valid token with JWKS key missing alg", func(t *testing.T) {
		missingAlgFixture := newTokenVerifierFixtureWithoutPublicKeyAlgorithm(t)

		missingAlgVerifier, err := NewTokenVerifier(t.Context(), AuthNConfig{
			Issuer:       missingAlgFixture.server.URL,
			Audience:     "test-audience",
			CacheRefresh: "15m",
			TokenSkew:    time.Minute,
		}, logger.CreateTestLogger())
		require.NoError(t, err)

		token := missingAlgFixture.signToken(t, missingAlgFixture.server.URL, "test-audience", missingAlgFixture.privateKey)

		verifiedToken, err := missingAlgVerifier.VerifyAccessToken(t.Context(), token)
		require.NoError(t, err)
		subject, _ := verifiedToken.Subject()
		assert.Equal(t, "user-123", subject)
	})
}

func TestTokenVerifier_NilHandling(t *testing.T) {
	authn := &Authentication{}
	assert.Nil(t, authn.AccessTokenVerifier())
	require.NoError(t, authn.Close(t.Context()))

	var verifier *TokenVerifier
	_, err := verifier.VerifyAccessToken(t.Context(), "token")
	require.ErrorIs(t, err, errNilTokenVerifier)
	require.NoError(t, verifier.Close(t.Context()))
}

func TestTokenVerifier_Close(t *testing.T) {
	fixture := newTokenVerifierFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	verifier, err := NewTokenVerifier(ctx, AuthNConfig{
		Issuer:       fixture.server.URL,
		Audience:     "test-audience",
		CacheRefresh: "15m",
	}, logger.CreateTestLogger())
	require.NoError(t, err)

	require.NoError(t, verifier.Close(t.Context()))
	cancel()
	require.NoError(t, verifier.Close(t.Context()))
}

func TestNewTokenVerifier_InitialJWKSFailure(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
	}{
		{"unavailable", http.StatusServiceUnavailable, "unavailable"},
		{"invalid JSON", http.StatusOK, "invalid"},
		{"empty key set", http.StatusOK, `{"keys":[]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var issuer string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == DiscoveryPath {
					assert.NoError(t, json.NewEncoder(w).Encode(map[string]string{"issuer": issuer, "jwks_uri": issuer + "/jwks"}))
					return
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer server.Close()
			issuer = server.URL
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			verifier, err := NewTokenVerifier(ctx, AuthNConfig{Issuer: issuer, Audience: "test", CacheRefresh: "15m"}, logger.CreateTestLogger())
			require.Error(t, err)
			require.Nil(t, verifier)
			require.NotErrorIs(t, err, context.DeadlineExceeded, "initial fetch error must reach the caller before its deadline")
		})
	}
}

func TestNewTokenVerifier_RefreshSurvivesInitialization(t *testing.T) {
	var issuer string
	var fetches atomic.Int32
	_, publicKey := newTokenVerifierKeyPair(t)
	keySet := jwk.NewSet()
	require.NoError(t, keySet.AddKey(publicKey))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == DiscoveryPath {
			assert.NoError(t, json.NewEncoder(w).Encode(map[string]string{"issuer": issuer, "jwks_uri": issuer + "/jwks"}))
			return
		}
		fetches.Add(1)
		assert.NoError(t, json.NewEncoder(w).Encode(keySet))
	}))
	defer server.Close()
	issuer = server.URL
	verifier, err := NewTokenVerifier(t.Context(), AuthNConfig{Issuer: issuer, Audience: "test", CacheRefresh: "20ms"}, logger.CreateTestLogger())
	require.NoError(t, err)
	defer func() { require.NoError(t, verifier.Close(t.Context())) }()
	initial := fetches.Load()
	refreshCtx, cancelRefresh := context.WithTimeout(t.Context(), time.Second)
	defer cancelRefresh()
	_, err = verifier.cache.Refresh(refreshCtx, issuer+"/jwks")
	require.NoError(t, err)
	require.Greater(t, fetches.Load(), initial)
}

func TestTokenVerifier_PublicCompatibilityAndClaims(t *testing.T) {
	fixture := newTokenVerifierFixture(t)
	verifier, err := NewTokenVerifier(t.Context(), AuthNConfig{Issuer: fixture.server.URL, Audience: "test-audience", CacheRefresh: "15m"}, logger.CreateTestLogger())
	require.NoError(t, err)
	authenticator := &Authentication{tokenVerifier: verifier}
	raw := fixture.signToken(t, fixture.server.URL, "test-audience", fixture.privateKey)
	legacy, err := authenticator.AccessTokenVerifier().VerifyAccessToken(t.Context(), raw)
	require.NoError(t, err)
	require.Equal(t, "user-123", legacy.Subject())
	claims, err := authenticator.ClaimsVerifier().VerifyClaims(t.Context(), raw)
	require.NoError(t, err)
	require.Equal(t, "user-123", claims.Subject())
	invalid := fixture.signToken(t, fixture.server.URL, "wrong-audience", fixture.privateKey)
	_, err = authenticator.ClaimsVerifier().VerifyClaims(t.Context(), invalid)
	require.Error(t, err)
}
