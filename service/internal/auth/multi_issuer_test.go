package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	connectv2 "connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	"github.com/go-viper/mapstructure/v2"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/opentdf/platform/service/logger"
	pkgauth "github.com/opentdf/platform/service/pkg/auth"
	"github.com/opentdf/platform/service/pkg/authz"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/emptypb"
)

func boolPtr(v bool) *bool { return &v }

type testSigningKey struct {
	priv       jwk.Key
	pub        jwk.Key
	alg        jwa.SignatureAlgorithm
	kid        string
	thumbprint string
}

func newTestECSigningKey(t *testing.T, kid string) testSigningKey {
	t.Helper()
	raw, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return newTestSigningKey(t, raw, jwa.ES256, kid)
}

func newTestRSASigningKey(t *testing.T, kid string) testSigningKey {
	t.Helper()
	raw, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	return newTestSigningKey(t, raw, jwa.RS256, kid)
}

func newTestSigningKey(t *testing.T, raw any, alg jwa.SignatureAlgorithm, kid string) testSigningKey {
	t.Helper()
	priv, err := jwk.FromRaw(raw)
	require.NoError(t, err)
	if kid != "" {
		require.NoError(t, priv.Set(jwk.KeyIDKey, kid))
	}
	pub, err := priv.PublicKey()
	require.NoError(t, err)
	tp, err := pkgauth.JWKThumbprintSHA256(pub)
	require.NoError(t, err)
	return testSigningKey{
		priv:       priv,
		pub:        pub,
		alg:        alg,
		kid:        kid,
		thumbprint: tp,
	}
}

func (k testSigningKey) sign(t *testing.T, claims map[string]any) string {
	t.Helper()
	tok := jwt.New()
	for name, val := range claims {
		require.NoError(t, tok.Set(name, val))
	}
	hdrs := jws.NewHeaders()
	if k.kid != "" {
		require.NoError(t, hdrs.Set(jws.KeyIDKey, k.kid))
	}
	raw, err := jwt.Sign(tok, jwt.WithKey(k.alg, k.priv, jws.WithProtectedHeaders(hdrs)))
	require.NoError(t, err)
	return string(raw)
}

func marshalPublicJWKS(t *testing.T, keys ...jwk.Key) string {
	t.Helper()
	set := jwk.NewSet()
	for _, k := range keys {
		require.NoError(t, set.AddKey(k))
	}
	data, err := json.Marshal(set)
	require.NoError(t, err)
	return string(data)
}

type stubProgrammaticVerifier struct {
	acceptsFn func(iss string) bool
	verifyFn  func(ctx context.Context, raw string) (pkgauth.VerifiedToken, error)
	calls     atomic.Int32
}

func (s *stubProgrammaticVerifier) Accepts(iss string) bool {
	return s.acceptsFn(iss)
}

func (s *stubProgrammaticVerifier) VerifyAccessToken(ctx context.Context, raw string) (pkgauth.VerifiedToken, error) {
	s.calls.Add(1)
	return s.verifyFn(ctx, raw)
}

type recordingRoleProvider struct {
	lastIssuer atomic.Value
}

func (r *recordingRoleProvider) Roles(_ context.Context, _ jwt.Token, req authz.RoleRequest) ([]string, error) {
	r.lastIssuer.Store(req.Issuer)
	return []string{"opentdf-admin"}, nil
}

func TestMultiIssuer_LegacySingleIssuerUnchanged(t *testing.T) {
	fixture := newTokenVerifierFixture(t)
	roleProv := &recordingRoleProvider{}

	authn, err := NewAuthenticator(
		t.Context(),
		Config{
			Enabled: true,
			AuthNConfig: AuthNConfig{
				Issuer:       fixture.server.URL,
				Audience:     "legacy-aud",
				CacheRefresh: "15m",
				TokenSkew:    time.Minute,
			},
			RoleProvider: roleProv,
		},
		logger.CreateTestLogger(),
		func(string, any) error { return nil },
	)
	require.NoError(t, err)

	validTok := fixture.signToken(t, fixture.server.URL, "legacy-aud", fixture.privateKey)
	wrongAudTok := fixture.signToken(t, fixture.server.URL, "wrong-aud", fixture.privateKey)
	wrongIssTok := fixture.signToken(t, "https://other.example.com", "legacy-aud", fixture.privateKey)

	tests := []struct {
		name           string
		rawToken       string
		wantHTTPStatus int
	}{
		{name: "valid legacy token", rawToken: validTok, wantHTTPStatus: http.StatusOK},
		{name: "wrong audience rejected", rawToken: wrongAudTok, wantHTTPStatus: http.StatusUnauthorized},
		{name: "wrong issuer rejected", rawToken: wrongIssTok, wantHTTPStatus: http.StatusUnauthorized},
	}

	handler := authn.MuxHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, ok := pkgauth.PrincipalFromContext(r.Context())
		assert.True(t, ok)
		assert.Equal(t, fixture.server.URL, principal.Issuer)
		assert.Equal(t, "user-123", principal.Subject)
		w.WriteHeader(http.StatusOK)
	}))

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/policy.test/GetThing", nil)
			req.Header.Set("Authorization", "Bearer "+tc.rawToken)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			assert.Equal(t, tc.wantHTTPStatus, rec.Code)
		})
	}
	assert.Equal(t, fixture.server.URL, roleProv.lastIssuer.Load())
}

func TestMultiIssuer_RoutingPrimaryOIDCAndOfflinePinnedTDFLiteSTS(t *testing.T) {
	const (
		primaryAud    = "opentdf-primary"
		tdfliteIssuer = "https://tdflite.local/b/bundle-offline-01"
		tdfliteAud    = "opentdf-edge"
		customIssuer  = "https://custom-sts.internal/v1"
	)

	// Primary OIDC issuer backed by local httptest server with request counting.
	primaryKey := newTestRSASigningKey(t, "primary-rsa-1")
	var oidcHits atomic.Int32
	primaryServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		oidcHits.Add(1)
		switch r.URL.Path {
		case DiscoveryPath:
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer":   "http://" + r.Host,
				"jwks_uri": "http://" + r.Host + "/jwks",
			})
		case "/jwks":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(marshalPublicJWKS(t, primaryKey.pub)))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(primaryServer.Close)
	primaryIssuer := primaryServer.URL

	// Offline TDFLite STS keys: ecPinned is pinned by RFC 7638 thumbprint;
	// ecUnpinned and rsaDisallowed are present in JWKS (or used to sign) to test fail-closed behavior.
	ecPinned := newTestECSigningKey(t, "tdflite-ec-1")
	ecUnpinned := newTestECSigningKey(t, "tdflite-ec-unpinned")
	rsaDisallowed := newTestRSASigningKey(t, "tdflite-rsa-disallowed")

	// Programmatic custom verifier.
	customKey := newTestECSigningKey(t, "custom-ec-1")
	customVerifier := &stubProgrammaticVerifier{
		acceptsFn: func(iss string) bool { return iss == customIssuer },
		verifyFn: func(_ context.Context, raw string) (pkgauth.VerifiedToken, error) {
			tok, err := jwt.Parse([]byte(raw),
				jwt.WithKey(jwa.ES256, customKey.pub),
				jwt.WithValidate(true),
				jwt.WithIssuer(customIssuer),
			)
			if err != nil {
				return pkgauth.VerifiedToken{}, err
			}
			return pkgauth.VerifiedToken{
				Token:      tok,
				Issuer:     tok.Issuer(),
				Namespaces: []string{"custom"},
			}, nil
		},
	}

	roleProv := &recordingRoleProvider{}
	authn, err := NewAuthenticator(
		t.Context(),
		Config{
			Enabled: true,
			AuthNConfig: AuthNConfig{
				Issuer:       primaryIssuer,
				Audience:     primaryAud,
				CacheRefresh: "15m",
				TokenSkew:    30 * time.Second,
				Issuers: []pkgauth.IssuerConfig{
					{
						Issuer:    tdfliteIssuer,
						Audiences: []string{tdfliteAud},
						JWKS: pkgauth.JWKSConfig{
							Discovery:         boolPtr(false),
							PinnedKeysJSON:    marshalPublicJWKS(t, ecPinned.pub, ecUnpinned.pub, rsaDisallowed.pub),
							PinnedThumbprints: []string{ecPinned.thumbprint, rsaDisallowed.thumbprint},
						},
						AllowedAlgs:         []string{"ES256"},
						RequireConfirmation: true,
						ConfirmationMethods: []string{pkgauth.ConfirmationMethodX5TS256},
						ClaimMapping: map[string]string{
							"roles": "realm_access.roles",
						},
						Namespaces: []string{"edge.tdflite"},
					},
				},
			},
			RoleProvider: roleProv,
		},
		logger.CreateTestLogger(),
		func(string, any) error { return nil },
		WithAccessTokenVerifiers(customVerifier),
	)
	require.NoError(t, err)

	// Record startup OIDC hit count so we can prove offline verifications trigger ZERO network calls.
	hitsAfterStartup := oidcHits.Load()
	require.GreaterOrEqual(t, hitsAfterStartup, int32(2), "primary OIDC issuer should have completed discovery + initial JWKS refresh")

	now := time.Now()
	validTDFLiteClaims := func() map[string]any {
		return map[string]any{
			jwt.IssuerKey:     tdfliteIssuer,
			jwt.SubjectKey:    "tdflite-npe-7",
			jwt.AudienceKey:   []string{tdfliteAud},
			jwt.IssuedAtKey:   now.Add(-time.Minute),
			jwt.ExpirationKey: now.Add(time.Hour),
			"cnf":             map[string]any{"x5t#S256": "bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg2"},
			"realm_access":    map[string]any{"roles": []string{"opentdf-admin"}},
		}
	}

	tests := []struct {
		name           string
		rawToken       string
		wantErr        error
		wantIssuer     string
		wantSub        string
		checkZeroNet   bool
		assertVerified func(t *testing.T, vt pkgauth.VerifiedToken)
	}{
		{
			name: "primary OIDC issuer routes and verifies",
			rawToken: primaryKey.sign(t, map[string]any{
				jwt.IssuerKey:     primaryIssuer,
				jwt.SubjectKey:    "primary-user-1",
				jwt.AudienceKey:   []string{primaryAud},
				jwt.IssuedAtKey:   now.Add(-time.Minute),
				jwt.ExpirationKey: now.Add(time.Hour),
			}),
			wantIssuer: primaryIssuer,
			wantSub:    "primary-user-1",
		},
		{
			name:         "offline pinned TDFLite STS routes and verifies with zero network calls",
			rawToken:     ecPinned.sign(t, validTDFLiteClaims()),
			wantIssuer:   tdfliteIssuer,
			wantSub:      "tdflite-npe-7",
			checkZeroNet: true,
			assertVerified: func(t *testing.T, vt pkgauth.VerifiedToken) {
				require.NotNil(t, vt.Confirmed)
				assert.Equal(t, "bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg2", vt.Confirmed.X5TS256)
				assert.Equal(t, []string{"edge.tdflite"}, vt.Namespaces)
				assert.Equal(t, []any{"opentdf-admin"}, vt.Claims["roles"])
			},
		},
		{
			name: "custom programmatic WithAccessTokenVerifiers routes and verifies",
			rawToken: customKey.sign(t, map[string]any{
				jwt.IssuerKey:     customIssuer,
				jwt.SubjectKey:    "custom-svc-1",
				jwt.IssuedAtKey:   now.Add(-time.Minute),
				jwt.ExpirationKey: now.Add(time.Hour),
			}),
			wantIssuer:   customIssuer,
			wantSub:      "custom-svc-1",
			checkZeroNet: true,
			assertVerified: func(t *testing.T, vt pkgauth.VerifiedToken) {
				assert.Equal(t, []string{"custom"}, vt.Namespaces)
			},
		},
		{
			name: "fail closed: unknown issuer",
			rawToken: ecPinned.sign(t, map[string]any{
				jwt.IssuerKey:     "https://unknown.example.com",
				jwt.SubjectKey:    "stranger",
				jwt.AudienceKey:   []string{tdfliteAud},
				jwt.ExpirationKey: now.Add(time.Hour),
			}),
			wantErr:      pkgauth.ErrUnknownIssuer,
			checkZeroNet: true,
		},
		{
			name: "fail closed: missing iss claim",
			rawToken: ecPinned.sign(t, map[string]any{
				jwt.SubjectKey:    "no-issuer",
				jwt.AudienceKey:   []string{tdfliteAud},
				jwt.ExpirationKey: now.Add(time.Hour),
			}),
			wantErr:      pkgauth.ErrMissingIssuer,
			checkZeroNet: true,
		},
		{
			name:         "fail closed: wrong thumbprint (unpinned key in JWKS)",
			rawToken:     ecUnpinned.sign(t, validTDFLiteClaims()),
			wantErr:      assert.AnError,
			checkZeroNet: true,
		},
		{
			name:         "fail closed: disallowed alg RS256 on ES256-only issuer",
			rawToken:     rsaDisallowed.sign(t, validTDFLiteClaims()),
			wantErr:      pkgauth.ErrDisallowedAlgorithm,
			checkZeroNet: true,
		},
		{
			name: "fail closed: missing cnf when require_cnf is true",
			rawToken: ecPinned.sign(t, map[string]any{
				jwt.IssuerKey:     tdfliteIssuer,
				jwt.SubjectKey:    "tdflite-npe-7",
				jwt.AudienceKey:   []string{tdfliteAud},
				jwt.IssuedAtKey:   now.Add(-time.Minute),
				jwt.ExpirationKey: now.Add(time.Hour),
			}),
			wantErr:      pkgauth.ErrMissingConfirmation,
			checkZeroNet: true,
		},
		{
			name: "fail closed: expired token",
			rawToken: ecPinned.sign(t, map[string]any{
				jwt.IssuerKey:     tdfliteIssuer,
				jwt.SubjectKey:    "tdflite-npe-7",
				jwt.AudienceKey:   []string{tdfliteAud},
				jwt.IssuedAtKey:   now.Add(-2 * time.Hour),
				jwt.ExpirationKey: now.Add(-5 * time.Minute),
				"cnf":             map[string]any{"x5t#S256": "bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg2"},
			}),
			wantErr:      assert.AnError,
			checkZeroNet: true,
		},
		{
			name: "fail closed: wrong audience",
			rawToken: ecPinned.sign(t, map[string]any{
				jwt.IssuerKey:     tdfliteIssuer,
				jwt.SubjectKey:    "tdflite-npe-7",
				jwt.AudienceKey:   []string{"wrong-audience"},
				jwt.IssuedAtKey:   now.Add(-time.Minute),
				jwt.ExpirationKey: now.Add(time.Hour),
				"cnf":             map[string]any{"x5t#S256": "bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg2"},
			}),
			wantErr:      pkgauth.ErrAudienceMismatch,
			checkZeroNet: true,
		},
		{
			name: "fail closed: cross-issuer key confusion (TDFLite key claiming primary iss)",
			rawToken: ecPinned.sign(t, map[string]any{
				jwt.IssuerKey:     primaryIssuer,
				jwt.SubjectKey:    "confused-deputy",
				jwt.AudienceKey:   []string{primaryAud},
				jwt.IssuedAtKey:   now.Add(-time.Minute),
				jwt.ExpirationKey: now.Add(time.Hour),
			}),
			wantErr: assert.AnError,
		},
		{
			name: "fail closed: cross-issuer key confusion (primary key claiming TDFLite iss)",
			rawToken: primaryKey.sign(t, map[string]any{
				jwt.IssuerKey:     tdfliteIssuer,
				jwt.SubjectKey:    "confused-deputy",
				jwt.AudienceKey:   []string{tdfliteAud},
				jwt.IssuedAtKey:   now.Add(-time.Minute),
				jwt.ExpirationKey: now.Add(time.Hour),
				"cnf":             map[string]any{"x5t#S256": "bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg2"},
			}),
			wantErr:      pkgauth.ErrDisallowedAlgorithm,
			checkZeroNet: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			hitsBefore := oidcHits.Load()

			vt, verifyErr := authn.tokenVerifier.Verify(t.Context(), tc.rawToken)
			if tc.checkZeroNet {
				assert.Equal(t, hitsBefore, oidcHits.Load(), "offline verification must make zero network calls")
			}

			if tc.wantErr != nil {
				require.Error(t, verifyErr)
				if !errors.Is(tc.wantErr, assert.AnError) {
					require.ErrorIs(t, verifyErr, tc.wantErr)
				}
				return
			}

			require.NoError(t, verifyErr)
			require.NotNil(t, vt.Token)
			assert.Equal(t, tc.wantIssuer, vt.Issuer)
			assert.Equal(t, tc.wantSub, vt.Token.Subject())
			if tc.assertVerified != nil {
				tc.assertVerified(t, vt)
			}
		})
	}

	// Verify offline TDFLite token with x5t#S256 confirmation succeeds end-to-end
	// through HTTP MuxHandler and sets RoleRequest.Issuer to the TDFLite issuer.
	hitsBeforeHTTP := oidcHits.Load()
	mux := authn.MuxHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, ok := pkgauth.PrincipalFromContext(r.Context())
		assert.True(t, ok)
		assert.Equal(t, tdfliteIssuer, principal.Issuer)
		assert.Equal(t, "tdflite-npe-7", principal.Subject)
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodGet, "/policy.test/GetThing", nil)
	req.Header.Set("Authorization", "Bearer "+ecPinned.sign(t, validTDFLiteClaims()))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, hitsBeforeHTTP, oidcHits.Load(), "offline TDFLite HTTP request must make zero network calls")
	assert.Equal(t, tdfliteIssuer, roleProv.lastIssuer.Load())
}

func TestMultiIssuer_AmbiguousMultiMatchFailsClosed(t *testing.T) {
	const sharedIssuer = "https://overlap.example.com"
	key := newTestECSigningKey(t, "overlap-1")

	v1 := &stubProgrammaticVerifier{
		acceptsFn: func(iss string) bool { return iss == sharedIssuer },
		verifyFn: func(_ context.Context, _ string) (pkgauth.VerifiedToken, error) {
			return pkgauth.VerifiedToken{}, errors.New("must not be called on ambiguous match")
		},
	}
	v2 := &stubProgrammaticVerifier{
		acceptsFn: func(iss string) bool { return iss == sharedIssuer },
		verifyFn: func(_ context.Context, _ string) (pkgauth.VerifiedToken, error) {
			return pkgauth.VerifiedToken{}, errors.New("must not be called on ambiguous match")
		},
	}

	router, err := NewMultiIssuerTokenVerifier([]pkgauth.Verifier{v1, v2}, logger.CreateTestLogger())
	require.NoError(t, err)

	now := time.Now()
	tok := key.sign(t, map[string]any{
		jwt.IssuerKey:     sharedIssuer,
		jwt.SubjectKey:    "alice",
		jwt.ExpirationKey: now.Add(time.Hour),
	})

	_, err = router.Verify(t.Context(), tok)
	require.Error(t, err)
	require.ErrorIs(t, err, pkgauth.ErrAmbiguousIssuer)
	assert.Zero(t, v1.calls.Load())
	assert.Zero(t, v2.calls.Load())
}

func TestMultiIssuer_PurelyOfflinePinnedAuthenticator_ConnectV2(t *testing.T) {
	const (
		tdfliteIssuer = "https://tdflite.local/b/airgapped-99"
		tdfliteAud    = "opentdf-airgapped"
	)

	ecKey := newTestECSigningKey(t, "airgapped-1")
	roleProv := &recordingRoleProvider{}

	// No legacy Issuer, no HTTP servers, discovery: false -> purely offline authenticator.
	authn, err := NewAuthenticator(
		t.Context(),
		Config{
			Enabled: true,
			AuthNConfig: AuthNConfig{
				Issuers: []pkgauth.IssuerConfig{
					{
						Issuer:    tdfliteIssuer,
						Audiences: []string{tdfliteAud},
						JWKS: pkgauth.JWKSConfig{
							Discovery:         boolPtr(false),
							PinnedKeysJSON:    marshalPublicJWKS(t, ecKey.pub),
							PinnedThumbprints: []string{ecKey.thumbprint},
						},
						AllowedAlgs: []string{"ES256"},
					},
				},
			},
			RoleProvider: roleProv,
		},
		logger.CreateTestLogger(),
		func(string, any) error { return nil },
	)
	require.NoError(t, err)

	now := time.Now()
	validTok := ecKey.sign(t, map[string]any{
		jwt.IssuerKey:     tdfliteIssuer,
		jwt.SubjectKey:    "airgapped-user",
		jwt.AudienceKey:   []string{tdfliteAud},
		jwt.IssuedAtKey:   now.Add(-time.Minute),
		jwt.ExpirationKey: now.Add(time.Hour),
	})

	var gotPrincipal pkgauth.Principal
	var gotOK bool
	const proc = "/kas.AccessService/Rewrap"

	srv := connectv2.NewServer(authn.ConnectAuthNInterceptorV2(), authn.ConnectAuthZInterceptorV2())
	srv.Register(connectv2.Method{
		Spec: connectv2.Spec{
			Procedure:  proc,
			StreamType: connectv2.StreamTypeUnary,
		},
		Handler: func(ctx context.Context, _ connectv2.Spec, stream connectv2.ServerStream) error {
			var req emptypb.Empty
			if err := stream.Receive(&req); err != nil {
				return err
			}
			gotPrincipal, gotOK = pkgauth.PrincipalFromContext(ctx)
			return stream.Send(&emptypb.Empty{})
		},
	})

	mux := http.NewServeMux()
	connecthttp.Mount(mux, srv)

	// Valid offline token succeeds through connect-go v2 AuthN + AuthZ interceptors.
	req := httptest.NewRequest(http.MethodPost, proc, strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+validTok)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)
	assert.True(t, gotOK)
	assert.Equal(t, tdfliteIssuer, gotPrincipal.Issuer)
	assert.Equal(t, "airgapped-user", gotPrincipal.Subject)
	assert.Equal(t, tdfliteIssuer, roleProv.lastIssuer.Load())

	// Unknown issuer fails closed with 401.
	unknownTok := ecKey.sign(t, map[string]any{
		jwt.IssuerKey:     "https://tdflite.local/b/other-bundle",
		jwt.SubjectKey:    "airgapped-user",
		jwt.AudienceKey:   []string{tdfliteAud},
		jwt.ExpirationKey: now.Add(time.Hour),
	})
	reqUnknown := httptest.NewRequest(http.MethodPost, proc, strings.NewReader("{}"))
	reqUnknown.Header.Set("Content-Type", "application/json")
	reqUnknown.Header.Set("Authorization", "Bearer "+unknownTok)
	recUnknown := httptest.NewRecorder()
	mux.ServeHTTP(recUnknown, reqUnknown)
	assert.Equal(t, http.StatusUnauthorized, recUnknown.Code)
}

func TestMultiIssuer_DirectJWKSURIWithoutDiscovery(t *testing.T) {
	const directIssuer = "https://direct-jwks.internal/realm"
	ecKey := newTestECSigningKey(t, "direct-1")

	var discoveryCalled atomic.Bool
	jwksServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case DiscoveryPath:
			discoveryCalled.Store(true)
			http.Error(w, "discovery must not be called", http.StatusInternalServerError)
		case "/keys":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(marshalPublicJWKS(t, ecKey.pub)))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(jwksServer.Close)

	verifier, err := NewTokenVerifier(t.Context(), AuthNConfig{
		CacheRefresh: "15m",
		TokenSkew:    time.Minute,
		Issuers: []pkgauth.IssuerConfig{
			{
				Issuer:    directIssuer,
				Audiences: []string{"direct-aud"},
				JWKS: pkgauth.JWKSConfig{
					Discovery:         boolPtr(false),
					JWKSURI:           jwksServer.URL + "/keys",
					PinnedThumbprints: []string{ecKey.thumbprint},
				},
			},
		},
	}, logger.CreateTestLogger())
	require.NoError(t, err)
	assert.False(t, discoveryCalled.Load(), "discovery endpoint must not be called when discovery: false")

	now := time.Now()
	tok := ecKey.sign(t, map[string]any{
		jwt.IssuerKey:     directIssuer,
		jwt.SubjectKey:    "direct-user",
		jwt.AudienceKey:   []string{"direct-aud"},
		jwt.IssuedAtKey:   now.Add(-time.Minute),
		jwt.ExpirationKey: now.Add(time.Hour),
	})

	verified, err := verifier.Verify(t.Context(), tok)
	require.NoError(t, err)
	assert.Equal(t, directIssuer, verified.Issuer)
	assert.Equal(t, "direct-user", verified.Token.Subject())
}

func TestMultiIssuer_ConfigValidation(t *testing.T) {
	ecKey := newTestECSigningKey(t, "cfg-1")
	validJWKS := marshalPublicJWKS(t, ecKey.pub)

	tests := []struct {
		name         string
		cfg          Config
		opts         []AuthenticatorOption
		wantErrMatch string
	}{
		{
			name: "duplicate issuer in Issuers",
			cfg: Config{
				AuthNConfig: AuthNConfig{
					Issuers: []pkgauth.IssuerConfig{
						{Issuer: "https://tdflite.local/b/dup", Audiences: []string{"a"}, JWKS: pkgauth.JWKSConfig{Discovery: boolPtr(false), PinnedKeysJSON: validJWKS}},
						{Issuer: "https://tdflite.local/b/dup", Audiences: []string{"a"}, JWKS: pkgauth.JWKSConfig{Discovery: boolPtr(false), PinnedKeysJSON: validJWKS}},
					},
				},
			},
			wantErrMatch: "duplicate issuer",
		},
		{
			name: "empty issuer in Issuers",
			cfg: Config{
				AuthNConfig: AuthNConfig{
					Issuers: []pkgauth.IssuerConfig{
						{Issuer: "", Audiences: []string{"a"}, JWKS: pkgauth.JWKSConfig{Discovery: boolPtr(false), PinnedKeysJSON: validJWKS}},
					},
				},
			},
			wantErrMatch: "Issuer is required",
		},
		{
			name: "missing audience in Issuers without top-level Audience",
			cfg: Config{
				AuthNConfig: AuthNConfig{
					Issuers: []pkgauth.IssuerConfig{
						{Issuer: "https://tdflite.local/b/no-aud", JWKS: pkgauth.JWKSConfig{Discovery: boolPtr(false), PinnedKeysJSON: validJWKS}},
					},
				},
			},
			wantErrMatch: "requires at least one audience",
		},
		{
			name: "discovery false without pinned keys or jwks_uri",
			cfg: Config{
				AuthNConfig: AuthNConfig{
					Issuers: []pkgauth.IssuerConfig{
						{Issuer: "https://tdflite.local/b/no-keys", Audiences: []string{"a"}, JWKS: pkgauth.JWKSConfig{Discovery: boolPtr(false)}},
					},
				},
			},
			wantErrMatch: "jwks.discovery is false without pinned keys or jwks_uri",
		},
		{
			name: "nil programmatic verifier via Config rejected",
			cfg: Config{
				AccessTokenVerifiers: []pkgauth.Verifier{nil},
			},
			wantErrMatch: "programmatic access token verifier at index 0 is nil",
		},
		{
			name:         "nil programmatic verifier via option rejected",
			cfg:          Config{},
			opts:         []AuthenticatorOption{WithAccessTokenVerifiers(nil)},
			wantErrMatch: "programmatic access token verifier at index 0 is nil",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewAuthenticator(
				t.Context(),
				tc.cfg,
				logger.CreateTestLogger(),
				func(string, any) error { return nil },
				tc.opts...,
			)
			require.Error(t, err)
			assert.ErrorContains(t, err, tc.wantErrMatch)
		})
	}
}

func TestMultiIssuer_MapstructureDecode(t *testing.T) {
	raw := map[string]any{
		"issuer":   "https://idp.example.com",
		"audience": "opentdf",
		"issuers": []map[string]any{
			{
				"issuer":               "https://tdflite.local/b/edge-9",
				"audiences":            []string{"opentdf-edge"},
				"allowed_algs":         []string{"ES256", "EdDSA"},
				"require_cnf":          true,
				"confirmation_methods": []string{"jkt", "x5t#S256"},
				"claim_mapping":        map[string]string{"roles": "realm_access.roles"},
				"namespaces":           []string{"edge"},
				"jwks": map[string]any{
					"discovery":          false,
					"pinned_keys_file":   "/etc/tdflite/jwks.json",
					"pinned_keys_json":   `{"keys":[]}`,
					"pinned_thumbprints": []string{"thumbprint-abc"},
				},
			},
		},
	}

	var decoded AuthNConfig
	require.NoError(t, mapstructure.Decode(raw, &decoded))

	assert.Equal(t, "https://idp.example.com", decoded.Issuer)
	assert.Equal(t, "opentdf", decoded.Audience)
	require.Len(t, decoded.Issuers, 1)

	iss := decoded.Issuers[0]
	assert.Equal(t, "https://tdflite.local/b/edge-9", iss.Issuer)
	assert.Equal(t, []string{"opentdf-edge"}, iss.Audiences)
	assert.Equal(t, []string{"ES256", "EdDSA"}, iss.AllowedAlgs)
	assert.True(t, iss.RequireConfirmation)
	assert.Equal(t, []string{"jkt", "x5t#S256"}, iss.ConfirmationMethods)
	assert.Equal(t, map[string]string{"roles": "realm_access.roles"}, iss.ClaimMapping)
	assert.Equal(t, []string{"edge"}, iss.Namespaces)
	require.NotNil(t, iss.JWKS.Discovery)
	assert.False(t, *iss.JWKS.Discovery)
	assert.Equal(t, "/etc/tdflite/jwks.json", iss.JWKS.PinnedKeysFile)
	assert.JSONEq(t, `{"keys":[]}`, iss.JWKS.PinnedKeysJSON)
	assert.Equal(t, []string{"thumbprint-abc"}, iss.JWKS.PinnedThumbprints)
}
