package auth

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwt"
	internalauthz "github.com/opentdf/platform/service/internal/auth/authz"
	"github.com/opentdf/platform/service/logger"
	pkgauth "github.com/opentdf/platform/service/pkg/auth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testX5TS256 = "bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg2"

type scopedStubVerifier struct {
	stubProgrammaticVerifier
	scope pkgauth.IssuerAuthorization
}

func (s *scopedStubVerifier) AuthorizationScope() pkgauth.IssuerAuthorization {
	return s.scope
}

func newTestAuthenticator(t *testing.T, cfg Config, opts ...AuthenticatorOption) *Authentication {
	t.Helper()
	cfg.Enabled = true
	if cfg.CacheRefresh == "" {
		cfg.CacheRefresh = "15m"
	}
	authn, err := NewAuthenticator(t.Context(), cfg, logger.CreateTestLogger(), func(string, any) error { return nil }, opts...)
	require.NoError(t, err)
	return authn
}

func serveWithToken(t *testing.T, handler http.Handler, method, path, rawToken string) int {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	req.Header.Set("Authorization", "Bearer "+rawToken)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec.Code
}

var okHandler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })

// A token bound to an mTLS certificate (cnf.x5t#S256 only) must not be accepted
// as a plain bearer token: the platform cannot check the certificate binding.
func TestMultiIssuer_SenderConstrainedTokenNotAcceptedAsBearer(t *testing.T) {
	const (
		secondaryIssuer = "https://idp.example/offline-01"
		aud             = "opentdf"
	)
	fixture := newTokenVerifierFixture(t)
	primaryKey := newTestSigningKey(t, fixture.privateKey, jwa.RS256, fixture.keyID)
	secondaryKey := newTestECSigningKey(t, "offline-ec-1")

	newClaims := func(iss string, cnf map[string]any) map[string]any {
		now := time.Now()
		c := map[string]any{
			jwt.IssuerKey:     iss,
			jwt.SubjectKey:    "npe-client-7",
			jwt.AudienceKey:   []string{aud},
			jwt.IssuedAtKey:   now.Add(-time.Minute),
			jwt.ExpirationKey: now.Add(time.Hour),
			"realm_access":    map[string]any{"roles": []string{"opentdf-standard"}},
		}
		if cnf != nil {
			c["cnf"] = cnf
		}
		return c
	}

	legacy := newTestAuthenticator(t, Config{AuthNConfig: AuthNConfig{Issuer: fixture.server.URL, Audience: aud, Policy: policyWithUserGrant()}})
	multi := newTestAuthenticator(t, Config{AuthNConfig: AuthNConfig{
		Issuer:   fixture.server.URL,
		Audience: aud,
		Policy:   policyWithUserGrant(),
		Issuers: []pkgauth.IssuerConfig{{
			Issuer:        secondaryIssuer,
			JWKS:          pkgauth.JWKSConfig{PinnedKeysJSON: marshalPublicJWKS(t, secondaryKey.pub)},
			Authorization: pkgauth.IssuerAuthorization{AllowedRoles: []string{"opentdf-standard"}},
		}},
	}})

	tests := []struct {
		name  string
		authn *Authentication
		token string
		want  int
	}{
		{"legacy: unbound token accepted", legacy, primaryKey.sign(t, newClaims(fixture.server.URL, nil)), http.StatusOK},
		{"legacy: x5t#S256-bound token rejected as bearer", legacy, primaryKey.sign(t, newClaims(fixture.server.URL, map[string]any{"x5t#S256": testX5TS256})), http.StatusUnauthorized},
		{"multi: unbound secondary token accepted", multi, secondaryKey.sign(t, newClaims(secondaryIssuer, nil)), http.StatusOK},
		{"multi: x5t#S256-bound secondary token rejected as bearer", multi, secondaryKey.sign(t, newClaims(secondaryIssuer, map[string]any{"x5t#S256": testX5TS256})), http.StatusUnauthorized},
		{"multi: jkt-bound secondary token without DPoP proof rejected", multi, secondaryKey.sign(t, newClaims(secondaryIssuer, map[string]any{"jkt": testX5TS256})), http.StatusUnauthorized},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := serveWithToken(t, tc.authn.MuxHandler(okHandler), http.MethodGet, "/policy.test/GetThing", tc.token)
			assert.Equal(t, tc.want, got)
		})
	}
}

// Roles and username subjects from an added issuer are dropped unless that
// issuer's authorization config allows them; the primary issuer is unchanged.
func TestMultiIssuer_RoleAndSubjectScopingPerIssuer(t *testing.T) {
	const (
		secondaryIssuer = "https://idp.example/offline-01"
		aud             = "opentdf"
		adminPath       = "/policy.test/CreateThing" // write: role:admin only
		readPath        = "/policy.test/GetThing"    // read: role:standard or role:admin
	)
	fixture := newTokenVerifierFixture(t)
	primaryKey := newTestSigningKey(t, fixture.privateKey, jwa.RS256, fixture.keyID)
	secondaryKey := newTestECSigningKey(t, "offline-ec-1")

	sign := func(k testSigningKey, iss, username string, roles ...string) string {
		now := time.Now()
		return k.sign(t, map[string]any{
			jwt.IssuerKey:        iss,
			jwt.SubjectKey:       "sub-" + username,
			jwt.AudienceKey:      []string{aud},
			jwt.IssuedAtKey:      now.Add(-time.Minute),
			jwt.ExpirationKey:    now.Add(time.Hour),
			"preferred_username": username,
			"realm_access":       map[string]any{"roles": roles},
		})
	}

	newAuthn := func(scope pkgauth.IssuerAuthorization) http.Handler {
		authn := newTestAuthenticator(t, Config{AuthNConfig: AuthNConfig{
			Issuer:   fixture.server.URL,
			Audience: aud,
			Issuers: []pkgauth.IssuerConfig{{
				Issuer:        secondaryIssuer,
				JWKS:          pkgauth.JWKSConfig{PinnedKeysJSON: marshalPublicJWKS(t, secondaryKey.pub)},
				Authorization: scope,
			}},
			Policy: policyWithUserGrant(),
		}})
		return authn.MuxHandler(okHandler)
	}

	primaryAdmin := sign(primaryKey, fixture.server.URL, "bob", "opentdf-admin")
	primaryAlice := sign(primaryKey, fixture.server.URL, "alice")
	secondaryAdmin := sign(secondaryKey, secondaryIssuer, "bob", "opentdf-admin")
	secondaryStandard := sign(secondaryKey, secondaryIssuer, "bob", "opentdf-standard")
	secondaryAlice := sign(secondaryKey, secondaryIssuer, "alice")

	tests := []struct {
		name   string
		scope  pkgauth.IssuerAuthorization
		token  string
		method string
		path   string
		want   int
	}{
		{"primary admin unchanged", pkgauth.IssuerAuthorization{}, primaryAdmin, http.MethodPost, adminPath, http.StatusOK},
		{"primary username grant unchanged", pkgauth.IssuerAuthorization{}, primaryAlice, http.MethodPost, adminPath, http.StatusOK},
		{"default: secondary admin role dropped", pkgauth.IssuerAuthorization{}, secondaryAdmin, http.MethodPost, adminPath, http.StatusForbidden},
		{"default: secondary standard role dropped", pkgauth.IssuerAuthorization{}, secondaryStandard, http.MethodGet, readPath, http.StatusForbidden},
		{"default: secondary username cannot match primary user grant", pkgauth.IssuerAuthorization{}, secondaryAlice, http.MethodPost, adminPath, http.StatusForbidden},
		{"allowlist: standard granted", pkgauth.IssuerAuthorization{AllowedRoles: []string{"opentdf-standard"}}, secondaryStandard, http.MethodGet, readPath, http.StatusOK},
		{"allowlist: admin not in list dropped", pkgauth.IssuerAuthorization{AllowedRoles: []string{"opentdf-standard"}}, secondaryAdmin, http.MethodPost, adminPath, http.StatusForbidden},
		{"wildcard: admin granted", pkgauth.IssuerAuthorization{AllowedRoles: []string{pkgauth.AllRoles}}, secondaryAdmin, http.MethodPost, adminPath, http.StatusOK},
		{"trust_subject: username grant applies", pkgauth.IssuerAuthorization{TrustSubject: true}, secondaryAlice, http.MethodPost, adminPath, http.StatusOK},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := serveWithToken(t, newAuthn(tc.scope), tc.method, tc.path, tc.token)
			assert.Equal(t, tc.want, got)
		})
	}
}

func policyWithUserGrant() internalauthz.PolicyConfig {
	p := internalauthz.PolicyConfig{}
	p.UserNameClaim = "preferred_username"
	p.GroupsClaim = "realm_access.roles"
	p.ClientIDClaim = "azp"
	p.Extension = strings.Join([]string{
		"g, opentdf-admin, role:admin",
		"g, opentdf-standard, role:standard",
		"g, alice, role:admin",
	}, "\n")
	return p
}

func TestTokenVerifier_AuthorizationScope(t *testing.T) {
	const (
		configuredIssuer = "https://idp.example/configured"
		scopedIssuer     = "https://sts.example/scoped"
		unscopedIssuer   = "https://sts.example/unscoped"
	)
	fixture := newTokenVerifierFixture(t)
	key := newTestECSigningKey(t, "scope-1")

	legacy, err := NewTokenVerifier(t.Context(), AuthNConfig{Issuer: fixture.server.URL, Audience: "a", CacheRefresh: "15m"}, logger.CreateTestLogger())
	require.NoError(t, err)
	assert.Equal(t, pkgauth.FullIssuerAuthorization(), legacy.AuthorizationScope(fixture.server.URL), "legacy single-issuer mode is fully trusted")

	scoped := &scopedStubVerifier{
		stubProgrammaticVerifier: stubProgrammaticVerifier{acceptsFn: func(iss string) bool { return iss == scopedIssuer }},
		scope:                    pkgauth.IssuerAuthorization{AllowedRoles: []string{"opentdf-standard"}},
	}
	unscoped := &stubProgrammaticVerifier{acceptsFn: func(iss string) bool { return iss == unscopedIssuer }}

	multi, _, err := newTokenVerifier(t.Context(), AuthNConfig{
		Issuer:       fixture.server.URL,
		Audience:     "a",
		CacheRefresh: "15m",
		Issuers: []pkgauth.IssuerConfig{{
			Issuer:        configuredIssuer,
			JWKS:          pkgauth.JWKSConfig{PinnedKeysJSON: marshalPublicJWKS(t, key.pub)},
			Authorization: pkgauth.IssuerAuthorization{AllowedRoles: []string{" opentdf-admin "}, TrustSubject: true},
		}},
	}, []pkgauth.Verifier{scoped, unscoped}, logger.CreateTestLogger())
	require.NoError(t, err)

	assert.Equal(t, pkgauth.FullIssuerAuthorization(), multi.AuthorizationScope(fixture.server.URL), "primary issuer")
	assert.Equal(t, pkgauth.IssuerAuthorization{AllowedRoles: []string{"opentdf-admin"}, TrustSubject: true}, multi.AuthorizationScope(configuredIssuer))
	assert.Equal(t, pkgauth.IssuerAuthorization{AllowedRoles: []string{"opentdf-standard"}}, multi.AuthorizationScope(scopedIssuer))
	assert.Equal(t, pkgauth.IssuerAuthorization{}, multi.AuthorizationScope(unscopedIssuer), "programmatic verifier without a scope gets nothing")
	assert.Equal(t, pkgauth.IssuerAuthorization{}, multi.AuthorizationScope("https://unknown.example"))
	assert.Equal(t, pkgauth.IssuerAuthorization{}, multi.AuthorizationScope(""))
}

func TestMultiIssuer_RemoteJWKSWithoutPinnedKeyFailsStartup(t *testing.T) {
	served := newTestECSigningKey(t, "served-1")
	pinned := newTestECSigningKey(t, "pinned-1")
	jwksServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(marshalPublicJWKS(t, served.pub)))
	}))
	t.Cleanup(jwksServer.Close)

	_, err := NewTokenVerifier(t.Context(), AuthNConfig{
		CacheRefresh: "15m",
		Issuers: []pkgauth.IssuerConfig{{
			Issuer:    "https://direct-jwks.example/realm",
			Audiences: []string{"a"},
			JWKS: pkgauth.JWKSConfig{
				JWKSURI:           jwksServer.URL,
				PinnedThumbprints: []string{pinned.thumbprint},
			},
		}},
	}, logger.CreateTestLogger())
	require.ErrorIs(t, err, pkgauth.ErrThumbprintMismatch)
}

func TestMultiIssuer_ProgrammaticOverlapChecksDiscoveredLegacyIssuer(t *testing.T) {
	key := newTestECSigningKey(t, "k1")
	discoveredIssuer := "https://discovered-primary.example/realms/main"

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_, _ = w.Write([]byte(`{"issuer":"` + discoveredIssuer + `","jwks_uri":"` + srv.URL + `/jwks"}`))
		case "/jwks":
			_, _ = w.Write([]byte(marshalPublicJWKS(t, key.pub)))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	overlapping := &stubProgrammaticVerifier{
		acceptsFn: func(iss string) bool { return iss == discoveredIssuer },
	}
	_, _, err := newTokenVerifier(t.Context(), AuthNConfig{
		Issuer:       srv.URL,
		Audience:     "a",
		CacheRefresh: "15m",
	}, []pkgauth.Verifier{overlapping}, logger.CreateTestLogger())
	require.ErrorIs(t, err, pkgauth.ErrAmbiguousIssuer)
}

func TestMultiIssuer_InvalidProgrammaticAuthorizationScopeFailsStartup(t *testing.T) {
	fixture := newTokenVerifierFixture(t)
	badScoped := &scopedStubVerifier{
		stubProgrammaticVerifier: stubProgrammaticVerifier{
			acceptsFn: func(iss string) bool { return iss == "https://bad-scope.example" },
		},
		scope: pkgauth.IssuerAuthorization{AllowedRoles: []string{"*", "opentdf-admin"}},
	}

	_, _, err := newTokenVerifier(t.Context(), AuthNConfig{
		Issuer:       fixture.server.URL,
		Audience:     "a",
		CacheRefresh: "15m",
	}, []pkgauth.Verifier{badScoped}, logger.CreateTestLogger())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "programmatic access token verifier")
}

// Ensure the stub satisfies the optional scoping interface.
var _ pkgauth.AuthorizationScoper = (*scopedStubVerifier)(nil)
