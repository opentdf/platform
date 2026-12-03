package cukes

import (
	"os"
	"testing"

	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v2"
)

const (
	testOfflineIssuer = "https://idp.example/offline-01"
	testAudience      = "http://localhost:8080"
)

type renderedIssuerConfig struct {
	Issuer      string   `yaml:"issuer"`
	Audiences   []string `yaml:"audiences"`
	AllowedAlgs []string `yaml:"allowed_algs"`
	JWKS        struct {
		PinnedKeysJSON string `yaml:"pinned_keys_json"`
	} `yaml:"jwks"`
	Authorization struct {
		AllowedRoles []string `yaml:"allowed_roles"`
		TrustSubject bool     `yaml:"trust_subject"`
	} `yaml:"authorization"`
}

func renderAuthConfig(t *testing.T, authIssuers []map[string]any) (string, []renderedIssuerConfig) {
	t.Helper()
	configPath, err := createPlatformConfiguration(
		&LocalDevOptions{CukesDir: t.TempDir()}, &LocalDevScenarioOptions{}, true, nil, nil, 0, authIssuers,
	)
	require.NoError(t, err)
	data, err := os.ReadFile(configPath)
	require.NoError(t, err)
	var config struct {
		Server struct {
			Auth struct {
				Issuer  string                 `yaml:"issuer"`
				Issuers []renderedIssuerConfig `yaml:"issuers"`
			} `yaml:"auth"`
		} `yaml:"server"`
	}
	require.NoError(t, yaml.Unmarshal(data, &config))
	return config.Server.Auth.Issuer, config.Server.Auth.Issuers
}

func TestPlatformAuthIssuersAreOptIn(t *testing.T) {
	primary, issuers := renderAuthConfig(t, nil)
	require.NotEmpty(t, primary)
	require.Empty(t, issuers, "ordinary scenarios must keep the single-issuer config")
}

func TestPlatformAuthIssuersInjectPinnedJWKS(t *testing.T) {
	trusted, err := newTokenIssuer(testOfflineIssuer, true, []string{"opentdf-standard"})
	require.NoError(t, err)
	issuerCfg, err := trusted.platformConfig()
	require.NoError(t, err)

	primary, issuers := renderAuthConfig(t, []map[string]any{issuerCfg})
	require.NotEmpty(t, primary, "primary issuer must be preserved")
	require.Len(t, issuers, 1)
	rendered := issuers[0]
	require.Equal(t, testOfflineIssuer, rendered.Issuer)
	require.Empty(t, rendered.Audiences, "audiences inherit server.auth.audience")
	require.Equal(t, []string{"ES256"}, rendered.AllowedAlgs)
	require.Equal(t, []string{"opentdf-standard"}, rendered.Authorization.AllowedRoles)
	require.False(t, rendered.Authorization.TrustSubject)

	pinned, err := jwk.Parse([]byte(rendered.JWKS.PinnedKeysJSON))
	require.NoError(t, err)
	require.Equal(t, 1, pinned.Len())
	key, _ := pinned.Key(0)
	isPrivate, err := jwk.IsPrivateKey(key)
	require.NoError(t, err)
	require.False(t, isPrivate, "only the public key may be pinned")

	t.Run("token signed by the pinned key verifies", func(t *testing.T) {
		raw, err := mintAccessToken(testOfflineIssuer, testAudience, []string{"opentdf-standard"}, trusted)
		require.NoError(t, err)
		tok, err := jwt.Parse([]byte(raw),
			jwt.WithKeySet(pinned),
			jwt.WithIssuer(testOfflineIssuer),
			jwt.WithAudience(testAudience),
			jwt.WithRequiredClaim(jwt.ExpirationKey),
		)
		require.NoError(t, err)
		realmAccess, ok := tok.Get("realm_access")
		require.True(t, ok)
		require.Equal(t, map[string]any{"roles": []any{"opentdf-standard"}}, realmAccess)
	})

	t.Run("token signed by another key does not verify", func(t *testing.T) {
		untrusted, err := newTokenIssuer("https://idp.example/unknown", false, nil)
		require.NoError(t, err)
		raw, err := mintAccessToken(testOfflineIssuer, testAudience, []string{"opentdf-standard"}, untrusted)
		require.NoError(t, err)
		_, err = jwt.Parse([]byte(raw), jwt.WithKeySet(pinned))
		require.Error(t, err)
	})
}

func TestTrustedIssuerConfigsSkipUntrustedIssuers(t *testing.T) {
	sc := &PlatformScenarioContext{objects: map[string]any{}}
	issuers := getTokenIssuers(sc)
	trusted, err := newTokenIssuer(testOfflineIssuer, true, nil)
	require.NoError(t, err)
	untrusted, err := newTokenIssuer("https://idp.example/unknown", false, nil)
	require.NoError(t, err)
	issuers[trusted.issuer] = trusted
	issuers[untrusted.issuer] = untrusted

	configs, err := trustedIssuerConfigs(sc)
	require.NoError(t, err)
	require.Len(t, configs, 1)
	require.Equal(t, testOfflineIssuer, configs[0]["issuer"])
	authz, ok := configs[0]["authorization"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, []string{}, authz["allowed_roles"], "issuers default to no roles")
}
