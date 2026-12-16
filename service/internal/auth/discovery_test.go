package auth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/opentdf/platform/service/logger"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDiscoverOIDCConfiguration_TokenEndpointAuthMethodsSupported(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, DiscoveryPath, r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                "http://" + r.Host,
			"token_endpoint":                        "http://" + r.Host + "/token",
			"jwks_uri":                              "http://" + r.Host + "/jwks",
			"token_endpoint_auth_methods_supported": []string{"client_secret_post"},
		})
	}))
	defer srv.Close()

	cfg, err := DiscoverOIDCConfiguration(t.Context(), srv.URL, logger.CreateTestLogger())
	require.NoError(t, err)
	assert.Equal(t, []string{"client_secret_post"}, cfg.TokenEndpointAuthMethodsSupported)

	// Verify round-trip JSON marshaling (used when publishing idp in /.well-known/opentdf-configuration).
	raw, err := json.Marshal(cfg)
	require.NoError(t, err)
	var asMap map[string]any
	require.NoError(t, json.Unmarshal(raw, &asMap))
	assert.Equal(t, []any{"client_secret_post"}, asMap["token_endpoint_auth_methods_supported"])
}
