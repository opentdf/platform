package authentik

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/opentdf/platform/service/entityresolution/multi-strategy/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestConfig_Validate(t *testing.T) {
	tests := []struct {
		name    string
		cfg     Config
		wantErr bool
	}{
		{
			name: "valid config",
			cfg: Config{
				BaseURL:  "http://localhost:9000",
				APIToken: "test-token",
			},
		},
		{
			name: "missing base_url",
			cfg: Config{
				APIToken: "test-token",
			},
			wantErr: true,
		},
		{
			name: "invalid base_url scheme",
			cfg: Config{
				BaseURL:  "ftp://localhost:9000",
				APIToken: "test-token",
			},
			wantErr: true,
		},
		{
			name: "missing api_token",
			cfg: Config{
				BaseURL: "http://localhost:9000",
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.cfg.Validate()
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestProvider_ResolveEntity(t *testing.T) {
	const expectedToken = "secret-api-token"

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "Bearer "+expectedToken, r.Header.Get("Authorization"))
		assert.Equal(t, "/api/v3/core/users/", r.URL.Path)

		q := r.URL.Query()
		switch {
		case q.Get("username") == "sample-user" || q.Get("email") == "sampleuser@sample.com":
			assert.Equal(t, "true", q.Get("include_groups"))
			assert.Equal(t, "true", q.Get("include_roles"))
			resp := usersListResponse{
				Results: []authentikUser{
					{
						PK:       42,
						UUID:     "11111111-1111-1111-1111-111111111111",
						UID:      "uid-sample-user",
						Username: "sample-user",
						Name:     "sample user",
						Email:    "sampleuser@sample.com",
						IsActive: true,
						Type:     "internal",
						GroupsObj: []authentikNamedObject{
							{PK: "g1", Name: "opentdf-admin"},
							{PK: "g2", Name: "mygroup"},
						},
						RolesObj: []authentikNamedObject{
							{PK: "r1", Name: "auditor"},
						},
						Attrs: map[string]interface{}{
							"department":      "finance",
							"superhero_name":  []interface{}{"thor"},
							"superhero_group": []interface{}{"avengers"},
						},
					},
				},
			}
			w.Header().Set("Content-Type", "application/json")
			assert.NoError(t, json.NewEncoder(w).Encode(resp))

		case q.Get("username") == "ambiguous":
			resp := usersListResponse{
				Results: []authentikUser{{Username: "a"}, {Username: "b"}},
			}
			assert.NoError(t, json.NewEncoder(w).Encode(resp))

		case q.Get("username") == "unauthorized":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"detail":"invalid token"}`))

		default:
			assert.NoError(t, json.NewEncoder(w).Encode(usersListResponse{Results: nil}))
		}
	}))
	defer server.Close()

	provider, err := NewProvider("authentik_idp", Config{
		BaseURL:  server.URL,
		APIToken: expectedToken,
	})
	require.NoError(t, err)
	defer func() { require.NoError(t, provider.Close()) }()

	strategy := types.MappingStrategy{Name: "authentik_lookup"}

	t.Run("resolves user by username and maps nested attributes", func(t *testing.T) {
		raw, err := provider.ResolveEntity(t.Context(), strategy, map[string]interface{}{
			"username": "sample-user",
		})
		require.NoError(t, err)
		assert.Equal(t, "sample-user", raw.Data["username"])
		assert.Equal(t, "sampleuser@sample.com", raw.Data["email"])
		assert.Equal(t, []interface{}{"opentdf-admin", "mygroup"}, raw.Data["groups"])
		assert.Equal(t, []interface{}{"auditor"}, raw.Data["roles"])

		mapped, err := provider.GetMapper().TransformResults(raw.Data, []types.OutputMapping{
			{SourceClaim: "username", ClaimName: "username"},
			{SourceClaim: "groups", ClaimName: "groups"},
			{SourceClaim: "attributes.department", ClaimName: "department"},
			{SourceClaim: "attributes.superhero_name", ClaimName: "superhero_name"},
		})
		require.NoError(t, err)
		assert.Equal(t, "sample-user", mapped["username"])
		assert.Equal(t, []interface{}{"opentdf-admin", "mygroup"}, mapped["groups"])
		assert.Equal(t, "finance", mapped["department"])
		assert.Equal(t, []interface{}{"thor"}, mapped["superhero_name"])
	})

	t.Run("resolves user by email", func(t *testing.T) {
		raw, err := provider.ResolveEntity(t.Context(), strategy, map[string]interface{}{
			"email": "sampleuser@sample.com",
		})
		require.NoError(t, err)
		assert.Equal(t, "sample-user", raw.Data["username"])
	})

	t.Run("fails when user not found", func(t *testing.T) {
		_, err := provider.ResolveEntity(t.Context(), strategy, map[string]interface{}{
			"username": "nobody",
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "not found")
	})

	t.Run("fails when multiple users match", func(t *testing.T) {
		_, err := provider.ResolveEntity(t.Context(), strategy, map[string]interface{}{
			"username": "ambiguous",
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "multiple users")
	})

	t.Run("fails on missing lookup parameter", func(t *testing.T) {
		_, err := provider.ResolveEntity(t.Context(), strategy, map[string]interface{}{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "missing required lookup parameter")
	})

	t.Run("fails on API error status", func(t *testing.T) {
		_, err := provider.ResolveEntity(t.Context(), strategy, map[string]interface{}{
			"username": "unauthorized",
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "status 401")
	})

	t.Run("health check succeeds", func(t *testing.T) {
		require.NoError(t, provider.HealthCheck(t.Context()))
	})
}
