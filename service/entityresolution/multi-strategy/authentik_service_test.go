package multistrategy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/opentdf/platform/service/entityresolution/multi-strategy/types"
	"github.com/opentdf/platform/service/logger"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMultiStrategyService_AuthentikProvider(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "Bearer ers-test-token", r.Header.Get("Authorization"))
		assert.Equal(t, "/api/v3/core/users/", r.URL.Path)
		assert.Equal(t, "alice", r.URL.Query().Get("username"))

		w.Header().Set("Content-Type", "application/json")
		assert.NoError(t, json.NewEncoder(w).Encode(map[string]interface{}{
			"results": []map[string]interface{}{
				{
					"pk":        1,
					"uuid":      "22222222-2222-2222-2222-222222222222",
					"uid":       "uid-alice",
					"username":  "alice",
					"name":      "Alice",
					"email":     "alice@opentdf.local",
					"is_active": true,
					"groups_obj": []map[string]interface{}{
						{"pk": "g1", "name": "opentdf-standard"},
					},
					"attributes": map[string]interface{}{
						"department": "finance",
					},
				},
			},
		}))
	}))
	defer server.Close()

	cfg := types.MultiStrategyConfig{
		FailureStrategy: types.FailureStrategyFailFast,
		Providers: map[string]types.ProviderConfig{
			"authentik_idp": {
				Type: "authentik",
				Connection: map[string]interface{}{
					"base_url":  server.URL,
					"api_token": "ers-test-token",
					"timeout":   "5s",
				},
			},
		},
		MappingStrategies: []types.MappingStrategy{
			{
				Name:       "authentik_lookup",
				Provider:   "authentik_idp",
				EntityType: types.EntityTypeSubject,
				Conditions: types.StrategyConditions{
					JWTClaims: []types.JWTClaimCondition{
						{Claim: "preferred_username", Operator: "exists"},
					},
				},
				InputMapping: []types.InputMapping{
					{JWTClaim: "preferred_username", Parameter: "username", Required: true},
				},
				OutputMapping: []types.OutputMapping{
					{SourceClaim: "username", ClaimName: "username"},
					{SourceClaim: "groups", ClaimName: "groups"},
					{SourceClaim: "attributes.department", ClaimName: "department"},
				},
			},
		},
	}

	svc, err := NewService(t.Context(), cfg, &logger.Logger{})
	require.NoError(t, err)
	defer func() { require.NoError(t, svc.Close()) }()

	res, err := svc.ResolveEntity(t.Context(), "alice", types.JWTClaims{
		"preferred_username": "alice",
	})
	require.NoError(t, err)
	assert.Equal(t, "alice", res.Claims["username"])
	assert.Equal(t, "finance", res.Claims["department"])
	assert.Equal(t, []interface{}{"opentdf-standard"}, res.Claims["groups"])
}
