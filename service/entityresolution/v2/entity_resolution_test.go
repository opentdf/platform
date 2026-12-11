package entityresolution

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/opentdf/platform/protocol/go/entity"
	ersV2 "github.com/opentdf/platform/protocol/go/entityresolution/v2"
	keycloak "github.com/opentdf/platform/service/entityresolution/keycloak/v2"
	"github.com/opentdf/platform/service/logger"
	"github.com/opentdf/platform/service/pkg/config"
	pkgers "github.com/opentdf/platform/service/pkg/entityresolution"
	"github.com/opentdf/platform/service/pkg/serviceregistry"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"
)

type testCustomHandler struct{}

func (testCustomHandler) ResolveEntities(_ context.Context, _ *ersV2.ResolveEntitiesRequest) (*ersV2.ResolveEntitiesResponse, error) {
	return &ersV2.ResolveEntitiesResponse{}, nil
}

func (testCustomHandler) CreateEntityChainsFromTokens(_ context.Context, req *ersV2.CreateEntityChainsFromTokensRequest) (*ersV2.CreateEntityChainsFromTokensResponse, error) {
	chains := make([]*entity.EntityChain, 0, len(req.GetTokens()))
	for _, tok := range req.GetTokens() {
		chains = append(chains, &entity.EntityChain{
			EphemeralId: tok.GetEphemeralId(),
			Entities: []*entity.Entity{
				{
					EphemeralId: tok.GetEphemeralId() + "-custom",
					Category:    entity.Entity_CATEGORY_SUBJECT,
				},
			},
		})
	}
	return &ersV2.CreateEntityChainsFromTokensResponse{EntityChains: chains}, nil
}

func makeTestJWT(t *testing.T, payload map[string]any) string {
	t.Helper()
	h, err := json.Marshal(map[string]any{"alg": "none", "typ": "JWT"})
	require.NoError(t, err)
	p, err := json.Marshal(payload)
	require.NoError(t, err)
	return base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(p) + "."
}

func TestResolveProviderLegacyModesUnchanged(t *testing.T) {
	t.Run("default empty mode resolves to keycloak unwrapped", func(t *testing.T) {
		handler, _, err := resolveProvider(serviceregistry.RegistrationParams{
			Config: config.ServiceConfig{
				"url":          "http://localhost:8888",
				"realm":        "opentdf",
				"clientid":     "ers",
				"clientsecret": "secret",
			},
			Logger: logger.CreateTestLogger(),
			Tracer: noop.NewTracerProvider().Tracer("test"),
		})
		require.NoError(t, err)
		_, isDirect := handler.(EntityResolution)
		assert.True(t, isDirect, "default config with no chain_transformers must not wrap handler")
	})

	t.Run("claims mode works unchanged and unwrapped by default", func(t *testing.T) {
		handler, _, err := resolveProvider(serviceregistry.RegistrationParams{
			Config: config.ServiceConfig{
				"mode": ClaimsMode,
			},
			Logger: logger.CreateTestLogger(),
			Tracer: noop.NewTracerProvider().Tracer("test"),
		})
		require.NoError(t, err)
		_, isDirect := handler.(EntityResolution)
		assert.True(t, isDirect, "claims mode with no chain_transformers must not wrap handler")

		raw := makeTestJWT(t, map[string]any{
			"sub": "sarah.chen",
			"act": map[string]any{"sub": "npe-client"},
		})
		resp, err := handler.CreateEntityChainsFromTokens(t.Context(), &ersV2.CreateEntityChainsFromTokensRequest{
			Tokens: []*entity.Token{{EphemeralId: "tok-0", Jwt: raw}},
		})
		require.NoError(t, err)
		require.Len(t, resp.GetEntityChains(), 1)
		// Opt-in only: without delegation transformer configured, act is NOT expanded.
		require.Len(t, resp.GetEntityChains()[0].GetEntities(), 1)
	})

	t.Run("multi-strategy mode resolves cleanly", func(t *testing.T) {
		handler, _, err := resolveProvider(serviceregistry.RegistrationParams{
			Config: config.ServiceConfig{
				"mode": MultiStrategyMode,
				"providers": map[string]any{
					"jwt": map[string]any{"type": "claims"},
				},
			},
			Logger: logger.CreateTestLogger(),
			Tracer: noop.NewTracerProvider().Tracer("test"),
		})
		require.NoError(t, err)
		_, isDirect := handler.(EntityResolution)
		assert.True(t, isDirect)
	})
}

func TestResolveProviderServerScopedOverrideAndChainTransformers(t *testing.T) {
	t.Run("server-scoped provider factory takes precedence", func(t *testing.T) {
		handler, _, err := resolveProvider(serviceregistry.RegistrationParams{
			Config: config.ServiceConfig{
				"mode": "custom-backend",
			},
			Logger: logger.CreateTestLogger(),
			Tracer: noop.NewTracerProvider().Tracer("test"),
			ERSProviders: []pkgers.NamedProviderFactory{
				{
					Name: "custom-backend",
					Factory: func(_ pkgers.ProviderParams) (pkgers.Provider, pkgers.HTTPHandlerRegistrar, error) {
						return testCustomHandler{}, nil, nil
					},
				},
			},
		})
		require.NoError(t, err)
		resp, err := handler.CreateEntityChainsFromTokens(t.Context(), &ersV2.CreateEntityChainsFromTokensRequest{
			Tokens: []*entity.Token{{EphemeralId: "tok-0", Jwt: "ignored"}},
		})
		require.NoError(t, err)
		require.Len(t, resp.GetEntityChains(), 1)
		require.Len(t, resp.GetEntityChains()[0].GetEntities(), 1)
		assert.Equal(t, "tok-0-custom", resp.GetEntityChains()[0].GetEntities()[0].GetEphemeralId())
	})

	t.Run("YAML chain_transformers enables delegation transformer", func(t *testing.T) {
		handler, _, err := resolveProvider(serviceregistry.RegistrationParams{
			Config: config.ServiceConfig{
				"mode": ClaimsMode,
				"chain_transformers": []map[string]any{
					{
						"name": pkgers.DelegationTransformerName,
						"config": map[string]any{
							"max_depth":      1,
							"actor_category": pkgers.ActorCategorySubject,
						},
					},
				},
			},
			Logger: logger.CreateTestLogger(),
			Tracer: noop.NewTracerProvider().Tracer("test"),
		})
		require.NoError(t, err)
		_, isDirect := handler.(EntityResolution)
		assert.False(t, isDirect, "configured chain_transformers must wrap handler")

		raw := makeTestJWT(t, map[string]any{
			"sub": "sarah.chen",
			"act": map[string]any{"sub": "npe-client"},
		})
		resp, err := handler.CreateEntityChainsFromTokens(t.Context(), &ersV2.CreateEntityChainsFromTokensRequest{
			Tokens: []*entity.Token{{EphemeralId: "tok-0", Jwt: raw}},
		})
		require.NoError(t, err)
		require.Len(t, resp.GetEntityChains(), 1)
		require.Len(t, resp.GetEntityChains()[0].GetEntities(), 2)
		assert.Equal(t, "tok-0-act-1", resp.GetEntityChains()[0].GetEntities()[1].GetEphemeralId())
		assert.Equal(t, entity.Entity_CATEGORY_SUBJECT, resp.GetEntityChains()[0].GetEntities()[1].GetCategory())
	})

	t.Run("programmatic ERSChainTransformers wraps handler", func(t *testing.T) {
		tf, err := pkgers.NewDelegationTransformer(pkgers.DelegationConfig{
			ActorCategory: pkgers.ActorCategoryEnvironment,
		})
		require.NoError(t, err)

		handler, _, err := resolveProvider(serviceregistry.RegistrationParams{
			Config:               config.ServiceConfig{"mode": ClaimsMode},
			Logger:               logger.CreateTestLogger(),
			Tracer:               noop.NewTracerProvider().Tracer("test"),
			ERSChainTransformers: []pkgers.ChainTransformer{tf},
		})
		require.NoError(t, err)

		raw := makeTestJWT(t, map[string]any{
			"sub": "sarah.chen",
			"act": map[string]any{"sub": "npe-client"},
		})
		resp, err := handler.CreateEntityChainsFromTokens(t.Context(), &ersV2.CreateEntityChainsFromTokensRequest{
			Tokens: []*entity.Token{{EphemeralId: "tok-0", Jwt: raw}},
		})
		require.NoError(t, err)
		require.Len(t, resp.GetEntityChains(), 1)
		require.Len(t, resp.GetEntityChains()[0].GetEntities(), 2)
		assert.Equal(t, entity.Entity_CATEGORY_ENVIRONMENT, resp.GetEntityChains()[0].GetEntities()[1].GetCategory())
	})

	t.Run("unknown transformer fails closed", func(t *testing.T) {
		_, _, err := resolveProvider(serviceregistry.RegistrationParams{
			Config: config.ServiceConfig{
				"mode": ClaimsMode,
				"chain_transformers": []map[string]any{
					{"name": "nonexistent-transformer"},
				},
			},
			Logger: logger.CreateTestLogger(),
		})
		require.ErrorContains(t, err, "nonexistent-transformer")
		require.ErrorContains(t, err, pkgers.DelegationTransformerName)
	})

	t.Run("invalid server-scoped provider entries fail", func(t *testing.T) {
		_, _, err := resolveProvider(serviceregistry.RegistrationParams{
			Config:       config.ServiceConfig{"mode": ClaimsMode},
			Logger:       logger.CreateTestLogger(),
			ERSProviders: []pkgers.NamedProviderFactory{{Name: " ", Factory: customFactory}},
		})
		require.ErrorContains(t, err, "empty name")

		_, _, err = resolveProvider(serviceregistry.RegistrationParams{
			Config:       config.ServiceConfig{"mode": ClaimsMode},
			Logger:       logger.CreateTestLogger(),
			ERSProviders: []pkgers.NamedProviderFactory{{Name: "custom-backend"}},
		})
		require.ErrorContains(t, err, "nil factory")
	})
}

func customFactory(pkgers.ProviderParams) (pkgers.Provider, pkgers.HTTPHandlerRegistrar, error) {
	return testCustomHandler{}, nil, nil
}

func TestResolveProviderUnknownModeFallsBackToKeycloak(t *testing.T) {
	keycloakConfig := func(mode string) config.ServiceConfig {
		return config.ServiceConfig{
			"mode":         mode,
			"url":          "http://localhost:8888",
			"realm":        "opentdf",
			"clientid":     "ers",
			"clientsecret": "secret",
		}
	}

	for _, mode := range []string{"nonexistent-mode", "Keycloak", "KEYCLOAK", "Claims", "custom-backend"} {
		t.Run(mode, func(t *testing.T) {
			handler, _, err := resolveProvider(serviceregistry.RegistrationParams{
				Config: keycloakConfig(mode),
				Logger: logger.CreateTestLogger(),
				Tracer: noop.NewTracerProvider().Tracer("test"),
			})
			require.NoError(t, err, "unrecognized modes must keep the pre-registry keycloak fallback")
			svc, isDirect := handler.(EntityResolution)
			require.True(t, isDirect)
			_, isKeycloak := svc.EntityResolutionServiceHandler.(*keycloak.EntityResolutionServiceV2)
			assert.True(t, isKeycloak, "mode %q must fall back to keycloak, not match case-insensitively", mode)
		})
	}

	t.Run("server-scoped names are matched before falling back", func(t *testing.T) {
		handler, _, err := resolveProvider(serviceregistry.RegistrationParams{
			Config:       keycloakConfig("custom-backend"),
			Logger:       logger.CreateTestLogger(),
			Tracer:       noop.NewTracerProvider().Tracer("test"),
			ERSProviders: []pkgers.NamedProviderFactory{{Name: "custom-backend", Factory: customFactory}},
		})
		require.NoError(t, err)
		assert.IsType(t, testCustomHandler{}, handler)
	})

	t.Run("known names include server-scoped providers", func(t *testing.T) {
		names := knownProviderNames([]pkgers.NamedProviderFactory{{Name: "custom-backend", Factory: customFactory}, {Name: KeycloakMode, Factory: customFactory}})
		assert.Contains(t, names, "custom-backend")
		assert.Contains(t, names, KeycloakMode)
		assert.Equal(t, "claims", caseInsensitiveMatch("CLAIMS", names))
		assert.Empty(t, caseInsensitiveMatch("nope", names))
	})
}
