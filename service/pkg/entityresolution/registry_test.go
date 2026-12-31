package entityresolution_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"testing"

	"connectrpc.com/connect/v2"
	"github.com/opentdf/platform/protocol/go/entity"
	ersV2 "github.com/opentdf/platform/protocol/go/entityresolution/v2"
	multistrategy "github.com/opentdf/platform/service/entityresolution/multi-strategy"
	"github.com/opentdf/platform/service/entityresolution/multi-strategy/types"
	_ "github.com/opentdf/platform/service/entityresolution/v2"
	"github.com/opentdf/platform/service/logger"
	pkgers "github.com/opentdf/platform/service/pkg/entityresolution"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type stubERSProvider struct {
	resolveResp *ersV2.ResolveEntitiesResponse
	chainsResp  *ersV2.CreateEntityChainsFromTokensResponse
	chainsErr   error
}

func (s *stubERSProvider) ResolveEntities(_ context.Context, _ *ersV2.ResolveEntitiesRequest) (*ersV2.ResolveEntitiesResponse, error) {
	if s.resolveResp != nil {
		return s.resolveResp, nil
	}
	return &ersV2.ResolveEntitiesResponse{}, nil
}

func (s *stubERSProvider) CreateEntityChainsFromTokens(_ context.Context, req *ersV2.CreateEntityChainsFromTokensRequest) (*ersV2.CreateEntityChainsFromTokensResponse, error) {
	if s.chainsErr != nil {
		return nil, s.chainsErr
	}
	if s.chainsResp != nil {
		return s.chainsResp, nil
	}
	chains := make([]*entity.EntityChain, 0, len(req.GetTokens()))
	for _, tok := range req.GetTokens() {
		chains = append(chains, &entity.EntityChain{
			EphemeralId: tok.GetEphemeralId(),
			Entities: []*entity.Entity{
				{
					EphemeralId: tok.GetEphemeralId() + "-sub",
					Category:    entity.Entity_CATEGORY_SUBJECT,
				},
			},
		})
	}
	return &ersV2.CreateEntityChainsFromTokensResponse{EntityChains: chains}, nil
}

type funcChainTransformer struct {
	name string
	fn   func(ctx context.Context, rawToken string, chain *entity.EntityChain) (*entity.EntityChain, error)
}

func (f funcChainTransformer) Name() string {
	return f.name
}

func (f funcChainTransformer) Transform(ctx context.Context, rawToken string, chain *entity.EntityChain) (*entity.EntityChain, error) {
	return f.fn(ctx, rawToken, chain)
}

type customStrategyBackend struct {
	name       string
	backendTyp string
	prefix     string
}

func (c *customStrategyBackend) Name() string { return c.name }
func (c *customStrategyBackend) Type() string { return c.backendTyp }
func (c *customStrategyBackend) ResolveEntity(_ context.Context, _ types.MappingStrategy, params map[string]interface{}) (*types.RawResult, error) {
	sub, _ := params["subject"].(string)
	return &types.RawResult{
		Data: map[string]interface{}{
			"resolved_id": c.prefix + sub,
			"compartment": "restricted",
		},
		Metadata: map[string]interface{}{
			"provider_type": c.backendTyp,
		},
	}, nil
}
func (c *customStrategyBackend) HealthCheck(_ context.Context) error { return nil }
func (c *customStrategyBackend) GetMapper() types.Mapper             { return nil }
func (c *customStrategyBackend) Close() error                        { return nil }

func TestBuiltinProvidersArePreRegistered(t *testing.T) {
	for _, mode := range []string{"keycloak", "claims", "multi-strategy"} {
		factory, ok := pkgers.LookupProvider(mode)
		require.True(t, ok, "expected built-in provider %q to be pre-registered", mode)
		require.NotNil(t, factory)
	}

	registered := pkgers.RegisteredProviders()
	assert.Contains(t, registered, "keycloak")
	assert.Contains(t, registered, "claims")
	assert.Contains(t, registered, "multi-strategy")
}

func TestRegisterAndLookupCustomProvider(t *testing.T) {
	name := "custom-provider-" + t.Name()

	require.ErrorIs(t, pkgers.RegisterProvider("", func(pkgers.ProviderParams) (pkgers.Provider, pkgers.HTTPHandlerRegistrar, error) {
		return nil, nil, nil
	}), pkgers.ErrEmptyName)
	require.ErrorIs(t, pkgers.RegisterProvider(name, nil), pkgers.ErrNilFactory)

	expected := &stubERSProvider{}
	t.Cleanup(func() { pkgers.UnregisterProviderForTest(name) })
	err := pkgers.RegisterProvider(name, func(params pkgers.ProviderParams) (pkgers.Provider, pkgers.HTTPHandlerRegistrar, error) {
		require.Equal(t, "value", params.Config["key"])
		return expected, func(_ context.Context, _ *http.ServeMux) error { return nil }, nil
	})
	require.NoError(t, err)

	// Duplicate registration must fail.
	err = pkgers.RegisterProvider(name, func(pkgers.ProviderParams) (pkgers.Provider, pkgers.HTTPHandlerRegistrar, error) {
		return expected, nil, nil
	})
	require.ErrorIs(t, err, pkgers.ErrAlreadyRegistered)

	factory, ok := pkgers.LookupProvider(name)
	require.True(t, ok)

	got, httpReg, err := factory(pkgers.ProviderParams{
		Config: map[string]any{"key": "value"},
		Logger: logger.CreateTestLogger(),
	})
	require.NoError(t, err)
	assert.Same(t, expected, got)
	assert.NotNil(t, httpReg)

	_, ok = pkgers.LookupProvider("nonexistent-provider-" + t.Name())
	assert.False(t, ok)
}

func TestBuiltinStrategyBackendsArePreRegistered(t *testing.T) {
	for _, backendType := range []string{
		pkgers.StrategyBackendClaims,
		pkgers.StrategyBackendSQL,
		pkgers.StrategyBackendLDAP,
	} {
		factory, ok := pkgers.LookupStrategyBackend(backendType)
		require.True(t, ok, "expected built-in strategy backend %q to be pre-registered", backendType)
		require.NotNil(t, factory)
	}

	registered := pkgers.RegisteredStrategyBackends()
	assert.Contains(t, registered, "claims")
	assert.Contains(t, registered, "sql")
	assert.Contains(t, registered, "ldap")
}

func TestCustomStrategyBackendWorksInMultiStrategyService(t *testing.T) {
	backendType := "custom-backend-" + t.Name()

	require.ErrorIs(t, pkgers.RegisterStrategyBackend("", func(context.Context, string, map[string]any) (types.Provider, error) {
		return nil, errors.New("unexpected strategy backend factory call")
	}), pkgers.ErrEmptyName)
	require.ErrorIs(t, pkgers.RegisterStrategyBackend(backendType, nil), pkgers.ErrNilFactory)

	t.Cleanup(func() { pkgers.UnregisterStrategyBackendForTest(backendType) })
	err := pkgers.RegisterStrategyBackend(backendType, func(_ context.Context, name string, conn map[string]any) (types.Provider, error) {
		prefix, _ := conn["prefix"].(string)
		return &customStrategyBackend{
			name:       name,
			backendTyp: backendType,
			prefix:     prefix,
		}, nil
	})
	require.NoError(t, err)

	err = pkgers.RegisterStrategyBackend(backendType, func(context.Context, string, map[string]any) (types.Provider, error) {
		return nil, errors.New("unexpected strategy backend factory call")
	})
	require.ErrorIs(t, err, pkgers.ErrAlreadyRegistered)

	svc, err := multistrategy.NewService(t.Context(), types.MultiStrategyConfig{
		Providers: map[string]types.ProviderConfig{
			"custom_backend_primary": {
				Type: backendType,
				Connection: map[string]interface{}{
					"prefix": "person:",
				},
			},
		},
		MappingStrategies: []types.MappingStrategy{
			{
				Name:       "custom_backend_strategy",
				Provider:   "custom_backend_primary",
				EntityType: types.EntityTypeSubject,
				Conditions: types.StrategyConditions{
					JWTClaims: []types.JWTClaimCondition{
						{Claim: "sub", Operator: "exists"},
					},
				},
				InputMapping: []types.InputMapping{
					{JWTClaim: "sub", Parameter: "subject", Required: true},
				},
				OutputMapping: []types.OutputMapping{
					{SourceColumn: "resolved_id", ClaimName: "resolved_subject"},
					{SourceColumn: "compartment", ClaimName: "compartment"},
				},
			},
		},
	}, logger.CreateTestLogger())
	require.NoError(t, err)
	defer func() { _ = svc.Close() }()

	res, err := svc.ResolveEntity(t.Context(), "ent-1", types.JWTClaims{"sub": "sarah.chen"})
	require.NoError(t, err)
	assert.Equal(t, "person:sarah.chen", res.Claims["resolved_subject"])
	assert.Equal(t, "restricted", res.Claims["compartment"])
}

func TestChainTransformerRegistryAndWrapper(t *testing.T) {
	// Built-in delegation transformer must be pre-registered.
	factory, ok := pkgers.LookupChainTransformer(pkgers.DelegationTransformerName)
	require.True(t, ok)
	require.NotNil(t, factory)
	assert.Contains(t, pkgers.RegisteredChainTransformers(), pkgers.DelegationTransformerName)

	customName := "custom-transformer-" + t.Name()
	require.ErrorIs(t, pkgers.RegisterChainTransformer("", func(map[string]any) (pkgers.ChainTransformer, error) {
		return nil, errors.New("unexpected chain transformer factory call")
	}), pkgers.ErrEmptyName)
	require.ErrorIs(t, pkgers.RegisterChainTransformer(customName, nil), pkgers.ErrNilFactory)

	t.Cleanup(func() { pkgers.UnregisterChainTransformerForTest(customName) })
	err := pkgers.RegisterChainTransformer(customName, func(cfg map[string]any) (pkgers.ChainTransformer, error) {
		suffix, _ := cfg["suffix"].(string)
		return funcChainTransformer{
			name: customName,
			fn: func(_ context.Context, _ string, chain *entity.EntityChain) (*entity.EntityChain, error) {
				out := &entity.EntityChain{
					EphemeralId: chain.GetEphemeralId(),
					Entities:    append([]*entity.Entity{}, chain.GetEntities()...),
				}
				out.Entities = append(out.Entities, &entity.Entity{
					EphemeralId: chain.GetEphemeralId() + "-" + suffix,
					Category:    entity.Entity_CATEGORY_ENVIRONMENT,
				})
				return out, nil
			},
		}, nil
	})
	require.NoError(t, err)
	require.ErrorIs(t, pkgers.RegisterChainTransformer(customName, func(map[string]any) (pkgers.ChainTransformer, error) {
		return nil, errors.New("unexpected chain transformer factory call")
	}), pkgers.ErrAlreadyRegistered)

	base := &stubERSProvider{}

	// Zero transformers -> returns base directly (no wrapper allocation).
	assert.Same(t, base, pkgers.WrapWithChainTransformers(base))
	assert.Same(t, base, pkgers.WrapWithChainTransformers(base, nil))

	tfFactory, ok := pkgers.LookupChainTransformer(customName)
	require.True(t, ok)
	tf, err := tfFactory(map[string]any{"suffix": "extra"})
	require.NoError(t, err)

	wrapped := pkgers.WrapWithChainTransformers(base, tf)
	assert.NotSame(t, base, wrapped)

	resp, err := wrapped.CreateEntityChainsFromTokens(t.Context(), &ersV2.CreateEntityChainsFromTokensRequest{
		Tokens: []*entity.Token{{EphemeralId: "tok-0", Jwt: "ignored-by-custom"}},
	})
	require.NoError(t, err)
	require.Len(t, resp.GetEntityChains(), 1)
	require.Len(t, resp.GetEntityChains()[0].GetEntities(), 2)
	assert.Equal(t, "tok-0-sub", resp.GetEntityChains()[0].GetEntities()[0].GetEphemeralId())
	assert.Equal(t, "tok-0-extra", resp.GetEntityChains()[0].GetEntities()[1].GetEphemeralId())

	// Failing transformer fails closed with CodePermissionDenied while preserving cause.
	sentinelErr := errors.New("policy rejected chain")
	failing := pkgers.WrapWithChainTransformers(base, funcChainTransformer{
		name: "failing",
		fn: func(context.Context, string, *entity.EntityChain) (*entity.EntityChain, error) {
			return nil, sentinelErr
		},
	})
	_, err = failing.CreateEntityChainsFromTokens(t.Context(), &ersV2.CreateEntityChainsFromTokensRequest{
		Tokens: []*entity.Token{{EphemeralId: "tok-0", Jwt: "ignored"}},
	})
	require.Error(t, err)
	assert.Equal(t, connect.CodePermissionDenied, connect.CodeOf(err))
	require.ErrorIs(t, err, sentinelErr)

	// A transformer returning (nil, nil) is an internal error, not a silently dropped chain.
	nilChain := pkgers.WrapWithChainTransformers(base, funcChainTransformer{
		name: "nil-chain",
		fn: func(context.Context, string, *entity.EntityChain) (*entity.EntityChain, error) {
			return nil, nil //nolint:nilnil // exercises the nil-chain guard
		},
	})
	_, err = nilChain.CreateEntityChainsFromTokens(t.Context(), &ersV2.CreateEntityChainsFromTokensRequest{
		Tokens: []*entity.Token{{EphemeralId: "tok-0", Jwt: "ignored"}},
	})
	require.Error(t, err)
	assert.Equal(t, connect.CodeInternal, connect.CodeOf(err))
	assert.Contains(t, err.Error(), `"nil-chain"`)
}

func TestRegistriesConcurrentSafety(t *testing.T) {
	const workers = 16
	var wg sync.WaitGroup

	names := func(idx int) (string, string, string) {
		return fmt.Sprintf("concurrent-provider-%s-%d", t.Name(), idx),
			fmt.Sprintf("concurrent-backend-%s-%d", t.Name(), idx),
			fmt.Sprintf("concurrent-transformer-%s-%d", t.Name(), idx)
	}
	t.Cleanup(func() {
		for i := range workers {
			pName, bName, tName := names(i)
			pkgers.UnregisterProviderForTest(pName)
			pkgers.UnregisterStrategyBackendForTest(bName)
			pkgers.UnregisterChainTransformerForTest(tName)
		}
	})

	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			pName, bName, tName := names(idx)
			_ = pkgers.RegisterProvider(pName, func(pkgers.ProviderParams) (pkgers.Provider, pkgers.HTTPHandlerRegistrar, error) {
				return &stubERSProvider{}, nil, nil
			})
			_, _ = pkgers.LookupProvider(pName)
			_ = pkgers.RegisteredProviders()

			_ = pkgers.RegisterStrategyBackend(bName, func(context.Context, string, map[string]any) (types.Provider, error) {
				return &customStrategyBackend{name: bName, backendTyp: bName}, nil
			})
			_, _ = pkgers.LookupStrategyBackend(bName)
			_ = pkgers.RegisteredStrategyBackends()

			_ = pkgers.RegisterChainTransformer(tName, func(map[string]any) (pkgers.ChainTransformer, error) {
				return funcChainTransformer{name: tName}, nil
			})
			_, _ = pkgers.LookupChainTransformer(tName)
			_ = pkgers.RegisteredChainTransformers()
		}(i)
	}
	wg.Wait()
}
