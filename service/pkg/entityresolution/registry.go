package entityresolution

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"

	"connectrpc.com/connect/v2"
	"github.com/opentdf/platform/protocol/go/entity"
	ersV2 "github.com/opentdf/platform/protocol/go/entityresolution/v2"
	"github.com/opentdf/platform/protocol/go/entityresolution/v2/entityresolutionv2connectv2"
	"github.com/opentdf/platform/service/entityresolution/multi-strategy/providers/claims"
	"github.com/opentdf/platform/service/entityresolution/multi-strategy/providers/ldap"
	"github.com/opentdf/platform/service/entityresolution/multi-strategy/providers/sql"
	"github.com/opentdf/platform/service/entityresolution/multi-strategy/types"
	"github.com/opentdf/platform/service/logger"
	"github.com/opentdf/platform/service/pkg/cache"
	"github.com/opentdf/platform/service/pkg/config"
	"go.opentelemetry.io/otel/trace"
)

const (
	// StrategyBackendClaims is the built-in multi-strategy backend type for JWT claims.
	StrategyBackendClaims = "claims"
	// StrategyBackendSQL is the built-in multi-strategy backend type for SQL databases.
	StrategyBackendSQL = "sql"
	// StrategyBackendLDAP is the built-in multi-strategy backend type for LDAP directories.
	StrategyBackendLDAP = "ldap"
)

var (
	// ErrEmptyName is returned when registering a provider, backend, or transformer with an empty name.
	ErrEmptyName = errors.New("entityresolution: name must not be empty")
	// ErrNilFactory is returned when registering a nil factory function.
	ErrNilFactory = errors.New("entityresolution: factory must not be nil")
	// ErrAlreadyRegistered is returned when a registration name is already taken.
	ErrAlreadyRegistered = errors.New("entityresolution: already registered")
)

var (
	providerMu sync.RWMutex
	providers  = make(map[string]ProviderFactory)

	strategyBackendMu sync.RWMutex
	strategyBackends  = make(map[string]StrategyBackendFactory)

	chainTransformerMu sync.RWMutex
	chainTransformers  = make(map[string]ChainTransformerFactory)
)

// Provider is the connect-go v2 EntityResolutionService handler interface implemented by ERS providers.
type Provider = entityresolutionv2connectv2.EntityResolutionServiceHandler

// HTTPHandlerRegistrar registers optional extra HTTP routes on the platform HTTP mux.
// Its underlying signature matches serviceregistry.HandlerServer.
type HTTPHandlerRegistrar = func(ctx context.Context, mux *http.ServeMux) error

// ProviderParams carries the dependencies passed to a ProviderFactory at startup.
type ProviderParams struct {
	Config config.ServiceConfig
	Logger *logger.Logger
	Tracer trace.Tracer
	Cache  *cache.Cache
}

// ProviderFactory constructs a v2 ERS Provider and optional extra HTTP route registrar.
type ProviderFactory func(params ProviderParams) (Provider, HTTPHandlerRegistrar, error)

// NamedProviderFactory pairs a provider mode name with its ProviderFactory for server-scoped registration.
type NamedProviderFactory struct {
	Name    string
	Factory ProviderFactory
}

// StrategyBackendFactory constructs a multi-strategy backend provider from its instance name and connection config.
type StrategyBackendFactory func(ctx context.Context, name string, connection map[string]any) (types.Provider, error)

// ChainTransformer transforms a token-derived EntityChain after the underlying
// ERS provider constructs it during CreateEntityChainsFromTokens.
type ChainTransformer interface {
	Name() string
	Transform(ctx context.Context, rawToken string, chain *entity.EntityChain) (*entity.EntityChain, error)
}

// ChainTransformerFactory constructs a configured ChainTransformer from freeform map configuration.
type ChainTransformerFactory func(cfg map[string]any) (ChainTransformer, error)

// ChainTransformerConfig defines a named chain transformer entry in ERS service configuration.
type ChainTransformerConfig struct {
	Name   string         `mapstructure:"name" json:"name"`
	Config map[string]any `mapstructure:"config" json:"config"`
}

func init() {
	mustRegisterStrategyBackend(StrategyBackendClaims, func(_ context.Context, name string, _ map[string]any) (types.Provider, error) {
		return claims.NewProvider(name, claims.Config{
			Description: "JWT claims provider: " + name,
		})
	})
	mustRegisterStrategyBackend(StrategyBackendSQL, func(ctx context.Context, name string, connection map[string]any) (types.Provider, error) {
		return sql.NewProvider(ctx, name, parseSQLConfig(connection))
	})
	mustRegisterStrategyBackend(StrategyBackendLDAP, func(ctx context.Context, name string, connection map[string]any) (types.Provider, error) {
		return ldap.NewProvider(ctx, name, parseLDAPConfig(connection))
	})
}

// RegisterProvider registers a named v2 ERS provider factory in the global registry.
func RegisterProvider(name string, factory ProviderFactory) error {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return ErrEmptyName
	}
	if factory == nil {
		return ErrNilFactory
	}

	providerMu.Lock()
	defer providerMu.Unlock()

	if _, exists := providers[trimmed]; exists {
		return fmt.Errorf("%w: provider %q", ErrAlreadyRegistered, trimmed)
	}
	providers[trimmed] = factory
	return nil
}

// LookupProvider looks up a v2 ERS provider factory by mode name.
func LookupProvider(name string) (ProviderFactory, bool) {
	providerMu.RLock()
	defer providerMu.RUnlock()

	factory, ok := providers[name]
	return factory, ok
}

// RegisteredProviders returns the sorted list of registered v2 ERS provider mode names.
func RegisteredProviders() []string {
	providerMu.RLock()
	defer providerMu.RUnlock()

	names := make([]string, 0, len(providers))
	for name := range providers {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// RegisterStrategyBackend registers a named backend type for multi-strategy ERS.
func RegisterStrategyBackend(providerType string, factory StrategyBackendFactory) error {
	trimmed := strings.TrimSpace(providerType)
	if trimmed == "" {
		return ErrEmptyName
	}
	if factory == nil {
		return ErrNilFactory
	}

	strategyBackendMu.Lock()
	defer strategyBackendMu.Unlock()

	if _, exists := strategyBackends[trimmed]; exists {
		return fmt.Errorf("%w: strategy backend %q", ErrAlreadyRegistered, trimmed)
	}
	strategyBackends[trimmed] = factory
	return nil
}

// LookupStrategyBackend looks up a multi-strategy backend factory by provider type name.
func LookupStrategyBackend(providerType string) (StrategyBackendFactory, bool) {
	strategyBackendMu.RLock()
	defer strategyBackendMu.RUnlock()

	factory, ok := strategyBackends[providerType]
	return factory, ok
}

// RegisteredStrategyBackends returns the sorted list of registered multi-strategy backend types.
func RegisteredStrategyBackends() []string {
	strategyBackendMu.RLock()
	defer strategyBackendMu.RUnlock()

	names := make([]string, 0, len(strategyBackends))
	for name := range strategyBackends {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// RegisterChainTransformer registers a named entity chain transformer factory.
func RegisterChainTransformer(name string, factory ChainTransformerFactory) error {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return ErrEmptyName
	}
	if factory == nil {
		return ErrNilFactory
	}

	chainTransformerMu.Lock()
	defer chainTransformerMu.Unlock()

	if _, exists := chainTransformers[trimmed]; exists {
		return fmt.Errorf("%w: chain transformer %q", ErrAlreadyRegistered, trimmed)
	}
	chainTransformers[trimmed] = factory
	return nil
}

// LookupChainTransformer looks up an entity chain transformer factory by name.
func LookupChainTransformer(name string) (ChainTransformerFactory, bool) {
	chainTransformerMu.RLock()
	defer chainTransformerMu.RUnlock()

	factory, ok := chainTransformers[name]
	return factory, ok
}

// RegisteredChainTransformers returns the sorted list of registered chain transformer names.
func RegisteredChainTransformers() []string {
	chainTransformerMu.RLock()
	defer chainTransformerMu.RUnlock()

	names := make([]string, 0, len(chainTransformers))
	for name := range chainTransformers {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// WrapWithChainTransformers wraps a v2 ERS Provider so that CreateEntityChainsFromTokens
// passes each produced EntityChain through transformers in order.
// When no non-nil transformers are supplied, base is returned unwrapped with zero overhead.
func WrapWithChainTransformers(base Provider, transformers ...ChainTransformer) Provider {
	active := make([]ChainTransformer, 0, len(transformers))
	for _, t := range transformers {
		if t != nil {
			active = append(active, t)
		}
	}
	if len(active) == 0 {
		return base
	}
	return &transformingProvider{
		base:         base,
		transformers: active,
	}
}

type transformingProvider struct {
	base         Provider
	transformers []ChainTransformer
}

func (p *transformingProvider) ResolveEntities(
	ctx context.Context,
	req *ersV2.ResolveEntitiesRequest,
) (*ersV2.ResolveEntitiesResponse, error) {
	return p.base.ResolveEntities(ctx, req)
}

func (p *transformingProvider) CreateEntityChainsFromTokens(
	ctx context.Context,
	req *ersV2.CreateEntityChainsFromTokensRequest,
) (*ersV2.CreateEntityChainsFromTokensResponse, error) {
	resp, err := p.base.CreateEntityChainsFromTokens(ctx, req)
	if err != nil {
		return nil, err
	}
	if resp == nil {
		return nil, connect.NewError(
			connect.CodeInternal,
			"entity resolution provider returned nil response",
		)
	}

	tokens := req.GetTokens()
	chains := resp.GetEntityChains()
	if len(chains) != len(tokens) {
		return nil, connect.NewError(
			connect.CodeInternal,
			fmt.Sprintf("entity chain count mismatch: got %d chains for %d tokens", len(chains), len(tokens)),
		)
	}

	transformed := make([]*entity.EntityChain, len(chains))
	for idx, chain := range chains {
		current := chain
		rawToken := tokens[idx].GetJwt()
		for _, transformer := range p.transformers {
			next, tfErr := transformer.Transform(ctx, rawToken, current)
			if tfErr != nil {
				var connectErr *connect.Error
				if errors.As(tfErr, &connectErr) {
					return nil, tfErr
				}
				return nil, connect.NewError(
					connect.CodePermissionDenied,
					fmt.Sprintf("chain transformer %q failed: %v", transformer.Name(), tfErr),
				).WithCause(tfErr)
			}
			current = next
		}
		transformed[idx] = current
	}

	return &ersV2.CreateEntityChainsFromTokensResponse{
		EntityChains: transformed,
	}, nil
}

func mustRegisterStrategyBackend(providerType string, factory StrategyBackendFactory) {
	if err := RegisterStrategyBackend(providerType, factory); err != nil {
		panic(fmt.Sprintf("failed to register built-in strategy backend %q: %v", providerType, err))
	}
}

func parseSQLConfig(connectionConfig map[string]any) sql.Config {
	cfg := sql.DefaultConfig()
	if driver, ok := connectionConfig["driver"].(string); ok {
		cfg.Driver = driver
	}
	if host, ok := connectionConfig["host"].(string); ok {
		cfg.Host = host
	}
	if port, ok := connectionConfig["port"].(int); ok {
		cfg.Port = port
	}
	if database, ok := connectionConfig["database"].(string); ok {
		cfg.Database = database
	}
	if username, ok := connectionConfig["username"].(string); ok {
		cfg.Username = username
	}
	if password, ok := connectionConfig["password"].(string); ok {
		cfg.Password = password
	}
	if sslMode, ok := connectionConfig["ssl_mode"].(string); ok {
		cfg.SSLMode = sslMode
	}
	if desc, ok := connectionConfig["description"].(string); ok {
		cfg.Description = desc
	}
	return cfg
}

func parseLDAPConfig(connectionConfig map[string]any) ldap.Config {
	cfg := ldap.DefaultConfig()
	if host, ok := connectionConfig["host"].(string); ok {
		cfg.Host = host
	}
	if port, ok := connectionConfig["port"].(int); ok {
		cfg.Port = port
	}
	if useTLS, ok := connectionConfig["use_tls"].(bool); ok {
		cfg.UseTLS = useTLS
	}
	if bindDN, ok := connectionConfig["bind_dn"].(string); ok {
		cfg.BindDN = bindDN
	}
	if bindPassword, ok := connectionConfig["bind_password"].(string); ok {
		cfg.BindPassword = bindPassword
	}
	if desc, ok := connectionConfig["description"].(string); ok {
		cfg.Description = desc
	}
	return cfg
}
