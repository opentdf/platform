package entityresolution

import (
	"errors"
	"fmt"
	"log"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/go-viper/mapstructure/v2"
	ersV2 "github.com/opentdf/platform/protocol/go/entityresolution/v2"
	"github.com/opentdf/platform/protocol/go/entityresolution/v2/entityresolutionv2connectv2"
	claims "github.com/opentdf/platform/service/entityresolution/claims/v2"
	keycloak "github.com/opentdf/platform/service/entityresolution/keycloak/v2"
	multistrategyv2 "github.com/opentdf/platform/service/entityresolution/multi-strategy/v2"
	"github.com/opentdf/platform/service/pkg/cache"
	pkgers "github.com/opentdf/platform/service/pkg/entityresolution"
	"github.com/opentdf/platform/service/pkg/serviceregistry"
	"go.opentelemetry.io/otel/trace"
)

const (
	KeycloakMode      = "keycloak"
	ClaimsMode        = "claims"
	MultiStrategyMode = "multi-strategy"
)

type ERSConfig struct {
	Mode              string                          `mapstructure:"mode" json:"mode"`
	CacheExpiration   string                          `mapstructure:"cache_expiration" json:"cache_expiration"`
	ChainTransformers []pkgers.ChainTransformerConfig `mapstructure:"chain_transformers" json:"chain_transformers"`
}

type EntityResolution struct {
	entityresolutionv2connectv2.EntityResolutionServiceHandler
	trace.Tracer
}

func init() {
	mustRegisterBuiltinProvider(KeycloakMode, func(params pkgers.ProviderParams) (pkgers.Provider, pkgers.HTTPHandlerRegistrar, error) {
		kcSVC, kcHandler := keycloak.RegisterKeycloakERS(params.Config, params.Logger, params.Cache)
		kcSVC.Tracer = params.Tracer
		return EntityResolution{EntityResolutionServiceHandler: kcSVC, Tracer: params.Tracer}, kcHandler, nil
	})
	mustRegisterBuiltinProvider(ClaimsMode, func(params pkgers.ProviderParams) (pkgers.Provider, pkgers.HTTPHandlerRegistrar, error) {
		claimsSVC, claimsHandler := claims.RegisterClaimsERS(params.Config, params.Logger)
		claimsSVC.Tracer = params.Tracer
		return EntityResolution{EntityResolutionServiceHandler: claimsSVC}, claimsHandler, nil
	})
	mustRegisterBuiltinProvider(MultiStrategyMode, func(params pkgers.ProviderParams) (pkgers.Provider, pkgers.HTTPHandlerRegistrar, error) {
		multiSVC, multiHandler := multistrategyv2.RegisterMultiStrategyERSV2(params.Config, params.Logger)
		multiSVC.Tracer = params.Tracer
		return EntityResolution{EntityResolutionServiceHandler: multiSVC}, multiHandler, nil
	})
}

func NewRegistration() *serviceregistry.Service[entityresolutionv2connectv2.EntityResolutionServiceHandler] {
	return &serviceregistry.Service[entityresolutionv2connectv2.EntityResolutionServiceHandler]{
		ServiceOptions: serviceregistry.ServiceOptions[entityresolutionv2connectv2.EntityResolutionServiceHandler]{
			Namespace:              "entityresolution",
			Version:                "v2",
			ServiceDesc:            &ersV2.EntityResolutionService_ServiceDesc,
			ConnectRPCRegisterFunc: entityresolutionv2connectv2.RegisterEntityResolutionServiceHandler,
			RegisterFunc: func(srp serviceregistry.RegistrationParams) (entityresolutionv2connectv2.EntityResolutionServiceHandler, serviceregistry.HandlerServer) {
				handler, httpHandler, err := resolveProvider(srp)
				if err != nil {
					if srp.Logger != nil {
						srp.Logger.Error(
							"failed to initialize entity resolution service",
							slog.Any("error", err),
						)
					}
					log.Fatalf("Failed to initialize entity resolution service: %v", err)
				}
				return handler, httpHandler
			},
		},
	}
}

func resolveProvider(srp serviceregistry.RegistrationParams) (entityresolutionv2connectv2.EntityResolutionServiceHandler, serviceregistry.HandlerServer, error) {
	var inputConfig ERSConfig
	if err := mapstructure.Decode(srp.Config, &inputConfig); err != nil {
		return nil, nil, fmt.Errorf("failed to decode entity resolution configuration: %w", err)
	}

	var ersCache *cache.Cache
	if inputConfig.CacheExpiration != "" {
		exp, err := time.ParseDuration(inputConfig.CacheExpiration)
		if err != nil {
			return nil, nil, fmt.Errorf("invalid cache expiration duration %q: %w", inputConfig.CacheExpiration, err)
		}
		ersCache, err = srp.NewCacheClient(cache.Options{
			Expiration: exp,
		})
		if err != nil {
			return nil, nil, fmt.Errorf("failed to create cache client for Entity Resolution Service: %w", err)
		}
	}

	if err := validateServerProviders(srp.ERSProviders); err != nil {
		return nil, nil, err
	}

	mode := strings.TrimSpace(inputConfig.Mode)
	if mode == "" {
		mode = KeycloakMode
	}

	factory, ok := lookupProviderFactory(mode, srp.ERSProviders)
	if !ok {
		// Before provider registration existed, any unrecognized mode fell back to
		// keycloak. Keep that so existing configs keep starting, but say so loudly.
		known := knownProviderNames(srp.ERSProviders)
		attrs := []any{
			slog.String("mode", mode),
			slog.String("fallback", KeycloakMode),
			slog.Any("registered", known),
		}
		if suggestion := caseInsensitiveMatch(mode, known); suggestion != "" {
			attrs = append(attrs, slog.String("did_you_mean", suggestion))
		}
		if srp.Logger != nil {
			srp.Logger.Warn("unknown entity resolution mode; falling back to keycloak", attrs...)
		}
		mode = KeycloakMode
		factory, ok = lookupProviderFactory(mode, srp.ERSProviders)
		if !ok {
			return nil, nil, fmt.Errorf(
				"unknown entity resolution mode %q and keycloak fallback is not registered (registered: %s)",
				strings.TrimSpace(inputConfig.Mode),
				strings.Join(known, ", "),
			)
		}
	}

	handler, httpHandler, err := factory(pkgers.ProviderParams{
		Config: srp.Config,
		Logger: srp.Logger,
		Tracer: srp.Tracer,
		Cache:  ersCache,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("failed to construct entity resolution provider %q: %w", mode, err)
	}
	if handler == nil {
		return nil, nil, fmt.Errorf("entity resolution provider %q returned nil handler", mode)
	}

	transformers, err := resolveChainTransformers(inputConfig.ChainTransformers, srp.ERSChainTransformers)
	if err != nil {
		return nil, nil, err
	}
	if len(transformers) > 0 {
		if mode == KeycloakMode {
			// Keycloak ResolveEntities cannot resolve Entity_Claims entities, which is
			// how chain transformers such as delegation emit actors.
			handler = pkgers.WrapWithClaimsPassthrough(handler)
		}
		handler = pkgers.WrapWithChainTransformers(handler, transformers...)
	}

	return handler, httpHandler, nil
}

func lookupProviderFactory(mode string, serverOverrides []pkgers.NamedProviderFactory) (pkgers.ProviderFactory, bool) {
	for idx := len(serverOverrides) - 1; idx >= 0; idx-- {
		override := serverOverrides[idx]
		if strings.TrimSpace(override.Name) == mode && override.Factory != nil {
			return override.Factory, true
		}
	}
	return pkgers.LookupProvider(mode)
}

// validateServerProviders rejects server-scoped provider entries that could never match.
func validateServerProviders(serverOverrides []pkgers.NamedProviderFactory) error {
	for idx, override := range serverOverrides {
		name := strings.TrimSpace(override.Name)
		if name == "" {
			return fmt.Errorf("server-scoped entity resolution provider at index %d has an empty name", idx)
		}
		if override.Factory == nil {
			return fmt.Errorf("server-scoped entity resolution provider %q has a nil factory", name)
		}
	}
	return nil
}

// knownProviderNames lists globally registered and server-scoped provider names, sorted and deduplicated.
func knownProviderNames(serverOverrides []pkgers.NamedProviderFactory) []string {
	names := pkgers.RegisteredProviders()
	for _, override := range serverOverrides {
		if name := strings.TrimSpace(override.Name); name != "" {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return slices.Compact(names)
}

func caseInsensitiveMatch(mode string, known []string) string {
	for _, name := range known {
		if strings.EqualFold(name, mode) {
			return name
		}
	}
	return ""
}

func resolveChainTransformers(
	configured []pkgers.ChainTransformerConfig,
	programmatic []pkgers.ChainTransformer,
) ([]pkgers.ChainTransformer, error) {
	total := len(configured) + len(programmatic)
	if total == 0 {
		return nil, nil
	}

	transformers := make([]pkgers.ChainTransformer, 0, total)
	for _, entry := range configured {
		name := strings.TrimSpace(entry.Name)
		if name == "" {
			return nil, errors.New("chain transformer entry has empty name")
		}
		factory, ok := pkgers.LookupChainTransformer(name)
		if !ok {
			return nil, fmt.Errorf(
				"unknown entity chain transformer %q (registered: %s)",
				name,
				strings.Join(pkgers.RegisteredChainTransformers(), ", "),
			)
		}
		transformer, err := factory(entry.Config)
		if err != nil {
			return nil, fmt.Errorf("failed to configure entity chain transformer %q: %w", name, err)
		}
		if transformer != nil {
			transformers = append(transformers, transformer)
		}
	}

	for _, transformer := range programmatic {
		if transformer != nil {
			transformers = append(transformers, transformer)
		}
	}

	return transformers, nil
}

func mustRegisterBuiltinProvider(name string, factory pkgers.ProviderFactory) {
	if err := pkgers.RegisterProvider(name, factory); err != nil {
		panic(fmt.Sprintf("failed to register built-in ERS provider %q: %v", name, err))
	}
}
