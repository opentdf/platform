package server

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/casbin/casbin/v2/persist"
	"github.com/opentdf/platform/sdk"
	"github.com/opentdf/platform/service/internal/server"
	"github.com/opentdf/platform/service/logger"
	"github.com/opentdf/platform/service/logger/audit"
	"github.com/opentdf/platform/service/pkg/authz"
	"github.com/opentdf/platform/service/pkg/config"
	pkgers "github.com/opentdf/platform/service/pkg/entityresolution"
	"github.com/opentdf/platform/service/pkg/serviceregistry"
	"github.com/opentdf/platform/service/trust"
)

type StartOptions func(StartConfig) StartConfig

type InterceptorParams struct {
	SDK    *sdk.SDK
	Logger *logger.Logger
	Config config.InterceptorConfig
}

// InterceptorFactory creates a named external Connect interceptor in its
// connect-go v1 and v2 forms. The factory's Name names the interceptor, and a
// result with neither form skips registration for that factory.
type InterceptorFactory struct {
	Name    string
	Factory func(InterceptorParams) (ConnectServerInterceptor, error)
}

// ConnectServerInterceptor is a programmatic server interceptor in its
// connect-go v1 and v2 forms. Each service runs the form for its connect-go
// version, and a service cannot be registered while an interceptor lacks that
// form, so the interceptor is never skipped.
type ConnectServerInterceptor = server.ExtraInterceptor

type StartConfig struct {
	ConfigKey             string
	ConfigFile            string
	WaitForShutdownSignal bool
	PublicRoutes          []string
	IPCReauthRoutes       []string
	builtinPolicyOverride string
	extraCoreServices     []serviceregistry.IService
	extraServices         []serviceregistry.IService
	casbinAdapter         persist.Adapter
	configLoaders         []config.Loader
	configLoaderOrder     []string

	extraConnectInterceptors     []ConnectServerInterceptor
	extraIPCInterceptors         []ConnectServerInterceptor
	externalInterceptorFactories []InterceptorFactory

	trustKeyManagerCtxs []trust.NamedKeyManagerCtxFactory

	ersProviders         []pkgers.NamedProviderFactory
	ersChainTransformers []pkgers.ChainTransformer

	authzRoleProvider          authz.RoleProvider
	authzRoleProviderFactories map[string]authz.RoleProviderFactory
	auditProcessor             audit.Processor
	auditTimeout               *time.Duration
	loggerContextAttrs         []logger.ContextAttrFunc

	// CORS additive configuration - appended to YAML/env config values
	additionalCORSHeaders        []string
	additionalCORSMethods        []string
	additionalCORSExposedHeaders []string

	auditTypeRegistrations         audit.TypeRegistrations
	auditTypeRegistrationConflicts []auditTypeRegistrationConflict
}

type auditTypeRegistrationConflict struct {
	Category     string
	Key          int
	ExistingName string
	NewName      string
}

// formatAuditTypeRegistrationConflicts renders conflicts sorted by (Category, Key)
// so the reported message is stable regardless of map iteration order.
func formatAuditTypeRegistrationConflicts(conflicts []auditTypeRegistrationConflict) string {
	if len(conflicts) == 0 {
		return ""
	}

	sorted := slices.Clone(conflicts)
	slices.SortFunc(sorted, func(a, b auditTypeRegistrationConflict) int {
		if categoryCmp := strings.Compare(a.Category, b.Category); categoryCmp != 0 {
			return categoryCmp
		}
		return cmp.Compare(a.Key, b.Key)
	})

	entries := make([]string, 0, len(sorted))
	for _, conflict := range sorted {
		entries = append(entries, fmt.Sprintf("%s %d: %q vs %q", conflict.Category, conflict.Key, conflict.ExistingName, conflict.NewName))
	}
	return strings.Join(entries, "; ")
}

// WithAuditProcessor configures instance-scoped canonical audit processing.
func WithAuditProcessor(processor audit.Processor) StartOptions {
	return func(c StartConfig) StartConfig {
		c.auditProcessor = processor
		return c
	}
}

// WithAuditTimeout sets the audit processing budget. Non-positive values use five seconds.
func WithAuditTimeout(timeout time.Duration) StartOptions {
	return func(c StartConfig) StartConfig {
		c.auditTimeout = &timeout
		return c
	}
}

// WithLoggerContextAttrs registers functions that derive attributes from each
// log record's context. This configures the logger, not a mux: the attrs apply
// to every record a service emits, on both the external and in-process paths.
func WithLoggerContextAttrs(fns ...logger.ContextAttrFunc) StartOptions {
	return func(c StartConfig) StartConfig {
		c.loggerContextAttrs = append(c.loggerContextAttrs, fns...)
		return c
	}
}

// loggerConfig applies explicit startup overrides after YAML and environment loading.
func (c StartConfig) loggerConfig(cfg logger.Config) logger.Config {
	if c.auditProcessor != nil {
		cfg.AuditProcessor = c.auditProcessor
	}
	if c.auditTimeout != nil {
		cfg.AuditTimeout = *c.auditTimeout
	}
	if len(c.loggerContextAttrs) > 0 {
		cfg.ContextAttrs = append(slices.Clone(cfg.ContextAttrs), c.loggerContextAttrs...)
	}
	return cfg
}

// Deprecated: Use WithConfigKey
// WithConfigName option sets the configuration name.
func WithConfigName(name string) StartOptions {
	return func(c StartConfig) StartConfig {
		c.ConfigKey = name
		return c
	}
}

// WithConfigFile option sets the configuration file path.
func WithConfigFile(file string) StartOptions {
	return func(c StartConfig) StartConfig {
		c.ConfigFile = file
		return c
	}
}

// WithConfigKey option sets the viper configuration key(filename).
func WithConfigKey(key string) StartOptions {
	return func(c StartConfig) StartConfig {
		c.ConfigKey = key
		return c
	}
}

// WithWaitForShutdownSignal option allows the server to wait for a shutdown signal before exiting.
func WithWaitForShutdownSignal() StartOptions {
	return func(c StartConfig) StartConfig {
		c.WaitForShutdownSignal = true
		return c
	}
}

// WithPublicRoutes option sets the public routes for the server.
// It allows bypassing the authorization middleware for the specified routes.
// *** This should be used with caution as it can expose sensitive data. ***
func WithPublicRoutes(routes []string) StartOptions {
	return func(c StartConfig) StartConfig {
		c.PublicRoutes = routes
		return c
	}
}

// WithIPCReauthRoutes sets the IPC routes that should be fully reauthorized
// instead of only rehydrating auth context from propagated metadata.
func WithIPCReauthRoutes(routes []string) StartOptions {
	return func(c StartConfig) StartConfig {
		c.IPCReauthRoutes = routes
		return c
	}
}

// WithAuthZPolicy option sets the default casbin policy to be used.
// Example:
//
//	  opentdf.WithAuthZPolicy(strings.Join([]string{
//		   "p, role:admin, pep*, *, allow",
//		   "p, role:standard, pep*, read, allow",
//		 }, "\n")),
func WithBuiltinAuthZPolicy(policy string) StartOptions {
	return func(c StartConfig) StartConfig {
		c.builtinPolicyOverride = policy
		return c
	}
}

// WithCoreServices option adds additional core services to the platform
// It takes a variadic parameter of type serviceregistry.IService, which represents the core services to be added.
func WithCoreServices(services ...serviceregistry.IService) StartOptions {
	return func(c StartConfig) StartConfig {
		c.extraCoreServices = append(c.extraCoreServices, services...)
		return c
	}
}

// WithServices option adds additional services to the platform.
// It takes a variadic parameter of type serviceregistry.IService, which represents the services to be added.
//
// This will set the mode for these services to the Namespace name. To understand the registration of these
// services more fully, including the service "mode", follow the usage of the extraServices field in StartConfig.
func WithServices(services ...serviceregistry.IService) StartOptions {
	return func(c StartConfig) StartConfig {
		c.extraServices = append(c.extraServices, services...)
		return c
	}
}

// WithCasbinAdapter option sets the casbin adapter to be used for the casbin enforcer.
func WithCasbinAdapter(adapter persist.Adapter) StartOptions {
	return func(c StartConfig) StartConfig {
		c.casbinAdapter = adapter
		return c
	}
}

// WithAuthZRoleProvider option sets a role provider directly.
func WithAuthZRoleProvider(provider authz.RoleProvider) StartOptions {
	return func(c StartConfig) StartConfig {
		c.authzRoleProvider = provider
		return c
	}
}

// WithAuthZRoleProviderFactory option registers a named role provider factory.
func WithAuthZRoleProviderFactory(name string, factory authz.RoleProviderFactory) StartOptions {
	return func(c StartConfig) StartConfig {
		if c.authzRoleProviderFactories == nil {
			c.authzRoleProviderFactories = make(map[string]authz.RoleProviderFactory)
		}
		c.authzRoleProviderFactories[name] = factory
		return c
	}
}

// WithAdditionalConfigLoader option adds an additional configuration loader to the server.
func WithAdditionalConfigLoader(loader config.Loader) StartOptions {
	return func(c StartConfig) StartConfig {
		c.configLoaders = append(c.configLoaders, loader)
		return c
	}
}

// WithConfigLoaderOrder option is a slice of config.Loader names and is used as the priority of the loaders.
func WithConfigLoaderOrder(loaderOrder []string) StartOptions {
	return func(c StartConfig) StartConfig {
		c.configLoaderOrder = loaderOrder
		return c
	}
}

// WithConnectInterceptors appends server interceptors applied to every RPC on
// the external server, after the platform's interceptors.
func WithConnectInterceptors(interceptors ...ConnectServerInterceptor) StartOptions {
	return func(c StartConfig) StartConfig {
		c.extraConnectInterceptors = append(c.extraConnectInterceptors, interceptors...)
		return c
	}
}

// WithExternalInterceptorFactories appends named factories for external
// Connect interceptors that need access to startup-created clients, such as the
// IPC SDK connection. Factories are evaluated after the SDK is created and
// before externally reachable service handlers are registered.
func WithExternalInterceptorFactories(factories ...InterceptorFactory) StartOptions {
	return func(c StartConfig) StartConfig {
		c.externalInterceptorFactories = append(c.externalInterceptorFactories, factories...)
		return c
	}
}

// WithIPCInterceptors appends server interceptors applied to every RPC on the
// in-process IPC server, after the platform's interceptors.
func WithIPCInterceptors(interceptors ...ConnectServerInterceptor) StartOptions {
	return func(c StartConfig) StartConfig {
		c.extraIPCInterceptors = append(c.extraIPCInterceptors, interceptors...)
		return c
	}
}

// WithTrustKeyManagerFactories option provides factories for creating trust key managers.
// Use WithTrustKeyManagerCtxFactories instead.
// EXPERIMENTAL
func WithTrustKeyManagerFactories(factories ...trust.NamedKeyManagerFactory) StartOptions {
	return func(c StartConfig) StartConfig {
		for _, factory := range factories {
			c.trustKeyManagerCtxs = append(c.trustKeyManagerCtxs, trust.NamedKeyManagerCtxFactory{
				Name: factory.Name,
				Factory: func(_ context.Context, opts *trust.KeyManagerFactoryOptions) (trust.KeyManager, error) {
					return factory.Factory(opts)
				},
			})
		}
		return c
	}
}

// WithTrustKeyManagerCtxFactories option provides factories for creating trust key managers.
func WithTrustKeyManagerCtxFactories(factories ...trust.NamedKeyManagerCtxFactory) StartOptions {
	return func(c StartConfig) StartConfig {
		c.trustKeyManagerCtxs = append(c.trustKeyManagerCtxs, factories...)
		return c
	}
}

// WithEntityResolutionProviders registers additional named v2 ERS provider factories
// scoped to this server instance. Server-scoped providers take precedence over the
// package-level registry in service/pkg/entityresolution.
func WithEntityResolutionProviders(providers ...pkgers.NamedProviderFactory) StartOptions {
	return func(c StartConfig) StartConfig {
		c.ersProviders = append(c.ersProviders, providers...)
		return c
	}
}

// WithEntityChainTransformers appends programmatic v2 ERS chain transformers applied
// after any YAML-configured chain_transformers during CreateEntityChainsFromTokens.
func WithEntityChainTransformers(transformers ...pkgers.ChainTransformer) StartOptions {
	return func(c StartConfig) StartConfig {
		c.ersChainTransformers = append(c.ersChainTransformers, transformers...)
		return c
	}
}

// WithAdditionalCORSHeaders appends additional request headers to allow via CORS.
// These are merged with headers from YAML config (server.cors.allowedheaders and
// server.cors.additionalheaders). Deduplication is handled automatically with
// case-insensitive comparison per RFC 7230.
//
// Example:
//
//	server.Start(
//	    server.WithAdditionalCORSHeaders("X-Custom-Header", "X-Another-Header"),
//	)
func WithAdditionalCORSHeaders(headers ...string) StartOptions {
	return func(c StartConfig) StartConfig {
		c.additionalCORSHeaders = append(c.additionalCORSHeaders, headers...)
		return c
	}
}

// WithAdditionalCORSMethods appends additional HTTP methods to allow via CORS.
// These are merged with methods from YAML config (server.cors.allowedmethods and
// server.cors.additionalmethods). Deduplication is handled automatically.
//
// Example:
//
//	server.Start(
//	    server.WithAdditionalCORSMethods("CUSTOM", "SPECIAL"),
//	)
func WithAdditionalCORSMethods(methods ...string) StartOptions {
	return func(c StartConfig) StartConfig {
		c.additionalCORSMethods = append(c.additionalCORSMethods, methods...)
		return c
	}
}

// WithAdditionalCORSExposedHeaders appends additional response headers to expose via CORS.
// These are merged with headers from YAML config (server.cors.exposedheaders and
// server.cors.additionalexposedheaders). Deduplication is handled automatically with
// case-insensitive comparison per RFC 7230.
//
// Example:
//
//	server.Start(
//	    server.WithAdditionalCORSExposedHeaders("X-Request-Id", "X-Trace-Id"),
//	)
func WithAdditionalCORSExposedHeaders(headers ...string) StartOptions {
	return func(c StartConfig) StartConfig {
		c.additionalCORSExposedHeaders = append(c.additionalCORSExposedHeaders, headers...)
		return c
	}
}

// WithAdditionalAuditTypeRegistrations centrally registers additional audit object/action/action result types
// and seals the registration registry during startup to block runtime modifications.
func WithAdditionalAuditTypeRegistrations(registrations audit.TypeRegistrations) StartOptions {
	return func(c StartConfig) StartConfig {
		mergedRegistrations := audit.TypeRegistrations{}
		conflicts := c.auditTypeRegistrationConflicts

		if len(c.auditTypeRegistrations.ObjectTypes) > 0 || len(registrations.ObjectTypes) > 0 {
			mergedRegistrations.ObjectTypes = make(map[audit.ObjectType]string)
			for objectType, name := range c.auditTypeRegistrations.ObjectTypes {
				mergedRegistrations.ObjectTypes[objectType] = name
			}
			for objectType, name := range registrations.ObjectTypes {
				if existingName, ok := mergedRegistrations.ObjectTypes[objectType]; ok {
					if existingName != name {
						conflicts = append(conflicts, auditTypeRegistrationConflict{
							Category:     "object_type",
							Key:          int(objectType),
							ExistingName: existingName,
							NewName:      name,
						})
					}
					continue
				}
				mergedRegistrations.ObjectTypes[objectType] = name
			}
		}

		if len(c.auditTypeRegistrations.ActionTypes) > 0 || len(registrations.ActionTypes) > 0 {
			mergedRegistrations.ActionTypes = make(map[audit.ActionType]string)
			for actionType, name := range c.auditTypeRegistrations.ActionTypes {
				mergedRegistrations.ActionTypes[actionType] = name
			}
			for actionType, name := range registrations.ActionTypes {
				if existingName, ok := mergedRegistrations.ActionTypes[actionType]; ok {
					if existingName != name {
						conflicts = append(conflicts, auditTypeRegistrationConflict{
							Category:     "action_type",
							Key:          int(actionType),
							ExistingName: existingName,
							NewName:      name,
						})
					}
					continue
				}
				mergedRegistrations.ActionTypes[actionType] = name
			}
		}

		if len(c.auditTypeRegistrations.ActionResults) > 0 || len(registrations.ActionResults) > 0 {
			mergedRegistrations.ActionResults = make(map[audit.ActionResult]string)
			for actionResult, name := range c.auditTypeRegistrations.ActionResults {
				mergedRegistrations.ActionResults[actionResult] = name
			}
			for actionResult, name := range registrations.ActionResults {
				if existingName, ok := mergedRegistrations.ActionResults[actionResult]; ok {
					if existingName != name {
						conflicts = append(conflicts, auditTypeRegistrationConflict{
							Category:     "action_result",
							Key:          int(actionResult),
							ExistingName: existingName,
							NewName:      name,
						})
					}
					continue
				}
				mergedRegistrations.ActionResults[actionResult] = name
			}
		}

		c.auditTypeRegistrations = mergedRegistrations
		c.auditTypeRegistrationConflicts = conflicts
		return c
	}
}
