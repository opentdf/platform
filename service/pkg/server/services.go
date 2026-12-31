package server

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/go-viper/mapstructure/v2"
	"github.com/opentdf/platform/sdk"
	"github.com/opentdf/platform/service/authorization"
	authorizationV2 "github.com/opentdf/platform/service/authorization/v2"
	"github.com/opentdf/platform/service/entityresolution"
	entityresolutionV2 "github.com/opentdf/platform/service/entityresolution/v2"
	"github.com/opentdf/platform/service/health"
	authn "github.com/opentdf/platform/service/internal/auth"
	"github.com/opentdf/platform/service/internal/auth/authz"
	"github.com/opentdf/platform/service/internal/server"
	"github.com/opentdf/platform/service/kas"
	logging "github.com/opentdf/platform/service/logger"
	"github.com/opentdf/platform/service/pkg/cache"
	"github.com/opentdf/platform/service/pkg/config"
	"github.com/opentdf/platform/service/pkg/db"
	pkgers "github.com/opentdf/platform/service/pkg/entityresolution"
	"github.com/opentdf/platform/service/pkg/serviceregistry"
	"github.com/opentdf/platform/service/policy"
	"github.com/opentdf/platform/service/tracing"
	"github.com/opentdf/platform/service/trust"
	wellknown "github.com/opentdf/platform/service/wellknownconfiguration"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/trace"
)

var (
	ServiceHealth           ServiceName = "health"
	ServiceKAS              ServiceName = "kas"
	ServicePolicy           ServiceName = "policy"
	ServiceWellKnown        ServiceName = "wellknown"
	ServiceEntityResolution ServiceName = "entityresolution"
	ServiceAuthorization    ServiceName = "authorization"
)

// Keep the database check below the deployed readiness probe's three-second timeout.
const databaseReadinessTimeout = 2 * time.Second

// getServiceConfigurations returns fresh service configurations each time it's called.
// This prevents state sharing between test runs by creating new service instances.
func getServiceConfigurations() []serviceregistry.ServiceConfiguration {
	return []serviceregistry.ServiceConfiguration{
		// Note: Health service is registered separately via RegisterEssentialServices
		{
			Name:     ServicePolicy,
			Modes:    []serviceregistry.ModeName{serviceregistry.ModeALL, serviceregistry.ModeCore},
			Services: policy.NewRegistrations(),
		},
		{
			Name:     ServiceAuthorization,
			Modes:    []serviceregistry.ModeName{serviceregistry.ModeALL, serviceregistry.ModeCore},
			Services: []serviceregistry.IService{authorization.NewRegistration(), authorizationV2.NewRegistration()},
		},
		{
			Name:     ServiceKAS,
			Modes:    []serviceregistry.ModeName{serviceregistry.ModeALL, serviceregistry.ModeKAS},
			Services: []serviceregistry.IService{kas.NewRegistration()},
		},
		{
			Name:     ServiceWellKnown,
			Modes:    []serviceregistry.ModeName{serviceregistry.ModeALL, serviceregistry.ModeCore},
			Services: []serviceregistry.IService{wellknown.NewRegistration()},
		},
		{
			Name:     ServiceEntityResolution,
			Modes:    []serviceregistry.ModeName{serviceregistry.ModeALL, serviceregistry.ModeERS},
			Services: []serviceregistry.IService{entityresolution.NewRegistration(), entityresolutionV2.NewRegistration()},
		},
	}
}

func getServiceConfigurationsFromIServices(services []serviceregistry.IService, extraModes []serviceregistry.ModeName, individualModes bool) []serviceregistry.ServiceConfiguration {
	configs := make([]serviceregistry.ServiceConfiguration, 0, len(services))
	for _, svc := range services {
		modes := append([]serviceregistry.ModeName{serviceregistry.ModeALL}, extraModes...)
		if individualModes {
			modes = append(modes, serviceregistry.ModeName(svc.GetNamespace()))
		}
		configs = append(configs, serviceregistry.ServiceConfiguration{
			Name:     ServiceName(svc.GetNamespace()),
			Modes:    modes,
			Services: []serviceregistry.IService{svc},
		})
	}
	return configs
}

// RegisterEssentialServices registers the essential services directly
func RegisterEssentialServices(reg *serviceregistry.Registry) error {
	essentialServices := []serviceregistry.IService{
		health.NewRegistration(),
	}
	for _, svc := range essentialServices {
		if err := reg.RegisterService(svc, serviceregistry.ModeEssential); err != nil {
			return err
		}
	}
	return nil
}

// RegisterCoreServices registers the core services using declarative configuration
func RegisterCoreServices(reg *serviceregistry.Registry, modes []serviceregistry.ModeName) ([]string, error) {
	// Convert ModeName slice to string slice
	stringModes := make([]string, len(modes))
	for i, mode := range modes {
		stringModes[i] = mode.String()
	}
	return reg.RegisterServicesFromConfiguration(stringModes, getServiceConfigurations())
}

// ServiceName represents a typed service identifier
type ServiceName string

// String returns the string representation of ServiceName
func (s ServiceName) String() string {
	return string(s)
}

type startServicesParams struct {
	cfg                    *config.Config
	otdf                   *server.OpenTDFServer
	client                 *sdk.SDK
	logger                 *logging.Logger
	reg                    *serviceregistry.Registry
	cacheManager           *cache.Manager
	keyManagerCtxFactories []trust.NamedKeyManagerCtxFactory
	ersProviders           []pkgers.NamedProviderFactory
	ersChainTransformers   []pkgers.ChainTransformer
	authzResolverRegistry  *authz.ResolverRegistry
	newDBClient            newServiceDBClientFunc
	registerReadinessCheck func(string, func(context.Context) error) error
}

type newServiceDBClientFunc func(context.Context, logging.Config, db.Config, trace.Tracer, string, *embed.FS) (*db.Client, error)

// startServices iterates through the registered namespaces and starts the services
// based on the configuration and namespace mode. It creates a new service logger
// and a database client if required. It registers the services with the external
// and in-process Connect RPC servers plus any extra HTTP handlers.
func startServices(ctx context.Context, params startServicesParams) error {
	health.ResetReadinessChecks()

	cfg := params.cfg
	otdf := params.otdf
	client := params.client
	logger := params.logger
	reg := params.reg
	cacheManager := params.cacheManager
	keyManagerCtxFactories := params.keyManagerCtxFactories
	newDBClient := params.newDBClient
	if newDBClient == nil {
		newDBClient = newServiceDBClient
	}
	registerReadinessCheck := params.registerReadinessCheck
	if registerReadinessCheck == nil {
		registerReadinessCheck = health.RegisterReadinessCheck
	}

	// Iterate through the registered namespaces
	for _, nsInfo := range reg.GetNamespaces() {
		ns := nsInfo.Name
		namespace := nsInfo.Namespace

		// Check if this namespace should be enabled based on configured modes
		modeEnabled := namespace.IsEnabled(cfg.Mode)

		// Skip the namespace if the mode is not enabled
		if !modeEnabled {
			logger.Info(
				"skipping namespace",
				slog.String("namespace", ns),
				slog.String("mode", namespace.Mode),
			)
			continue
		}

		svcLogger := logger.With("namespace", ns)
		extractedLogLevel, err := extractServiceLoggerConfig(cfg.Services[ns])

		// If ns has log_level in config, create new logger with that level
		if err == nil {
			svcLogger, err = buildNamespaceLogger(svcLogger, cfg, ns, extractedLogLevel)
			if err != nil {
				return err
			}
		}

		var svcDBClient *db.Client
		tracer := otel.Tracer(tracing.ServiceName)

		for _, svc := range namespace.Services {
			// Get new db client if it is required and not already created
			if svc.IsDBRequired() && svcDBClient == nil {
				logger.Debug("creating database client", slog.String("namespace", ns))
				var err error
				svcDBClient, err = newDBClient(ctx, cfg.Logger, cfg.DB, tracer, ns, svc.DBMigrations())
				if err != nil {
					return err
				}
				if err := registerReadinessCheck(ns, svcDBClient.ReadinessCheck(databaseReadinessTimeout)); err != nil {
					return fmt.Errorf("failed to register database readiness check for %s: %w", ns, err)
				}
			}
			if svc.GetVersion() != "" {
				svcLogger = svcLogger.With("version", svc.GetVersion())
			}

			// Function to create a cache given cache options
			createCacheClient := func(options cache.Options) (*cache.Cache, error) {
				slog.Info(
					"creating cache client for",
					slog.String("namespace", ns),
					slog.String("service", svc.GetServiceDesc().ServiceName),
				)
				cacheClient, err := cacheManager.NewCache(ns, svcLogger, options)
				if err != nil {
					return nil, fmt.Errorf("issue creating cache client for %s: %w", ns, err)
				}
				return cacheClient, nil
			}

			// Create a scoped authz resolver registry for this service
			// This ensures services can only register resolvers for their own methods
			var scopedAuthzRegistry *authz.ScopedResolverRegistry
			if params.authzResolverRegistry != nil {
				scopedAuthzRegistry = params.authzResolverRegistry.ScopedForService(svc.GetServiceDesc())
			}

			var accessTokenVerifier authn.AccessTokenVerifier
			if otdf != nil && otdf.AuthN != nil {
				accessTokenVerifier = otdf.AuthN.AccessTokenVerifier()
			}

			err = svc.Start(ctx, serviceregistry.RegistrationParams{
				Config:                 cfg.Services[svc.GetNamespace()],
				Security:               &cfg.Security,
				Logger:                 svcLogger,
				DBClient:               svcDBClient,
				SDK:                    client,
				WellKnownConfig:        wellknown.RegisterConfiguration,
				RegisterReadinessCheck: registerReadinessCheck,
				OTDF:                   otdf, // TODO: REMOVE THIS
				Tracer:                 tracer,
				AccessTokenVerifier:    accessTokenVerifier,
				NewCacheClient:         createCacheClient,
				KeyManagerCtxFactories: keyManagerCtxFactories,
				ERSProviders:           params.ersProviders,
				ERSChainTransformers:   params.ersChainTransformers,
				AuthzResolverRegistry:  scopedAuthzRegistry,
			})
			if err != nil {
				return err
			}

			if err := svc.RegisterConfigUpdateHook(ctx, cfg.AddOnConfigChangeHook); err != nil {
				return fmt.Errorf("failed to register config update hook: %w", err)
			}

			// Register Connect RPC Services
			if err := registerConnectRPCHandler(ctx, svc, otdf.ConnectRPC, logger); err != nil {
				return err
			}

			// Register In Process Connect RPC Services
			if err := registerConnectRPCHandler(ctx, svc, otdf.ConnectRPCInProcess.ConnectRPC, logger); err != nil {
				return err
			}

			// Register Extra Handlers
			if err := svc.RegisterHTTPHandlers(ctx, otdf.HTTPMux); err != nil {
				logger.Info("service did not register extra http handlers", slog.String("namespace", ns))
			}

			logger.Info(
				"service running",
				slog.String("namespace", ns),
				slog.String("service", svc.GetServiceDesc().ServiceName),
				slog.Group(
					"database",
					slog.Any("required", svcDBClient != nil),
					slog.Any("migration_status", determineStatusOfMigration(svcDBClient)),
				),
			)
		}
	}

	return nil
}

func extractServiceLoggerConfig(cfg config.ServiceConfig) (string, error) {
	type ServiceConfigWithLogger struct {
		LogLevel string `mapstructure:"log_level" json:"log_level,omitempty"`
	}
	var svcLoggerConfig ServiceConfigWithLogger
	err := mapstructure.Decode(cfg, &svcLoggerConfig)
	if err == nil && svcLoggerConfig.LogLevel != "" {
		return svcLoggerConfig.LogLevel, nil
	}
	return "", fmt.Errorf("could not decode service log level: %w", err)
}

func buildNamespaceLogger(baseLogger *logging.Logger, cfg *config.Config, ns, level string) (*logging.Logger, error) {
	if level == cfg.Logger.Level {
		return baseLogger, nil
	}

	slog.Debug("configuring logger")
	newLoggerConfig := cfg.Logger
	newLoggerConfig.Level = level

	newLoggerConfig.AuditTimeout = baseLogger.Audit.RecordTimeout()
	newLoggerConfig.AuditProcessor = baseLogger.Audit.Processor()
	namespaceLogger, loggerErr := logging.NewLogger(newLoggerConfig)
	if loggerErr != nil {
		return nil, fmt.Errorf("invalid namespace logger config for %s: %w", ns, loggerErr)
	}

	if err := namespaceLogger.Audit.ApplyConfig(cfg.Audit); err != nil {
		return nil, fmt.Errorf("could not apply audit config for namespace %s: %w", ns, err)
	}
	return namespaceLogger.With("namespace", ns), nil
}

// newServiceDBClient creates a new database client for the specified namespace.
// It initializes the client with the provided context, logger configuration, database configuration,
// namespace, and migrations. It returns the created client and any error encountered during creation.
func newServiceDBClient(ctx context.Context, logCfg logging.Config, dbCfg db.Config, trace trace.Tracer, ns string, migrations *embed.FS) (*db.Client, error) {
	var err error

	client, err := db.New(
		ctx, dbCfg, logCfg, &trace,
		db.WithService(ns),
		db.WithMigrations(migrations),
	)
	if err != nil {
		return nil, fmt.Errorf("issue creating database client for %s: %w", ns, err)
	}

	return client, nil
}

// determineStatusOfMigration determines the status of the migration based on the provided client.
// It checks if the client is required, if the required migrations have already been ran,
// if the service does not require a database, or if the migrations are disabled.
// It returns a string indicating the reason for the determined status.
func determineStatusOfMigration(client *db.Client) string {
	required := (client != nil)
	requiredAlreadyRan := required && client.MigrationsEnabled() && client.RanMigrations()
	noDBRequired := !required
	migrationsDisabled := (required && !client.MigrationsEnabled())

	reason := "undetermined"
	switch {
	case requiredAlreadyRan:
		reason = "required migrations already ran"
	case noDBRequired:
		reason = "service does not require a database"
	case migrationsDisabled:
		reason = "migrations are disabled"
	}
	return reason
}

// registerConnectRPCHandler mounts svc on connectRPC. A registration that
// cannot be mounted or that would run without an extra interceptor stops
// startup; a service without a Connect handler is logged and skipped.
func registerConnectRPCHandler(ctx context.Context, svc serviceregistry.IService, connectRPC *server.ConnectRPC, logger *logging.Logger) error {
	err := svc.RegisterConnectRPCServiceHandler(ctx, connectRPC)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, serviceregistry.ErrInvalidConnectRPCRegistration), errors.Is(err, serviceregistry.ErrMissingInterceptorForm):
		return fmt.Errorf("register connect-rpc handler for %s: %w", svc.GetNamespace(), err)
	default:
		logger.Info("service did not register a connect-rpc handler", slog.String("namespace", svc.GetNamespace()))
		return nil
	}
}
