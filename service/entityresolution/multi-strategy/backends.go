package multistrategy

import (
	"context"
	"fmt"

	"github.com/opentdf/platform/service/entityresolution/multi-strategy/providers/claims"
	"github.com/opentdf/platform/service/entityresolution/multi-strategy/providers/ldap"
	"github.com/opentdf/platform/service/entityresolution/multi-strategy/providers/sql"
	"github.com/opentdf/platform/service/entityresolution/multi-strategy/types"
	pkgers "github.com/opentdf/platform/service/pkg/entityresolution"
)

// The built-in backends are registered here, not in pkg/entityresolution, so that
// the core registry package (imported by serviceregistry) does not pull in the
// SQL and LDAP drivers.
func init() {
	mustRegisterStrategyBackend(pkgers.StrategyBackendClaims, func(_ context.Context, name string, _ map[string]any) (types.Provider, error) {
		return claims.NewProvider(name, claims.Config{
			Description: "JWT claims provider: " + name,
		})
	})
	mustRegisterStrategyBackend(pkgers.StrategyBackendSQL, func(ctx context.Context, name string, connection map[string]any) (types.Provider, error) {
		return sql.NewProvider(ctx, name, parseSQLConfig(connection))
	})
	mustRegisterStrategyBackend(pkgers.StrategyBackendLDAP, func(ctx context.Context, name string, connection map[string]any) (types.Provider, error) {
		return ldap.NewProvider(ctx, name, parseLDAPConfig(connection))
	})
}

func mustRegisterStrategyBackend(providerType string, factory pkgers.StrategyBackendFactory) {
	if err := pkgers.RegisterStrategyBackend(providerType, factory); err != nil {
		panic(fmt.Sprintf("failed to register built-in strategy backend %q: %v", providerType, err))
	}
}

// parseSQLConfig converts generic connection config to SQL-specific config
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

// parseLDAPConfig converts generic connection config to LDAP-specific config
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
