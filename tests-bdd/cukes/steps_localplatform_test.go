package cukes

import (
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v2"
)

func TestCreatePlatformConfiguration_ServerPortIsolation(t *testing.T) {
	t.Parallel()

	templates := []struct {
		name string
		path string
	}{
		{name: "default", path: ""},
		{name: "authz_v2", path: filepath.Join("resources", "platform.authz_v2.template")},
		{name: "direct_entitlements", path: filepath.Join("resources", "platform.direct_entitlements.template")},
		{name: "dynamic_value_mappings", path: filepath.Join("resources", "platform.dynamic_value_mappings.template")},
		{name: "namespaced_policy", path: filepath.Join("resources", "platform.namespaced_policy.template")},
	}

	const hostPort = 42983

	for _, tc := range templates {
		t.Run(tc.name+"/container_mode", func(t *testing.T) {
			t.Parallel()

			opts := &LocalDevOptions{
				Hostname:     "host.docker.internal",
				CukesDir:     t.TempDir(),
				KeysDir:      "/tmp/keys",
				postgresPort: 54321,
				keycloakPort: 54322,
			}
			scenarioOpts := &LocalDevScenarioOptions{
				DatabaseName:  "opentdf_test",
				KeycloakRealm: "realm-1",
				PlatformPort:  hostPort,
			}
			var tmplPath *string
			if tc.path != "" {
				p := tc.path
				tmplPath = &p
			}

			cfgPath, err := createPlatformConfiguration(opts, scenarioOpts, false, tmplPath, nil, 0)
			if err != nil {
				t.Fatalf("createPlatformConfiguration failed: %v", err)
			}

			raw, err := os.ReadFile(cfgPath)
			if err != nil {
				t.Fatalf("read rendered config: %v", err)
			}

			var cfg struct {
				Services struct {
					KAS struct {
						RegisteredKASURI string `yaml:"registered_kas_uri"`
					} `yaml:"kas"`
				} `yaml:"services"`
				Server struct {
					Port int `yaml:"port"`
					Auth struct {
						Audience string `yaml:"audience"`
					} `yaml:"auth"`
				} `yaml:"server"`
			}
			if err := yaml.Unmarshal(raw, &cfg); err != nil {
				t.Fatalf("unmarshal rendered config: %v", err)
			}

			if cfg.Server.Port != defaultContainerPlatformPort {
				t.Errorf("server.port = %d, want %d (must not bind ephemeral host port inside container)", cfg.Server.Port, defaultContainerPlatformPort)
			}
			wantExternalURL := "http://" + net.JoinHostPort(opts.Hostname, strconv.Itoa(hostPort))
			if cfg.Services.KAS.RegisteredKASURI != wantExternalURL {
				t.Errorf("services.kas.registered_kas_uri = %q, want %q", cfg.Services.KAS.RegisteredKASURI, wantExternalURL)
			}
			if cfg.Server.Auth.Audience != wantExternalURL {
				t.Errorf("server.auth.audience = %q, want %q", cfg.Server.Auth.Audience, wantExternalURL)
			}
		})

		t.Run(tc.name+"/debug_mode", func(t *testing.T) {
			t.Parallel()

			opts := &LocalDevOptions{
				Hostname:     "localhost",
				CukesDir:     t.TempDir(),
				KeysDir:      "/tmp/keys",
				postgresPort: 54321,
				keycloakPort: 54322,
			}
			scenarioOpts := &LocalDevScenarioOptions{
				DatabaseName:  "opentdf_test",
				KeycloakRealm: "realm-1",
				PlatformPort:  hostPort,
			}
			var tmplPath *string
			if tc.path != "" {
				p := tc.path
				tmplPath = &p
			}

			cfgPath, err := createPlatformConfiguration(opts, scenarioOpts, true, tmplPath, nil, 0)
			if err != nil {
				t.Fatalf("createPlatformConfiguration failed: %v", err)
			}

			raw, err := os.ReadFile(cfgPath)
			if err != nil {
				t.Fatalf("read rendered config: %v", err)
			}

			var cfg struct {
				Server struct {
					Port int `yaml:"port"`
				} `yaml:"server"`
			}
			if err := yaml.Unmarshal(raw, &cfg); err != nil {
				t.Fatalf("unmarshal rendered config: %v", err)
			}

			if cfg.Server.Port != hostPort {
				t.Errorf("server.port = %d, want %d in debug mode", cfg.Server.Port, hostPort)
			}
		})
	}
}

func TestPlatformComposeTemplateMapsContainerPort(t *testing.T) {
	t.Parallel()

	if !strings.Contains(platformComposeTemplate, `"${EXPOSED_PORT}:${CONTAINER_PORT}"`) {
		t.Errorf("platform_compose.template must publish ${EXPOSED_PORT}:${CONTAINER_PORT}, got:\n%s", platformComposeTemplate)
	}
}

func TestNewScenarioContext_StatelessReuseOnlyWhenPlatformReady(t *testing.T) {
	t.Parallel()

	suite := CreatePlatformCukesContext(slog.Default(), slog.Default(), slog.Default())
	ctx := t.Context()

	first := suite.newScenarioContext(ctx, nil, false, true)
	if !first.FirstScenario {
		t.Fatalf("expected first scenario to have FirstScenario=true")
	}
	if first.ScenarioOptions.PlatformReady {
		t.Fatalf("expected first scenario to start with PlatformReady=false")
	}
	first.ScenarioOptions.LDAPPort = 38901

	// If scenario 1 fails before PlatformReady becomes true, scenario 2 must not
	// reuse the failed platform port/DB/realm, while still preserving LDAPPort.
	afterFailure := suite.newScenarioContext(ctx, first, true, true)
	if !afterFailure.FirstScenario {
		t.Errorf("expected FirstScenario=true after failed startup")
	}
	if afterFailure.ScenarioOptions.PlatformReady {
		t.Errorf("expected PlatformReady=false after failed startup")
	}
	if afterFailure.ScenarioOptions.DatabaseName == first.ScenarioOptions.DatabaseName {
		t.Errorf("expected fresh DatabaseName after failed startup, got %q", afterFailure.ScenarioOptions.DatabaseName)
	}
	if afterFailure.ScenarioOptions.KeycloakRealm == first.ScenarioOptions.KeycloakRealm {
		t.Errorf("expected fresh KeycloakRealm after failed startup, got %q", afterFailure.ScenarioOptions.KeycloakRealm)
	}
	if afterFailure.ScenarioOptions.LDAPPort != 38901 {
		t.Errorf("expected LDAPPort=38901 to be preserved, got %d", afterFailure.ScenarioOptions.LDAPPort)
	}

	// Once startup succeeds (PlatformReady=true), subsequent @stateless scenarios reuse it.
	afterFailure.ScenarioOptions.PlatformReady = true
	reused := suite.newScenarioContext(ctx, afterFailure, true, true)
	if reused.FirstScenario {
		t.Errorf("expected FirstScenario=false when reusing ready stateless platform")
	}
	if !reused.ScenarioOptions.PlatformReady {
		t.Errorf("expected PlatformReady=true when reusing ready stateless platform")
	}
	if reused.ScenarioOptions.PlatformPort != afterFailure.ScenarioOptions.PlatformPort {
		t.Errorf("PlatformPort = %d, want %d", reused.ScenarioOptions.PlatformPort, afterFailure.ScenarioOptions.PlatformPort)
	}
	if reused.ScenarioOptions.DatabaseName != afterFailure.ScenarioOptions.DatabaseName {
		t.Errorf("DatabaseName = %q, want %q", reused.ScenarioOptions.DatabaseName, afterFailure.ScenarioOptions.DatabaseName)
	}
	if reused.ScenarioOptions.KeycloakRealm != afterFailure.ScenarioOptions.KeycloakRealm {
		t.Errorf("KeycloakRealm = %q, want %q", reused.ScenarioOptions.KeycloakRealm, afterFailure.ScenarioOptions.KeycloakRealm)
	}
	if reused.ScenarioOptions.LDAPPort != 38901 {
		t.Errorf("LDAPPort = %d, want 38901", reused.ScenarioOptions.LDAPPort)
	}
}
