package cukes

import (
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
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

	first := suite.newScenarioContext(nil, false, true)
	if first.ScenarioOptions.PlatformReady {
		t.Fatalf("expected first scenario to start with PlatformReady=false")
	}
	if first.ScenarioOptions.PlatformPort != 0 || first.ScenarioOptions.PlatformEndpoint != "" {
		t.Fatalf("expected lazy platform port allocation before commonLocalPlatform, got port=%d endpoint=%q",
			first.ScenarioOptions.PlatformPort, first.ScenarioOptions.PlatformEndpoint)
	}
	first.ScenarioOptions.LDAPPort = 38901
	ensurePlatformPort(ctx, first.ScenarioOptions)
	if first.ScenarioOptions.PlatformPort == 0 || first.ScenarioOptions.PlatformEndpoint == "" {
		t.Fatalf("expected ensurePlatformPort to populate port and endpoint")
	}

	// If scenario 1 fails before PlatformReady becomes true, scenario 2 must not
	// reuse the failed platform port/DB/realm, while still preserving LDAPPort.
	afterFailure := suite.newScenarioContext(first, true, true)
	if afterFailure.ScenarioOptions.PlatformReady {
		t.Errorf("expected PlatformReady=false after failed startup")
	}
	if afterFailure.ScenarioOptions.PlatformPort != 0 || afterFailure.ScenarioOptions.PlatformEndpoint != "" {
		t.Errorf("expected fresh lazy port after failed startup, got port=%d endpoint=%q",
			afterFailure.ScenarioOptions.PlatformPort, afterFailure.ScenarioOptions.PlatformEndpoint)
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
	ensurePlatformPort(ctx, afterFailure.ScenarioOptions)
	afterFailure.ScenarioOptions.PlatformReady = true
	reused := suite.newScenarioContext(afterFailure, true, true)
	if !reused.ScenarioOptions.PlatformReady {
		t.Errorf("expected PlatformReady=true when reusing ready stateless platform")
	}
	if reused.ScenarioOptions.PlatformPort != afterFailure.ScenarioOptions.PlatformPort {
		t.Errorf("PlatformPort = %d, want %d", reused.ScenarioOptions.PlatformPort, afterFailure.ScenarioOptions.PlatformPort)
	}
	if reused.ScenarioOptions.PlatformEndpoint != afterFailure.ScenarioOptions.PlatformEndpoint {
		t.Errorf("PlatformEndpoint = %q, want %q", reused.ScenarioOptions.PlatformEndpoint, afterFailure.ScenarioOptions.PlatformEndpoint)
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

func TestOpenPort_NonEphemeralDistinctAndSkipsOccupied(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	seen := make(map[int]bool)
	for range 10 {
		port := openPort(ctx)
		if port < hostPortRangeStart || port >= hostPortRangeStart+hostPortRangeSize {
			t.Errorf("openPort returned %d, want in [%d, %d) (outside Linux/Docker 32768+ ephemeral range)",
				port, hostPortRangeStart, hostPortRangeStart+hostPortRangeSize)
		}
		if seen[port] {
			t.Errorf("openPort returned duplicate port %d across consecutive calls", port)
		}
		seen[port] = true
	}

	// Verify openPortFrom skips an already-occupied port at the cursor.
	var cursor atomic.Uint64
	lc := &net.ListenConfig{}
	var (
		occupied int
		listener net.Listener
	)
	const maxBindAttempts = 10
	for range maxBindAttempts {
		candidate := openPortFrom(ctx, &cursor)
		l, err := lc.Listen(ctx, "tcp", net.JoinHostPort("", strconv.Itoa(candidate)))
		if err == nil {
			occupied = candidate
			listener = l
			break
		}
		if !errors.Is(err, syscall.EADDRINUSE) {
			t.Fatalf("listen on %d: %v", candidate, err)
		}
	}
	if listener == nil {
		t.Fatalf("failed to bind an occupied port after %d attempts", maxBindAttempts)
	}
	t.Cleanup(func() { _ = listener.Close() })

	cursor.Store(uint64(occupied - hostPortRangeStart))
	got := openPortFrom(ctx, &cursor)
	if got == occupied {
		t.Errorf("openPortFrom returned already-bound port %d", occupied)
	}
	if got < hostPortRangeStart || got >= hostPortRangeStart+hostPortRangeSize {
		t.Errorf("openPortFrom returned %d, want in [%d, %d)", got, hostPortRangeStart, hostPortRangeStart+hostPortRangeSize)
	}
}
