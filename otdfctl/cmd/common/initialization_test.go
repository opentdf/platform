package common

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"sync/atomic"
	"testing"

	"connectrpc.com/connect"
	"github.com/opentdf/platform/otdfctl/pkg/cli"
	"github.com/opentdf/platform/protocol/go/wellknownconfiguration"
	"github.com/opentdf/platform/protocol/go/wellknownconfiguration/wellknownconfigurationconnect"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
)

func TestNewHandlerStartupCauses(t *testing.T) {
	if os.Getenv("OTDFCTL_TEST_STARTUP_CAUSE") == "1" {
		cmd := &cobra.Command{Use: "startup"}
		cmd.SetContext(t.Context())
		cmd.Flags().String("host", os.Getenv("OTDFCTL_TEST_STARTUP_ENDPOINT"), "host")
		cmd.Flags().Bool("tls-no-verify", false, "TLS")
		cmd.Flags().String("with-client-creds", `{"clientId":"test-client","clientSecret":"test-secret"}`, "credentials")
		cmd.Flags().String("with-client-creds-file", "", "credentials file")
		cmd.Flags().String("with-access-token", "", "token")
		cmd.Flags().Bool("json", true, "JSON")
		_ = NewHandler(cli.New(cmd, nil))
		t.Fatal("startup should have failed")
	}
	for _, failure := range []string{"health", "configuration", "tls"} {
		t.Run(failure, func(t *testing.T) {
			var healthCalls atomic.Int32
			mux := http.NewServeMux()
			const healthPath = "/grpc.health.v1.Health/Check"
			mux.Handle(healthPath, connect.NewUnaryHandler(healthPath,
				func(context.Context, *connect.Request[healthpb.HealthCheckRequest]) (*connect.Response[healthpb.HealthCheckResponse], error) {
					healthCalls.Add(1)
					if failure == "health" {
						return nil, connect.NewError(connect.CodeDeadlineExceeded, errors.New("health deadline from server"))
					}
					return connect.NewResponse(&healthpb.HealthCheckResponse{Status: healthpb.HealthCheckResponse_SERVING}), nil
				}))
			mux.Handle(wellknownconfigurationconnect.WellKnownServiceGetWellKnownConfigurationProcedure,
				connect.NewUnaryHandler(wellknownconfigurationconnect.WellKnownServiceGetWellKnownConfigurationProcedure,
					func(context.Context, *connect.Request[wellknownconfiguration.GetWellKnownConfigurationRequest]) (*connect.Response[wellknownconfiguration.GetWellKnownConfigurationResponse], error) {
						return nil, connect.NewError(connect.CodePermissionDenied, errors.New("configuration denied by server"))
					}))
			server := httptest.NewUnstartedServer(mux)
			if failure == "tls" {
				server.StartTLS()
			} else {
				server.Start()
			}
			t.Cleanup(server.Close)
			t.Setenv("OTDFCTL_TEST_STARTUP_CAUSE", "1")
			t.Setenv("OTDFCTL_TEST_STARTUP_ENDPOINT", server.URL)
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestNewHandlerStartupCauses$")
			output, err := cmd.CombinedOutput()
			require.Error(t, err)
			text := string(output)
			switch failure {
			case "health":
				assert.Contains(t, text, "Failed to connect to the platform")
				assert.Contains(t, text, "health deadline from server")
				assert.Equal(t, int32(1), healthCalls.Load(), "service deadlines must not be retried")
			case "configuration":
				assert.Contains(t, text, "Failed to get the platform configuration")
				assert.Contains(t, text, "configuration denied by server")
			case "tls":
				assert.Contains(t, text, "Failed to validate TLS certificates")
				assert.Contains(t, text, "certificate signed by unknown authority")
			}
		})
	}
}
