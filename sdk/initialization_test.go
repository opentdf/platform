package sdk

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"connectrpc.com/grpchealth"
	"github.com/opentdf/platform/protocol/go/policy/namespaces"
	"github.com/opentdf/platform/protocol/go/wellknownconfiguration"
	"github.com/opentdf/platform/protocol/go/wellknownconfiguration/wellknownconfigurationconnect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/structpb"
)

const (
	initializationHealthPath = "/grpc.health.v1.Health/Check"
	initializationOIDCPath   = "/.well-known/openid-configuration"
)

type initializationTransport struct {
	base     http.RoundTripper
	failPath string
	failures int32
	attempts atomic.Int32
}

func (r *initializationTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Path == r.failPath && r.attempts.Add(1) <= r.failures {
		return nil, io.ErrUnexpectedEOF
	}
	return r.base.RoundTrip(req)
}

func initializationServer(t *testing.T, status grpchealth.Status) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	checker := grpchealth.NewStaticChecker()
	checker.SetStatus("", status)
	path, handler := grpchealth.NewHandler(checker)
	mux.Handle(path, handler)
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	mux.Handle(wellknownconfigurationconnect.WellKnownServiceGetWellKnownConfigurationProcedure,
		connect.NewUnaryHandler(wellknownconfigurationconnect.WellKnownServiceGetWellKnownConfigurationProcedure,
			func(context.Context, *connect.Request[wellknownconfiguration.GetWellKnownConfigurationRequest]) (*connect.Response[wellknownconfiguration.GetWellKnownConfigurationResponse], error) {
				configuration, err := structpb.NewStruct(map[string]any{"platform_issuer": server.URL})
				if err != nil {
					return nil, err
				}
				return connect.NewResponse(&wellknownconfiguration.GetWellKnownConfigurationResponse{Configuration: configuration}), nil
			}))
	mux.HandleFunc(initializationOIDCPath, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"token_endpoint":"`+server.URL+`/token"}`)
	})
	const listPath = "/policy.namespaces.NamespaceService/ListNamespaces"
	mux.Handle(listPath, connect.NewUnaryHandler(listPath,
		func(context.Context, *connect.Request[namespaces.ListNamespacesRequest]) (*connect.Response[namespaces.ListNamespacesResponse], error) {
			return connect.NewResponse(&namespaces.ListNamespacesResponse{}), nil
		}))
	return server
}

func initializationSDKOptions(server *httptest.Server, transport http.RoundTripper) []Option {
	return []Option{
		WithConnectionValidation(),
		WithInitializationAttemptTimeout(time.Second),
		WithLogger(slog.New(slog.DiscardHandler)),
		WithCustomCoreConnection(&ConnectRPCConnection{
			Endpoint: server.URL,
			Client:   &http.Client{Transport: transport},
		}),
	}
}

func TestSDKInitializationRecovery(t *testing.T) {
	for _, path := range []string{initializationHealthPath, wellknownconfigurationconnect.WellKnownServiceGetWellKnownConfigurationProcedure, initializationOIDCPath} {
		t.Run(path, func(t *testing.T) {
			server := initializationServer(t, grpchealth.StatusServing)
			transport := &initializationTransport{base: server.Client().Transport, failPath: path, failures: 1}
			opts := initializationSDKOptions(server, transport)
			// OIDC discovery uses the SDK HTTP client rather than the core client.
			if path == initializationOIDCPath {
				opts = append(opts, func(c *config) { c.httpClient = &http.Client{Transport: transport} })
			}
			s, err := New(server.URL, opts...)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, s.Close()) })
			assert.Equal(t, int32(2), transport.attempts.Load())
		})
	}
}

func TestSDKInitializationExhaustionAndOptOut(t *testing.T) {
	for _, retry := range []bool{true, false} {
		t.Run(map[bool]string{true: "exhausted", false: "disabled"}[retry], func(t *testing.T) {
			server := initializationServer(t, grpchealth.StatusServing)
			transport := &initializationTransport{base: server.Client().Transport, failPath: initializationHealthPath, failures: 2}
			opts := append(initializationSDKOptions(server, transport), WithInitializationRetry(retry))
			_, err := New(server.URL, opts...)
			require.ErrorIs(t, err, ErrPlatformUnreachable)
			require.ErrorIs(t, err, io.ErrUnexpectedEOF)
			want := int32(1)
			if retry {
				want = 2
			}
			assert.Equal(t, want, transport.attempts.Load())
		})
	}
}

func TestSDKInitializationUnhealthyIsNotRetried(t *testing.T) {
	server := initializationServer(t, grpchealth.StatusNotServing)
	transport := &initializationTransport{base: server.Client().Transport, failPath: initializationHealthPath}
	_, err := New(server.URL, initializationSDKOptions(server, transport)...)
	require.ErrorIs(t, err, ErrPlatformUnreachable)
	assert.Equal(t, int32(1), transport.attempts.Load())
}

func TestSDKInitializationContextDoesNotAffectResources(t *testing.T) {
	server := initializationServer(t, grpchealth.StatusServing)
	const writePath = "/policy.namespaces.NamespaceService/CreateNamespace"
	transport := &initializationTransport{base: server.Client().Transport, failPath: writePath, failures: 10}
	ctx, cancel := context.WithCancel(t.Context())
	opts := append(initializationSDKOptions(server, transport), WithInitializationContext(ctx))
	s, err := New(server.URL, opts...)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	cancel()
	_, err = s.Namespaces.ListNamespaces(t.Context(), &namespaces.ListNamespacesRequest{})
	require.NoError(t, err)
	_, err = s.Namespaces.CreateNamespace(t.Context(), &namespaces.CreateNamespaceRequest{Name: "example.org"})
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	require.NotErrorIs(t, err, context.Canceled)
	assert.Equal(t, int32(1), transport.attempts.Load())
}

func TestSDKInitializationInvalidOptions(t *testing.T) {
	for _, option := range []Option{WithInitializationContext(nil), WithInitializationAttemptTimeout(-time.Second)} { //nolint:staticcheck // Exercise rejection of an invalid caller-supplied context.
		_, err := New("https://example.org", option)
		require.Error(t, err)
	}
}
