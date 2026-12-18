package auth

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"connectrpc.com/grpchealth"
	"github.com/opentdf/platform/protocol/go/wellknownconfiguration"
	"github.com/opentdf/platform/protocol/go/wellknownconfiguration/wellknownconfigurationconnect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	oidcrp "github.com/zitadel/oidc/v3/pkg/client/rp"
	"google.golang.org/protobuf/types/known/structpb"
)

func initializationTestServer(t *testing.T, tokenHandler http.HandlerFunc) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	path, health := grpchealth.NewHandler(grpchealth.NewStaticChecker())
	mux.Handle(path, health)
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	mux.Handle(wellknownconfigurationconnect.WellKnownServiceGetWellKnownConfigurationProcedure,
		connect.NewUnaryHandler(wellknownconfigurationconnect.WellKnownServiceGetWellKnownConfigurationProcedure,
			func(context.Context, *connect.Request[wellknownconfiguration.GetWellKnownConfigurationRequest]) (*connect.Response[wellknownconfiguration.GetWellKnownConfigurationResponse], error) {
				configuration, err := structpb.NewStruct(map[string]any{
					"platform_issuer": server.URL,
					"idp": map[string]any{
						"issuer": server.URL, "authorization_endpoint": server.URL + "/authorize", "token_endpoint": server.URL + "/token",
					},
				})
				if err != nil {
					return nil, err
				}
				return connect.NewResponse(&wellknownconfiguration.GetWellKnownConfigurationResponse{Configuration: configuration}), nil
			}))
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": server.URL, "authorization_endpoint": server.URL + "/authorize",
			"token_endpoint": server.URL + "/token", "jwks_uri": server.URL + "/keys",
		})
	})
	mux.HandleFunc("/token", tokenHandler)
	return server
}

type discoveryFailureTransport struct {
	base     http.RoundTripper
	failures int32
	attempts atomic.Int32
}

func (r *discoveryFailureTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Path == "/.well-known/openid-configuration" && r.attempts.Add(1) <= r.failures {
		return nil, &url.Error{Op: "Get", URL: req.URL.String(), Err: context.DeadlineExceeded}
	}
	return r.base.RoundTrip(req)
}

func TestRelyingPartyInitializationRecovery(t *testing.T) {
	var tokens atomic.Int32
	server := initializationTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
		tokens.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"test-token","token_type":"Bearer","expires_in":3600}`)
	})
	transport := &discoveryFailureTransport{base: server.Client().Transport, failures: 1}
	rp, err := newOidcRelyingParty(t.Context(), server.URL, false,
		oidcClientCredentials{clientID: "test-client", clientSecret: "test-secret"}, &http.Client{Transport: transport})
	require.NoError(t, err)
	assert.Equal(t, int32(2), transport.attempts.Load())
	// The attempt context has been canceled, but the token request uses its own
	// caller context and happens exactly once after discovery recovers.
	token, err := oidcrp.ClientCredentials(t.Context(), rp, nil)
	require.NoError(t, err)
	assert.Equal(t, "test-token", token.AccessToken)
	assert.Equal(t, int32(1), tokens.Load())
}

func TestRelyingPartyInitializationExhaustion(t *testing.T) {
	var tokens atomic.Int32
	server := initializationTestServer(t, func(http.ResponseWriter, *http.Request) { tokens.Add(1) })
	transport := &discoveryFailureTransport{base: server.Client().Transport, failures: 2}
	_, err := newOidcRelyingParty(t.Context(), server.URL, false,
		oidcClientCredentials{clientID: "test-client", clientSecret: "test-secret"}, &http.Client{Transport: transport})
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Equal(t, int32(2), transport.attempts.Load())
	assert.Zero(t, tokens.Load())
}

func TestRelyingPartyInitializationCancellation(t *testing.T) {
	server := initializationTestServer(t, func(http.ResponseWriter, *http.Request) {})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := newOidcRelyingParty(ctx, server.URL, false,
		oidcClientCredentials{clientID: "test-client", clientSecret: "test-secret"}, server.Client())
	require.ErrorIs(t, err, context.Canceled)
}

func TestInitializationContext(t *testing.T) {
	ctx, cancel := NewInitializationContext(t.Context())
	defer cancel()
	deadline, ok := ctx.Deadline()
	require.True(t, ok)
	assert.WithinDuration(t, time.Now().Add(45*time.Second), deadline, time.Second)
	cancel()
	require.ErrorIs(t, ctx.Err(), context.Canceled)
}
