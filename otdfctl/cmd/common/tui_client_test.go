package common

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/opentdf/platform/otdfctl/pkg/cli"
	"github.com/opentdf/platform/otdfctl/pkg/profiles"
	"github.com/opentdf/platform/protocol/go/wellknownconfiguration"
	"github.com/opentdf/platform/protocol/go/wellknownconfiguration/wellknownconfigurationconnect"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/protobuf/types/known/structpb"
)

func TestExplicitEmptySessionFlags(t *testing.T) {
	useMemoryProfileStores(t)
	const valid = `--with-client-creds={"clientId":"id","clientSecret":"secret"}`
	const host = "--host=https://example.invalid"
	for _, tc := range []struct {
		args    []string
		message string
	}{
		{[]string{"--host="}, "Host must"},
		{[]string{"--with-access-token="}, "Host must"},
		{[]string{"--with-client-creds="}, "Host must"},
		{[]string{"--with-client-creds-file="}, "Host must"},
		{[]string{host, "--with-client-creds= "}, "One of"},
		{[]string{host, "--with-client-creds={}"}, "Failed to get client credentials"},
		{[]string{host, "--with-access-token=", valid}, "Only one of"},
		{[]string{host, valid, "--with-client-creds-file="}, "Only one of"},
		{[]string{host, "--with-client-creds=", "--with-access-token=x"}, "Only one of"},
	} {
		cmd := &cobra.Command{}
		for _, name := range []string{"host", "with-access-token", "with-client-creds", "with-client-creds-file"} {
			cmd.Flags().String(name, "", "")
		}
		cmd.Flags().String("profile", "saved", "")
		require.NoError(t, cmd.ParseFlags(tc.args))
		flags := readSessionFlags(cli.New(cmd, nil))
		names, preferred, err := (&tuiConnector{flags: flags}).Profiles(t.Context())
		require.NoError(t, err)
		require.Equal(t, []string{ephemeralProfile}, names)
		require.Equal(t, ephemeralProfile, preferred)
		_, err = resolveProfile(flags, "", true)
		require.ErrorContains(t, err, tc.message)
	}
}

func tuiClientPlatform(t *testing.T, token http.HandlerFunc) *profiles.OtdfctlProfileStore {
	t.Helper()
	mux := http.NewServeMux()
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	mux.HandleFunc("/token", token)
	const health = "/grpc.health.v1.Health/Check"
	mux.Handle(health, connect.NewUnaryHandler(health, func(context.Context, *connect.Request[healthpb.HealthCheckRequest]) (*connect.Response[healthpb.HealthCheckResponse], error) {
		return connect.NewResponse(&healthpb.HealthCheckResponse{Status: healthpb.HealthCheckResponse_SERVING}), nil
	}))
	const discovery = wellknownconfigurationconnect.WellKnownServiceGetWellKnownConfigurationProcedure
	var calls atomic.Int32
	mux.Handle(discovery, connect.NewUnaryHandler(discovery, func(context.Context, *connect.Request[wellknownconfiguration.GetWellKnownConfigurationRequest]) (*connect.Response[wellknownconfiguration.GetWellKnownConfigurationResponse], error) {
		endpoint := server.URL + "/token"
		// SDK setup must not rediscover credentials through a changed issuer.
		if calls.Add(1) > 1 {
			endpoint = server.URL + "/changed"
		}
		cfg, err := structpb.NewStruct(map[string]any{"platform_issuer": server.URL, "idp": map[string]any{"authorization_endpoint": server.URL + "/auth", "token_endpoint": endpoint}})
		if err != nil {
			return nil, err
		}
		return connect.NewResponse(&wellknownconfiguration.GetWellKnownConfigurationResponse{Configuration: cfg}), nil
	}))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected request to %s", r.URL.Path)
		w.WriteHeader(http.StatusForbidden)
	})
	p, err := profiles.NewOtdfctlProfileStore(profiles.ProfileDriverMemory, &profiles.ProfileConfig{Name: "test", Endpoint: server.URL}, false)
	require.NoError(t, err)
	require.NoError(t, p.SetAuthCredentials(profiles.AuthCredentials{AuthType: profiles.AuthTypeClientCredentials, ClientID: "id", ClientSecret: "secret", Scopes: []string{"one  two", "three"}}))
	return p
}

func TestTUIClientDPoPAndPinnedEndpoint(t *testing.T) {
	var validated atomic.Bool
	p := tuiClientPlatform(t, func(w http.ResponseWriter, r *http.Request) {
		id, secret, ok := r.BasicAuth()
		if !ok || id != "id" || secret != "secret" || r.Header.Get("DPoP") == "" || r.PostFormValue("grant_type") != "client_credentials" || r.PostFormValue("scope") != "one two three" {
			t.Error("invalid client credentials grant")
		}
		validated.Store(true)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"validation","token_type":"DPoP","expires_in":3600}`)
	})
	h, err := buildTUIHandler(t.Context(), p, false, nil)
	require.NoError(t, err)
	defer h.Close()
	require.True(t, validated.Load())
}

func TestTUIClientRejectsRedirect(t *testing.T) {
	var attempted atomic.Bool
	p := tuiClientPlatform(t, func(w http.ResponseWriter, r *http.Request) {
		attempted.Store(true)
		http.Redirect(w, r, "/changed", http.StatusTemporaryRedirect)
	})
	_, err := buildTUIHandler(t.Context(), p, false, nil)
	require.Error(t, err)
	require.True(t, attempted.Load())
}

func TestTUIClientTokenCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	release := make(chan struct{})
	p := tuiClientPlatform(t, func(_ http.ResponseWriter, r *http.Request) {
		_ = r.PostFormValue("scope")
		cancel()
		select {
		case <-r.Context().Done():
		case <-release:
		}
	})
	defer close(release)
	done := make(chan error, 1)
	go func() { _, err := buildTUIHandler(ctx, p, false, nil); done <- err }()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(3 * time.Second):
		t.Fatal("token request ignored cancellation")
	}
}
