package sdk

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"connectrpc.com/connect"
	wellknownpb "github.com/opentdf/platform/protocol/go/wellknownconfiguration"
	wellknownconnect "github.com/opentdf/platform/protocol/go/wellknownconfiguration/wellknownconfigurationconnect"
	"github.com/opentdf/platform/sdk/auth"
	"github.com/opentdf/platform/sdk/auth/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/structpb"
)

func TestSelectClientAuthMethod(t *testing.T) {
	tests := []struct {
		name      string
		supported []string
		want      oauth.ClientAuthMethod
	}{
		{
			name:      "omitted defaults to empty (basic)",
			supported: nil,
			want:      "",
		},
		{
			name:      "empty slice defaults to empty (basic)",
			supported: []string{},
			want:      "",
		},
		{
			name:      "only client_secret_basic",
			supported: []string{"client_secret_basic"},
			want:      oauth.ClientAuthMethodBasic,
		},
		{
			name:      "only client_secret_post",
			supported: []string{"client_secret_post"},
			want:      oauth.ClientAuthMethodPost,
		},
		{
			name:      "both supported prefers basic (basic first)",
			supported: []string{"client_secret_basic", "client_secret_post"},
			want:      oauth.ClientAuthMethodBasic,
		},
		{
			name:      "both supported prefers basic (post first)",
			supported: []string{"client_secret_post", "client_secret_basic"},
			want:      oauth.ClientAuthMethodBasic,
		},
		{
			name:      "post alongside jwt methods selects post",
			supported: []string{"private_key_jwt", "client_secret_post", "none"},
			want:      oauth.ClientAuthMethodPost,
		},
		{
			name:      "only non-secret methods falls back to default",
			supported: []string{"private_key_jwt", "none"},
			want:      "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := selectClientAuthMethod(tc.supported)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestDiscoverOIDCConfig(t *testing.T) {
	t.Run("extracts token_endpoint and token_endpoint_auth_methods_supported", func(t *testing.T) {
		idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "/.well-known/openid-configuration", r.URL.Path)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"token_endpoint": "https://idp.example.com/oauth/token",
				"token_endpoint_auth_methods_supported": ["client_secret_post", "private_key_jwt"]
			}`))
		}))
		defer idp.Close()

		got, err := discoverOIDCConfig(config{
			PlatformConfiguration: PlatformConfiguration{"platform_issuer": idp.URL},
			httpClient:            idp.Client(),
		})
		require.NoError(t, err)
		assert.Equal(t, "https://idp.example.com/oauth/token", got.TokenEndpoint)
		assert.Equal(t, []string{"client_secret_post", "private_key_jwt"}, got.TokenEndpointAuthMethodsSupported)
	})

	t.Run("handles omitted token_endpoint_auth_methods_supported", func(t *testing.T) {
		idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"token_endpoint": "https://idp.example.com/oauth/token"}`))
		}))
		defer idp.Close()

		got, err := discoverOIDCConfig(config{
			PlatformConfiguration: PlatformConfiguration{"platform_issuer": idp.URL},
			httpClient:            idp.Client(),
		})
		require.NoError(t, err)
		assert.Equal(t, "https://idp.example.com/oauth/token", got.TokenEndpoint)
		assert.Nil(t, got.TokenEndpointAuthMethodsSupported)
	})

	t.Run("errors when token_endpoint is missing", func(t *testing.T) {
		idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"token_endpoint_auth_methods_supported": ["client_secret_post"]}`))
		}))
		defer idp.Close()

		_, err := discoverOIDCConfig(config{
			PlatformConfiguration: PlatformConfiguration{"platform_issuer": idp.URL},
			httpClient:            idp.Client(),
		})
		require.Error(t, err)
	})

	t.Run("errors when platform_issuer is missing", func(t *testing.T) {
		_, err := discoverOIDCConfig(config{
			PlatformConfiguration: PlatformConfiguration{},
		})
		require.Error(t, err)
	})
}

type mockDiscoveryWellKnownHandler struct {
	wellknownconnect.UnimplementedWellKnownServiceHandler
	cfg map[string]any
}

func (m *mockDiscoveryWellKnownHandler) GetWellKnownConfiguration(
	_ context.Context,
	_ *connect.Request[wellknownpb.GetWellKnownConfigurationRequest],
) (*connect.Response[wellknownpb.GetWellKnownConfigurationResponse], error) {
	s, err := structpb.NewStruct(m.cfg)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&wellknownpb.GetWellKnownConfigurationResponse{
		Configuration: s,
	}), nil
}

func TestSDK_ClientAuthMethodDiscovery(t *testing.T) {
	tests := []struct {
		name             string
		supportedMethods []string // nil omits the field from /.well-known/openid-configuration
		platformMethods  []any    // optional idp.token_endpoint_auth_methods_supported in platform well-known
		explicitMethod   oauth.ClientAuthMethod
		authMethodFirst  bool
		wantPost         bool
	}{
		{
			name:             "discovers client_secret_post when basic is not advertised",
			supportedMethods: []string{"client_secret_post"},
			wantPost:         true,
		},
		{
			name:             "discovers client_secret_post alongside non-secret methods",
			supportedMethods: []string{"client_secret_post", "private_key_jwt"},
			wantPost:         true,
		},
		{
			name:             "prefers client_secret_basic when both are advertised",
			supportedMethods: []string{"client_secret_post", "client_secret_basic"},
			wantPost:         false,
		},
		{
			name:             "defaults to client_secret_basic when field is omitted",
			supportedMethods: nil,
			wantPost:         false,
		},
		{
			name:             "explicit WithClientAuthMethod(Post) overrides discovered basic",
			supportedMethods: []string{"client_secret_basic", "client_secret_post"},
			explicitMethod:   oauth.ClientAuthMethodPost,
			wantPost:         true,
		},
		{
			name:             "PostBeforeCredentialsOverridesDiscoveredBasic",
			supportedMethods: []string{"client_secret_basic", "client_secret_post"},
			explicitMethod:   oauth.ClientAuthMethodPost,
			authMethodFirst:  true,
			wantPost:         true,
		},
		{
			name:             "explicit WithClientAuthMethod(Basic) overrides discovered post",
			supportedMethods: []string{"client_secret_post"},
			explicitMethod:   oauth.ClientAuthMethodBasic,
			wantPost:         false,
		},
		{
			name:             "BasicBeforeCredentialsOverridesDiscoveredPost",
			supportedMethods: []string{"client_secret_post"},
			explicitMethod:   oauth.ClientAuthMethodBasic,
			authMethodFirst:  true,
			wantPost:         false,
		},
		{
			name:             "live discovery omitting field keeps Basic default over platform post metadata",
			supportedMethods: nil,
			platformMethods:  []any{"client_secret_post"},
			wantPost:         false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var (
				gotBasicUser string
				gotBasicPass string
				gotHasBasic  bool
				gotForm      url.Values
			)

			var idpServer *httptest.Server
			idpServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/.well-known/openid-configuration":
					doc := map[string]any{
						"issuer":         idpServer.URL,
						"token_endpoint": idpServer.URL + "/token",
					}
					if tc.supportedMethods != nil {
						doc["token_endpoint_auth_methods_supported"] = tc.supportedMethods
					}
					w.Header().Set("Content-Type", "application/json")
					assert.NoError(t, json.NewEncoder(w).Encode(doc))
				case "/token":
					gotBasicUser, gotBasicPass, gotHasBasic = r.BasicAuth()
					body, err := io.ReadAll(r.Body)
					assert.NoError(t, err)
					gotForm, err = url.ParseQuery(string(body))
					assert.NoError(t, err)

					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(`{"access_token":"discovered-token","token_type":"Bearer","expires_in":60}`))
				default:
					http.NotFound(w, r)
				}
			}))
			t.Cleanup(idpServer.Close)

			wkCfg := map[string]any{"platform_issuer": idpServer.URL}
			if tc.platformMethods != nil {
				wkCfg["idp"] = map[string]any{
					"token_endpoint_auth_methods_supported": tc.platformMethods,
				}
			}
			mux := http.NewServeMux()
			path, handler := wellknownconnect.NewWellKnownServiceHandler(&mockDiscoveryWellKnownHandler{
				cfg: wkCfg,
			})
			mux.Handle(path, handler)
			platformServer := httptest.NewServer(mux)
			t.Cleanup(platformServer.Close)

			opts := []Option{WithInsecurePlaintextConn()}
			if tc.authMethodFirst {
				opts = append(opts, WithClientAuthMethod(tc.explicitMethod))
			}
			opts = append(opts, WithClientCredentials("my-client", "my-secret", []string{"openid"}))
			if tc.explicitMethod != "" && !tc.authMethodFirst {
				opts = append(opts, WithClientAuthMethod(tc.explicitMethod))
			}

			client, err := New(platformServer.URL, opts...)
			require.NoError(t, err)
			t.Cleanup(func() { assert.NoError(t, client.Close()) })

			tok, err := client.Auth().AccessToken(t.Context())
			require.NoError(t, err)
			assert.Equal(t, auth.AccessToken("discovered-token"), tok)

			if tc.wantPost {
				assert.False(t, gotHasBasic, "expected no Basic Auth header with client_secret_post")
				assert.Equal(t, "my-client", gotForm.Get("client_id"))
				assert.Equal(t, "my-secret", gotForm.Get("client_secret"))
			} else {
				assert.True(t, gotHasBasic, "expected Basic Auth header with client_secret_basic")
				assert.Equal(t, "my-client", gotBasicUser)
				assert.Equal(t, "my-secret", gotBasicPass)
				assert.False(t, gotForm.Has("client_id"))
				assert.False(t, gotForm.Has("client_secret"))
			}
		})
	}
}

func TestSDK_ClientAuthMethodFromPlatformConfiguration(t *testing.T) {
	for _, tc := range []struct {
		name    string
		methods any
	}{
		{name: "string slice", methods: []string{"client_secret_post"}},
		{name: "any slice", methods: []interface{}{"client_secret_post"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var (
				gotHasBasic bool
				gotForm     url.Values
			)
			tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _, gotHasBasic = r.BasicAuth()
				body, err := io.ReadAll(r.Body)
				assert.NoError(t, err)
				gotForm, err = url.ParseQuery(string(body))
				assert.NoError(t, err)
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"access_token":"cfg-token","token_type":"Bearer","expires_in":60}`))
			}))
			t.Cleanup(tokenServer.Close)

			client, err := New("http://localhost:8080",
				WithPlatformConfiguration(PlatformConfiguration{
					"idp": map[string]interface{}{
						"token_endpoint_auth_methods_supported": tc.methods,
					},
				}),
				WithTokenEndpoint(tokenServer.URL),
				WithClientCredentials("my-client", "my-secret", nil),
			)
			require.NoError(t, err)
			t.Cleanup(func() { assert.NoError(t, client.Close()) })

			tok, err := client.Auth().AccessToken(t.Context())
			require.NoError(t, err)
			assert.Equal(t, auth.AccessToken("cfg-token"), tok)
			assert.False(t, gotHasBasic)
			assert.Equal(t, "my-client", gotForm.Get("client_id"))
			assert.Equal(t, "my-secret", gotForm.Get("client_secret"))
		})
	}
}
