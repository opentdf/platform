package sdk

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"

	"github.com/opentdf/platform/sdk/auth/oauth"
	"github.com/opentdf/platform/sdk/httputil"
)

type oidcDiscoveryConfig struct {
	TokenEndpoint                     string   `json:"token_endpoint"`
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported"`
}

// selectClientAuthMethod chooses the OAuth2 client authentication method from
// an IdP's token_endpoint_auth_methods_supported discovery metadata (OIDC
// Discovery 1.0 §3). It prefers client_secret_basic when supported (or when the
// field is omitted, per the spec default), and selects client_secret_post when
// the IdP advertises client_secret_post without client_secret_basic.
func selectClientAuthMethod(supported []string) oauth.ClientAuthMethod {
	hasPost := false
	for _, m := range supported {
		switch oauth.ClientAuthMethod(m) {
		case oauth.ClientAuthMethodBasic:
			return oauth.ClientAuthMethodBasic
		case oauth.ClientAuthMethodPost:
			hasPost = true
		}
	}
	if hasPost {
		return oauth.ClientAuthMethodPost
	}
	return ""
}

// TODO: This should be moved to a separate package. We do discovery in ../service/internal/auth/discovery.go
func discoverOIDCConfig(c config) (*oidcDiscoveryConfig, error) {
	issuerURL, ok := c.PlatformConfiguration["platform_issuer"].(string)

	if !ok {
		return nil, errors.New("platform_issuer is not set, or is not a string")
	}

	oidcConfigURL, err := url.JoinPath(issuerURL, ".well-known/openid-configuration")
	if err != nil {
		return nil, fmt.Errorf("invalid issuer URL %q: %w", issuerURL, err)
	}

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, oidcConfigURL, nil)
	if err != nil {
		return nil, err
	}

	client := c.httpClient
	if client == nil {
		client = httputil.SafeHTTPClient()
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	var oidcCfg oidcDiscoveryConfig
	if err = json.Unmarshal(body, &oidcCfg); err != nil {
		return nil, err
	}
	if oidcCfg.TokenEndpoint == "" {
		return nil, errors.New("token_endpoint not found in well-known configuration")
	}

	return &oidcCfg, nil
}
