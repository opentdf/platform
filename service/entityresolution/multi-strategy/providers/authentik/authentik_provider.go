package authentik

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/opentdf/platform/service/entityresolution/multi-strategy/types"
)

const (
	usersAPIPath     = "/api/v3/core/users/"
	maxResponseBytes = 1 << 20 // 1 MiB
)

// Provider implements types.Provider by querying authentik's /api/v3/core/users/ REST API.
type Provider struct {
	name       string
	baseURL    string
	apiToken   string
	httpClient *http.Client
	mapper     types.Mapper
}

var _ types.Provider = (*Provider)(nil)

type usersListResponse struct {
	Results []authentikUser `json:"results"`
}

type authentikUser struct {
	PK        int                    `json:"pk"`
	UUID      string                 `json:"uuid"`
	UID       string                 `json:"uid"`
	Username  string                 `json:"username"`
	Name      string                 `json:"name"`
	Email     string                 `json:"email"`
	IsActive  bool                   `json:"is_active"`
	Type      string                 `json:"type"`
	Path      string                 `json:"path"`
	GroupsObj []authentikNamedObject `json:"groups_obj"`
	RolesObj  []authentikNamedObject `json:"roles_obj"`
	Attrs     map[string]interface{} `json:"attributes"`
}

type authentikNamedObject struct {
	PK   string `json:"pk"`
	Name string `json:"name"`
}

// NewProvider creates a new authentik entity resolution provider.
func NewProvider(name string, cfg Config) (*Provider, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}

	var transport *http.Transport
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		transport = base.Clone()
	} else {
		transport = &http.Transport{}
	}
	if cfg.SkipVerify {
		transport.TLSClientConfig = &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true, // #nosec G402 -- explicit opt-in for local dev/testing
		}
	}

	return &Provider{
		name:     name,
		baseURL:  strings.TrimRight(cfg.BaseURL, "/"),
		apiToken: cfg.APIToken,
		httpClient: &http.Client{
			Timeout:   timeout,
			Transport: transport,
		},
		mapper: NewMapper(),
	}, nil
}

// Name returns the provider instance name.
func (p *Provider) Name() string {
	return p.name
}

// Type returns the provider type identifier ("authentik").
func (p *Provider) Type() string {
	return providerTypeAuthentik
}

// ResolveEntity queries authentik for a single user matching one of the lookup parameters
// (username, email, or uuid) and returns the user's profile, groups, roles, and attributes.
func (p *Provider) ResolveEntity(ctx context.Context, strategy types.MappingStrategy, params map[string]interface{}) (*types.RawResult, error) {
	queryKey, queryVal, err := selectLookupParam(params)
	if err != nil {
		return nil, types.NewProviderError(err.Error(), map[string]interface{}{
			"provider": p.name,
			"strategy": strategy.Name,
		})
	}

	endpoint := fmt.Sprintf("%s%s?%s=%s&include_groups=true&include_roles=true",
		p.baseURL,
		usersAPIPath,
		url.QueryEscape(queryKey),
		url.QueryEscape(queryVal),
	)

	var listResp usersListResponse
	if err := p.doGET(ctx, endpoint, &listResp); err != nil {
		return nil, types.WrapMultiStrategyError(
			types.ErrorTypeProvider,
			"authentik user lookup failed",
			err,
			map[string]interface{}{
				"provider":   p.name,
				"strategy":   strategy.Name,
				"lookup_key": queryKey,
			},
		)
	}

	if len(listResp.Results) == 0 {
		return nil, types.NewProviderError("authentik user not found", map[string]interface{}{
			"provider":   p.name,
			"strategy":   strategy.Name,
			"lookup_key": queryKey,
		})
	}
	if len(listResp.Results) > 1 {
		return nil, types.NewProviderError("authentik lookup matched multiple users", map[string]interface{}{
			"provider":    p.name,
			"strategy":    strategy.Name,
			"lookup_key":  queryKey,
			"match_count": len(listResp.Results),
		})
	}

	user := listResp.Results[0]
	groups := make([]interface{}, 0, len(user.GroupsObj))
	for _, g := range user.GroupsObj {
		if g.Name != "" {
			groups = append(groups, g.Name)
		}
	}
	roles := make([]interface{}, 0, len(user.RolesObj))
	for _, r := range user.RolesObj {
		if r.Name != "" {
			roles = append(roles, r.Name)
		}
	}
	attrs := user.Attrs
	if attrs == nil {
		attrs = make(map[string]interface{})
	}

	data := map[string]interface{}{
		"pk":         user.PK,
		"uuid":       user.UUID,
		"uid":        user.UID,
		"username":   user.Username,
		"name":       user.Name,
		"email":      user.Email,
		"is_active":  user.IsActive,
		"type":       user.Type,
		"path":       user.Path,
		"groups":     groups,
		"roles":      roles,
		"attributes": attrs,
	}
	for k, v := range attrs {
		data["attributes."+k] = v
	}

	return &types.RawResult{
		Data: data,
		Metadata: map[string]interface{}{
			"provider_type": providerTypeAuthentik,
			"provider_name": p.name,
			"source":        "authentik_api",
			"lookup_key":    queryKey,
		},
	}, nil
}

// HealthCheck verifies connectivity and API token authorization against authentik.
func (p *Provider) HealthCheck(ctx context.Context) error {
	endpoint := fmt.Sprintf("%s%s?page_size=1", p.baseURL, usersAPIPath)
	var listResp usersListResponse
	return p.doGET(ctx, endpoint, &listResp)
}

// GetMapper returns the provider's mapper implementation.
func (p *Provider) GetMapper() types.Mapper {
	return p.mapper
}

// Close releases idle HTTP connections held by the provider.
func (p *Provider) Close() error {
	if p.httpClient != nil {
		p.httpClient.CloseIdleConnections()
	}
	return nil
}

func (p *Provider) doGET(ctx context.Context, endpoint string, out interface{}) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return fmt.Errorf("failed to build authentik request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+p.apiToken)
	req.Header.Set("Accept", "application/json")

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("authentik request error: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return fmt.Errorf("failed to read authentik response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("authentik API returned status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("failed to decode authentik response: %w", err)
	}
	return nil
}

func selectLookupParam(params map[string]interface{}) (string, string, error) {
	for _, key := range []string{"username", "email", "uuid"} {
		if raw, exists := params[key]; exists {
			if val, ok := raw.(string); ok && strings.TrimSpace(val) != "" {
				return key, val, nil
			}
		}
	}
	return "", "", errors.New("missing required lookup parameter: provide one of username, email, or uuid")
}
