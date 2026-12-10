package authentik

import (
	"errors"
	"net/url"
	"strings"
	"time"
)

const (
	providerTypeAuthentik = "authentik"
	defaultTimeout        = 10 * time.Second
)

// Config defines configuration for an authentik REST API entity resolution provider.
type Config struct {
	// BaseURL is the root URL of the authentik instance (e.g. "http://localhost:9000").
	BaseURL string `mapstructure:"base_url"`

	// APIToken is an authentik API token (intent: api) with permission to read users and groups.
	APIToken string `mapstructure:"api_token"`

	// Timeout is the per-request HTTP timeout. Defaults to 10s.
	Timeout time.Duration `mapstructure:"timeout"`

	// SkipVerify disables TLS certificate verification (development/testing only).
	SkipVerify bool `mapstructure:"skip_verify"`

	// Description is an optional human-readable description for this provider instance.
	Description string `mapstructure:"description"`
}

// DefaultConfig returns a Config populated with sensible defaults.
func DefaultConfig() Config {
	return Config{
		Timeout: defaultTimeout,
	}
}

// Validate checks that required authentik connection fields are present and well-formed.
func (c Config) Validate() error {
	if strings.TrimSpace(c.BaseURL) == "" {
		return errors.New("authentik base_url is required")
	}
	u, err := url.Parse(c.BaseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("authentik base_url must be a valid http or https URL")
	}
	if strings.TrimSpace(c.APIToken) == "" {
		return errors.New("authentik api_token is required")
	}
	return nil
}
