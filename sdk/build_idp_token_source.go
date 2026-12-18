package sdk

import (
	"errors"
	"fmt"

	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/opentdf/platform/sdk/auth"
	"github.com/opentdf/platform/sdk/auth/oauth"
)

// buildIDPTokenSource builds the access token source and resolves the DPoP key
// once, returning it so the caller can give the DPoP transport the same key the
// token source binds to. The returned key is nil when DPoP is not in effect
// (no credentials, or no key configured for a custom token source).
func buildIDPTokenSource(c *config) (auth.AccessTokenSource, jwk.Key, error) {
	if c.customAccessTokenSource != nil {
		// A custom token source manages its own credentials, but a configured DPoP
		// key still drives the resource-request transport.
		dpopKey, err := resolveDPoPKey(c)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to resolve DPoP key: %w", err)
		}
		return c.customAccessTokenSource, dpopKey, nil
	}

	// Surface a conflicting exchange configuration before the uncredentialed
	// fast-path below, so the misconfiguration is reported instead of silently
	// producing a nil (uncredentialed) token source.
	if c.certExchange != nil && c.tokenExchange != nil {
		return nil, nil, errors.New("cannot do both token exchange and certificate exchange")
	}

	// There are uses for uncredentialed clients (i.e. consuming the well-known configuration).
	if c.clientCredentials == nil && c.oauthAccessTokenSource == nil {
		// DPoP only takes effect once requests are credentialed. If the caller
		// explicitly configured a DPoP key but supplied no credentials, fail loudly
		// rather than silently returning an unbound client and downgrading the
		// caller's expected security posture.
		if c.dpopJWK != nil || len(c.dpopKeyPEM) > 0 || c.dpopAlgorithm != "" || c.dpopKey != nil {
			return nil, nil, errors.New("DPoP configured (WithDPoP*) but no client credentials or OAuth token source supplied")
		}
		return nil, nil, nil
	}

	dpopKey, err := resolveDPoPKey(c)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to resolve DPoP key: %w", err)
	}

	// No DPoP key configured: auto-generate a default ephemeral ES256/P-256 key.
	if dpopKey == nil {
		dpopKey, err = generateDPoPKeyForAlg(ES256)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to generate default DPoP key: %w", err)
		}
	}

	ts, err := buildIDPTokenSourceFromJWK(c, dpopKey)
	if err != nil {
		return nil, nil, err
	}
	return ts, dpopKey, nil
}

func buildIDPTokenSourceFromJWK(c *config, key jwk.Key) (auth.AccessTokenSource, error) {
	if c.clientAuthMethod != "" &&
		c.clientAuthMethod != oauth.ClientAuthMethodBasic &&
		c.clientAuthMethod != oauth.ClientAuthMethodPost {
		return nil, fmt.Errorf("%w: %q", oauth.ErrUnsupportedClientAuthMethod, c.clientAuthMethod)
	}
	var creds oauth.ClientCredentials
	if c.clientCredentials != nil {
		creds = *c.clientCredentials
		if c.clientAuthMethod != "" {
			creds.AuthMethod = c.clientAuthMethod
		}
	}

	switch {
	case c.oauthAccessTokenSource != nil:
		return newOAuthAccessTokenSourceFromJWK(c.oauthAccessTokenSource, c.scopes, key), nil
	case c.certExchange != nil:
		return newCertExchangeTokenSourceFromJWK(c.logger, *c.certExchange, creds, c.tokenEndpoint, key, c.tokenExpirationBuffer)
	case c.tokenExchange != nil:
		return newIDPTokenExchangeTokenSourceFromJWK(c.logger, *c.tokenExchange, creds, c.tokenEndpoint, c.scopes, key, c.tokenExpirationBuffer)
	default:
		return newIDPAccessTokenSourceFromJWK(creds, c.tokenEndpoint, c.scopes, key, c.tokenExpirationBuffer)
	}
}
