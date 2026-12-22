package sdk

import (
	"context"
	"log/slog"
	"net/http"
	"sync"
	"time"

	legacy "github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/opentdf/platform/lib/ocrypto"
	"github.com/opentdf/platform/sdk/auth"
	"github.com/opentdf/platform/sdk/auth/oauth"
	"github.com/opentdf/platform/sdk/internal/signing"
)

type CertExchangeTokenSource struct {
	auth.AccessTokenSource
	logger                *slog.Logger
	IdpEndpoint           string
	credentials           oauth.ClientCredentials
	tokenMutex            *sync.Mutex
	info                  oauth.CertExchangeInfo
	token                 *oauth.Token
	key                   *signing.Key
	tokenExpirationBuffer time.Duration
}

func NewCertExchangeTokenSource(logger *slog.Logger, info oauth.CertExchangeInfo, credentials oauth.ClientCredentials, idpTokenEndpoint string, dpop *ocrypto.RsaKeyPair) (auth.AccessTokenSource, error) {
	_, dpopKey, _, err := getNewDPoPKey(dpop)
	if err != nil {
		return nil, err
	}

	exchangeSource := CertExchangeTokenSource{
		logger:                logger,
		info:                  info,
		IdpEndpoint:           idpTokenEndpoint,
		credentials:           credentials,
		tokenMutex:            &sync.Mutex{},
		key:                   dpopKey,
		tokenExpirationBuffer: defaultTokenExpirationBuffer,
	}

	return &exchangeSource, nil
}

func (c *CertExchangeTokenSource) AccessToken(ctx context.Context, _ *http.Client) (auth.AccessToken, error) {
	credential, err := c.AccessTokenCredential(ctx, nil)
	return credential.Token, err
}

// AccessTokenCredential returns the cached certificate-exchange token and its DPoP status atomically.
func (c *CertExchangeTokenSource) AccessTokenCredential(ctx context.Context, _ *http.Client) (auth.AccessTokenCredential, error) {
	c.tokenMutex.Lock()
	defer c.tokenMutex.Unlock()

	if c.token == nil || c.token.ShouldRenew() {
		tok, err := oauth.DoCertExchangeWithSigner(ctx, c.IdpEndpoint, c.info, c.credentials, c.key.Signer, c.key.Algorithm.String())
		if err != nil {
			return auth.AccessTokenCredential{}, err
		}

		tok.ExpirationBuffer = c.tokenExpirationBuffer
		c.token = tok
	}

	return auth.AccessTokenCredential{
		Token: auth.AccessToken(c.token.AccessToken),
		Type:  auth.TokenTypeFromOAuthTokenType(c.token.TokenType),
	}, nil
}

func (c *CertExchangeTokenSource) MakeToken(tokenMaker func(legacy.Key) ([]byte, error)) ([]byte, error) {
	key, err := c.key.LegacyKey()
	if err != nil {
		return nil, err
	}
	return tokenMaker(key)
}

// newCertExchangeTokenSourceFromJWK creates a CertExchangeTokenSource using a pre-built JWK key.
func newCertExchangeTokenSourceFromJWK(
	logger *slog.Logger,
	info oauth.CertExchangeInfo,
	credentials oauth.ClientCredentials,
	idpTokenEndpoint string,
	key *signing.Key,
	buffer time.Duration,
) (auth.AccessTokenSource, error) {
	return &CertExchangeTokenSource{
		logger:                logger,
		info:                  info,
		IdpEndpoint:           idpTokenEndpoint,
		credentials:           credentials,
		tokenMutex:            &sync.Mutex{},
		key:                   key,
		tokenExpirationBuffer: buffer,
	}, nil
}

// DPoPProof signs a request proof using the key bound to this token source.
func (c *CertExchangeTokenSource) DPoPProof(method, target, token, nonce string) (string, error) {
	return c.key.DPoPProof(method, target, token, nonce)
}

// SignRequest signs a KAS request using the key bound to this token source.
func (c *CertExchangeTokenSource) SignRequest(body []byte) ([]byte, error) {
	return c.key.SignRequest(body)
}
