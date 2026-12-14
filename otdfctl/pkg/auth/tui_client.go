package auth

import (
	"context"
	"errors"
	"strings"

	"github.com/opentdf/platform/otdfctl/pkg/profiles"
	"github.com/opentdf/platform/sdk"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"
)

// ValidateTUIClientCredentials returns the exact endpoint to pin in the SDK.
// The validation token is bound to a throwaway DPoP key and cannot be reused.
func ValidateTUIClientCredentials(ctx context.Context, profile *profiles.OtdfctlProfileStore) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, tuiRequestTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	creds := profile.GetAuthCredentials()
	if creds.AuthType != profiles.AuthTypeClientCredentials {
		return "", ErrInvalidAuthType
	}
	if strings.TrimSpace(creds.ClientID) == "" || strings.TrimSpace(creds.ClientSecret) == "" {
		return "", ErrClientCredentialsNotFound
	}
	endpoint, insecure := profile.GetEndpoint(), profile.GetTLSNoVerify()
	cfg, err := tuiPlatformConfiguration(ctx, endpoint, insecure)
	if err != nil {
		return "", err
	}
	if !safeOIDCEndpoint(cfg.tokenEndpoint, insecure || isLoopbackEndpoint(endpoint)) {
		return "", errors.New("unsafe token endpoint")
	}
	client, err := sdk.NewDPoPValidationHTTPClient(tuiHTTPClient(insecure))
	if err != nil {
		return "", err
	}
	grant := clientcredentials.Config{
		ClientID: creds.ClientID, ClientSecret: creds.ClientSecret,
		TokenURL: cfg.tokenEndpoint, Scopes: NormalizeScopes(creds.Scopes),
		AuthStyle: oauth2.AuthStyleInHeader,
	}
	token, err := grant.Token(context.WithValue(ctx, oauth2.HTTPClient, client))
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if err != nil || !token.Valid() {
		return "", errors.New("client credential validation failed")
	}
	return cfg.tokenEndpoint, nil
}
