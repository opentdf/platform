package auth

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/google/uuid"
	"github.com/opentdf/platform/otdfctl/pkg/profiles"
	"github.com/opentdf/platform/otdfctl/pkg/utils"
	"github.com/opentdf/platform/sdk"
	"github.com/opentdf/platform/sdk/httputil"
	oidcrp "github.com/zitadel/oidc/v3/pkg/client/rp"
	oidcCLI "github.com/zitadel/oidc/v3/pkg/client/rp/cli"
	httphelper "github.com/zitadel/oidc/v3/pkg/http"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"golang.org/x/oauth2"
)

const authCallbackPath = "/callback"

type ClientCredentials struct {
	ClientID     string   `json:"clientId"`
	ClientSecret string   `json:"clientSecret"`
	Scopes       []string `json:"scopes,omitempty"`
}

type platformConfiguration struct {
	issuer        string
	authzEndpoint string
	tokenEndpoint string
}

type oidcClientCredentials struct {
	clientID     string
	clientSecret string
	isPublic     bool
}

type JWTClaims struct {
	Expiration int64 `json:"exp"`
}

func NormalizeScopes(scopes []string) []string {
	if len(scopes) == 0 {
		return nil
	}
	normalized := make([]string, 0, len(scopes))
	for _, scope := range scopes {
		normalized = append(normalized, strings.Fields(scope)...)
	}
	if len(normalized) == 0 {
		return nil
	}
	return normalized
}

func normalizeClientCredScopes(creds *ClientCredentials) {
	if creds == nil {
		return
	}
	creds.Scopes = NormalizeScopes(creds.Scopes)
}

// Retrieves credentials by reading specified file
func GetClientCredsFromFile(filepath string) (ClientCredentials, error) {
	creds := ClientCredentials{}
	f, err := os.Open(filepath)
	if err != nil {
		return creds, errors.Join(errors.New("failed to open creds file"), err)
	}
	defer f.Close()

	if err := json.NewDecoder(f).Decode(&creds); err != nil {
		return creds, errors.Join(errors.New("failed to decode creds file"), err)
	}
	normalizeClientCredScopes(&creds)

	return creds, nil
}

// Parse the JSON and return the client ID and secret
func GetClientCredsFromJSON(credsJSON []byte) (ClientCredentials, error) {
	creds := ClientCredentials{}
	if err := json.Unmarshal(credsJSON, &creds); err != nil {
		return creds, errors.Join(errors.New("failed to decode creds JSON"), err)
	}
	normalizeClientCredScopes(&creds)

	return creds, nil
}

func getPlatformConfiguration(ctx context.Context, endpoint string, tlsNoVerify bool) (platformConfiguration, error) {
	c := platformConfiguration{}

	normalized, err := utils.NormalizeEndpoint(endpoint)
	if err != nil {
		return c, err
	}

	opts := append([]sdk.Option{sdk.WithConnectionValidation()}, InitializationSDKOptions(ctx)...)
	if tlsNoVerify {
		opts = append(opts, sdk.WithInsecureSkipVerifyConn())
	}

	if normalized.Scheme == "http" {
		opts = append(opts, sdk.WithInsecurePlaintextConn())
	}

	s, err := sdk.New(normalized.String(), opts...)
	if err != nil {
		return c, err
	}

	var e error
	c.issuer, e = s.PlatformConfiguration.Issuer()
	if e != nil {
		err = errors.Join(err, sdk.ErrPlatformIssuerNotFound)
	}

	c.authzEndpoint, e = s.PlatformConfiguration.AuthzEndpoint()
	if e != nil {
		err = errors.Join(err, sdk.ErrPlatformAuthzEndpointNotFound)
	}

	c.tokenEndpoint, e = s.PlatformConfiguration.TokenEndpoint()
	if e != nil {
		err = errors.Join(err, sdk.ErrPlatformTokenEndpointNotFound)
	}

	if err != nil {
		return c, errors.Join(err, ErrProfileCredentialsNotFound)
	}

	return c, nil
}

func buildToken(c *profiles.AuthCredentials) *oauth2.Token {
	return &oauth2.Token{
		AccessToken:  c.AccessToken.AccessToken,
		Expiry:       time.Unix(c.AccessToken.Expiration, 0),
		RefreshToken: c.AccessToken.RefreshToken,
	}
}

func ParseClaimsJWT(accessToken string) (JWTClaims, error) {
	c := JWTClaims{}
	// Read expiration for local token caching; the server verifies the signature.
	// v3 accepted any algorithm, including unknown names and "none". With v4,
	// explicitly allow all known signing algorithms and reject unsupported values.
	jwt, err := jwt.ParseSigned(accessToken, []jose.SignatureAlgorithm{
		jose.RS256, jose.RS384, jose.RS512,
		jose.PS256, jose.PS384, jose.PS512,
		jose.ES256, jose.ES384, jose.ES512,
		jose.HS256, jose.HS384, jose.HS512,
		jose.EdDSA,
	})
	if err != nil {
		return c, errors.Join(ErrParsingAccessToken, err)
	}
	if err := jwt.UnsafeClaimsWithoutVerification(&c); err != nil {
		return c, errors.Join(ErrParsingAccessToken, err)
	}
	return c, nil
}

func GetSDKAuthOptionFromProfile(profile *profiles.OtdfctlProfileStore) (sdk.Option, error) {
	c := profile.GetAuthCredentials()

	switch c.AuthType {
	case profiles.AuthTypeClientCredentials:
		return sdk.WithClientCredentials(c.ClientID, c.ClientSecret, NormalizeScopes(c.Scopes)), nil
	case profiles.AuthTypeAccessToken:
		return sdk.WithOAuthAccessTokenSource(newProfileTokenSource(profile)), nil
	default:
		return nil, ErrInvalidAuthType
	}
}

func ValidateProfileAuthCredentials(ctx context.Context, profile *profiles.OtdfctlProfileStore) error {
	c := profile.GetAuthCredentials()

	switch c.AuthType {
	case "":
		return ErrProfileCredentialsNotFound
	case profiles.AuthTypeClientCredentials:
		// Validation exercises the DPoP-bound path so it succeeds against a
		// DPoP-enforcing token endpoint; the token is discarded.
		_, err := GetTokenWithClientCredsDPoP(ctx, profile.GetEndpoint(), c.ClientID, c.ClientSecret, profile.GetTLSNoVerify(), c.Scopes)
		if err != nil {
			return err
		}
		return nil
	case profiles.AuthTypeAccessToken:
		if buildToken(&c).Valid() {
			return nil
		}
		if !HasRefreshToken(profile) {
			return ErrAccessTokenExpired
		}
		if err := RefreshAccessToken(ctx, profile); err != nil {
			if errors.Is(err, ErrRefreshTokenInvalid) {
				return err
			}
			return errors.Join(ErrAccessTokenExpired, err)
		}
	default:
		return ErrInvalidAuthType
	}
	return nil
}

func GetTokenWithProfile(ctx context.Context, profile *profiles.OtdfctlProfileStore) (*oauth2.Token, error) {
	c := profile.GetAuthCredentials()

	switch c.AuthType {
	case profiles.AuthTypeClientCredentials:
		// print or reuse path: return a plain bearer token (not DPoP sender-constrained)
		// so it stays usable outside otdfctl.
		return GetTokenWithClientCreds(ctx, profile.GetEndpoint(), c.ClientID, c.ClientSecret, profile.GetTLSNoVerify(), c.Scopes)
	case profiles.AuthTypeAccessToken:
		if !buildToken(&c).Valid() {
			if !HasRefreshToken(profile) {
				return nil, ErrAccessTokenExpired
			}
			if err := RefreshAccessToken(ctx, profile); err != nil {
				return nil, err
			}
			c = profile.GetAuthCredentials()
		}
		return buildToken(&c), nil
	default:
		return nil, ErrInvalidAuthType
	}
}

// GetTokenWithClientCreds uses the OAuth2 client credentials flow to obtain a
// bearer token with no sender constraint.
func GetTokenWithClientCreds(ctx context.Context, endpoint string, clientID string, clientSecret string, tlsNoVerify bool, scopes []string) (*oauth2.Token, error) {
	return getTokenWithClientCreds(ctx, endpoint, clientID, clientSecret, tlsNoVerify, scopes, false)
}

// GetTokenWithClientCredsDPoP uses sender-constrained tokens, which are not currently exportable.
func GetTokenWithClientCredsDPoP(ctx context.Context, endpoint string, clientID string, clientSecret string, tlsNoVerify bool, scopes []string) (*oauth2.Token, error) {
	return getTokenWithClientCreds(ctx, endpoint, clientID, clientSecret, tlsNoVerify, scopes, true)
}

func getTokenWithClientCreds(ctx context.Context, endpoint string, clientID string, clientSecret string, tlsNoVerify bool, scopes []string, dpop bool) (*oauth2.Token, error) {
	httpClient := utils.NewHTTPClient(tlsNoVerify)
	if dpop {
		var err error
		httpClient, err = sdk.NewDPoPValidationHTTPClient(httpClient)
		if err != nil {
			return nil, err
		}
	}
	rp, err := newOidcRelyingParty(ctx, endpoint, tlsNoVerify, oidcClientCredentials{
		clientID:     clientID,
		clientSecret: clientSecret,
	}, httpClient)
	if err != nil {
		return nil, err
	}
	params := url.Values{}
	if normalized := NormalizeScopes(scopes); len(normalized) > 0 {
		params.Set("scope", strings.Join(normalized, " "))
	}
	return oidcrp.ClientCredentials(ctx, rp, params)
}

const (
	keyLength       = 16
	fiveSecDuration = 5 * time.Second
)

// GetFreePort returns an available TCP port on localhost.
// The function works by asking the operating system to assign
// a free port (by using port 0), then returns that assigned port.
func GetFreePort(ctx context.Context) (int, error) {
	// Create a listener on localhost with port 0 (OS will assign a free port)
	cfg := &net.ListenConfig{}
	listener, err := cfg.Listen(ctx, "tcp", "localhost:0")
	if err != nil {
		return 0, fmt.Errorf("failed to find available port: %w", err)
	}

	// Make sure we release the port when done
	defer listener.Close()

	// Get the address information from the listener
	addr, ok := listener.Addr().(*net.TCPAddr)
	if !ok {
		return 0, errors.New("failed to get TCP address from listener")
	}

	// Return the port that was assigned
	return addr.Port, nil
}

// Facilitates an auth code PKCE flow to obtain OIDC tokens.
// Spawns a local server to handle the callback and opens a browser window in each respective OS.
func Login(ctx context.Context, platformEndpoint, tokenURL, authURL, publicClientID, authCodeFlowPort string) (*oauth2.Token, error) {
	// Generate random hash and encryption keys for cookie handling
	hashKey := make([]byte, keyLength)
	encryptKey := make([]byte, keyLength)

	_, err := rand.Read(hashKey)
	if err != nil {
		return nil, err
	}

	_, err = rand.Read(encryptKey)
	if err != nil {
		return nil, err
	}

	if strings.TrimSpace(authCodeFlowPort) == "" {
		port, err := GetFreePort(ctx)
		if err != nil {
			return nil, fmt.Errorf("failed to find available port for auth code flow: %w", err)
		}
		authCodeFlowPort = strconv.Itoa(port)
	}

	conf := &oauth2.Config{
		ClientID:    publicClientID,
		Scopes:      []string{"openid", "profile", "email"},
		RedirectURL: fmt.Sprintf("http://localhost:%s%s", authCodeFlowPort, authCallbackPath),
		Endpoint: oauth2.Endpoint{
			AuthURL:  authURL,
			TokenURL: tokenURL,
		},
	}

	cookiehandler := httphelper.NewCookieHandler(hashKey, encryptKey)

	relyingParty, err := oidcrp.NewRelyingPartyOAuth(conf,
		// allow cookie handling for PKCE
		oidcrp.WithCookieHandler(cookiehandler),
		// use PKCE
		oidcrp.WithPKCE(cookiehandler),
		// allow IAT claim offset of 5 seconds
		oidcrp.WithVerifierOpts(oidcrp.WithIssuedAtOffset(fiveSecDuration)),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create relying party: %w", err)
	}
	stateProvider := func() string {
		return uuid.New().String()
	}
	tok := oidcCLI.CodeFlow[*oidc.IDTokenClaims](ctx, relyingParty, authCallbackPath, authCodeFlowPort, stateProvider)
	return &oauth2.Token{
		AccessToken:  tok.AccessToken,
		TokenType:    tok.TokenType,
		RefreshToken: tok.RefreshToken,
		Expiry:       tok.Expiry,
	}, nil
}

// Logs in using the auth code PKCE flow driven by the platform well-known idP OIDC configuration.
func LoginWithPKCE(ctx context.Context, host, clientID string, tlsNoVerify bool, port string) (*oauth2.Token, error) {
	initCtx, cancel := NewInitializationContext(ctx)
	pc, err := getPlatformConfiguration(initCtx, host, tlsNoVerify)
	cancel()
	if err != nil {
		return nil, fmt.Errorf("failed to get platform configuration: %w", err)
	}

	tok, err := Login(ctx, host, pc.tokenEndpoint, pc.authzEndpoint, clientID, port)
	if err != nil {
		return nil, fmt.Errorf("failed to login: %w", err)
	}

	return tok, nil
}

// Revokes the access token
func RevokeAccessToken(ctx context.Context, endpoint, clientID, refreshToken string, tlsNoVerify bool) error {
	rp, err := newOidcRelyingParty(ctx, endpoint, tlsNoVerify, oidcClientCredentials{
		clientID: clientID,
		isPublic: true,
	}, utils.NewHTTPClient(tlsNoVerify))
	if err != nil {
		return err
	}
	return oidcrp.RevokeToken(ctx, rp, refreshToken, "refresh_token")
}

func newOidcRelyingParty(ctx context.Context, endpoint string, tlsNoVerify bool, clientCreds oidcClientCredentials, httpClient *http.Client) (oidcrp.RelyingParty, error) {
	if clientCreds.clientID == "" {
		return nil, errors.New("client ID is required")
	}
	if clientCreds.clientSecret == "" && !clientCreds.isPublic {
		return nil, errors.New("client secret is required")
	}
	if clientCreds.clientSecret != "" && clientCreds.isPublic {
		return nil, errors.New("client secret must be empty for public clients")
	}

	initCtx, cancel := NewInitializationContext(ctx)
	defer cancel()
	pc, err := getPlatformConfiguration(initCtx, endpoint, tlsNoVerify)
	if err != nil {
		return nil, err
	}

	var rp oidcrp.RelyingParty
	err = initializationOptions().Read(initCtx, httputil.InitializationOIDCDiscovery, func(attemptCtx context.Context) error {
		var err error
		rp, err = oidcrp.NewRelyingPartyOIDC(
			attemptCtx, pc.issuer, clientCreds.clientID, clientCreds.clientSecret, "", nil,
			oidcrp.WithHTTPClient(httpClient),
		)
		return err
	})
	return rp, err
}
