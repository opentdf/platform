package common

import (
	"context"
	"errors"
	"log/slog"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"

	osprofiles "github.com/opentdf/platform/otdfctl/internal/profilestore"
	"github.com/opentdf/platform/otdfctl/pkg/auth"
	"github.com/opentdf/platform/otdfctl/pkg/cli"
	"github.com/opentdf/platform/otdfctl/pkg/handlers"
	"github.com/opentdf/platform/otdfctl/pkg/profiles"
	"github.com/opentdf/platform/otdfctl/tui/console"
	"github.com/opentdf/platform/sdk"
)

const ephemeralProfile = "(command-line credentials)"

type tuiConnector struct{ flags sessionFlags }

// NewTUIConnector captures global flags without opening a profile or authenticating.
func NewTUIConnector(c *cli.Cli) console.Connector { return &tuiConnector{flags: readSessionFlags(c)} }

func (c *tuiConnector) Profiles(ctx context.Context) ([]string, string, error) {
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	if c.flags.ephemeral() {
		// Command-line sessions must not open or migrate any saved profiles.
		return []string{ephemeralProfile}, ephemeralProfile, nil
	}
	p, err := profileProfiler(true)
	if err != nil {
		return nil, "", console.ConnectionError("could not open profiles. Check the profile store and migration settings")
	}
	names := osprofiles.ListProfiles(p)
	preferred := c.flags.profile
	if preferred == "" {
		preferred = osprofiles.GetGlobalConfig(p).GetDefaultProfile()
	}
	return names, preferred, nil
}

func (c *tuiConnector) Connect(ctx context.Context, profile string, login bool, clientID string) (*console.Session, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	flags := c.flags
	ephemeral := flags.ephemeral() && profile == ephemeralProfile
	if flags.ephemeral() && !ephemeral {
		// Never combine a chosen saved profile with command-line host or credentials.
		if profile == "" {
			return nil, console.ConnectionError("select a profile to connect")
		}
		flags = sessionFlags{}
	}
	if ephemeral && login {
		return nil, console.ConnectionError("browser login requires a saved profile. Restart without host or credential flags")
	}
	cp, err := resolveProfile(flags, profile, true)
	if err != nil {
		return nil, safeSessionError(err)
	}
	var staged *profiles.AuthCredentials
	if login {
		if strings.TrimSpace(clientID) == "" {
			clientID = auth.DefaultPublicClientID
		}
		tok, tokenEndpoint, err := auth.LoginWithRecoverablePKCEPinned(ctx, cp.GetEndpoint(), clientID, cp.GetTLSNoVerify())
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, console.ConnectionError("browser login failed. Check the public client ID, platform connection and browser, then try again")
		}
		staged = &profiles.AuthCredentials{AuthType: profiles.AuthTypeAccessToken, AccessToken: profiles.AuthCredentialsAccessToken{ClientID: clientID, AccessToken: tok.AccessToken, RefreshToken: tok.RefreshToken, Expiration: tok.Expiry.Unix(), TokenEndpoint: tokenEndpoint}}
	}

	h, err := buildTUIHandler(ctx, cp, ephemeral, staged)
	if err != nil {
		return nil, err
	}

	name := cp.Name()
	if ephemeral {
		name = ephemeralProfile
	}
	return &console.Session{Profile: name, Host: displayHost(cp.GetEndpoint()), Insecure: cp.GetTLSNoVerify(), Handler: &h}, nil
}

func buildTUIHandler(ctx context.Context, cp *profiles.OtdfctlProfileStore, ephemeral bool, staged *profiles.AuthCredentials) (handlers.Handler, error) {
	var err error

	// Build against a disposable profile; the saved profile is untouched until
	// browser authentication and SDK construction have both succeeded.
	handlerProfile := cp
	if staged != nil {
		handlerProfile, err = profiles.NewOtdfctlProfileStore(profiles.ProfileDriverMemory, &profiles.ProfileConfig{Name: "tui-login", Endpoint: cp.GetEndpoint(), TLSNoVerify: cp.GetTLSNoVerify()}, false)
		if err != nil {
			return handlers.Handler{}, console.ConnectionError("could not prepare login. Check the selected profile")
		}
		if err := handlerProfile.SetAuthCredentials(*staged); err != nil {
			return handlers.Handler{}, console.ConnectionError("could not prepare login credentials")
		}
	}

	var source *auth.TUITokenSource
	var tokenEndpoint string
	if staged != nil || cp.GetAuthCredentials().AuthType == profiles.AuthTypeAccessToken {
		source = auth.NewTUITokenSource(ctx, cp, ephemeral, staged)
		tokenEndpoint, err = source.Prepare()
		if err != nil {
			return handlers.Handler{}, safeTUIAuthError(err)
		}
	}
	var initializing atomic.Bool
	initializing.Store(true)
	hook := handlers.PreSDKHook(func(handlers.PreSDKHookContext) []sdk.Option {
		opts := []sdk.Option{sdk.WithLogger(slog.New(slog.DiscardHandler)), sdk.WithExtraClientOptions(connect.WithInterceptors(tuiSessionInterceptor(ctx, &initializing)))}
		if source != nil {
			opts = append(opts, sdk.WithOAuthAccessTokenSource(source))
		}
		// Pin the validated endpoint even if SDK discovery returns a different URL.
		if tokenEndpoint != "" {
			opts = append(opts, sdk.WithTokenEndpoint(tokenEndpoint)) //nolint:staticcheck // No non-deprecated option pins the token endpoint.
		}
		return opts
	})
	validate := func(ctx context.Context, profile *profiles.OtdfctlProfileStore) error {
		if source != nil {
			_, err := source.Token()
			return err
		}
		switch profile.GetAuthCredentials().AuthType {
		case profiles.AuthTypeClientCredentials:
			endpoint, err := auth.ValidateTUIClientCredentials(ctx, profile)
			tokenEndpoint = endpoint
			return err
		case "":
			return auth.ErrProfileCredentialsNotFound
		default:
			return auth.ErrInvalidAuthType
		}
	}
	h, err := setupHandlerWithValidation(ctx, handlerProfile, ephemeral, validate, hook)
	initializing.Store(false)
	if err != nil {
		return handlers.Handler{}, safeSessionError(err)
	}
	if err := ctx.Err(); err != nil {
		_ = h.Close()
		return handlers.Handler{}, err
	}
	if staged != nil {
		if err := source.CommitLogin(); err != nil {
			_ = h.Close()
			return handlers.Handler{}, safeTUIAuthError(err)
		}
	}
	if err := ctx.Err(); err != nil {
		_ = h.Close()
		return handlers.Handler{}, err
	}

	return h, nil
}

func displayHost(endpoint string) string {
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" {
		return "(invalid endpoint)"
	}
	return u.Scheme + "://" + u.Host
}

func safeSessionError(err error) error {
	if errors.Is(err, auth.ErrTUIProfileChanged) {
		return safeTUIAuthError(err)
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	var e *sessionError
	if !errors.As(err, &e) {
		return console.ConnectionError("could not connect. Check the profile and try again")
	}
	switch {
	case strings.HasPrefix(e.message, "Host must"):
		return console.ConnectionError("set --host when using command-line credentials")
	case strings.HasPrefix(e.message, "One of"), strings.HasPrefix(e.message, "Only one of"):
		return console.ConnectionError("provide exactly one of --with-access-token, --with-client-creds, or --with-client-creds-file")
	case strings.HasPrefix(e.message, "Failed to get client credentials"):
		return console.ConnectionError("could not read client credentials. Check the JSON or credentials file")
	case strings.HasPrefix(e.message, "Failed to get access token"):
		return console.ConnectionError("could not use the access token. Check the token or log in again")
	case strings.HasPrefix(e.message, "Failed to validate TLS"):
		return console.ConnectionError("TLS verification failed. Check the endpoint certificate and profile TLS settings")
	case strings.HasPrefix(e.message, "Failed to connect"), strings.HasPrefix(e.message, "Failed to get the platform"):
		return console.ConnectionError("could not reach the platform. Check the profile endpoint and connection")
	case strings.HasPrefix(e.message, "No default profile set"):
		return console.ConnectionError("no profile selected; create a profile with otdfctl profile create")
	case e.warning:
		return console.ConnectionError("profile credentials are missing or expired. Log in or add client credentials")
	case strings.HasPrefix(e.message, "Failed to load profile"):
		return console.ConnectionError("could not load the selected profile. Check that it exists")
	case strings.HasPrefix(e.message, "Failed to authenticate"):
		return console.ConnectionError("authentication failed. Check the supplied credentials and platform configuration")
	default:
		return console.ConnectionError("could not connect. Check the selected profile and credentials")
	}
}

// Bound SDK initialization even though SDK discovery starts with Background.
// Runtime calls retain their own deadlines but are canceled with the session.
func tuiSessionInterceptor(session context.Context, initializing *atomic.Bool) connect.UnaryInterceptorFunc {
	return func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			if err := session.Err(); err != nil {
				return nil, err
			}
			var call context.Context
			var cancel context.CancelFunc
			if initializing.Load() {
				const initializationTimeout = 15 * time.Second
				call, cancel = context.WithTimeout(ctx, initializationTimeout)
			} else {
				call, cancel = context.WithCancel(ctx)
			}
			stop := context.AfterFunc(session, cancel)
			defer stop()
			defer cancel()
			return next(call, req)
		}
	}
}

func safeTUIAuthError(err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	if errors.Is(err, auth.ErrTUIProfileChanged) {
		return console.ConnectionError("profile changed during sign-in or refresh. Select it and try again")
	}
	if errors.Is(err, auth.ErrAccessTokenExpired) || errors.Is(err, auth.ErrRefreshTokenInvalid) {
		return console.ConnectionError("profile credentials are missing or expired. Log in again")
	}
	return console.ConnectionError("authentication failed. Check the profile and try again")
}
