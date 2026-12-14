package common

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	osprofiles "github.com/opentdf/platform/otdfctl/internal/profilestore"
	"github.com/opentdf/platform/otdfctl/pkg/auth"
	"github.com/opentdf/platform/otdfctl/pkg/cli"
	"github.com/opentdf/platform/otdfctl/pkg/config"
	"github.com/opentdf/platform/otdfctl/pkg/handlers"
	"github.com/opentdf/platform/otdfctl/pkg/profiles"
	"github.com/opentdf/platform/sdk"
)

type sessionError struct {
	message       string
	cause         error
	warning       bool
	globalPrinter bool
}

func (e *sessionError) Error() string { return e.message }
func (e *sessionError) Unwrap() error { return e.cause }
func failure(message string, err error) error {
	return &sessionError{message: message, cause: err, globalPrinter: true}
}

func warning(message string) error {
	return &sessionError{message: message, warning: true}
}

func exitSessionError(c *cli.Cli, err error) {
	var e *sessionError
	if errors.As(err, &e) {
		if e.warning {
			c.ExitWithWarning(e.message)
			return
		}
		if e.globalPrinter {
			cli.ExitWithError(e.message, e.cause)
		} else {
			c.ExitWithError(e.message, e.cause)
		}
		return
	}
	c.ExitWithError("Unexpected error", err)
}

func profileProfiler(quiet bool) (*osprofiles.Profiler, error) {
	hasKeyring, err := osprofiles.HasGlobalStore(config.AppName, osprofiles.WithKeyringStore())
	if err != nil && !quiet {
		slog.Warn("could not determine whether any profiles were stored on the keyring, defaulting to filesystem")
	}
	if hasKeyring {
		if err := profiles.Migrate(profiles.ProfileDriverFileSystem, profiles.ProfileDriverKeyring); err != nil {
			return nil, failure(fmt.Sprintf("Error during profile migration from %s, to %s. %s cannot continue with profiles being stored within %s, please use the `profile migrate` command to manually migrate profiles", profiles.ProfileDriverKeyring, profiles.ProfileDriverFileSystem, config.AppName, profiles.ProfileDriverKeyring), err)
		}
	}
	p, err := profiles.CreateProfiler(profiles.ProfileDriverFileSystem)
	if err != nil {
		return nil, failure("Error creating profiler", err)
	}
	return p, nil
}

func loadProfile(name string, quiet bool) (*profiles.OtdfctlProfileStore, error) {
	p, err := profileProfiler(quiet)
	if err != nil {
		return nil, err
	}
	if name == "" {
		name = osprofiles.GetGlobalConfig(p).GetDefaultProfile()
	}
	if name == "" {
		return nil, warning(fmt.Sprintf("No default profile set. Use `%s profile create <profile> <endpoint>` to create a default profile.", config.AppName))
	}
	cp, err := profiles.LoadOtdfctlProfileStore(profiles.ProfileDriverFileSystem, name)
	if err != nil {
		return nil, &sessionError{message: "Failed to load profile: " + name, cause: err}
	}
	return cp, nil
}

type sessionFlags struct {
	profile, host, clientCreds, clientCredsFile, accessToken string
	insecure, hostSet                                        bool
	emptyCredentialFlags                                     int
}

func readSessionFlags(c *cli.Cli) sessionFlags {
	changed := func(name string) bool {
		flag := c.Cmd().Flag(name)
		return flag != nil && flag.Changed
	}
	f := sessionFlags{profile: c.Flags.GetOptionalString("profile"), host: c.Flags.GetOptionalString("host"), hostSet: changed("host"), insecure: c.Flags.GetOptionalBool("tls-no-verify")}
	// A supplied empty value still selects flag mode and conflicts with other credentials.
	credential := func(name string) string {
		value := c.Flags.GetOptionalString(name)
		if value == "" && changed(name) {
			f.emptyCredentialFlags++
		}
		return value
	}
	f.clientCreds = credential("with-client-creds")
	f.clientCredsFile = credential("with-client-creds-file")
	f.accessToken = credential("with-access-token")
	return f
}

func (f sessionFlags) ephemeral() bool {
	return f.hostSet || f.emptyCredentialFlags > 0 || f.host != "" || f.insecure || f.clientCreds != "" || f.clientCredsFile != "" || f.accessToken != ""
}

// resolveProfile is shared by CLI and console so credentials and flag precedence match.
//
//nolint:nestif // The two credential types require different parsing and validation.
func resolveProfile(f sessionFlags, selected string, quiet bool) (*profiles.OtdfctlProfileStore, error) {
	if !f.ephemeral() {
		if selected == "" {
			selected = f.profile
		}
		return loadProfile(selected, quiet)
	}
	authFlags := []string{"--with-access-token", "--with-client-creds", "--with-client-creds-file"}
	nonProfileFlags := append([]string{"--host", "--tls-no-verify"}, authFlags...)
	why := fmt.Errorf("when using global flags %s, profiles will not be used and all required flags must be set", cli.PrettyList(nonProfileFlags))
	if strings.TrimSpace(f.host) == "" {
		return nil, failure("Host must be set", why)
	}
	count := f.emptyCredentialFlags
	empty := f.emptyCredentialFlags > 0
	for _, v := range []string{f.accessToken, f.clientCreds, f.clientCredsFile} {
		if v != "" {
			count++
			empty = empty || strings.TrimSpace(v) == ""
		}
	}
	if count == 0 || (count == 1 && empty) {
		return nil, failure(fmt.Sprintf("One of %s must be set", cli.PrettyList(authFlags)), why)
	}
	if count > 1 {
		return nil, failure(fmt.Sprintf("Only one of %s must be set", cli.PrettyList(authFlags)), why)
	}
	cp, err := profiles.NewOtdfctlProfileStore(profiles.ProfileDriverMemory, &profiles.ProfileConfig{Name: "temp", Endpoint: f.host, TLSNoVerify: f.insecure}, true)
	if err != nil {
		return nil, failure("Failed to initialize in-memory profile", err)
	}
	var creds profiles.AuthCredentials
	if f.accessToken != "" {
		claims, err := auth.ParseClaimsJWT(f.accessToken)
		if err != nil {
			return nil, failure("Failed to get access token", err)
		}
		creds = profiles.AuthCredentials{AuthType: profiles.AuthTypeAccessToken, AccessToken: profiles.AuthCredentialsAccessToken{AccessToken: f.accessToken, Expiration: claims.Expiration}}
	} else {
		var cc auth.ClientCredentials
		if f.clientCreds != "" {
			cc, err = auth.GetClientCredsFromJSON([]byte(f.clientCreds))
		} else {
			cc, err = auth.GetClientCredsFromFile(f.clientCredsFile)
		}
		if err != nil {
			return nil, failure("Failed to get client credentials", err)
		}
		if strings.TrimSpace(cc.ClientID) == "" || strings.TrimSpace(cc.ClientSecret) == "" {
			return nil, failure("Failed to get client credentials", auth.ErrClientCredentialsNotFound)
		}
		creds = profiles.AuthCredentials{AuthType: profiles.AuthTypeClientCredentials, ClientID: cc.ClientID, ClientSecret: cc.ClientSecret, Scopes: cc.Scopes}
	}
	if err = cp.SetAuthCredentials(creds); err != nil {
		message := "Failed to set client credentials"
		if f.accessToken != "" {
			message = "Failed to set access token"
		}
		return nil, failure(message, err)
	}
	return cp, nil
}

func setupHandler(ctx context.Context, cp *profiles.OtdfctlProfileStore, ephemeral bool, hooks ...handlers.Hook) (handlers.Handler, error) {
	return setupHandlerWithValidation(ctx, cp, ephemeral, auth.ValidateProfileAuthCredentials, hooks...)
}

func setupHandlerWithValidation(ctx context.Context, cp *profiles.OtdfctlProfileStore, ephemeral bool, validate func(context.Context, *profiles.OtdfctlProfileStore) error, hooks ...handlers.Hook) (handlers.Handler, error) {
	if err := validate(ctx, cp); err != nil {
		endpoint := cp.GetEndpoint()
		var certErr *tls.CertificateVerificationError
		switch {
		case errors.As(err, &certErr):
			return handlers.Handler{}, failure(fmt.Sprintf("Failed to validate TLS certificates served at '%s'. Caution: if host is correct and insecure certificates should be dangerously trusted, use '--tls-no-verify'", endpoint), nil)
		case errors.Is(err, sdk.ErrPlatformUnreachable):
			return handlers.Handler{}, failure(fmt.Sprintf("Failed to connect to the platform. Is the platform accepting connections at '%s'?", endpoint), nil)
		case errors.Is(err, sdk.ErrPlatformConfigFailed):
			return handlers.Handler{}, failure(fmt.Sprintf("Failed to get the platform configuration. Is the platform serving a well-known configuration at '%s'?", endpoint), nil)
		case ephemeral:
			return handlers.Handler{}, failure("Failed to authenticate with flag-provided client credentials.", err)
		case errors.Is(err, auth.ErrProfileCredentialsNotFound):
			return handlers.Handler{}, warning("Profile missing credentials. Please login or add client credentials.")
		case errors.Is(err, auth.ErrRefreshTokenInvalid):
			return handlers.Handler{}, warning("Your session has expired. Please login again.")
		case errors.Is(err, auth.ErrAccessTokenExpired):
			return handlers.Handler{}, warning("Access token expired and could not be refreshed. Please login or add flag-provided credentials.")
		case errors.Is(err, auth.ErrAccessTokenNotFound):
			return handlers.Handler{}, warning("No access token found. Please login or add flag-provided credentials.")
		default:
			return handlers.Handler{}, failure("Failed to get access token.", err)
		}
	}
	opts := []handlers.HandlerOption{handlers.WithProfile(cp)}
	if len(hooks) > 0 {
		opts = append(opts, handlers.WithHook(hooks...))
	}
	h, err := handlers.New(opts...)
	if err != nil {
		return handlers.Handler{}, failure("Unexpected error", err)
	}
	return h, nil
}
