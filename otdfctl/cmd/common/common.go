package common

import (
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"

	"github.com/evertras/bubble-table/table"
	osprofiles "github.com/opentdf/platform/otdfctl/internal/profilestore"
	"github.com/opentdf/platform/otdfctl/pkg/auth"
	"github.com/opentdf/platform/otdfctl/pkg/cli"
	"github.com/opentdf/platform/otdfctl/pkg/config"
	"github.com/opentdf/platform/otdfctl/pkg/handlers"
	"github.com/opentdf/platform/otdfctl/pkg/profiles"
	"github.com/opentdf/platform/sdk"
	"github.com/spf13/cobra"
)

var profileOutputFormat = profiles.OutputStyled

func shouldUseProfileJSONOutput() bool {
	return profileOutputFormat == profiles.OutputJSON
}

func applyOutputFormatPreference(c *cli.Cli, store *profiles.OtdfctlProfileStore) {
	if store == nil {
		return
	}

	profileOutputFormat = profiles.NormalizeOutputFormat(store.GetOutputFormat())
	if shouldUseProfileJSONOutput() {
		c.SetJSONOutput(true)
	}
}

// InitProfile initializes the profile store and loads the profile specified in the flags
// if onlyNew is set to true, a new profile will be created and returned
// returns the profile and the current profile store
func InitProfile(c *cli.Cli) *profiles.OtdfctlProfileStore {
	var err error
	profileName := c.Flags.GetOptionalString("profile")

	hasKeyringStore, err := osprofiles.HasGlobalStore(config.AppName, osprofiles.WithKeyringStore())
	if err != nil {
		slog.Warn("could not determine whether any profiles were stored on the keyring, defaulting to filesystem",
			slog.Any("error", err),
		)
	}
	if hasKeyringStore {
		slog.Debug("keyring store still active, migrating profiles to filesystem")
		err := profiles.Migrate(profiles.ProfileDriverFileSystem, profiles.ProfileDriverKeyring)
		if err != nil {
			cli.ExitWithError(fmt.Sprintf("Error during profile migration from %s, to %s. %s cannot continue with profiles being stored within %s, please use the `profile migrate` command to manually migrate profiles", profiles.ProfileDriverKeyring, profiles.ProfileDriverFileSystem, config.AppName, profiles.ProfileDriverKeyring), err)
		}
	}

	profiler, err := profiles.CreateProfiler(profiles.ProfileDriverFileSystem)
	if err != nil {
		cli.ExitWithError("Error creating profiler", err)
	}

	if profileName == "" {
		profileName = osprofiles.GetGlobalConfig(profiler).GetDefaultProfile()
		if profileName == "" {
			c.ExitWithWarning(fmt.Sprintf("No default profile set. Use `%s profile create <profile> <endpoint>` to create a default profile.", config.AppName))
		}
	}

	slog.Debug("using profile", slog.String("profile", profileName))

	// load profile
	store, err := profiles.LoadOtdfctlProfileStore(profiles.ProfileDriverFileSystem, profileName)
	if err != nil {
		c.ExitWithError("Failed to load profile: "+profileName, err)
	}

	applyOutputFormatPreference(c, store)

	return store
}

// instantiates a new handler with authentication via client credentials
// TODO make this a preRun hook
//
// NewHandler resolves the current profile from cli flags, validates
// credentials, and returns a Handler ready for use. Extension points that
// need to inject SDK options based on the resolved profile — for example,
// interceptors that a downstream CLI wants attached to every SDK call — can
// pass one or more handlers.Hook values, which run in order after profile
// resolution and before the underlying SDK is built.
//
//nolint:nestif // separate refactor [https://github.com/opentdf/otdfctl/issues/383]
func NewHandler(c *cli.Cli, hooks ...handlers.Hook) handlers.Handler {
	ctx, cancel := auth.NewInitializationContext(c.Context())
	defer cancel()
	// if global flags are set then validate and create a temporary profile in memory
	var cp *profiles.OtdfctlProfileStore

	// Non-profile flags
	host := c.Flags.GetOptionalString("host")
	tlsNoVerify := c.Flags.GetOptionalBool("tls-no-verify")
	withClientCreds := c.Flags.GetOptionalString("with-client-creds")
	withClientCredsFile := c.Flags.GetOptionalString("with-client-creds-file")
	withAccessToken := c.Flags.GetOptionalString("with-access-token")
	var inMemoryProfile bool

	authFlags := []string{"--with-access-token", "--with-client-creds", "--with-client-creds-file"}
	nonProfileFlags := append([]string{"--host", "--tls-no-verify"}, authFlags...)
	hasNonProfileFlags := host != "" || tlsNoVerify || withClientCreds != "" || withClientCredsFile != "" || withAccessToken != ""

	//nolint:nestif // nested if statements are necessary for validation
	if hasNonProfileFlags {
		err := fmt.Errorf("when using global flags %s, profiles will not be used and all required flags must be set", cli.PrettyList(nonProfileFlags))

		// host must be set
		if host == "" {
			cli.ExitWithError("Host must be set", err)
		}

		authFlagsCounter := 0
		if withAccessToken != "" {
			authFlagsCounter++
		}
		if withClientCreds != "" {
			authFlagsCounter++
		}
		if withClientCredsFile != "" {
			authFlagsCounter++
		}
		if authFlagsCounter == 0 {
			cli.ExitWithError(fmt.Sprintf("One of %s must be set", cli.PrettyList(authFlags)), err)
		} else if authFlagsCounter > 1 {
			cli.ExitWithError(fmt.Sprintf("Only one of %s must be set", cli.PrettyList(authFlags)), err)
		}

		inMemoryProfile = true
		config := profiles.ProfileConfig{
			Name:        "temp",
			Endpoint:    host,
			TLSNoVerify: tlsNoVerify,
		}
		cp, err = profiles.NewOtdfctlProfileStore(profiles.ProfileDriverMemory, &config, true)
		if err != nil {
			cli.ExitWithError("Failed to initialize in-memory profile", err)
		}

		// get credentials from flags
		if withAccessToken != "" {
			claims, err := auth.ParseClaimsJWT(withAccessToken)
			if err != nil {
				cli.ExitWithError("Failed to get access token", err)
			}

			if err := cp.SetAuthCredentials(profiles.AuthCredentials{
				AuthType: profiles.AuthTypeAccessToken,
				AccessToken: profiles.AuthCredentialsAccessToken{
					AccessToken: withAccessToken,
					Expiration:  claims.Expiration,
				},
			}); err != nil {
				cli.ExitWithError("Failed to set access token", err)
			}
		} else {
			var cc auth.ClientCredentials
			if withClientCreds != "" {
				cc, err = auth.GetClientCredsFromJSON([]byte(withClientCreds))
			} else if withClientCredsFile != "" {
				cc, err = auth.GetClientCredsFromFile(withClientCredsFile)
			}
			if err != nil {
				cli.ExitWithError("Failed to get client credentials", err)
			}

			// add credentials to the temporary profile
			if err := cp.SetAuthCredentials(profiles.AuthCredentials{
				AuthType:     profiles.AuthTypeClientCredentials,
				ClientID:     cc.ClientID,
				ClientSecret: cc.ClientSecret,
				Scopes:       cc.Scopes,
			}); err != nil {
				cli.ExitWithError("Failed to set client credentials", err)
			}

			applyOutputFormatPreference(c, cp)
		}
	} else {
		cp = InitProfile(c)
	}

	if err := auth.ValidateProfileAuthCredentials(ctx, cp); err != nil {
		endpoint := cp.GetEndpoint()
		var certErr *tls.CertificateVerificationError
		if errors.As(err, &certErr) {
			cli.ExitWithError(fmt.Sprintf("Failed to validate TLS certificates served at '%s'. Caution: if host is correct and insecure certificates should be dangerously trusted, use '--tls-no-verify'", endpoint), err)
		}
		if errors.Is(err, sdk.ErrPlatformUnreachable) {
			cli.ExitWithError(fmt.Sprintf("Failed to connect to the platform. Is the platform accepting connections at '%s'?", endpoint), err)
		}
		if errors.Is(err, sdk.ErrPlatformConfigFailed) {
			cli.ExitWithError(fmt.Sprintf("Failed to get the platform configuration. Is the platform serving a well-known configuration at '%s'?", endpoint), err)
		}
		if inMemoryProfile {
			cli.ExitWithError("Failed to authenticate with flag-provided client credentials.", err)
		}
		if errors.Is(err, auth.ErrProfileCredentialsNotFound) {
			cli.ExitWithWarning("Profile missing credentials. Please login or add client credentials.")
		}

		if errors.Is(err, auth.ErrRefreshTokenInvalid) {
			cli.ExitWithWarning("Your session has expired. Please login again.")
		}
		if errors.Is(err, auth.ErrAccessTokenExpired) {
			cli.ExitWithWarning("Access token expired and could not be refreshed. Please login or add flag-provided credentials.")
		}
		if errors.Is(err, auth.ErrAccessTokenNotFound) {
			cli.ExitWithWarning("No access token found. Please login or add flag-provided credentials.")
		}
		cli.ExitWithError("Failed to get access token.", err)
	}

	opts := []handlers.HandlerOption{handlers.WithProfile(cp), handlers.WithSDKOpts(auth.InitializationSDKOptions(ctx)...)}
	if len(hooks) > 0 {
		opts = append(opts, handlers.WithHook(hooks...))
	}
	h, err := handlers.New(opts...)
	if err != nil {
		cli.ExitWithError("Unexpected error", err)
	}
	return h
}

// HandleSuccess prints a success message according to the configured format (styled table or JSON)
func HandleSuccess(command *cobra.Command, id string, t table.Model, policyObject interface{}) {
	c := cli.New(command, []string{})
	jsonFlag := c.Flags.GetOptionalBool("json")
	if jsonFlag || shouldUseProfileJSONOutput() {
		c.SetJSONOutput(true)
		c.ExitWithJSON(policyObject, cli.ExitCodeSuccess)
	}
	cli.PrintSuccessTable(command, id, t)
}
