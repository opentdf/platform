package common

import (
	"github.com/evertras/bubble-table/table"
	"github.com/opentdf/platform/otdfctl/pkg/cli"
	"github.com/opentdf/platform/otdfctl/pkg/handlers"
	"github.com/opentdf/platform/otdfctl/pkg/profiles"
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

// InitProfile selects a profile, retaining the command-line exit behavior.
func InitProfile(c *cli.Cli) *profiles.OtdfctlProfileStore {
	cp, err := loadProfile(c.Flags.GetOptionalString("profile"), false)
	if err != nil {
		exitSessionError(c, err)
		return nil
	}
	applyOutputFormatPreference(c, cp)
	return cp
}

// NewHandler creates an authenticated handler with the CLI's usual exit behavior.
func NewHandler(c *cli.Cli, hooks ...handlers.Hook) handlers.Handler {
	flags := readSessionFlags(c)
	cp, err := resolveProfile(flags, "", false)
	if err != nil {
		exitSessionError(c, err)
		return handlers.Handler{}
	}
	if !flags.ephemeral() || flags.accessToken == "" {
		applyOutputFormatPreference(c, cp)
	}
	h, err := setupHandler(c.Context(), cp, flags.ephemeral(), hooks...)
	if err != nil {
		exitSessionError(c, err)
		return handlers.Handler{}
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
