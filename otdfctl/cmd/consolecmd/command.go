// Package consolecmd creates command entry points for the policy console.
package consolecmd

import (
	"github.com/opentdf/platform/otdfctl/cmd/common"
	"github.com/opentdf/platform/otdfctl/pkg/cli"
	"github.com/opentdf/platform/otdfctl/pkg/man"
	"github.com/opentdf/platform/otdfctl/tui"
	"github.com/spf13/cobra"
)

// New constructs a command without resolving credentials before the TUI starts.
func New(key string) *cobra.Command {
	doc := man.Docs.GetCommand(key)
	doc.RunE = func(cmd *cobra.Command, args []string) error {
		return tui.Run(cmd.Context(), common.NewTUIConnector(cli.New(cmd, args)))
	}
	return &doc.Command
}
