package cmd

import (
	"github.com/opentdf/platform/otdfctl/cmd/consolecmd"
	"github.com/spf13/cobra"
)

func newInteractiveCmd() *cobra.Command { return consolecmd.New("interactive") }
