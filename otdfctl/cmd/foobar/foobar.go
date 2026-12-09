package foobar

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/opentdf/platform/otdfctl/pkg/man"
	"github.com/spf13/cobra"
)

const defaultName = "world"

var (
	foobarDoc = man.Docs.GetDoc("foobar")

	// Cmd is the root foobar command, exported so downstream CLIs can extend it.
	Cmd = &foobarDoc.Command
)

// Output is the structured JSON output for the foobar command.
type Output struct {
	Message string `json:"message"`
	Name    string `json:"name"`
}

// NormalizeName returns name trimmed, or "world" when empty.
func NormalizeName(name string) string {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return defaultName
	}
	return trimmed
}

// Greeting formats the default foobar greeting for name.
func Greeting(name string) string {
	return fmt.Sprintf("foobar: hello, %s!", NormalizeName(name))
}

// InitCommands registers flags and the default handler on Cmd.
func InitCommands() {
	nameFlag := foobarDoc.GetDocFlag("name")
	Cmd.PersistentFlags().StringP(
		nameFlag.Name,
		nameFlag.Shorthand,
		nameFlag.Default,
		nameFlag.Description,
	)

	Cmd.RunE = runFoobar
}

func runFoobar(cmd *cobra.Command, _ []string) error {
	name, err := cmd.Flags().GetString("name")
	if err != nil {
		return fmt.Errorf("failed to read --name flag: %w", err)
	}

	resolved := NormalizeName(name)
	msg := Greeting(resolved)

	jsonOut := false
	if cmd.Flags().Lookup("json") != nil {
		jsonOut, err = cmd.Flags().GetBool("json")
		if err != nil {
			return fmt.Errorf("failed to read --json flag: %w", err)
		}
	}

	if jsonOut {
		enc := json.NewEncoder(cmd.OutOrStdout())
		return enc.Encode(Output{
			Message: msg,
			Name:    resolved,
		})
	}

	cmd.Println(msg)
	return nil
}
