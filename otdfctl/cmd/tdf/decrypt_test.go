package tdf

import (
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAssertionCheckFlags(t *testing.T) {
	flagDoc := decryptDoc.GetDocFlag("no-verify-assertions")

	for _, tc := range []struct {
		name        string
		args        []string
		wantDisable bool
		wantEnable  bool
	}{
		{
			name:        "flag omitted",
			args:        nil,
			wantDisable: false,
			wantEnable:  false,
		},
		{
			name:        "flag bare",
			args:        []string{"--no-verify-assertions"},
			wantDisable: true,
			wantEnable:  false,
		},
		{
			name:        "flag explicitly true",
			args:        []string{"--no-verify-assertions=true"},
			wantDisable: true,
			wantEnable:  false,
		},
		{
			name:        "flag explicitly false",
			args:        []string{"--no-verify-assertions=false"},
			wantDisable: false,
			wantEnable:  true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := &cobra.Command{Use: "decrypt"}
			cmd.Flags().Bool(flagDoc.Name, flagDoc.DefaultAsBool(), flagDoc.Description)
			require.NoError(t, cmd.ParseFlags(tc.args))

			gotDisable, gotEnable := assertionCheckFlags(cmd)
			assert.Equal(t, tc.wantDisable, gotDisable)
			assert.Equal(t, tc.wantEnable, gotEnable)
		})
	}
}
