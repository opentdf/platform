package tdf

import (
	"io"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidateDecryptFlags(t *testing.T) {
	for _, tc := range []struct {
		name      string
		args      []string
		wantError bool
	}{
		{name: "omitted"},
		{name: "empty equals", args: []string{"--with-assertion-verification-keys="}, wantError: true},
		{name: "empty argument with explicit disable", args: []string{"--no-verify-assertions", "--with-assertion-verification-keys", ""}, wantError: true},
		{name: "empty with explicit enable", args: []string{"--no-verify-assertions=false", "--with-assertion-verification-keys="}, wantError: true},
		{name: "nonempty", args: []string{"--with-assertion-verification-keys=keys.json"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			cmd := &cobra.Command{Use: "decrypt", PreRunE: validateDecryptFlags, Run: func(*cobra.Command, []string) { called = true }, SilenceErrors: true, SilenceUsage: true}
			cmd.SetOut(io.Discard)
			cmd.SetErr(io.Discard)
			cmd.Flags().String("with-assertion-verification-keys", "", "")
			cmd.Flags().Bool("no-verify-assertions", false, "")
			cmd.SetArgs(tc.args)
			err := cmd.Execute()
			if tc.wantError {
				require.ErrorContains(t, err, "requires a non-empty path")
				assert.False(t, called)
			} else {
				require.NoError(t, err)
				assert.True(t, called)
			}
		})
	}
}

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
