package foobar_test

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/opentdf/platform/otdfctl/cmd"
	"github.com/opentdf/platform/otdfctl/cmd/foobar"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGreeting(t *testing.T) {
	t.Parallel()

	assert.Equal(t, "foobar: hello, world!", foobar.Greeting(""))
	assert.Equal(t, "foobar: hello, world!", foobar.Greeting("   "))
	assert.Equal(t, "foobar: hello, OpenTDF!", foobar.Greeting("OpenTDF"))
}

func TestFoobarCommand(t *testing.T) {
	t.Cleanup(func() {
		cmd.RootCmd.SetArgs(nil)
		cmd.RootCmd.SetOut(nil)
		cmd.RootCmd.SetErr(nil)
		_ = foobar.Cmd.PersistentFlags().Set("name", "world")
		_ = cmd.RootCmd.PersistentFlags().Set("json", "false")
	})

	t.Run("default greeting", func(t *testing.T) {
		var out bytes.Buffer
		cmd.RootCmd.SetOut(&out)
		cmd.RootCmd.SetErr(&out)
		cmd.RootCmd.SetArgs([]string{"foobar"})

		require.NoError(t, cmd.RootCmd.Execute())
		assert.Equal(t, "foobar: hello, world!\n", out.String())
	})

	t.Run("custom name", func(t *testing.T) {
		var out bytes.Buffer
		cmd.RootCmd.SetOut(&out)
		cmd.RootCmd.SetErr(&out)
		cmd.RootCmd.SetArgs([]string{"foobar", "--name", "Ryan"})

		require.NoError(t, cmd.RootCmd.Execute())
		assert.Equal(t, "foobar: hello, Ryan!\n", out.String())
	})

	t.Run("json output", func(t *testing.T) {
		var out bytes.Buffer
		cmd.RootCmd.SetOut(&out)
		cmd.RootCmd.SetErr(&out)
		cmd.RootCmd.SetArgs([]string{"foobar", "--name", "Alice", "--json"})

		require.NoError(t, cmd.RootCmd.Execute())

		var got foobar.Output
		require.NoError(t, json.Unmarshal(out.Bytes(), &got))
		assert.Equal(t, foobar.Output{
			Message: "foobar: hello, Alice!",
			Name:    "Alice",
		}, got)
	})

	t.Run("rejects unexpected positional args", func(t *testing.T) {
		var out bytes.Buffer
		cmd.RootCmd.SetOut(&out)
		cmd.RootCmd.SetErr(&out)
		cmd.RootCmd.SetArgs([]string{"foobar", "unexpected"})

		require.Error(t, cmd.RootCmd.Execute())
	})
}
