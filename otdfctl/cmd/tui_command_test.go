package cmd

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestConsoleCommandRouting(t *testing.T) {
	for _, test := range []struct {
		args []string
		name string
	}{
		{[]string{"tui"}, "tui"},
		{[]string{"policy", "tui"}, "tui"},
		{[]string{"interactive"}, "interactive"},
		{[]string{"i"}, "interactive"},
	} {
		t.Run(test.args[0]+"/"+test.name, func(t *testing.T) {
			command, remaining, err := RootCmd.Find(test.args)
			require.NoError(t, err)
			require.Empty(t, remaining)
			require.Equal(t, test.name, command.Name())
			require.NotNil(t, command.RunE)
			require.Nil(t, command.Run)
			require.NoError(t, command.Args(command, nil))
			require.Error(t, command.Args(command, []string{"extra"}))
		})
	}
}
