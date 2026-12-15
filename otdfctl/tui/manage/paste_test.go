package manage

import (
	tea "github.com/charmbracelet/bubbletea"
	"github.com/opentdf/platform/otdfctl/tui/console"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestEditorPasteStaysWithFocusedField(t *testing.T) {
	e, err := New("create:provider", nil, &console.Snapshot{})
	require.NoError(t, err)
	drainForm(e, e.Init())
	for _, value := range []string{"example", "vault"} {
		drainForm(e, e.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(value)}))
		drainForm(e, e.Update(tea.KeyMsg{Type: tea.KeyEnter}))
	}
	require.Nil(t, e.Update(tea.KeyMsg{Type: tea.KeyCtrlV}), "must not schedule a clipboard read")
	const config = `{"token":"never-print-this"}`
	drainForm(e, e.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(config), Paste: true}))
	require.Equal(t, config, e.plan.(*registryPlan).config)
	require.NotContains(t, e.View(), "never-print-this")
}
