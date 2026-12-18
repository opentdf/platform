package tui

import (
	"context"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
	"github.com/opentdf/platform/otdfctl/pkg/handlers"
	"github.com/opentdf/platform/otdfctl/tui/console"
	"github.com/stretchr/testify/require"
)

func TestValuePickerAddsExactValuesWithoutSubmitting(t *testing.T) {
	m, _ := setupModel(t)
	const manual = "https://manual.test/attr/a/value/b"
	const first = "https://example.test/attr/clearance/value/secret"
	m.snapshot.Nodes["v"].FQN = first
	const second = "https://other.test/attr/team/value/Secret"
	m.snapshot.Nodes["other"] = &console.Node{Kind: "value", FQN: second}
	m.snapshot.Nodes["dup"] = m.snapshot.Nodes["other"]
	m.query = "unrelated"
	chars(m, "t")
	chars(m, "alex")
	key(m, tea.KeyTab)
	chars(m, "read")
	key(m, tea.KeyTab)
	chars(m, manual+",")
	require.Equal(t, 2, strings.Count(ansi.Strip(m.View()), "ctrl+f"))
	key(m, tea.KeyCtrlF)
	view := ansi.Strip(m.View())
	require.Contains(t, view, first)
	require.Equal(t, 1, strings.Count(view, second))
	key(m, tea.KeyDown)
	require.Nil(t, key(m, tea.KeyCtrlS))
	require.Nil(t, key(m, tea.KeyEnter))
	require.Equal(t, manual+","+second, m.decisionFields[2])
	for field := range 2 {
		m.decisionField = field
		key(m, tea.KeyCtrlF)
		chars(m, "CLEARANCE")
		require.NotContains(t, ansi.Strip(m.View()), second)
		require.Nil(t, key(m, tea.KeyEnter))
		require.Equal(t, 2, m.decisionField)
		require.False(t, m.loading)
	}
	require.Equal(t, "unrelated", m.query)
	m.deps.evaluate = func(_ context.Context, _ *handlers.Handler, entity, action string, values []string, _ *console.Snapshot) ([]string, error) {
		require.Equal(t, "alex", entity)
		require.Equal(t, "read", action)
		require.Equal(t, []string{manual, second, first}, values)
		return []string{"Decision: DENY"}, nil
	}
	run(t, m, key(m, tea.KeyEnter))
	require.Equal(t, modeResults, m.mode)
}

func TestValuePickerRequiresVisibleSelection(t *testing.T) {
	m, _ := setupModel(t)
	fqn := "https://" + strings.Repeat("longdomain.", 16) + "example.test/attr/team/value/blue"
	m.snapshot.Nodes["v"].FQN = fqn
	chars(m, "t")
	m.Update(tea.WindowSizeMsg{Width: 40, Height: 10})
	key(m, tea.KeyCtrlF)
	require.Contains(t, ansi.Strip(m.View()), "Resize")
	require.Nil(t, key(m, tea.KeyEnter))
	require.Empty(t, m.decisionFields[2])
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 10})
	view := ansi.Strip(m.View())
	require.Contains(t, view, "› https://longdomain.")
	require.Contains(t, view, "/value/blue")
	require.Nil(t, key(m, tea.KeyEnter))
	require.Equal(t, fqn, m.decisionFields[2])
}

func TestValuePickerCancelEmptyAndStale(t *testing.T) {
	m, _ := setupModel(t)
	chars(m, "t")
	m.decisionField = 2
	m.decisionFields = [3]string{"alex", "read", "https://manual.test/attr/a/value/b"}
	before := m.decisionFields
	m.snapshot.Nodes["v"].FQN = "https://example.test/attr/team/value/blue"
	key(m, tea.KeyCtrlF)
	chars(m, "missing")
	require.Nil(t, key(m, tea.KeyEnter))
	require.Contains(t, ansi.Strip(m.View()), "No matching values")
	key(m, tea.KeyEsc)
	require.Equal(t, before, m.decisionFields)
	require.Equal(t, 2, m.decisionField)
	require.Equal(t, modeDecision, m.mode)
	m.snapshot.Nodes["v"].Kind = "attribute"
	for _, bad := range []string{"", "https://example.test/attr/a", "http://example.test/attr/a/value/b", "https://user@host/attr/a/value/b", "https://example.test/attr/a/value/b?token=x", "https://example.test/attr/a/value/b\x1b[0m"} {
		m.snapshot.Nodes[bad] = &console.Node{Kind: "value", FQN: bad}
	}
	key(m, tea.KeyCtrlF)
	require.Contains(t, ansi.Strip(m.View()), "No value FQNs loaded")
	require.Nil(t, key(m, tea.KeyEnter))
	key(m, tea.KeyEsc)
	require.Equal(t, before, m.decisionFields)
	run(t, m, m.reload())
	m.snapshot.Nodes["v"].FQN = "https://example.test/attr/team/value/blue"
	key(m, tea.KeyCtrlF)
	run(t, m, m.reload())
	require.Nil(t, key(m, tea.KeyEnter))
	require.Equal(t, before, m.decisionFields)
	key(m, tea.KeyCtrlF)
	run(t, m, key(m, tea.KeyCtrlP))
	require.Nil(t, m.picker)
	require.Empty(t, m.decisionFields)
}
