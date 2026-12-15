package tui

import (
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
	"github.com/stretchr/testify/require"
)

func TestHelpLimitTracksWrappedContent(t *testing.T) {
	m, _ := setupModel(t)
	m.mode, m.width, m.height = modeHelp, 80, 8
	wide := m.helpLimit()
	m.width = 38
	m.modalOffset = m.helpLimit()
	require.Greater(t, m.modalOffset, wide)
	lines := strings.Split(ansi.Strip(m.View()), "\n")
	require.Equal(t, "Incomplete inventory disables writes.", strings.TrimSpace(lines[m.height-3]))
	m.height = 100
	require.Zero(t, m.helpLimit())
	m.height = 4
	require.Zero(t, m.helpLimit())
}
