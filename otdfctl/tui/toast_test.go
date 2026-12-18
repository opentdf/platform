package tui

import (
	"strings"
	"testing"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"github.com/stretchr/testify/require"
)

func TestToastFrame(t *testing.T) {
	m, _ := setupModel(t)
	m.deps.clipboard = clipboardFunc(func(string) error { return nil })
	m.width, m.height = 91, 20
	m.status = "Inventory warning"
	before := m.View()
	chars(m, "y")
	active := strings.Split(m.View(), "\n")
	require.Len(t, active, m.height)
	const center = " │  ✓ Copied ID: n-id  │ "
	x, y := (m.width-ansi.StringWidth(center))/2, (m.height-3)/2
	for i, line := range strings.Split(before, "\n") {
		require.Equal(t, m.width, ansi.StringWidth(active[i]))
		if i < y || i >= y+3 {
			require.Equal(t, line, active[i])
		}
	}
	require.Equal(t, center, ansi.Strip(ansi.Cut(active[y+1], x, x+ansi.StringWidth(center))))
	require.Contains(t, ansi.Strip(active[y]), " ╭─")
	require.Contains(t, ansi.Strip(active[y+2]), "─╯ ")
	require.True(t, m.toastCovers(x, y))
	require.False(t, m.toastCovers(x-1, y))
	require.False(t, m.toastCovers(x+ansi.StringWidth(center), y))
	require.False(t, m.toastCovers(x, y+3))
	m.Update(toastExpiry{m.toastID, m.status})
	require.Equal(t, before, m.View())
	require.False(t, m.toastCovers(x, y))

	m.deps.clipboard = nil
	chars(m, "y")
	require.Contains(t, ansi.Strip(m.View()), "│  ! Could not copy ID to the clipboard.  │")
}

func TestToastCompactAndUnicode(t *testing.T) {
	m, _ := setupModel(t)
	m.deps.clipboard = clipboardFunc(func(string) error { return nil })
	m.selectedNode().ID = strings.Repeat("界", 24)
	chars(m, "y")
	for _, size := range [][2]int{{17, 9}, {40, 8}, {18, 9}, {33, 12}, {34, 13}} {
		m.width, m.height = size[0], size[1]
		lines := strings.Split(ansi.Strip(m.View()), "\n")
		require.Len(t, lines, m.height)
		for _, line := range lines {
			require.Equal(t, m.width, ansi.StringWidth(line))
		}
		if m.width < 18 || m.height < 9 {
			require.Contains(t, lines[m.height-2], "Copied ID:")
			require.False(t, m.toastCovers(m.width/2, m.height/2))
		} else {
			require.Contains(t, lines[(m.height-1)/2], "✓ Copied")
			require.Contains(t, lines[(m.height-1)/2], "…")
			require.NotContains(t, lines[m.height-2], "Copied")
		}
	}
}

func TestToastNoColor(t *testing.T) {
	if lipgloss.ColorProfile().Name() != "Ascii" {
		t.Skip("requires NO_COLOR=1")
	}
	for _, text := range []string{"✓ Copied ID: n-id", "! Failed"} {
		width := ansi.StringWidth(text) + 8
		blank := strings.Repeat(" ", width)
		lines := []string{blank, blank, blank}
		box := toastLayout{text: text, success: strings.HasPrefix(text, "✓"), right: width}
		box.draw(lines, width)
		for _, line := range lines {
			require.NotContains(t, line, "\x1b")
		}
		require.Equal(t, " │  "+text+"  │ ", lines[1])
	}
}

func TestToastPreservesStyledWideRows(t *testing.T) {
	line := "\x1b[31m" + strings.Repeat("界", 16) + "\x1b[0m"
	lines := []string{line, line, line}
	box := toastLayout{text: "! Failed", left: 7, right: 23}
	box.draw(lines, 32)
	for _, row := range lines {
		require.Equal(t, 32, ansi.StringWidth(row))
		require.True(t, strings.HasPrefix(row, "\x1b[31m界界界\x1b[0m "))
		require.True(t, strings.HasSuffix(row, " \x1b[31m界界界界\x1b[0m"))
	}
	require.Equal(t, "界界界  │  ! Failed  │  界界界界", ansi.Strip(lines[1]))
}
