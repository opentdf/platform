package tui

import (
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

type toastLayout struct {
	text             string
	success          bool
	left, top, right int
}

func (m *model) layoutToast() toastLayout {
	text, success := m.activeToast()
	if text == "" || m.width < 18 || m.height < 9 {
		return toastLayout{}
	}
	prefix := "! "
	if success {
		prefix = "✓ "
	}
	// Each side has a margin, a border, and two cells of padding.
	text = ansi.Truncate(prefix+safeText(text), m.width-8, "…")
	width := ansi.StringWidth(text) + 8
	left := (m.width - width) / 2
	return toastLayout{text, success, left, (m.height - 3) / 2, left + width}
}

func (m *model) toastCovers(x, y int) bool {
	box := m.layoutToast()
	return x >= box.left && x < box.right && y >= box.top && y < box.top+3
}

func (box toastLayout) draw(lines []string, width int) {
	if box.text == "" {
		return
	}
	fill := lipgloss.Color("#FFD18A")
	if box.success {
		fill = "#86EBCB"
	}
	edge := lipgloss.NewStyle().Foreground(lipgloss.Color("#111827")).Background(fill)
	// Render the border as text so the ASCII profile emits no escape sequences.
	rule := strings.Repeat("─", ansi.StringWidth(box.text)+4)
	rows := [...]string{
		edge.Render("╭" + rule + "╮"),
		edge.Render("│  ") + edge.Bold(true).Render(box.text) + edge.Render("  │"),
		edge.Render("╰" + rule + "╯"),
	}
	for i, row := range rows {
		line := lines[box.top+i]
		// Keep the original styles on both sides. If a wide glyph straddles
		// either edge, leave a blank cell instead of shifting the rest of the row.
		left := fit(line, box.left)
		right := ansi.TruncateLeft(line, box.right, "")
		if ansi.StringWidth(right) > width-box.right {
			right = " " + ansi.TruncateLeft(line, box.right+1, "")
		}
		lines[box.top+i] = left + " " + row + " " + right
	}
}
