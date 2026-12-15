package tui

import (
	"encoding/base64"
	"io"
	"os"
	"strings"
	"time"

	"github.com/atotto/clipboard"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
	"github.com/opentdf/platform/otdfctl/tui/console"
	"golang.org/x/term"
)

type clipboardWriter interface{ WriteText(string) error }

type clipboardFunc func(string) error

func (f clipboardFunc) WriteText(text string) error { return f(text) }

type osc52Clipboard struct{ terminal io.Writer }

func systemClipboard() clipboardWriter {
	var terminal io.Writer
	if term.IsTerminal(int(os.Stdout.Fd())) {
		terminal = os.Stdout
	}
	return selectClipboard(os.Getenv, terminal, clipboardFunc(clipboard.WriteAll))
}

func selectClipboard(env func(string) string, terminal io.Writer, native clipboardWriter) clipboardWriter {
	if env("SSH_TTY") == "" && env("SSH_CONNECTION") == "" && env("SSH_CLIENT") == "" {
		return native
	}
	if terminal == nil {
		return nil
	}
	return osc52Clipboard{terminal}
}

// Write the whole OSC 52 request in one operation, never raw resource text.
func (c osc52Clipboard) WriteText(text string) error {
	sequence := "\x1b]52;c;" + base64.StdEncoding.EncodeToString([]byte(text)) + "\a"
	n, err := io.WriteString(c.terminal, sequence)
	if err == nil && n != len(sequence) {
		return io.ErrShortWrite
	}
	return err
}

type copyField struct{ label, text string }

func primaryOrAlternate(n *console.Node, alternate bool) copyField {
	field := copyField{"ID", strings.TrimSpace(safeText(n.ID))}
	if alternate {
		if fqn := console.ResourceURL(n.FQN); fqn != "" {
			field = copyField{"FQN", fqn}
		} else if uri := console.ResourceURL(n.KASURI); uri != "" {
			field = copyField{"URI", uri}
		}
	}
	return field
}

func (m *model) copySelection(alternate bool) tea.Cmd {
	if m.loading || m.mode != modeBrowse {
		return nil
	}
	n := m.selectedNode()
	if n == nil || m.selectionLost {
		return m.toast("Select an item to copy.")
	}
	return m.writeClipboard(primaryOrAlternate(n, alternate))
}

func (m *model) writeClipboard(field copyField) tea.Cmd {
	if field.text == "" {
		return m.toast("No " + field.label + " available for this item.")
	}
	if m.deps.clipboard == nil || m.deps.clipboard.WriteText(field.text) != nil {
		return m.toast("Could not copy " + field.label + " to the clipboard.")
	}
	preview := field.text
	if field.label == "URI" {
		preview = safeEndpoint(preview)
	}
	return m.toast("Copied " + field.label + ": " + ansi.Truncate(shortIDs(preview), 48, "…"))
}

type toastExpiry struct {
	id     uint64
	notice string
}

func (m *model) toast(text string) tea.Cmd {
	m.operationNotice(text)
	m.toastID++
	expiry := toastExpiry{m.toastID, text}
	return tea.Tick(2*time.Second, func(time.Time) tea.Msg { return expiry })
}

func (m *model) toggleMouse() tea.Cmd {
	if m.loading {
		return nil
	}
	m.mouseDisabled = !m.mouseDisabled
	if m.mouseDisabled {
		m.operationNotice("Mouse off · select terminal text · m to enable clicks")
		return tea.DisableMouse
	}
	m.operationNotice("Mouse on · click a field to copy")
	return tea.EnableMouseCellMotion
}

type copyPress struct {
	x, y  int
	node  *console.Node
	field copyField
}

// Require a left press and matching release with no intervening motion or
// model updates. X10 terminals don't report which button was released.
func (m *model) handleMouse(msg tea.MouseMsg) tea.Cmd {
	start := m.pressed
	m.pressed = nil
	if m.mouseDisabled || m.mode != modeBrowse || m.loading || m.selectionLost || msg.Alt || msg.Ctrl || msg.Shift {
		return nil
	}
	switch msg.Action {
	case tea.MouseActionPress:
		if msg.Button == tea.MouseButtonLeft {
			m.pressed = m.copyAt(msg.X, msg.Y)
		}
	case tea.MouseActionRelease:
		if start != nil && (msg.Button == tea.MouseButtonLeft || msg.Button == tea.MouseButtonNone) && start.x == msg.X && start.y == msg.Y {
			if end := m.copyAt(msg.X, msg.Y); end != nil && *start == *end {
				return m.writeClipboard(end.field)
			}
		}
	}
	return nil
}

func (m *model) copyAt(x, y int) *copyPress {
	left := listWidth(m.width)
	if left == 0 && m.focus != focusDetails {
		return nil
	}
	width, height := m.detailsSize()
	// Account for the two header lines, optional pane border and Overview title.
	col, row := x-left, y-2
	if width < m.width-left {
		col--
		row--
	}
	if height > 1 {
		row--
		height--
	}
	if col < 0 || col >= width || row < 0 || row >= height {
		return nil
	}
	d := m.inspect(width)
	d.render(width, -1)
	for _, hit := range d.copyHits {
		if hit.line == row+m.detailOffset && col >= hit.first && col < hit.limit {
			return &copyPress{x, y, d.selected, hit.field}
		}
	}
	return nil
}

type copyHit struct {
	line, first, limit int
	field              copyField
}

func (d *inspector) markCopy(line int, text string, field copyField) {
	first := len(text) - len(strings.TrimLeft(text, " "))
	limit := ansi.StringWidth(strings.TrimRight(text, " "))
	d.copyHits = append(d.copyHits, copyHit{line, first, limit, field})
}
