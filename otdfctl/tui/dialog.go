package tui

import (
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
)

// The body lies between the two navigation rows and the status and key rows.
// Keep the form, review gate and frame on exactly the same column boundaries.
type dialogLayout struct {
	width, height int // available content, excluding border, padding and heading
	pad           int
	compact       bool
}

func (m *model) dialogLayout() dialogLayout {
	pad := 2
	if m.width < 76 {
		pad = 1
	}
	d := dialogLayout{
		width:   max(1, min(m.width, 74)-2-2*pad),
		height:  max(0, m.height-6),
		pad:     pad,
		compact: m.height < 20,
	}
	if !d.compact {
		d.height -= 5 // vertical padding, title, context, gap
	}
	return d
}

func (m *model) editorSize() tea.WindowSizeMsg {
	d := m.dialogLayout()
	// huh adds a blank line above its help, outside WithHeight. Keep the
	// inner viewport valid even when the outer terminal is too small to use.
	height := max(6, d.height-1)
	if e, ok := m.editor.(confirmationEditor); ok && e.PreviewText() != "" {
		// Let the entire KID prompt and both actions render; the outer review
		// gate must reject overflow rather than approve a scrolled inner form.
		height = max(10, height)
	}
	return tea.WindowSizeMsg{Width: max(36, d.width), Height: height}
}

func (m *model) dialogTitle() string {
	if m.mode == modeCreate {
		return "New resource"
	}
	if m.applying {
		return "Applying change"
	}
	kind := "resource"
	if n := m.selectedNode(); n != nil {
		kind = safeText(n.Kind)
	}
	if k, ok := strings.CutPrefix(m.editorOp, "create:"); ok {
		switch k {
		case "mapping":
			k = "subject mapping"
		case "condition":
			k = "condition set"
		case "kas":
			k = "KAS"
		case "provider":
			k = "provider config"
		case "key-mapping":
			k = "key → policy mapping"
		}
		return "Create " + safeText(k)
	}
	switch m.editorOp {
	case "assign":
		return "Assign key"
	case "remove":
		return "Remove key"
	case "rotate":
		return "Rotate key"
	case "delete":
		return "Delete " + kind
	default:
		return "Edit " + kind
	}
}

func (m *model) dialogSubtitle(width int) string {
	label, target := "Target: ", domainLabels[m.domain]
	n := m.selectedNode()
	creating := m.mode == modeEditor && strings.HasPrefix(m.editorOp, "create:")
	if creating && (n == nil || m.editorOp == "create:namespace" || m.editorOp == "create:kas" || m.editorOp == "create:provider") {
		label, target = "Profile: ", "default"
		if m.lease != nil && m.lease.session.Profile != "" {
			target = safeText(m.lease.session.Profile)
		}
	} else if n != nil {
		target = inspectorName(n)
		if creating {
			label = "From: "
		}
	}
	return mutedStyle.Render(label) + ansi.Truncate(target, width-len(label), "…")
}

func (m *model) dialogView(width, height int) []string {
	d := m.dialogLayout()
	if m.width < 40 || m.height < 12 {
		return viewport([]string{"Resize to continue.", "Minimum: 40 columns × 12 rows."}, 0, height, width)
	}
	title := m.dialogTitle()
	subtitle := m.dialogSubtitle(d.width)
	var lines []string
	switch {
	case m.mode == modeCreate:
		for i, option := range m.createOptions() {
			label := safeText(option.label)
			line := "    " + label
			if i == m.createIndex {
				line = selectedStyle.Render(fit("  › "+label, d.width))
			}
			lines = append(lines, line)
		}
		if d.compact {
			lines = append([]string{subtitle}, lines...)
		}
		if len(lines)+1 < d.height {
			lines = append(lines, "")
		}
		lines = append(lines, accentStyle.Render("↑↓")+" choose  "+accentStyle.Render("enter")+" continue  "+accentStyle.Render("esc")+" back")
	case m.applying:
		lines = []string{"Waiting for the operation to finish."}
	case m.editor != nil:
		if layout, confirming := m.confirmation(); confirming {
			title = "Review change"
			lines = m.confirmationView(d.width, d.height, layout)
		} else {
			lines = formLines(m.editor.View(), d.width, d.compact)
			styleForm(lines, d.width)
			offset := clamp(m.modalOffset, 0, max(0, len(lines)-d.height))
			lines = lines[offset:min(len(lines), offset+d.height)]
		}
		if d.compact && len(lines) < d.height {
			lines = append([]string{subtitle}, lines...)
		}
	}
	return d.frame(width, height, title, subtitle, lines)
}

func (d dialogLayout) frame(width, height int, title, subtitle string, lines []string) []string {
	edge := accentStyle.Bold(false)
	ruleWidth := d.width + 2*d.pad
	rule := strings.Repeat("─", ruleWidth)
	top := edge.Render("╭" + rule + "╮")
	if d.compact {
		title = ansi.Truncate(title, d.width-2, "…")
		top = edge.Render("╭─ ") + brandStyle.Render(title) + edge.Render(" "+strings.Repeat("─", ruleWidth-3-ansi.StringWidth(title))+"╮")
	} else {
		lines = append([]string{"", brandStyle.Render(title), subtitle, ""}, lines...)
		lines = append(lines, "")
	}
	margin := strings.Repeat(" ", (width-d.width-2*d.pad-2)/2)
	padding := strings.Repeat(" ", d.pad)
	side := edge.Render("│")
	frame := make([]string, max(0, (height-len(lines)-2)/2))
	frame = append(frame, margin+top)
	for _, line := range lines {
		frame = append(frame, margin+side+padding+fit(line, d.width)+padding+side)
	}
	frame = append(frame, margin+edge.Render("╰"+rule+"╯"))
	return viewport(frame, 0, height, width)
}

// Discard huh's terminal styling and viewport filler before applying only
// trusted theme styles. Keep input indentation and all nonblank text.
func formLines(text string, width int, compact bool) []string {
	var lines []string
	gap := false
	for _, raw := range plainLines(text) {
		line := strings.TrimRight(raw, " ")
		if line == "" || line == "┃" {
			gap = true
			continue
		}
		if gap && !compact && len(lines) > 0 {
			lines = append(lines, "")
		}
		gap = false
		// Break long help at a shortcut boundary, not inside a key/action pair.
		if strings.HasPrefix(line, "←/→ toggle • ") && ansi.StringWidth(line) > width {
			line = strings.Replace(line, " • y Apply", " •\ny Apply", 1)
		}
		lines = append(lines, wrapLines([]string{line}, width)...)
	}
	return lines
}

func styleForm(lines []string, width int) {
	for i, line := range lines {
		switch {
		case strings.HasPrefix(line, "┃ >"):
			lines[i] = selectedStyle.Render(fit(" "+strings.TrimPrefix(line, "┃"), width))
		case strings.HasPrefix(line, "Selected: "):
			lines[i] = selectedStyle.Render(fit(line, width))
		case strings.HasPrefix(line, "┃"):
			lines[i] = accentStyle.Bold(false).Render("│") + accentStyle.Render(strings.TrimPrefix(line, "┃"))
		case strings.Contains(line, " • "), strings.HasPrefix(line, "enter "):
			lines[i] = mutedStyle.Render(line)
		}
	}
}
