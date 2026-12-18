package tui

import (
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

func accessPurpose(width int) string {
	const purpose = "Check whether a user can act on a resource."
	if width >= len(purpose) {
		return purpose
	}
	return "Check what a user can do."
}

func (m *model) accessIntro(width int, details bool) []string {
	if reason := m.testerUnavailable(); reason != "" {
		if details && listWidth(m.width) != 0 {
			return []string{"Access tests need a loaded inventory."}
		}
		return wrapLines([]string{mutedStyle.Render(reason)}, width)
	}
	// The inspector wraps its own rows.
	if details {
		return []string{
			"The test checks access without changing policy.", "",
			brandStyle.Render("Decision"),
			"The server returns ALLOW or DENY for the whole request.", "",
			brandStyle.Render("Required obligations"),
			"Check for steps you must take before granting access.", "",
			brandStyle.Render("Entitlements"),
			"Review the values and actions the server returned for each entity.", "",
			brandStyle.Render("Related mappings"),
			"Inventory links to requested or returned values, not reasons for the decision.",
		}
	}
	title := "Access Test"
	if m.height < 12 || width < 38 {
		title = "Press Enter to test access."
	}
	lines := []string{" " + accentStyle.Render(title), " " + mutedStyle.Render(accessPurpose(width-2)), ""}
	for _, field := range [][2]string{
		{"Subject", "Enter a username or email, such as alex@example.com."},
		{"Action", "Use an action name, such as read."},
		{"Resource", "Separate full value FQNs with commas. Example: https://example.com/attr/color/value/red"},
		{"Finding a value FQN", "In Policy, select a value and press Y to copy its full FQN."},
	} {
		lines = append(lines, " "+brandStyle.Render(field[0]))
		for _, part := range strings.Split(ansi.Wrap(field[1], max(1, width-2), ""), "\n") {
			lines = append(lines, " "+part)
		}
		lines = append(lines, "")
	}
	return wrapLines(lines, width)
}

func accessInput(value string, width int) string {
	value = safeText(value)
	if width < 3 {
		return "_"
	}
	if excess := ansi.StringWidth(value) + 1 - width; excess > 0 {
		tail := ansi.TruncateLeft(value, excess+1, "…")
		// A wide character can straddle the cut. Leave room for the cursor.
		if ansi.StringWidth(tail) >= width {
			tail = ansi.TruncateLeft(value, excess+2, "…")
		}
		value = tail
	}
	return value + "_"
}

func (m *model) decisionView(width, height int) []string {
	d := m.dialogLayout()
	framed := width >= 34 && height >= 8
	if !framed {
		d.width, d.height, d.compact = width, height, true
	}
	subtitle := mutedStyle.Render(accessPurpose(d.width))
	var lines []string
	if d.compact && d.height > 6 {
		lines = append(lines, subtitle)
	}
	examples := [...]string{"alex or alex@example.com", "read", "https://example.com/attr/color/value/red"}
	selected := 0
	valuesLabel := "Value FQNs (comma-separated)  ·  ctrl+f pick a value"
	if d.width < len(valuesLabel)+2 {
		valuesLabel = "Value FQNs  ·  ctrl+f pick"
	}
	for i, label := range []string{"Username or email", "Action name", valuesLabel} {
		if i > 0 && !d.compact {
			lines = append(lines, "")
		}
		prefix := "  > "
		if d.width < 8 {
			prefix = ""
		}
		value := m.decisionFields[i]
		available := d.width - len(prefix)
		if i == m.decisionField {
			lines = append(lines, accentStyle.Bold(false).Render("│")+accentStyle.Render(" "+label))
			selected = len(lines)
			input := prefix + accessInput(value, available)
			if value == "" {
				input += ansi.Truncate(" e.g. "+examples[i], available-1, "…")
			}
			lines = append(lines, selectedStyle.Render(fit(input, d.width)))
		} else {
			value = ansi.Truncate(safeText(value), available, "…")
			if value == "" {
				value = mutedStyle.Render(ansi.Truncate("e.g. "+examples[i], available, "…"))
			}
			lines = append(lines, "  "+label, prefix+value)
		}
	}
	if !framed {
		return viewport(lines, visibleOffset(selected, 0, height), height, width)
	}
	return d.frame(width, height, "Test access", subtitle, lines)
}

// Results use a wider version of the dialog frame, with the title in the
// border to leave room for the decision and its supporting data.
func (m *model) resultLayout(width int) dialogLayout {
	d := dialogLayout{width: max(1, width), height: max(0, m.height-4), compact: true}
	if width >= 40 && d.height >= 8 {
		d.pad = 2
		d.width = min(width, 96) - 2 - 2*d.pad
		d.height -= 2
	}
	return d
}

func (m *model) resultPageSize() int {
	return m.resultLayout(m.width).height
}

func (m *model) resultView(width, height int) []string {
	d := m.resultLayout(width)
	lines := m.resultLines(width)
	limit := max(0, len(lines)-d.height)
	m.resultOffset = clamp(m.resultOffset, 0, limit)
	if m.pinResultBanner() {
		// Replace the last scrolled-off row in this local slice.
		lines[m.resultOffset] = lines[0]
	}
	if d.pad == 0 {
		return viewport(lines, m.resultOffset, height, width)
	}
	end := min(len(lines), m.resultOffset+d.height)
	return d.frame(width, height, "Access test", "", lines[m.resultOffset:end])
}

// The banner counts toward both the page height and the total row count.
func (m *model) pinResultBanner() bool {
	d := m.resultLayout(m.width)
	return m.hasVerdict() && d.height > 1 && d.width >= ansi.StringWidth(m.resultBanner())
}

func (m *model) hasVerdict() bool {
	return m.resultBanner() != ""
}

// Never allow quoted data to wrap into an apparent standalone verdict or
// section heading. Reserve marker space before wrapping, not after clipping.
func resultData(raw string, width int) []string {
	text := safeText(raw)
	if ansi.StringWidth(text) <= width {
		return []string{text}
	}
	prefix := "  | "
	if width < 8 {
		prefix = "|"
	}
	if width == 1 {
		prefix = ""
	}
	first := ansi.Truncate(text, width, "")
	lines := []string{first}
	for _, part := range wrapLines([]string{text[len(first):]}, width-len(prefix)) {
		lines = append(lines, prefix+part)
	}
	return lines
}

func (m *model) resultBanner() string {
	if len(m.results) == 0 {
		return ""
	}
	switch m.results[0] {
	case "Decision: ALLOW":
		return "✓ ALLOW"
	case "Decision: DENY":
		return "✗ DENY"
	default:
		return ""
	}
}

func (m *model) resultLines(width int) []string {
	width = m.resultLayout(width).width
	if len(m.results) == 0 {
		return wrapLines([]string{"No results returned."}, width)
	}
	if !m.hasVerdict() {
		lines := []string{accentStyle.Render("Decision results"), ""}
		for _, raw := range m.results {
			lines = append(lines, plainLines(raw)...)
		}
		return wrapLines(lines, width)
	}
	banner := m.resultBanner()
	color := lipgloss.Color("#86E6A9")
	if m.results[0] == "Decision: DENY" {
		color = "#FF9D99"
	}
	if width >= ansi.StringWidth(banner)+4 {
		banner = "[ " + banner + " ]"
	}
	lines := wrapLines([]string{selectedStyle.Background(color).Render(banner)}, width)
	for _, raw := range m.results[1:] {
		switch raw {
		case "Request", "Required obligations", "Entitlements", "Related mappings":
			lines = append(lines, "")
			lines = append(lines, wrapLines([]string{accentStyle.Render(raw)}, width)...)
		default:
			lines = append(lines, resultData(raw, width)...)
		}
	}
	return lines
}
