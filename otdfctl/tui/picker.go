package tui

import (
	"slices"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/opentdf/platform/lib/identifier"
	"github.com/opentdf/platform/otdfctl/tui/console"
)

type valuePicker struct {
	snapshot     *console.Snapshot
	all, matches []string
	query        string
	index        int
}

func newValuePicker(s *console.Snapshot) *valuePicker {
	p := &valuePicker{snapshot: s}
	for _, n := range s.Nodes {
		if n == nil || n.Kind != "value" || strings.Contains(n.FQN, ",") || safeText(n.FQN) != n.FQN {
			continue
		}
		// Match decision.Evaluate without normalizing the submitted FQN.
		attr, err := identifier.Parse[*identifier.FullyQualifiedAttribute](n.FQN)
		if err == nil && attr.Value != "" && len(attr.Namespace) <= 253 {
			p.all = append(p.all, n.FQN)
		}
	}
	slices.Sort(p.all)
	p.all = slices.Compact(p.all)
	p.matches = p.all
	return p
}

func (m *model) pickValue(key tea.KeyMsg) {
	p := m.picker
	if p.snapshot != m.snapshot || key.Type == tea.KeyEsc {
		m.picker = nil
		return
	}
	switch key.Type {
	case tea.KeyUp:
		p.index = max(0, p.index-1)
	case tea.KeyDown:
		if p.index+1 < len(p.matches) {
			p.index++
		}
	case tea.KeyEnter:
		if _, fits := m.pickerLayout(); !fits {
			return
		}
		fqn := p.matches[p.index]
		m.picker, m.decisionField, m.status = nil, 2, ""
		values := strings.TrimSpace(m.decisionFields[2])
		for value := range strings.SplitSeq(values, ",") {
			if strings.TrimSpace(value) == fqn {
				return
			}
		}
		if values != "" && !strings.HasSuffix(values, ",") {
			values += ","
		}
		m.decisionFields[2] = values + fqn
	default:
		query := editText(p.query, key)
		if query == p.query {
			return
		}
		p.query, p.index, p.matches = query, 0, nil
		needle := strings.ToLower(query)
		for _, fqn := range p.all {
			if strings.Contains(strings.ToLower(fqn), needle) {
				p.matches = append(p.matches, fqn)
			}
		}
	}
}

// Reserve one row for search and two columns for the selection marker.
// Expand beyond the normal dialog only if the selected FQN needs it.
func (m *model) pickerLayout() (dialogLayout, bool) {
	d, p := m.dialogLayout(), m.picker
	if m.width < 34 || m.height < 10 || len(p.matches) == 0 {
		return d, false
	}
	selected := p.matches[p.index : p.index+1]
	if len(wrapLines(selected, d.width-2)) >= d.height {
		d.width = m.width - 2 - 2*d.pad
	}
	return d, len(wrapLines(selected, d.width-2)) < d.height
}

func (m *model) pickerView(width, height int) []string {
	d, fits := m.pickerLayout()
	p := m.picker
	if width < 34 || height < 6 {
		return viewport([]string{"Resize to pick a value."}, 0, height, width)
	}
	lines := []string{accentStyle.Render("Search: ") + accessInput(p.query, d.width-8)}
	switch {
	case p.snapshot != m.snapshot || m.loading:
		lines = append(lines, "Inventory changed. Press esc.")
	case len(p.all) == 0:
		lines = append(lines, "No value FQNs loaded.")
	case len(p.matches) == 0:
		lines = append(lines, "No matching values.")
	case !fits:
		lines = append(lines, "Resize to see the full FQN.")
	default:
		// Wrap complete FQNs, keeping the highlighted value in the viewport.
		var rows []string
		selected := 0
		for i := max(0, p.index-d.height+1); i < len(p.matches); i++ {
			for j, part := range wrapLines([]string{p.matches[i]}, d.width-2) {
				line := "  " + part
				if i == p.index {
					if j == 0 {
						line = "› " + part
					}
					line = selectedStyle.Render(fit(line, d.width))
					selected = len(rows)
				}
				rows = append(rows, line)
			}
			if i >= p.index && len(rows) >= d.height-1 {
				break
			}
		}
		start := visibleOffset(selected, 0, d.height-1)
		lines = append(lines, rows[start:min(len(rows), start+d.height-1)]...)
	}
	return d.frame(width, height, "Pick a value FQN", mutedStyle.Render("Search all loaded attribute values."), lines)
}
