package tui

import (
	"fmt"
	"slices"
	"strings"

	"github.com/charmbracelet/x/ansi"
	"github.com/opentdf/platform/otdfctl/tui/console"
)

type relationship struct{ ref, role string }

// The same ordered list drives Enter, highlighting and the visible link rows.
func (m *model) relationshipRefs() []string {
	n := m.selectedNode()
	if n == nil {
		return nil
	}
	rows, _ := m.relationships(n)
	var refs []string
	for _, r := range rows {
		refs = append(refs, r.ref)
	}
	return refs
}

func (m *model) relationships(n *console.Node) (rows []relationship, parents []*console.Node) {
	nodes := m.snapshot.Nodes
	// A key assignment has a distinct navigation row at each policy level.
	// Other targets (e.g. a child value also reached via a mapping) appear once.
	seen := make(map[relationship]bool)
	add := func(ref, role string) {
		if ref == "" || ref == n.Ref || nodes[ref] == nil {
			return
		}
		identity := relationship{ref: ref}
		if nodes[ref].Kind == "key" {
			identity.role = role
		}
		if seen[identity] {
			return
		}
		seen[identity] = true
		rows = append(rows, relationship{ref, role})
	}
	for _, ref := range n.Links {
		t := nodes[ref]
		if t == nil {
			continue
		}
		role := t.Kind
		if t.Kind == "key" && (n.Kind == "namespace" || n.Kind == "attribute" || n.Kind == "value") {
			role = "Direct key"
		}
		add(ref, role)
	}
	visited := map[string]bool{n.Ref: true}
	for ref := n.Parent; ref != "" && nodes[ref] != nil && !visited[ref]; ref = nodes[ref].Parent {
		visited[ref] = true
		p := nodes[ref]
		parents = append(parents, p)
		add(ref, "Parent "+p.Kind)
		if p.Kind == "attribute" || p.Kind == "namespace" {
			for _, link := range p.Links {
				if k := nodes[link]; k != nil && k.Kind == "key" {
					add(link, "Parent key ("+p.Kind+")")
				}
			}
		}
	}
	if ref := "namespace:" + n.NamespaceID; n.NamespaceID != "" && !visited[ref] && nodes[ref] != nil {
		parents = append(parents, nodes[ref])
		add(ref, "Namespace")
	}
	for _, ref := range n.Children {
		if child := nodes[ref]; child != nil {
			add(ref, "Child "+child.Kind)
		}
	}
	// Descend only the policy hierarchy, never reverse edges from keys or mappings.
	if n.Kind == "attribute" || n.Kind == "namespace" {
		queue := slices.Clone(n.Children)
		for len(queue) > 0 {
			ref := queue[0]
			queue = queue[1:]
			child := nodes[ref]
			if child == nil || visited[ref] {
				continue
			}
			visited[ref] = true
			switch child.Kind {
			case "attribute":
				queue = append(queue, child.Children...)
			case "value":
				for _, link := range child.Links {
					if mapping := nodes[link]; mapping != nil && mapping.Kind == "mapping" {
						add(link, "Mapping")
					}
				}
			}
		}
	}
	// Expand each mapping by exactly one hop, keeping its targets navigable.
	for _, r := range rows {
		if mapping := nodes[r.ref]; mapping.Kind == "mapping" {
			for _, link := range mapping.Links {
				if t := nodes[link]; t != nil {
					switch t.Kind {
					case "value", "action", "condition":
						add(link, t.Kind)
					}
				}
			}
		}
	}
	slices.Reverse(parents)
	return rows, parents
}

func detailName(n *console.Node) string {
	name := rowName(n)
	if n.Kind == "key" && n.KID != "" {
		name = safeText(n.KID)
	}
	if (n.Kind == "kas" || n.Kind == "key") && n.KASURI != "" {
		endpoint := safeEndpoint(n.KASURI)
		if name != endpoint {
			name += " · " + endpoint
		}
	}
	return name
}

// Bound each preview independently so a large child list cannot obscure keys.
func (m *model) relationshipPreview(rows []relationship) []string {
	var roles []string
	names := make(map[string][]string)
	counts := make(map[string]int)
	for _, r := range rows {
		target := m.snapshot.Nodes[r.ref]
		if target.Kind != "key" && !strings.HasPrefix(r.role, "Child ") {
			continue
		}
		if counts[r.role] == 0 {
			roles = append(roles, r.role)
		}
		counts[r.role]++
		if counts[r.role] <= 3 {
			name := rowName(target)
			if target.Kind == "key" && target.KID != "" {
				name = safeText(target.KID)
			}
			names[r.role] = append(names[r.role], name)
		}
	}
	var lines []string
	for _, role := range roles {
		line := safeText(role) + "  " + strings.Join(names[role], ", ")
		if more := counts[role] - len(names[role]); more > 0 {
			line += fmt.Sprintf("  +%d more", more)
		}
		lines = append(lines, line)
	}
	return lines
}

func (m *model) detailsContent(width int) ([]string, int) {
	n := m.selectedNode()
	if n == nil {
		if m.domain >= 0 && m.domain < len(domains) && domains[m.domain] == "tester" {
			return wrapLines(m.actionHints(), width), -1
		}
		return []string{mutedStyle.Render("  Select an item")}, -1
	}
	lines := []string{accentStyle.Render(rowName(n)), mutedStyle.Render(safeText(n.Kind))}
	rows, parents := m.relationships(n)
	if len(parents) > 0 {
		var path []string
		for _, p := range parents {
			path = append(path, detailName(p))
		}
		lines = append(lines, strings.Join(append(path, rowName(n)), " / "))
	}
	lines = append(lines, m.relationshipPreview(rows)...)
	if n.Kind == "mapping" {
		lines = append(lines, safeText(m.rowLabel(n)))
	}
	if n.ID != "" {
		id := safeText(n.ID)
		if ansi.StringWidth(id)+4 > width {
			lines = append(lines, "ID", id)
		} else {
			lines = append(lines, "ID  "+id)
		}
	}
	if n.FQN != "" {
		lines = append(lines, "FQN  "+safeText(n.FQN))
	}
	if n.KID != "" {
		lines = append(lines, "KID  "+safeText(n.KID))
	}
	if n.KASURI != "" {
		lines = append(lines, "KAS  "+safeEndpoint(n.KASURI))
	}
	if n.Kind == "key" && n.Base {
		lines = append(lines, "Base key")
	}
	if n.Status != "" {
		lines = append(lines, "Status  "+safeText(n.Status))
	}
	for _, detail := range n.Details {
		lines = append(lines, plainLines(detail)...)
	}
	// Keep shortcuts with their labels. Only a hint wider than the entire
	// pane needs the hard wrap applied to the rest of the content below.
	var hintLine string
	for _, hint := range m.actionHints() {
		hint = safeText(hint)
		if hintLine == "" {
			hintLine = hint
			continue
		}
		if joined := hintLine + "  " + hint; ansi.StringWidth(joined) <= width {
			hintLine = joined
		} else {
			lines = append(lines, mutedStyle.Render(hintLine))
			hintLine = hint
		}
	}
	if hintLine != "" {
		lines = append(lines, mutedStyle.Render(hintLine))
	}
	for _, r := range rows {
		mapping := m.snapshot.Nodes[r.ref]
		if mapping.Kind != "mapping" {
			continue
		}
		lines = append(lines, "", accentStyle.Render("Mapping  "+rowName(mapping)), safeText(m.rowLabel(mapping)))
		for _, link := range mapping.Links {
			if target := m.snapshot.Nodes[link]; target != nil && target.Kind == "condition" {
				for _, detail := range target.Details {
					lines = append(lines, plainLines(detail)...)
				}
			}
		}
	}
	lines = wrapLines(lines, width)
	start := -1
	if len(rows) > 0 {
		lines = append(lines, "", mutedStyle.Render("RELATED  ·  enter to follow"))
		start = len(lines)
	}
	// One line per target: start + detailIndex always names the Enter target.
	for i, r := range rows {
		linked := m.snapshot.Nodes[r.ref]
		label := safeText(r.role) + "  " + detailName(linked)
		line := "  " + label
		if i == m.detailIndex && m.focus == focusDetails {
			line = selectedStyle.Render(fit("› "+label, width))
		}
		lines = append(lines, line)
	}
	return lines, start
}

// Opening a long drawer should show the resource, not jump to a link below it.
func (m *model) enterDetails() {
	m.focus = focusDetails
	m.detailManual, m.detailOffset, m.detailIndex = true, 0, 0
	width, height := m.detailsSize()
	_, start := m.detailsContent(width)
	if start >= 0 && start >= max(1, height-1) {
		m.detailIndex = -1
	}
}

func (m *model) detailsView(width, height int) []string {
	if height <= 0 {
		return nil
	}
	lines, start := m.detailsContent(width)
	if start >= 0 && m.detailIndex >= 0 && m.focus == focusDetails && !m.detailManual {
		m.detailOffset = visibleOffset(start+m.detailIndex, m.detailOffset, max(1, height-1))
	}
	m.detailOffset = clamp(m.detailOffset, 0, max(0, len(lines)-max(1, height-1)))
	content := viewport(lines, m.detailOffset, max(1, height-1), width)
	if height == 1 {
		return content
	}
	title := "DETAILS & RELATIONSHIPS"
	if m.focus == focusDetails && m.detailIndex < 0 && start >= 0 {
		// Use the fixed heading so guidance doesn't shift link positions.
		const help = "↓ links  ctrl+u/d scroll"
		switch {
		case width >= ansi.StringWidth(title+help)+5:
			title += " · " + help
		case width >= ansi.StringWidth(help)+2:
			title = help
		default:
			title = "↓ links ctrl+u/d"
		}
	}
	return append([]string{fit(heading(title, m.focus == focusDetails), width)}, content...)
}

func (m *model) detailsSize() (int, int) {
	// Match browseView: narrow terminals use one pane, wide ones use thirds.
	width := max(1, m.width)
	if width >= 90 {
		width = width / 3
	}
	height := max(0, m.height-4)
	if width >= 4 && height >= 4 {
		width -= 2
		height -= 2
	}
	return width, height
}

func (m *model) scrollDetails(delta int) {
	width, height := m.detailsSize()
	lines, _ := m.detailsContent(width)
	maxOffset := max(0, len(lines)-max(1, height-1))
	m.detailManual = true
	m.detailOffset = clamp(m.detailOffset+delta, 0, maxOffset)
}
