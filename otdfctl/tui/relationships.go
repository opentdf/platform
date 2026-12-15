package tui

import (
	"regexp"
	"slices"
	"strconv"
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
	// Window-size updates can be followed by Enter before the next repaint.
	if m.focus == focusDetails && m.detailManual && m.detailIndex >= 0 {
		width, height := m.detailsSize()
		lines, positions := m.detailsContent(width)
		m.checkManualSelection(len(lines), positions, height)
	}
	rows, _ := m.relationships(n)
	var refs []string
	t := m.targets(rows)
	for _, group := range [][]relationship{t.values, t.keys, t.jumps} {
		for _, r := range group {
			if t.indexed[r.ref] {
				refs = append(refs, r.ref)
			}
		}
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

var uuidPattern = regexp.MustCompile(`(?i)[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}`)

// Abbreviate display text only. References, search and clipboard keep full IDs.
func shortIDs(s string) string {
	if !strings.Contains(s, "-") {
		return s
	}
	return uuidPattern.ReplaceAllStringFunc(s, func(id string) string { return id[:8] + "…" })
}

// Partition once by display order so keyboard navigation and visible targets
// agree even when several values share a line or one key has multiple scopes.
type inspectorTargets struct {
	values, keys, jumps []relationship
	indexed             map[string]bool
}

func (m *model) targets(rows []relationship) inspectorTargets {
	t := inspectorTargets{indexed: make(map[string]bool, len(rows))}
	for _, r := range rows {
		t.indexed[r.ref] = false
	}
	for kind, refs := range m.snapshot.Roots {
		if kind == "audit" || domainForKind(kind) < 0 {
			continue
		}
		for _, ref := range refs {
			if _, related := t.indexed[ref]; related && m.snapshot.Nodes[ref].Kind == kind {
				t.indexed[ref] = true
			}
		}
	}
	for _, r := range rows {
		switch r.role {
		case "Child value":
			t.values = append(t.values, r)
		case "Direct key", "Parent key (attribute)", "Parent key (namespace)":
			t.keys = append(t.keys, r)
		default:
			if t.indexed[r.ref] {
				t.jumps = append(t.jumps, r)
			}
		}
	}
	return t
}

type inspectorLayout struct {
	lines           []string
	positions       []int
	width, selected int
}

func (d *inspectorLayout) text(lines ...string) {
	for _, line := range lines {
		for _, part := range strings.Split(ansi.Wrap(shortIDs(line), d.width, "/"), "\n") {
			d.lines = append(d.lines, " "+part)
		}
	}
}

func (d *inspectorLayout) target(label string, enabled bool, gap string) string {
	label = ansi.Truncate(shortIDs(label), max(1, d.width-1), "…")
	if !enabled {
		return " " + gap + label
	}
	index := len(d.positions)
	d.positions = append(d.positions, len(d.lines))
	if index == d.selected {
		return selectedStyle.Render("›" + gap + label)
	}
	return " " + gap + label
}

// KIDs are scoped to a KAS. Put a stable ordinal first so even a tiny
// viewport can distinguish keys with identical KIDs and long host prefixes.
func (m *model) duplicateKeys() map[string]int {
	first := make(map[string]int)
	ordinal := make(map[string]int)
	for i, ref := range m.snapshot.Roots["key"] {
		k := m.snapshot.Nodes[ref]
		if k == nil || k.KID == "" {
			continue
		}
		kid := shortIDs(safeText(k.KID))
		if prev, ok := first[kid]; ok {
			ordinal[m.snapshot.Roots["key"][prev]] = prev + 1
			ordinal[ref] = i + 1
		} else {
			first[kid] = i
		}
	}

	return ordinal
}

func (d *inspectorLayout) resource(role string, n *console.Node, ordinal int, enabled bool) {
	name := rowName(n)
	if n.KID != "" {
		name = safeText(n.KID)
	}
	label := safeText(role) + "  " + name
	if ordinal > 0 {
		label = "#" + strconv.Itoa(ordinal) + "  " + label
	}
	d.lines = append(d.lines, d.target(label, enabled, " "))
	if ordinal > 0 {
		d.text("  KAS  " + safeEndpoint(n.KASURI))
	}
}

func (m *model) detailsContent(width int) ([]string, []int) {
	d := inspectorLayout{width: max(1, width-1), selected: -1}
	if m.focus == focusDetails {
		d.selected = m.detailIndex
	}
	n := m.selectedNode()
	if n == nil {
		prompt := "Select an item"
		if m.domain >= 0 && m.domain < len(domains) && domains[m.domain] == "tester" {
			prompt = m.testerUnavailable()
			if prompt == "" {
				prompt = "Check whether a subject can perform an action on a resource."
			}
		}
		d.text(prompt)
		return d.lines, nil
	}
	rows, parents := m.relationships(n)
	t := m.targets(rows)
	ordinals := m.duplicateKeys()
	d.text(overview(n, parents)...)
	if len(t.values) > 0 {
		line := " Values "
		for i, r := range t.values {
			value := shortIDs(rowName(m.snapshot.Nodes[r.ref]))
			sep := ""
			if i > 0 {
				sep = " ·"
			}
			if ansi.StringWidth(line+sep+value)+1 > width {
				d.lines = append(d.lines, line)
				line, sep = "", ""
			}
			// Reserve one cell for the cursor, without shifting adjacent values.
			token := d.target(value, t.indexed[r.ref], "")
			line += sep + token
		}
		d.lines = append(d.lines, line)
	}
	if access := m.accessLines(n, rows); len(access) > 0 {
		d.text("", accentStyle.Render("Who Has Access"))
		d.text(access...)
	}
	if n.Kind == "namespace" || n.Kind == "attribute" || n.Kind == "value" {
		d.text("", accentStyle.Render("Assigned Keys"))
		for _, r := range t.keys {
			k := m.snapshot.Nodes[r.ref]
			d.resource(r.role, k, ordinals[r.ref], t.indexed[r.ref])
		}
		if len(m.snapshot.Warnings) > 0 {
			d.text("Key inventory incomplete")
		} else if len(t.keys) == 0 {
			d.text(m.keyFallback())
		}
	}
	if len(t.jumps) > 0 {
		d.text("", accentStyle.Render("Jumps"))
		for _, r := range t.jumps {
			target := m.snapshot.Nodes[r.ref]
			role := strings.TrimPrefix(r.role, "Child ")
			role = strings.TrimPrefix(role, "Parent ")
			if role != "" {
				role = strings.ToUpper(role[:1]) + role[1:]
			}
			if role == "Kas" {
				role = "KAS"
			}
			d.resource(role, target, ordinals[r.ref], true)
		}
	}
	return d.lines, d.positions
}

// Opening a long drawer should show the resource, not jump to a link below it.
func (m *model) enterDetails() {
	m.focus = focusDetails
	m.detailManual, m.detailOffset, m.detailIndex = true, 0, 0
	width, height := m.detailsSize()
	_, positions := m.detailsContent(width)
	if len(positions) > 0 && positions[0] >= max(1, height-1) {
		m.detailIndex = -1
	}
}

// Manual scrolling must not leave Enter bound to an invisible jump. Down
// re-enters normal selection, which scrolls the chosen target into view.
func (m *model) checkManualSelection(count int, positions []int, height int) {
	if !m.detailManual || m.focus != focusDetails || m.detailIndex < 0 {
		return
	}
	visible := max(1, height-1)
	offset := clamp(m.detailOffset, 0, max(0, count-visible))
	if height <= 0 || (m.detailIndex < len(positions) && (positions[m.detailIndex] < offset || positions[m.detailIndex] >= offset+visible)) {
		m.detailIndex = -1
	}
}

func (m *model) detailsView(width, height int) []string {
	if height <= 0 {
		m.checkManualSelection(0, nil, height)
		return nil
	}
	lines, positions := m.detailsContent(width)
	m.checkManualSelection(len(lines), positions, height)
	if m.detailIndex >= 0 && m.detailIndex < len(positions) && m.focus == focusDetails && !m.detailManual {
		m.detailOffset = visibleOffset(positions[m.detailIndex], m.detailOffset, max(1, height-1))
	}
	m.detailOffset = clamp(m.detailOffset, 0, max(0, len(lines)-max(1, height-1)))
	content := viewport(lines, m.detailOffset, max(1, height-1), width)
	if height == 1 {
		return content
	}
	title := " Overview"
	if m.focus == focusDetails {
		title = "● Overview"
	}
	return append([]string{fit(accentStyle.Render(title), width)}, content...)
}

func (m *model) scrollDetails(delta int) {
	width, height := m.detailsSize()
	lines, positions := m.detailsContent(width)
	maxOffset := max(0, len(lines)-max(1, height-1))
	m.detailManual = true
	m.detailOffset = clamp(m.detailOffset+delta, 0, maxOffset)
	m.checkManualSelection(len(lines), positions, height)
}
