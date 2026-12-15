package tui

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/charmbracelet/x/ansi"
	"github.com/opentdf/platform/otdfctl/tui/console"
)

type inspectorRow struct{ label, ref string }

// One ordered stream for display, cursor positions and Enter. Rows without
// indexed references are informational only.
type inspector struct {
	rows     []inspectorRow
	snapshot *console.Snapshot
	selected *console.Node
	indexed  map[string]bool
	ordinals map[string]int
}

func (d *inspector) text(lines ...string) {
	for _, line := range lines {
		d.rows = append(d.rows, inspectorRow{label: line})
	}
}

func (d *inspector) heading(title string) {
	if len(d.snapshot.Warnings) > 0 {
		title += " (partial inventory)"
	}
	d.text("", accentStyle.Render(title))
}

func (d *inspector) related(refs []string, kind string) []*console.Node {
	seen := make(map[string]bool)
	var result []*console.Node
	for _, ref := range refs {
		if n := d.snapshot.Nodes[ref]; n != nil && n.Kind == kind && !seen[ref] {
			result = append(result, n)
			seen[ref] = true
		}
	}
	return result
}

func (d *inspector) parents(n *console.Node) []*console.Node {
	nodes := d.snapshot.Nodes
	p := nodes[n.Parent]
	if n.Kind == "key" && p != nil && p.Kind == "kas" {
		return []*console.Node{p}
	}
	var parents []*console.Node
	if n.Kind == "value" && p != nil && p.Kind == "attribute" {
		parents = append(parents, p)
		p = nodes[p.Parent]
	}
	switch n.Kind {
	case "value", "attribute", "mapping", "condition", "action":
		if (p == nil || p.Kind != "namespace") && n.NamespaceID != "" {
			p = nodes["namespace:"+n.NamespaceID]
		}
		if p != nil && p.Kind == "namespace" {
			parents = append(parents, p)
		}
	}
	slices.Reverse(parents)
	return parents
}

func (d *inspector) target(n *console.Node, label string) {
	// Condition and mapping summaries contain literal subject values, not IDs.
	if n.Kind != "condition" && n.Kind != "mapping" {
		label = shortIDs(label)
	}
	ordinal := d.ordinals[n.Ref]
	if ordinal > 0 {
		label = "#" + strconv.Itoa(ordinal) + "  " + label
	}
	d.indexed[n.Ref] = false
	d.rows = append(d.rows, inspectorRow{label: label, ref: n.Ref})
	if ordinal > 0 {
		d.text("  KAS  " + safeEndpoint(n.KASURI))
	}
}

func (d *inspector) list(title string, targets []*console.Node) {
	d.heading(title)
	for _, n := range targets {
		name := inspectorName(n)
		switch n.Kind {
		case "condition":
			name = conditionSummary(n)
		case "mapping":
			name = d.mappingSummary(n)
		case "value":
			name = resourcePath(n, d.parents(n))
		}
		d.target(n, name)
	}
	if len(targets) == 0 && len(d.snapshot.Warnings) == 0 {
		d.text("None")
	}
}

func (d *inspector) mappedValues(attrs []*console.Node) string {
	mapped := make(map[string]bool)
	for _, attr := range attrs {
		for _, v := range d.related(attr.Children, "value") {
			if len(d.related(v.Links, "mapping")) > 0 {
				mapped[v.Ref] = true
			}
		}
	}
	summary := rowCount(len(mapped), "value") + " with subject mappings"
	if len(d.snapshot.Warnings) > 0 {
		summary += " (partial inventory)"
	}
	return summary
}

func (d *inspector) policyDetails(n *console.Node, parents []*console.Node) {
	switch n.Kind {
	case "namespace", "attribute":
		kind, title := "attribute", "Attributes"
		if n.Kind == "attribute" {
			kind, title = "value", "Values"
		}
		children := d.related(n.Children, kind)
		if n.Kind == "namespace" {
			d.text(d.mappedValues(children))
		}
		d.heading(title + " (" + strconv.Itoa(len(children)) + ")")
		for _, child := range children {
			d.target(child, rowName(child))
		}
	case "value":
		d.heading("Who Has Access")
		mappings := d.related(n.Links, "mapping")
		for _, mapping := range mappings {
			d.target(mapping, d.mappingSummary(mapping))
		}
		if len(mappings) == 0 && len(d.snapshot.Warnings) == 0 {
			d.text("No subject mappings")
		}
	}
	d.heading("Assigned Keys")
	start := len(d.rows)
	for _, k := range d.related(n.Links, "key") {
		d.target(k, "Direct key  "+keyName(k))
	}
	for i := len(parents) - 1; i >= 0; i-- {
		p := parents[i]
		for _, k := range d.related(p.Links, "key") {
			d.target(k, "Parent key ("+p.Kind+")  "+keyName(k))
		}
	}
	if len(d.rows) == start {
		d.text(d.keyFallback())
	}
}

func (d *inspector) keyDetails(n *console.Node, parents []*console.Node) {
	d.heading("Policy Mappings")
	start := len(d.rows)
	for _, kind := range []string{"namespace", "attribute", "value"} {
		targets := d.related(n.Links, kind)
		if len(targets) == 0 {
			continue
		}
		d.text(strings.ToUpper(kind[:1]) + kind[1:])
		for _, target := range targets {
			d.target(target, resourcePath(target, d.parents(target)))
		}
	}
	if len(d.rows) == start && len(d.snapshot.Warnings) == 0 {
		d.text("No direct policy mappings")
	}
	if providers := d.related(n.Links, "provider"); len(providers) > 0 {
		d.list("Provider", providers)
	}
	if len(parents) > 0 {
		d.list("KAS", parents)
	}
}

func (m *model) inspect() inspector {
	d := inspector{snapshot: m.snapshot, indexed: make(map[string]bool)}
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
		return d
	}
	d.selected = n
	d.ordinals = m.duplicateKeys()
	parents := d.parents(n)
	for _, line := range overview(n, parents) {
		d.text(shortIDs(line))
	}
	switch n.Kind {
	case "namespace", "attribute", "value":
		d.policyDetails(n, parents)
	case "kas":
		d.list("Keys", d.related(n.Children, "key"))
	case "provider":
		d.list("Keys", d.related(n.Links, "key"))
	case "key":
		d.keyDetails(n, parents)
	case "mapping":
		d.list("Value", d.related(n.Links, "value"))
		d.list("Condition", d.related(n.Links, "condition"))
		d.list("Actions", d.related(n.Links, "action"))
	case "condition", "action":
		if n.Kind == "condition" {
			d.text(conditionSummary(n))
		}
		d.list("Subject Mappings", d.related(n.Links, "mapping"))
	}
	if (n.Kind == "mapping" || n.Kind == "condition" || n.Kind == "action") && len(parents) > 0 {
		d.list("Namespace", parents)
	}
	d.indexTargets()
	return d
}

func (d *inspector) indexTargets() {
	for kind, refs := range d.snapshot.Roots {
		if kind == "audit" || domainForKind(kind) < 0 {
			continue
		}
		for _, ref := range refs {
			if _, related := d.indexed[ref]; related && d.snapshot.Nodes[ref] != nil && d.snapshot.Nodes[ref].Kind == kind {
				d.indexed[ref] = true
			}
		}
	}
	// Identical access summaries or paths can represent distinct objects.
	first := make(map[string]int)
	for i, row := range d.rows {
		if row.ref == "" {
			continue
		}
		label := row.label
		if prev, exists := first[label]; exists && d.rows[prev].ref != row.ref {
			d.rows[prev].label = "#" + strconv.Itoa(prev+1) + "  " + label
			d.rows[i].label = "#" + strconv.Itoa(i+1) + "  " + row.label
		} else {
			first[label] = i
		}
	}
}

func (m *model) relationshipRefs() []string {
	d := m.inspect()
	if m.focus == focusDetails && m.detailIndex >= 0 {
		width, height := m.detailsSize()
		if height <= 0 || width < 3 {
			m.detailIndex = -1
		} else if m.detailManual {
			lines, positions := d.render(width, m.detailIndex)
			m.checkManualSelection(len(lines), positions, height)
		}
	}
	var refs []string
	for _, row := range d.rows {
		if d.indexed[row.ref] {
			refs = append(refs, row.ref)
		}
	}
	return refs
}

var uuidPattern = regexp.MustCompile(`(?i)[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}`)

// Abbreviate display text only. References, search and clipboard keep full IDs.
func shortIDs(s string) string {
	if !strings.Contains(s, "-") {
		return s
	}
	return uuidPattern.ReplaceAllStringFunc(s, func(id string) string { return id[:8] + "…" })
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

func (m *model) detailsContent(width int) ([]string, []int) {
	selected := -1
	if m.focus == focusDetails {
		selected = m.detailIndex
	}
	d := m.inspect()
	return d.render(width, selected)
}

// Wrap each clause separately so continuation lines start under its text.
// Fall back to the full width when indentation would crowd out the content.
func wrapInspector(label string, width int) []string {
	var lines []string
	for _, line := range strings.Split(label, "\n") {
		if ansi.StringWidth(line) <= width {
			lines = append(lines, line)
			continue
		}
		body := strings.TrimLeft(line, " ")
		switch {
		case strings.HasPrefix(body, "• "):
			body = strings.TrimPrefix(body, "• ")
		case strings.HasPrefix(line, "WHEN   "):
			body = strings.TrimPrefix(line, "WHEN   ")
		case strings.HasPrefix(line, "ALLOW  "):
			body = strings.TrimPrefix(line, "ALLOW  ")
		default:
			body = line
		}
		prefix := line[:len(line)-len(body)]
		indent := ansi.StringWidth(prefix)
		if width-indent < 8 {
			prefix, body, indent = "", line, 0
		}
		// Breakpoints such as consecutive hyphens can overflow ansi.Wrap.
		// Hard-wrap the overflow before selection styling truncates the line.
		wrapped := ansi.Wrap(body, width-indent, "/")
		wrapped = ansi.Hardwrap(wrapped, width-indent, true)
		for _, part := range strings.Split(wrapped, "\n") {
			lines = append(lines, prefix+part)
			prefix = strings.Repeat(" ", indent)
		}
	}
	return lines
}

func (d *inspector) render(width, selected int) (lines []string, positions []int) {
	for _, row := range d.rows {
		prefix := " "
		active := false
		if row.ref != "" {
			prefix = "  "
			if d.indexed[row.ref] {
				active = len(positions) == selected
				positions = append(positions, len(lines))
			}
		}
		for index, part := range wrapInspector(row.label, max(1, width-len(prefix))) {
			line := prefix + part
			if active {
				if index == 0 {
					line = "› " + part
				}
				line = selectedStyle.Render(fit(line, width))
			}
			lines = append(lines, line)
		}
	}
	return lines, positions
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
	previous := m.detailIndex
	m.checkManualSelection(len(lines), positions, height)
	if previous != m.detailIndex {
		// Resizing may leave only a continuation visible. Clear its highlight too.
		lines, positions = m.detailsContent(width)
	}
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
