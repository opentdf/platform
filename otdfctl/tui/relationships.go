package tui

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/charmbracelet/x/ansi"
	"github.com/opentdf/platform/otdfctl/tui/console"
)

type inspectorRow struct {
	label, ref string
	field      copyField
}

// One ordered stream for display, cursor positions and Enter. Rows without
// indexed references are informational only.
type inspector struct {
	audit         bool
	mouseDisabled bool
	rows          []inspectorRow
	copyHits      []copyHit
	snapshot      *console.Snapshot
	selected      *console.Node
	indexed       map[string]bool
	ordinals      map[string]int
}

func (d *inspector) text(lines ...string) {
	for _, line := range lines {
		d.rows = append(d.rows, inspectorRow{label: line})
	}
}

func (d *inspector) section(title string, count int) {
	unit := strconv.Itoa(count)
	if title == "Used By" {
		unit = rowCount(count, "mapping")
		if d.selected.DynamicUse {
			unit = rowCount(count, "subject mapping")
		}
	}
	title += " (" + unit + ")"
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
	row := inspectorRow{label: label, ref: n.Ref}
	if !d.mouseDisabled && n.Kind == "kas" && d.selected.Kind == "key" && rowName(n) == safeEndpoint(d.selected.KASURI) {
		if uri := console.ResourceURL(d.selected.KASURI); uri != "" {
			row.field = copyField{"URI", uri}
			row.label += " [copy]"
		}
	}
	d.rows = append(d.rows, row)
	if ordinal > 0 {
		d.field("  KAS", safeEndpoint(n.KASURI))
	}
}

func (d *inspector) list(title string, targets []*console.Node) {
	d.section(title, len(targets))
	for _, n := range targets {
		name := inspectorName(n)
		switch n.Kind {
		case "key":
			if n.Base {
				name += " [BASE]"
			}
			if n.Status == "rotated" {
				name += " rotated"
			}
		case "condition":
			name = conditionSummary(n)
		case "mapping":
			name = d.mappingSummary(n)
		case "value":
			name = resourcePath(n, d.parents(n))
		}
		d.target(n, name)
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
			d.field("Coverage", d.mappedValues(children))
		}
		d.section(title, len(children))
		for _, child := range children {
			d.target(child, rowName(child))
		}
	case "value":
		mappings := d.related(n.Links, "mapping")
		if !d.audit || len(mappings) > 0 {
			d.list("Who Has Access", mappings)
			if len(mappings) == 0 && len(d.snapshot.Warnings) == 0 {
				d.text("Use Access Test to check a specific request.")
			}
		}
	}
	type assignment struct {
		role string
		keys []*console.Node
	}
	groups := []assignment{{"Direct key", d.related(n.Links, "key")}}
	count := len(groups[0].keys)
	for i := len(parents) - 1; i >= 0; i-- {
		p := parents[i]
		keys := d.related(p.Links, "key")
		groups = append(groups, assignment{"Parent key (" + p.Kind + ")", keys})
		count += len(keys)
	}
	d.section("Assigned Keys", count)
	for _, group := range groups {
		for _, k := range group.keys {
			d.target(k, group.role+"  "+keyName(k))
		}
	}
	if count == 0 {
		d.text(d.keyFallback())
	}
}

func (d *inspector) keyDetails(n *console.Node, parents []*console.Node) {
	groups := [][]*console.Node{d.related(n.Links, "namespace"), d.related(n.Links, "attribute"), d.related(n.Links, "value")}
	count := 0
	for _, group := range groups {
		count += len(group)
	}
	if !d.audit || count > 0 {
		d.section("Policy Mappings", count)
	}
	for _, targets := range groups {
		if len(targets) == 0 {
			continue
		}
		d.text(inspectorTypes[targets[0].Kind])
		for _, target := range targets {
			d.target(target, resourcePath(target, d.parents(target)))
		}
	}
	if providers := d.related(n.Links, "provider"); len(providers) > 0 {
		d.list("Provider", providers)
	}
	if len(parents) > 0 {
		d.list("KAS", parents)
	}
}

func (m *model) inspect(width int) inspector {
	d := inspector{mouseDisabled: m.mouseDisabled, snapshot: m.snapshot, indexed: make(map[string]bool)}
	n := m.selectedNode()
	if n == nil {
		switch m.domain {
		case domainForKind("tester"):
			d.text(m.accessIntro(max(1, width-1), true)...)
		case domainForKind("audit"):
			switch {
			case m.loading:
				d.text("Checking inventory for audit findings…")
			case m.snapshot == nil || len(m.snapshot.Warnings) > 0:
				d.text("Refresh the inventory to run all audit checks.")
			case len(m.rows()) > 0:
				d.text("Select a finding to review its details.")
			case m.query != "":
				d.text("Clear the filter to see all findings.")
			default:
				d.text("No findings in this inventory.", "", "Audit checks for values without direct subject mappings, unused condition sets and active non-base keys without direct policy mappings.", "", "Use Access Test to check a specific request.")
			}
		default:
			d.text("Select an item")
		}
		return d
	}
	d.selected = n
	d.ordinals = m.duplicateKeys()
	parents := d.parents(n)
	d.overview(n, parents)
	d.audit = m.domain == domainForKind("audit") && len(d.snapshot.Warnings) == 0
	if d.audit {
		d.finding(n.Kind)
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
			d.text("", accentStyle.Render("Rule"), conditionSummary(n))
		}
		mappings := d.related(n.Links, "mapping")
		if !d.audit || len(mappings) > 0 {
			d.list("Used By", mappings)
		}
		if n.DynamicUse {
			d.field("Dynamic mappings", "In use")
		}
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
	width, height := m.detailsSize()
	d := m.inspect(width)
	if m.focus == focusDetails && m.detailIndex >= 0 {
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
	d := m.inspect(width)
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
		case strings.HasPrefix(line, "FQN: "):
			body = strings.TrimPrefix(line, "FQN: ")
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
	d.copyHits = d.copyHits[:0]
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
			if row.field.text != "" {
				d.markCopy(len(lines), line, row.field)
			}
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
