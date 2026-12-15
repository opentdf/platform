package tui

import (
	"strings"

	"github.com/charmbracelet/x/ansi"
	"github.com/opentdf/platform/otdfctl/tui/console"
)

// Column widths include the gap before the next column.
type treeColumns struct {
	name, rule, algorithm, mode, summary, actions, condition, detail int
	tags                                                             map[string]string
}

func columnsFor(domain string, width int) (treeColumns, string) {
	c := treeColumns{name: width}
	title := "NAME"
	switch domain {
	case "namespace":
		if width >= 47 {
			c.summary = min(31, max(19, width-31))
		}
		if width >= 29 {
			c.rule = 11
		}
	case "kas":
		title = "KAS / KEY ID"
		if width >= 30 {
			c.algorithm = 9
		}
		if width >= 36 {
			c.summary = 5
		}
		if width >= 47 {
			c.mode = 10
		}
	case "condition":
		if width >= 26 {
			c.summary = min(width/2, 46)
			c.name -= c.summary
		}
		return c, c.line("   CONDITION", "", "", "", "USED BY")
	case "action", "provider":
		if width >= 24 {
			c.summary = 5
			if domain == "action" {
				c.summary = 9
			}
		}
		if width >= 32 {
			c.detail = 10
			if domain == "provider" {
				c.detail = width / 3
			}
		}
		c.name -= c.detail + c.summary
		if domain == "action" {
			return c, c.inventoryLine("   ACTION", "TYPE", "MAPPINGS")
		}
		return c, c.inventoryLine("   PROVIDER", "MANAGER", "KEYS")
	case "mapping":
		// Reserve room for two standard actions and a short equality predicate
		// even in the split view of a 100-column terminal.
		if width >= 32 {
			c.actions = max(9, (width+2)/4)
			c.condition = min(width-21, max(20, (width-1)/3))
			c.name -= c.actions + c.condition
		}
		return c, c.mappingLine("   VALUE", "ACTIONS", "WHEN (CONDITION)")
	case "audit":
		if width < 12 {
			return c, ansi.Truncate(" RESOURCE", width, "…")
		}
		c.name = 22
		if width < 32 {
			c.name = 7
			c.summary = width - c.name
			return c, c.line(" TYPE", "", "", "", "RESOURCE")
		}
		c.summary = width - c.name
		return c, c.line("   FINDING", "", "", "", "RESOURCE")
	case "tester":
		return c, ""
	}
	c.name -= c.rule + c.algorithm + c.mode + c.summary
	summary := "SUMMARY"
	if domain == "kas" {
		summary = "MAPS"
	}
	return c, c.line("   "+title, "RULE", "ALG", "MODE", summary)
}

func treeCell(text string, width int) string {
	if width == 0 {
		return ""
	}
	return fit(ansi.Truncate(text, width-1, "…"), width)
}

func (c treeColumns) mappingLine(value, actions, condition string) string {
	if c.actions == 0 {
		return ansi.Truncate(value, c.name, "…")
	}
	return treeCell(value, c.name) + treeCell(actions, c.actions) + ansi.Truncate(condition, c.condition, "…")
}

func (c treeColumns) line(name, rule, alg, mode, summary string) string {
	if c.rule+c.algorithm+c.mode+c.summary == 0 {
		return ansi.Truncate(name, c.name, "…")
	}
	if c.algorithm > 0 && c.summary > 0 {
		// MAPS aligns on its final digit with a gutter before the pane border.
		summary = countCell(summary, c.summary)
	}
	return treeCell(name, c.name) + treeCell(rule, c.rule) + treeCell(alg, c.algorithm) + treeCell(mode, c.mode) + ansi.Truncate(summary, c.summary, "…")
}

func (f rowFields) summaryText(width int, selected bool) string {
	parts := f.meta
	if len(parts) == 0 || width == 0 {
		return ""
	}
	if f.maps != "" {
		parts = []string{f.maps}
	}
	if ansi.StringWidth(strings.Join(parts, " · ")) > width {
		for i, s := range parts {
			count, unit, _ := strings.Cut(s, " ")
			if unit == "value" || unit == "values" {
				parts[i] = count + " val"
			}
		}
	}
	sep := " · "
	if ansi.StringWidth(strings.Join(parts, sep)) > width {
		sep = " "
	}
	if !selected {
		sep = mutedStyle.Render(sep)
		for i, s := range parts {
			if s == "0" || strings.HasPrefix(s, "0 ") {
				parts[i] = mutedStyle.Render(s)
			}
		}
	}
	return strings.Join(parts, sep)
}

func countCell(count string, width int) string {
	count = ansi.Truncate(count, width-1, "…")
	return strings.Repeat(" ", max(0, width-1-ansi.StringWidth(count))) + count + " "
}

func (c treeColumns) inventoryLine(name, detail, count string) string {
	if c.summary == 0 {
		return ansi.Truncate(name, c.name, "…")
	}
	return treeCell(name, c.name) + treeCell(detail, c.detail) + countCell(count, c.summary)
}

func (m *model) auditLine(c treeColumns, prefix, ref string, n *console.Node) string {
	finding, category, resource := "Finding", "Other", shortIDs(rowName(n))
	compact := c.name+c.summary < 32
	switch n.Kind {
	case "value":
		finding, category = "No subject mapping", "Value"
		if !compact {
			label := "Value: "
			if c.summary < 13 {
				label = "Val: "
			}
			space := c.summary - len(label)
			if path := mappingPath(n, m.snapshot.Nodes, space); ansi.StringWidth(path) <= space {
				resource = path
			}
			resource = label + resource
		}
	case "key":
		finding, category = "Unmapped key", "Key"
		resource = shortIDs(m.describeRow(n).name)
	case "condition":
		finding, category = "Orphan condition", "Cond."
		tag := c.tags[ref]
		if tag == "" {
			tag = conditionTag(n)
		}
		resource = compactCondition(n)
		if c.name+c.summary < 47 && c.tags[ref] != "" {
			resource = strings.TrimSpace(tag) + " " + resource
		} else if !compact && c.summary >= 20 {
			resource = ansi.Truncate(resource, max(1, c.summary-ansi.StringWidth(tag)), "…") + tag
		}
	}
	if compact {
		marker := ansi.Cut(prefix, 0, 1)
		if c.summary == 0 {
			return ansi.Truncate(marker+resource, c.name, "…")
		}
		prefix, finding = marker, category
	}
	return c.line(prefix+finding, "", "", "", resource)
}

func (m *model) treeLine(c treeColumns, row treeRow, selected bool) string {
	icon := "·"
	if row.hasChildren {
		icon = "▸"
		if row.open {
			icon = "▾"
		}
	}
	marker := " "
	if selected {
		marker = "›"
	}
	prefix := marker + strings.Repeat("  ", min(row.depth, 12)) + icon + " "
	n := m.snapshot.Nodes[row.ref]
	if domains[m.domain] == "audit" {
		return m.auditLine(c, prefix, row.ref, n)
	}
	switch n.Kind {
	case "condition":
		tag := c.tags[row.ref]
		if tag == "" && len(n.Links) == 0 && !n.DynamicUse {
			tag = conditionTag(n)
		}
		space := c.summary - ansi.StringWidth(tag)
		use := m.conditionUse(n, space)
		if tag != "" && space < 12 {
			return c.line(prefix+strings.TrimSpace(tag)+" "+compactCondition(n), "", "", "", m.conditionUse(n, c.summary))
		}
		return c.line(prefix+compactCondition(n), "", "", "", use+tag)
	case "action", "provider":
		f := m.describeRow(n)
		return c.inventoryLine(prefix+shortIDs(f.name), shortIDs(f.detail), f.maps)
	case "mapping":
		value, condition, actions := mappingParts(n, m.snapshot.Nodes)
		path := mappingPath(value, m.snapshot.Nodes, c.name-ansi.StringWidth(prefix)-1)
		return c.mappingLine(prefix+path, shortIDs(actions), compactCondition(condition))
	}
	f := m.describeRow(n)
	name := shortIDs(f.name)
	badges := ""
	if n.Base {
		badges = " [BASE]"
	}
	if f.status != "" {
		badges += " " + f.status
	}
	if badges != "" {
		name = ansi.Truncate(name, max(1, c.name-ansi.StringWidth(prefix+badges)-1), "…")
		if !selected {
			badges = warningStyle.Render(badges)
		}
	}
	mode := strings.TrimSuffix(f.mode, "_ROOT_KEY")
	if mode == "PUBLIC_KEY_ONLY" {
		mode = "PUBLIC"
	}
	if !selected && f.rule != "" {
		f.rule = brandStyle.Render(f.rule)
	}
	if n.Kind == "kas" {
		return ansi.Truncate(prefix+name+"  "+f.summaryText(c.name, selected), c.name+c.algorithm+c.mode+c.summary, "…")
	}
	return c.line(prefix+name+badges, f.rule, f.algorithm, mode, f.summaryText(c.summary, selected))
}

func (m *model) pageStep() int {
	if m.focus == focusDetails {
		return max(1, m.height-6)
	}
	// Mirror browseView: narrow terminals show a single full-width pane.
	width, height := max(1, m.width), max(0, m.height-4)
	if left := listWidth(width); left > 0 {
		width = left
	}
	if width >= 4 && height >= 4 {
		width -= 2
		height -= 2
	}
	_, headers := m.treeHeaders(width, height)
	return max(1, height-len(headers))
}

func (m *model) treeHeaders(width, height int) (treeColumns, []string) {
	columns, title := columnsFor(domains[m.domain], width)
	var headers []string
	if tabs := m.subTabs(width); tabs != "" {
		headers = append(headers, fit(tabs, width))
	}
	if title != "" && height > len(headers)+1 {
		headers = append(headers, fit(mutedStyle.Render(title), width))
	}
	return columns, headers
}

func (m *model) treeView(width, height int) []string {
	if height <= 0 {
		return nil
	}
	rows := m.rows()
	columns, headers := m.treeHeaders(width, height)
	h := height - len(headers)
	m.treeOffset = clamp(visibleOffset(m.treeIndex, m.treeOffset, h), 0, max(0, len(rows)-h))
	var lines []string
	if domains[m.domain] == "tester" {
		lines = m.accessIntro(width, false)
	} else if len(rows) == 0 {
		text := "No items"
		switch {
		case m.loading:
			text = "Loading…"
		case m.snapshot == nil:
			text = "Inventory unavailable"
		case domains[m.domain] == "audit" && len(m.snapshot.Warnings) > 0:
			text = "Audit unavailable: incomplete inventory"
		case m.query != "":
			text = "No matches"
		case domains[m.domain] == "audit":
			text = "No audit findings"
		}
		lines = wrapLines([]string{mutedStyle.Render("  " + text)}, width)
	} else {
		if domain := domains[m.domain]; domain == "condition" || domain == "audit" {
			columns.tags = m.conditionTags(columns, domain == "audit")
		}
		for i := m.treeOffset; i < min(len(rows), m.treeOffset+h); i++ {
			line := ansi.Truncate(m.treeLine(columns, rows[i], i == m.treeIndex), width, "…")
			if i == m.treeIndex {
				if m.focus == focusTree {
					line = selectedStyle.Render(fit(line, width))
				} else {
					line = accentStyle.Render(line)
				}
			}
			lines = append(lines, line)
		}
	}
	return append(headers, viewport(lines, 0, h, width)...)
}
