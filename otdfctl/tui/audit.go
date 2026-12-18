package tui

import (
	"strings"

	"github.com/charmbracelet/x/ansi"
	"github.com/opentdf/platform/otdfctl/tui/console"
)

const auditCompactWidth = 35

type auditFinding struct {
	severity, category, label string
	meaning, impact, fix      string
}

func auditFor(kind string) auditFinding {
	switch kind {
	case "value":
		return auditFinding{
			severity: "Warn", category: "Value", label: "No subject mapping",
			meaning: "No subject mapping targets this value directly.",
			impact:  "An intended grant may be missing. Other rules may still allow access.",
			fix:     "Test access for the intended subject and action. Add a subject mapping only if the grant is missing.",
		}
	case "condition":
		return auditFinding{
			severity: "Info", category: "Cond.", label: "Orphan condition",
			meaning: "No subject or dynamic value mapping references this condition set.",
			impact:  "The condition has no effect through these mappings. It may be staged for future use.",
			fix:     "Link it to the intended mapping or confirm it is obsolete before removing it.",
		}
	case "key":
		return auditFinding{
			severity: "Warn", category: "Key", label: "Key: no policy map",
			meaning: "This active, non-base key has no direct policy mappings.",
			impact:  "A policy may be missing its intended key. Existing encrypted data may still need this key.",
			fix:     "If needed, map the key to a namespace, attribute or value. Check existing data before retiring it.",
		}
	default:
		return auditFinding{category: "Other", label: "Finding"}
	}
}

func auditExplanation(kind string) []string {
	f := auditFor(kind)
	if f.severity == "" {
		return nil
	}
	return []string{"Severity: " + f.severity, f.meaning, "", accentStyle.Render("Why it matters:"), f.impact, "", accentStyle.Render("How to fix:"), f.fix}
}

func (m *model) auditLine(c treeColumns, marker, ref string, n *console.Node) string {
	finding := auditFor(n.Kind)
	resource := shortIDs(rowName(n))
	compact := c.name+c.summary < auditCompactWidth
	switch n.Kind {
	case "value":
		const label = "Value: "
		if space := c.summary - len(label); !compact && space >= 6 {
			if path := mappingPath(n, m.snapshot.Nodes, space); ansi.StringWidth(path) <= space {
				resource = path
			}
			resource = label + resource
		}
	case "key":
		resource = shortIDs(m.describeRow(n).name)
	case "condition":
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
		if c.summary == 0 {
			return ansi.Truncate(marker+resource, c.name, "…")
		}
		return c.line(marker+finding.category, "", "", "", resource)
	}
	return c.line(marker+fit(finding.severity, 5)+finding.label, "", "", "", resource)
}
