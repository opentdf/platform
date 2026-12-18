package tui

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
	"github.com/opentdf/platform/otdfctl/tui/console"
	"github.com/stretchr/testify/require"
)

func inspectorCondition(values ...string) *console.Node {
	return &console.Node{
		Ref: "c", Kind: "condition", Label: "Staff", Links: []string{"m"},
		SubjectSets: [][]console.ConditionGroup{{{
			Operator: "AND",
			Clauses:  []console.Clause{{Selector: ".clientId", Operator: "IN", Values: values}},
		}}},
	}
}

func TestInspectorDirectSectionsAndFollow(t *testing.T) {
	m, _ := setupModel(t)
	s := m.snapshot
	s.Nodes["c"] = inspectorCondition("opentdf")
	s.Nodes["c"].SubjectSets[0][0].Clauses[0].Selector += "\x1b]52;c;SECRET\a"
	s.Roots["condition"] = []string{"c"}
	for _, ref := range []string{"create", "read"} {
		s.Nodes[ref] = &console.Node{Ref: ref, Kind: "action", Label: "global / " + ref, Links: []string{"m"}}
		s.Roots["action"] = append(s.Roots["action"], ref)
	}
	s.Nodes["m"].Label = "11223344-aaaa-BBBB-1234-112233445566"
	s.Nodes["m"].Links = []string{"v", "c", "create", "read", "missing"}
	s.Nodes["a"].Children = []string{"v", "missing", "a", "v"}
	s.Nodes["v"].Links = []string{"m", "m"}
	for _, tc := range []struct {
		ref     string
		links   []string
		heading string
	}{
		{"n", []string{"a", "k"}, "Attributes (1)"},
		{"a", []string{"v", "k"}, "Values (1)"},
		{"v", []string{"m", "k"}, "Who Has Access (1)"},
		{"m", []string{"v", "c", "create", "read"}, "Actions (2)"},
		{"c", []string{"m"}, "Used By (1 mapping)"},
		{"read", []string{"m"}, "Used By (1 mapping)"},
	} {
		m.goTo(tc.ref, false)
		lines, positions := m.detailsContent(120)
		text := ansi.Strip(strings.Join(lines, "\n"))
		require.Contains(t, text, tc.heading)
		require.NotContains(t, text, "Jumps")
		require.NotContains(t, text, "SECRET")
		require.Equal(t, tc.links, m.links())
		require.Len(t, positions, len(tc.links))
		if tc.ref == "n" || tc.ref == "a" {
			require.NotContains(t, text, "clientId")
			continue
		}
		require.Contains(t, text, `clientId = "opentdf"`)
		require.NotContains(t, text, "(AND)")
		require.NotContains(t, text, "global / ")
		switch tc.ref {
		case "v":
			require.NotContains(t, text, "11223344")
			require.Equal(t, "  ALLOW  create, read", lines[positions[0]])
			require.Equal(t, `  WHEN   clientId = "opentdf"`, lines[positions[0]+1])
		case "m":
			require.Equal(t, `  clientId = "opentdf"`, lines[positions[1]])
		case "read":
			require.Equal(t, "  • Engineering/Clearance/Secret", lines[positions[0]])
			require.Contains(t, text, "Class: Standard")
		case "c":
			require.Equal(t, "  • Engineering/Clearance/Secret → create, read", lines[positions[0]])
			require.Contains(t, text, "Type: Condition Set")
			require.Contains(t, text, " Rule\n")
			require.Equal(t, 1, strings.Count(text, "clientId"))
		}
	}
	m.goTo("v", false)
	m.focus = focusDetails
	m.moveSelection(0)
	key(m, tea.KeyEnter)
	require.Equal(t, "m", m.selectedNode().Ref)
}

func TestInspectorDistinctMappedValues(t *testing.T) {
	m, _ := setupModel(t)
	s := m.snapshot
	s.Nodes["other"] = &console.Node{Ref: "other", Kind: "mapping"}
	s.Nodes["v"].Links = []string{"m", "other"}
	s.Nodes["a"].Children = []string{"v", "v", "missing"}
	s.Warnings = []string{"partial"}
	lines, _ := m.detailsContent(100)
	require.Contains(t, strings.Join(lines, "\n"), "Coverage: 1 value with subject mappings (partial inventory)")
}

func TestInspectorKeyPolicyPaths(t *testing.T) {
	m, _ := setupModel(t)
	s := m.snapshot
	s.Nodes["server"] = &console.Node{Ref: "server", Kind: "kas", Label: "Server", Children: []string{"k"}}
	s.Roots["kas"] = []string{"server"}
	s.Nodes["k"].Parent = "server"
	s.Nodes["k"].Links = []string{"v", "a", "n", "a"}
	m.goTo("server", false)
	require.Equal(t, []string{"k"}, m.links())
	m.goTo("k", false)
	lines, positions := m.detailsContent(80)
	require.Equal(t, []string{"n", "a", "v", "server"}, m.links())
	require.Contains(t, ansi.Strip(strings.Join(lines, "\n")), "Policy Mappings (3)")
	for i, title := range []string{"Namespace", "Attribute", "Value", "KAS"} {
		require.Contains(t, ansi.Strip(lines[positions[i]-1]), title)
	}
	require.Contains(t, lines[positions[1]], "Engineering / Clearance")
	require.Contains(t, lines[positions[2]], "Engineering / Clearance / Secret")
}
func TestRelationshipKeyScopeAndEndpointRedaction(t *testing.T) {
	m, _ := setupModel(t)
	nodes := m.snapshot.Nodes
	nodes["local"] = &console.Node{Ref: "local", Kind: "key", KID: "local-kid", Parent: "server", Links: []string{"provider"}}
	endpoint := "https://user:password@kas.example/private?secret=123"
	nodes["server"] = &console.Node{Ref: "server", Kind: "kas", Label: endpoint, KASURI: endpoint}
	nodes["provider"] = &console.Node{Ref: "provider", Kind: "provider", Label: "Hardware"}
	m.snapshot.Roots["provider"] = []string{"provider"}
	m.snapshot.Roots["kas"] = []string{"server"}
	m.snapshot.Roots["key"] = append(m.snapshot.Roots["key"], "local")
	nodes["v"].Links = []string{"m", "local"}
	nodes["n"].Parent = "v"
	m.goTo("v", false)
	lines, _ := m.detailsContent(100)
	text := ansi.Strip(strings.Join(lines, "\n"))
	require.Contains(t, text, "Engineering / Clearance / Secret")
	require.Contains(t, text, "Direct key  local-kid")
	require.Contains(t, text, "Parent key (namespace)  kid")
	require.Equal(t, []string{"m", "local", "k"}, m.links())

	m.goTo("local", false)
	lines, _ = m.detailsContent(100)
	text = ansi.Strip(strings.Join(lines, "\n"))
	require.Contains(t, text, "Hardware")
	require.Contains(t, text, "https://kas.example")
	for _, secret := range []string{"password", "private", "secret=123"} {
		require.NotContains(t, text, secret)
	}
	require.Equal(t, []string{"provider", "server"}, m.links())
}

func TestSharedKeyNavigatesAtEveryAssignmentScope(t *testing.T) {
	m, _ := setupModel(t)
	for _, ref := range []string{"v", "a", "n"} {
		m.snapshot.Nodes[ref].Links = []string{"k", "k"}
	}
	for _, tc := range []struct {
		index int
		role  string
	}{{0, "Direct key"}, {1, "Parent key (attribute)"}, {2, "Parent key (namespace)"}} {
		m.goTo("v", false)
		require.Equal(t, []string{"k", "k", "k"}, m.links())
		m.focus = focusDetails
		m.moveSelection(tc.index)
		view := m.detailsView(50, 2)
		require.Contains(t, ansi.Strip(view[1]), "› "+tc.role+"  kid")
		key(m, tea.KeyEnter)
		require.Equal(t, "k", m.selectedNode().Ref)
	}
}

func TestInspectorPolicySummary(t *testing.T) {
	m, _ := setupModel(t)
	s := m.snapshot
	attr := s.Nodes["a"]
	attr.ID = "11223344-aaaa-BBBB-1234-112233445566"
	attr.Status = "active"
	attr.Details = []string{"Rule: ANY_OF"}
	attr.FQN = "https://example/attr/clearance"
	attr.Children = []string{"v", "king", "queen"}
	s.Nodes["v"].Label = "jack"
	for _, ref := range []string{"king", "queen"} {
		s.Nodes[ref] = &console.Node{Ref: ref, Kind: "value", Label: ref, Parent: "a"}
	}
	s.Nodes["c"] = inspectorCondition("opentdf")
	for _, ref := range []string{"create", "read"} {
		s.Nodes[ref] = &console.Node{Ref: ref, Kind: "action", Label: "global / " + ref}
	}
	s.Nodes["m"].Links = []string{"v", "c", "create", "read"}
	m.goTo("a", false)
	lines, _ := m.detailsContent(100)
	text := ansi.Strip(strings.Join(lines, "\n"))
	for _, want := range []string{"Engineering / Clearance", attr.FQN, "Rule: ANY OF", "Status: active", "ID: 11223344…", "Values (3)", "jack", "king", "queen", "Assigned Keys", "Parent key (namespace)  kid"} {
		require.Contains(t, text, want)
	}
	require.NotContains(t, text, "ENUM_")
	require.NotContains(t, text, attr.ID)
	require.NotContains(t, text, "clientId")
	require.Equal(t, []string{"v", "k"}, m.links(), "unindexed nodes are not jump targets")
	require.Equal(t, "11223344… / 11223344…", shortIDs(attr.ID+" / "+attr.ID))
}

func TestInspectorBaseKeyRequiresCompleteInventory(t *testing.T) {
	m, _ := setupModel(t)
	m.snapshot.Nodes["n"].Links = nil
	summary := func() string { lines, _ := m.detailsContent(100); return ansi.Strip(strings.Join(lines, "\n")) }
	require.NotContains(t, summary(), "uses base key")
	m.snapshot.Nodes["k"].Base = true
	require.Contains(t, summary(), "None — uses base key")
	m.snapshot.Warnings = []string{"missing key mappings"}
	require.NotContains(t, summary(), "uses base key")
	require.Contains(t, summary(), "incomplete")
}

func TestDrawerSelectionWithoutShortcuts(t *testing.T) {
	m, _ := setupModel(t)
	m.focus = focusDetails
	m.moveSelection(1)
	for _, width := range []int{18, 26, 40} {
		lines, positions := m.detailsContent(width)
		require.NotEmpty(t, positions)
		require.Len(t, positions, len(m.links()))
		text := ansi.Strip(strings.Join(lines, "\n"))
		require.NotContains(t, text, "[n]")
		require.NotContains(t, text, "[d]")
		require.NotContains(t, text, "[t]")
		require.Contains(t, ansi.Strip(lines[positions[1]]), "› Direct key")
		require.Equal(t, 1, strings.Count(ansi.Strip(strings.Join(lines, "\n")), "›"))
	}
	m.focus = focusTree
	lines, _ := m.detailsContent(26)
	require.NotContains(t, ansi.Strip(strings.Join(lines, "\n")), "›")
}

func TestEnterDetailsKeepsLongResourceAtTopUntilDown(t *testing.T) {
	m, _ := setupModel(t)
	m.width, m.height = 100, 16
	m.snapshot.Nodes["n"].FQN = "https://example/" + strings.Repeat("long-path/", 100)
	m.detailIndex, m.detailOffset = 2, 40
	m.enterDetails()
	view := ansi.Strip(strings.Join(m.detailsView(31, 10), "\n"))
	require.True(t, m.detailManual)
	require.Zero(t, m.detailOffset)
	require.Equal(t, -1, m.detailIndex)
	for _, want := range []string{"Engineering", "Overview"} {
		require.Contains(t, view, want)
	}
	key(m, tea.KeyCtrlD)
	require.Equal(t, 1, m.detailOffset)
	require.Equal(t, -1, m.detailIndex)
	key(m, tea.KeyDown)
	require.Zero(t, m.detailIndex)
	require.False(t, m.detailManual)
	require.Contains(t, ansi.Strip(strings.Join(m.detailsView(31, 10), "\n")), "› Clearance")
	key(m, tea.KeyEnter)
	require.Equal(t, "a", m.selectedNode().Ref)
}

func TestEnterDetailsFirstLinkAtViewportBoundary(t *testing.T) {
	m, _ := setupModel(t)
	m.width = 60
	_, positions := m.detailsContent(58)
	require.NotEmpty(t, positions)
	// Four frame rows, two borders, one heading, then exactly start content rows.
	m.height = positions[0] + 7
	m.enterDetails()
	require.Equal(t, -1, m.detailIndex)
	m.height++
	m.enterDetails()
	require.Zero(t, m.detailIndex)
	require.Zero(t, m.detailOffset)
	require.Contains(t, ansi.Strip(m.View()), "› Clearance")
	key(m, tea.KeyEnter)
	require.Equal(t, "a", m.selectedNode().Ref)
}

func TestEnterDetailsNoRelationships(t *testing.T) {
	m, _ := setupModel(t)
	m.snapshot.Nodes["n"].Children = nil
	m.snapshot.Nodes["n"].Links = nil
	m.width, m.height = 38, 8
	m.enterDetails()
	require.Zero(t, m.detailIndex)
	require.NotContains(t, ansi.Strip(m.View()), "↓ links")
	key(m, tea.KeyDown)
	require.Equal(t, 1, m.detailOffset)
}

func TestInspectorValueListNavigation(t *testing.T) {
	m, _ := setupModel(t)
	s := m.snapshot
	for _, ref := range []string{"jack", "king", "queen"} {
		s.Nodes[ref] = &console.Node{Ref: ref, Kind: "value", Label: ref, Parent: "a"}
		s.Roots["value"] = append(s.Roots["value"], ref)
	}
	s.Nodes["a"].Children = []string{"jack", "king", "queen"}
	m.goTo("a", false)
	m.focus = focusDetails
	m.moveSelection(1)
	for _, width := range []int{18, 44} {
		lines, positions := m.detailsContent(width)
		require.Len(t, positions, len(m.links()))
		text := ansi.Strip(strings.Join(lines, "\n"))
		require.Equal(t, 1, strings.Count(text, "king"))
		require.Equal(t, 1, strings.Count(text, "Parent key"))
		require.NotContains(t, text, "Child value")
		require.Contains(t, ansi.Strip(m.detailsView(width, 2)[1]), "› king")
	}
	key(m, tea.KeyEnter)
	require.Equal(t, "king", m.selectedNode().Ref)
}

func TestInspectorKeyLabelsAndWrapping(t *testing.T) {
	m, _ := setupModel(t)
	s := m.snapshot
	const endpoint = "https://kas.example.org"
	s.Nodes["server"] = &console.Node{Ref: "server", Kind: "kas", Label: endpoint, KASURI: endpoint, Children: []string{"k"}}
	s.Roots["kas"] = []string{"server"}
	k := s.Nodes["k"]
	k.Parent, k.KASURI, k.Links = "server", endpoint, nil
	k.Details = []string{"Algorithm: ALGORITHM_EC_SECP256R1", "Mode: KEY_MODE_REMOTE"}
	m.goTo("k", false)
	lines, _ := m.detailsContent(64)
	text := ansi.Strip(strings.Join(lines, "\n"))
	require.Equal(t, 1, strings.Count(text, endpoint))
	require.Contains(t, text, "Algorithm: EC P-256")
	require.Contains(t, text, "Mode: remote")
	lines, positions := m.detailsContent(21)
	require.Contains(t, strings.ReplaceAll(strings.Join(lines[positions[0]:], ""), " ", ""), endpoint)
}

func TestInspectorAmbiguousActionsStayQualified(t *testing.T) {
	m, _ := setupModel(t)
	nodes := m.snapshot.Nodes
	nodes["m"].NamespaceID = "eng"
	nodes["m"].Links = []string{"v", "read", "write"}
	nodes["read"] = &console.Node{Kind: "action", Label: "Engineering / read", NamespaceID: "eng"}
	nodes["global"] = &console.Node{Kind: "action", Label: "global / read"}
	nodes["write"] = &console.Node{Kind: "action", Label: "Engineering / write", NamespaceID: "eng"}
	m.goTo("v", false)
	lines, _ := m.detailsContent(100)
	require.Contains(t, strings.Join(lines, "\n"), "ALLOW  Engineering / read, Engineering / write")
}

func TestInspectorDuplicateKeyIdentity(t *testing.T) {
	m, _ := setupModel(t)
	s := m.snapshot
	s.Nodes["k"].KASURI = "https://user:pass@kas-east.example.org/secret?private"
	s.Nodes["west"] = &console.Node{Ref: "west", Kind: "key", KID: "kid", KASURI: "https://kas-west.example.org"}
	s.Roots["key"] = append(s.Roots["key"], "west")
	s.Nodes["n"].Links = []string{"k", "west"}
	lines, _ := m.detailsContent(80)
	text := strings.Join(lines, "\n")
	for _, host := range []string{"https://kas-east.example.org", "https://kas-west.example.org"} {
		require.Contains(t, text, host)
	}
	for _, secret := range []string{"pass", "private", "secret"} {
		require.NotContains(t, text, secret)
	}
	lines, positions := m.detailsContent(16)
	require.NotEqual(t, lines[positions[1]], lines[positions[2]])
	m.focus = focusDetails
	m.moveSelection(2)
	key(m, tea.KeyEnter)
	require.Equal(t, "west", m.selectedNode().Ref)
}

func TestInspectorManualSelectionAfterResize(t *testing.T) {
	for _, paint := range []bool{true, false} {
		m, _ := setupModel(t)
		m.Update(tea.WindowSizeMsg{Width: 100, Height: 40})
		m.enterDetails()
		require.Zero(t, m.detailIndex)
		key(m, tea.KeyCtrlD)
		require.Zero(t, m.detailIndex, "still visible")
		m.Update(tea.WindowSizeMsg{Width: 30, Height: 8})
		if paint {
			require.NotContains(t, ansi.Strip(m.View()), "[enter] Follow")
		}
		key(m, tea.KeyEnter)
		require.Equal(t, "n", m.selectedNode().Ref)
		require.Equal(t, -1, m.detailIndex)
		key(m, tea.KeyDown)
		require.Contains(t, ansi.Strip(m.View()), "› Clearance")
		key(m, tea.KeyEnter)
		require.Equal(t, "a", m.selectedNode().Ref)
	}
}

func TestInspectorIdenticalMappingSummaries(t *testing.T) {
	m, _ := setupModel(t)
	s := m.snapshot
	s.Nodes["second"] = &console.Node{Ref: "second", Kind: "mapping", Links: []string{"v"}}
	s.Roots["mapping"] = append(s.Roots["mapping"], "second")
	s.Nodes["v"].Links = []string{"m", "second"}
	m.goTo("v", false)
	lines, positions := m.detailsContent(18)
	require.NotEqual(t, lines[positions[0]], lines[positions[1]])
	m.enterDetails()
	selectRelationship(t, m, "second")
	key(m, tea.KeyEnter)
	require.Equal(t, "second", m.selectedNode().Ref)
}

func TestInspectorCannotFollowWithNoViewport(t *testing.T) {
	m, _ := setupModel(t)
	m.enterDetails()
	key(m, tea.KeyDown)
	m.Update(tea.WindowSizeMsg{Width: 40, Height: 3})
	key(m, tea.KeyEnter)
	require.Equal(t, "n", m.selectedNode().Ref)
	require.Equal(t, -1, m.detailIndex)
}

func TestInspectorWrappedSelection(t *testing.T) {
	const width = 24
	d := inspector{rows: []inspectorRow{{label: "ALLOW  create, read\nWHEN   clientId = \"opentdf\"", ref: "m"}}, indexed: map[string]bool{"m": true}}
	lines, positions := d.render(width, 0)
	require.Equal(t, []int{0}, positions)
	require.Equal(t, []string{
		selectedStyle.Render(fit("› ALLOW  create, read", width)),
		selectedStyle.Render(fit("  WHEN   clientId =", width)),
		selectedStyle.Render(fit(`         "opentdf"`, width)),
	}, lines)
}

func TestInspectorWrappedBulletLiteral(t *testing.T) {
	const literal = `"11223344-aaaa-bbbb-cccc-111111111111/long/path"`
	d := inspector{rows: []inspectorRow{{label: "    • clientId = " + literal, ref: "m"}}, indexed: map[string]bool{"m": true}}
	for _, width := range []int{3, 8, 14, 24, 36} {
		lines, positions := d.render(width, 0)
		require.Equal(t, []int{0}, positions)
		var joined strings.Builder
		for i, line := range lines {
			plain := ansi.Strip(line)
			require.LessOrEqual(t, ansi.StringWidth(plain), width)
			if width >= 24 && i > 0 {
				require.True(t, strings.HasPrefix(plain, "        "), plain)
			}
			joined.WriteString(strings.TrimSpace(plain))
		}
		require.Contains(t, joined.String(), literal, "width %d", width)
	}
}

func TestInspectorGroupedMappingTarget(t *testing.T) {
	m, _ := setupModel(t)
	s := m.snapshot
	condition := inspectorCondition("opentdf")
	group := &condition.SubjectSets[0][0]
	group.Operator = "OR"
	group.Clauses = append(group.Clauses, console.Clause{Selector: ".team", Operator: "IN", Values: []string{"engineering"}})
	s.Nodes["c"] = condition
	s.Nodes["read"] = &console.Node{Ref: "read", Kind: "action", Label: "global / read"}
	s.Nodes["m"].Links = []string{"v", "c", "read"}
	m.goTo("v", false)
	lines, positions := m.detailsContent(80)
	require.Equal(t, []string{"m", "k"}, m.links())
	require.Len(t, positions, 2)
	block := strings.Join(lines[positions[0]:positions[1]], "\n")
	require.Contains(t, block, "  ALLOW  read\n  WHEN\n    ANY OF (OR):")
	require.Contains(t, block, `clientId = "opentdf"`)
	require.Contains(t, block, `team = "engineering"`)
}

func TestInspectorPreservesConditionUUIDLiterals(t *testing.T) {
	m, _ := setupModel(t)
	s := m.snapshot
	const id = "aabbccdd-1234-1234-1234-123456789012"
	const first = "11223344-aaaa-bbbb-cccc-111111111111"
	const second = "11223344-aaaa-bbbb-cccc-222222222222"
	s.Nodes["v"].Label = id
	s.Nodes["c"] = inspectorCondition(first, second)
	s.Nodes["c"].Label = id
	s.Nodes["read"] = &console.Node{Ref: "read", Kind: "action", Label: "read", Links: []string{"m"}}
	s.Nodes["m"].Links = []string{"v", "c", "read"}
	s.Roots["condition"] = []string{"c"}
	s.Roots["action"] = []string{"read"}
	for _, ref := range []string{"v", "m", "c", "read"} {
		m.goTo(ref, false)
		lines, _ := m.detailsContent(200)
		text := ansi.Strip(strings.Join(lines, "\n"))
		require.Contains(t, text, "aabbccdd…", ref)
		require.NotContains(t, text, id, ref)
		require.Contains(t, text, first, ref)
		require.Contains(t, text, second, ref)
		require.NotContains(t, text, "11223344…", ref)
		if ref == "c" {
			require.Equal(t, 1, strings.Count(text, first))
			require.NotContains(t, text, "WHEN")
			require.Contains(t, text, "→ read")
		} else if ref == "read" || ref == "v" {
			require.Contains(t, text, "WHEN   clientId")
		}
	}
}

func TestInspectorPartialRelationshipHeadings(t *testing.T) {
	m, _ := setupModel(t)
	s := m.snapshot
	s.Warnings = []string{"partial"}
	s.Nodes["p"] = &console.Node{Ref: "p", Kind: "provider", Links: []string{"k"}}
	s.Roots["provider"] = []string{"p"}
	for _, tc := range []struct {
		ref, title string
	}{
		{"n", "Attributes"}, {"a", "Values"}, {"v", "Who Has Access"}, {"k", "Policy Mappings"}, {"m", "Value"}, {"p", "Keys"},
	} {
		m.goTo(tc.ref, false)
		n := s.Nodes[tc.ref]
		children, links := n.Children, n.Links
		for _, count := range []string{"1", "0"} {
			title := tc.title + " (" + count + ")"
			lines, _ := m.detailsContent(120)
			text := ansi.Strip(strings.Join(lines, "\n"))
			require.Contains(t, text, title+" (partial inventory)")
			require.NotContains(t, text, "None")
			if tc.ref == "n" {
				require.Contains(t, text, "Assigned Keys ("+count+") (partial inventory)")
			}
			n.Children, n.Links = nil, nil
		}
		n.Children, n.Links = children, links
	}
}

func TestInspectorScopedActionsAndProviderAllowlist(t *testing.T) {
	m, _ := setupModel(t)
	s := m.snapshot
	const id = "11223344-aaaa-bbbb-cccc-111111111111"
	s.Nodes["namespace:eng"] = &console.Node{Ref: "namespace:eng", Kind: "namespace", Label: "example.com"}
	s.Roots["namespace"] = append(s.Roots["namespace"], "namespace:eng")
	a := &console.Node{Ref: "action", Kind: "action", NamespaceID: "eng", ID: id}
	s.Nodes[a.Ref] = a
	s.Roots["action"] = []string{a.Ref}
	for _, name := range []string{"create", "read", "update", "delete", "approve"} {
		a.Label = "example.com / " + name
		m.goTo(a.Ref, false)
		lines, _ := m.detailsContent(100)
		text := ansi.Strip(strings.Join(lines, "\n"))
		class := "Standard"
		if name == "approve" {
			class = "Custom"
		}
		for _, want := range []string{"Type: Action", "ID: 11223344…", "Name: " + name, "Scope: example.com", "Class: " + class, "Used By (0 mappings)"} {
			require.Contains(t, text, want)
		}
		require.Equal(t, 1, strings.Count(text, "example.com"))
		require.Equal(t, []string{"namespace:eng"}, m.links())
	}
	s.Nodes["p"] = &console.Node{Ref: "p", Kind: "provider", ID: id, Label: "vault", Details: []string{"Manager: hardware", "Configuration: SECRET", "Rule: SECRET", "SECRET"}}
	s.Roots["provider"] = []string{"p"}
	m.goTo("p", false)
	lines, _ := m.detailsContent(100)
	text := ansi.Strip(strings.Join(lines, "\n"))
	require.Contains(t, text, "Manager: hardware")
	require.Contains(t, text, "Configuration: [redacted]")
	require.NotContains(t, text, "SECRET")
	require.NotContains(t, text, id)
}

func TestInspectorAuditFindingsStayInAudit(t *testing.T) {
	for _, tc := range []struct{ ref, advice, redundant string }{
		{"v", "Test access", "Who Has Access"},
		{"c", "before removing", "Used By"},
		{"k", "before retiring", "Policy Mappings"},
	} {
		m, _ := setupModel(t)
		s := m.snapshot
		s.Nodes["c"] = inspectorCondition("staff")
		s.Roots["condition"] = []string{"c"}
		s.Nodes["k"].Status = "active"
		n := s.Nodes[tc.ref]
		n.Links = nil
		n.Details = []string{"Audit: RAW"}
		s.Roots["audit"] = []string{tc.ref}
		view := func() string { lines, _ := m.detailsContent(140); return ansi.Strip(strings.Join(lines, "\n")) }
		m.goTo(tc.ref, false)
		require.NotContains(t, view(), tc.advice)
		require.NotContains(t, view(), "RAW")
		m.changeDomain(domainForKind("audit"))
		text := view()
		require.Contains(t, text, tc.advice)
		require.Equal(t, 1, strings.Count(text, "Audit Finding"))
		require.NotContains(t, text, tc.redundant)
		require.NotContains(t, text, "RAW")
		s.Warnings = []string{"partial"}
		require.NotContains(t, view(), tc.advice)
	}
}

func TestInspectorKeyListContext(t *testing.T) {
	m, _ := setupModel(t)
	s := m.snapshot
	s.Nodes["k"].Base = true
	s.Nodes["old"] = &console.Node{Ref: "old", Kind: "key", KID: "archive", Status: "rotated"}
	s.Roots["key"] = append(s.Roots["key"], "old")
	keys := []string{"k", "old"}
	for _, kind := range []string{"kas", "provider"} {
		s.Nodes[kind] = &console.Node{Ref: kind, Kind: kind, Label: kind, Children: keys, Links: keys}
		s.Roots[kind] = []string{kind}
		m.goTo(kind, false)
		lines, positions := m.detailsContent(80)
		require.Equal(t, keys, m.links())
		require.Equal(t, "  kid [BASE]", lines[positions[0]])
		require.Equal(t, "  archive rotated", lines[positions[1]])
	}
	m.goTo("n", false)
	lines, _ := m.detailsContent(80)
	require.NotContains(t, strings.Join(lines, "\n"), "[BASE]")
}

func TestInspectorFQNHangingIndent(t *testing.T) {
	const label = "FQN: https://example.com/attr/clearance/value/restricted"
	for _, width := range []int{10, 22, 40} {
		lines := wrapInspector(label, width)
		require.Greater(t, len(lines), 1)
		for i, line := range lines {
			require.LessOrEqual(t, ansi.StringWidth(line), width)
			if i > 0 && width >= 13 {
				require.True(t, strings.HasPrefix(line, "     "), line)
			}
		}
		require.Equal(t, strings.ReplaceAll(label, " ", ""), strings.ReplaceAll(strings.Join(lines, ""), " ", ""))
	}
}

func TestInspectorEmptyAudit(t *testing.T) {
	m, _ := setupModel(t)
	delete(m.snapshot.Roots, "audit")
	m.changeDomain(domainForKind("audit"))
	view := func() string { lines, _ := m.detailsContent(80); return strings.Join(lines, "\n") }
	require.Contains(t, view(), "No findings")
	require.Contains(t, view(), "Access Test")
	m.query = "filter"
	require.Contains(t, view(), "Clear the filter")
	m.snapshot.Warnings = []string{"partial"}
	require.NotContains(t, view(), "No findings")
	require.Contains(t, view(), "Refresh")
	m.changeDomain(domainForKind("provider"))
	require.Equal(t, " Select an item", view())
}

func TestInspectorLostAuditSelection(t *testing.T) {
	m, _ := setupModel(t)
	m.snapshot.Roots["audit"] = []string{"v", "k"}
	m.changeDomain(domainForKind("audit"))
	require.True(t, m.selectRef("v"))
	m.snapshot.Roots["audit"] = []string{"k"}
	m.restoreSelection("v")
	require.True(t, m.selectionLost)
	for _, tc := range []struct{ query, prompt string }{
		{"", "Select a finding"},
		{"kid", "Select a finding"},
		{"missing", "Clear the filter"},
	} {
		m.searchDraft = tc.query
		m.applySearch()
		lines, positions := m.detailsContent(80)
		text := strings.Join(lines, "\n")
		require.Contains(t, text, tc.prompt)
		require.NotContains(t, text, "No findings")
		require.Nil(t, m.selectedNode())
		require.Empty(t, positions)
	}
}
