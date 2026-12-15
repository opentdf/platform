package tui

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
	"github.com/opentdf/platform/otdfctl/tui/console"
	"github.com/stretchr/testify/require"
)

func TestDescendantMappingDetailsAndFollow(t *testing.T) {
	m, _ := setupModel(t)
	s := m.snapshot
	s.Nodes["c"] = &console.Node{Ref: "c", Kind: "condition", Label: "Staff", Details: []string{"department = engineering\x1b]52;c;SECRET\a"}}
	s.Nodes["read"] = &console.Node{Ref: "read", Kind: "action", Label: "read"}
	s.Roots["condition"] = []string{"c"}
	s.Roots["action"] = []string{"read"}
	s.Nodes["m"].Links = []string{"v", "c", "read", "missing"}
	s.Nodes["a"].Children = []string{"v", "missing", "a"}
	s.Nodes["v"].Links = []string{"m", "m"}
	for _, ref := range []string{"n", "a"} {
		m.goTo(ref, false)
		lines, positions := m.detailsContent(120)
		text := ansi.Strip(strings.Join(lines, "\n"))
		for _, want := range []string{"Secret: department = engineering → read", "Who Has Access"} {
			require.Contains(t, text, want)
		}
		require.NotContains(t, text, "SECRET")
		require.Equal(t, 1, strings.Count(text, "department = engineering"))
		require.Len(t, positions, len(m.links()))
	}
	m.changeDomain(0)
	require.Equal(t, []string{"k", "a", "m", "v", "c", "read"}, m.links())
	m.focus = focusDetails
	m.moveSelection(5)
	view := m.detailsView(42, 2)
	require.Contains(t, ansi.Strip(view[1]), "read")
	key(m, tea.KeyEnter)
	require.Equal(t, "read", m.selectedNode().Ref)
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
	require.Equal(t, []string{"local", "k", "m", "a", "n"}, m.links())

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
		require.Equal(t, []string{"k", "k", "k", "a", "n"}, m.links())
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
	s.Nodes["c"] = &console.Node{Ref: "c", Kind: "condition", Label: "Staff", Details: []string{"Subject set 1, group 1 (CONDITION_BOOLEAN_TYPE_ENUM_AND)", ".clientId IN [opentdf]"}}
	for _, ref := range []string{"create", "read"} {
		s.Nodes[ref] = &console.Node{Ref: ref, Kind: "action", Label: "global / " + ref}
	}
	s.Nodes["m"].Links = []string{"v", "c", "create", "read"}
	s.Nodes["m"].Details = s.Nodes["c"].Details
	m.goTo("a", false)
	lines, _ := m.detailsContent(100)
	text := ansi.Strip(strings.Join(lines, "\n"))
	for _, want := range []string{"Engineering / Clearance", attr.FQN, "Rule  ANY OF", "Status  active", "ID  11223344…", "Values  jack · king · queen", "Who Has Access", "jack: .clientId IN [opentdf] (AND) → create, read", "Assigned Keys", "Parent key (namespace)  kid", "Jumps"} {
		require.Contains(t, text, want)
	}
	require.NotContains(t, text, "ENUM_")
	require.NotContains(t, text, attr.ID)
	require.Equal(t, 1, strings.Count(text, ".clientId"))
	require.Equal(t, []string{"v", "k", "n", "m"}, m.links(), "unindexed nodes are not jump targets")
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
		require.Contains(t, ansi.Strip(lines[positions[1]]), "› Attribute")
		require.Equal(t, 1, strings.Count(ansi.Strip(strings.Join(lines, "\n")), "›"))
	}
	m.focus = focusTree
	lines, _ := m.detailsContent(26)
	require.NotContains(t, ansi.Strip(strings.Join(lines, "\n")), "›")
}

func TestEnterDetailsKeepsLongResourceAtTopUntilDown(t *testing.T) {
	m, _ := setupModel(t)
	m.width, m.height = 100, 16
	m.snapshot.Nodes["n"].Details = []string{strings.Repeat("long detail ", 100)}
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
	require.Contains(t, ansi.Strip(strings.Join(m.detailsView(31, 10), "\n")), "› Direct key  kid")
	key(m, tea.KeyEnter)
	require.Equal(t, "k", m.selectedNode().Ref)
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
	require.Contains(t, ansi.Strip(m.View()), "› Direct key  kid")
	key(m, tea.KeyEnter)
	require.Equal(t, "k", m.selectedNode().Ref)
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

func TestInspectorInlineValueNavigation(t *testing.T) {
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
		require.Contains(t, ansi.Strip(m.detailsView(width, 2)[1]), "›king")
	}
	key(m, tea.KeyEnter)
	require.Equal(t, "king", m.selectedNode().Ref)
}

func TestInspectorKeyLabelsAndTruncation(t *testing.T) {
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
	text, _, _ := strings.Cut(ansi.Strip(strings.Join(lines, "\n")), "Jumps")
	require.Equal(t, 1, strings.Count(text, endpoint))
	require.Contains(t, text, "Algorithm  EC P-256")
	require.Contains(t, text, "Mode  remote")
	lines, positions := m.detailsContent(21)
	require.True(t, strings.HasSuffix(lines[positions[len(positions)-1]], "…"))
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
	require.Contains(t, strings.Join(lines, "\n"), "→ Engineering / read, write")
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
	require.NotEqual(t, lines[positions[0]], lines[positions[1]])
	m.focus = focusDetails
	m.moveSelection(1)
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
		require.Contains(t, ansi.Strip(m.View()), "› Direct key")
		key(m, tea.KeyEnter)
		require.Equal(t, "k", m.selectedNode().Ref)
	}
}
