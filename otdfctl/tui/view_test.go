package tui

import (
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
	"github.com/opentdf/platform/otdfctl/tui/console"
	"github.com/stretchr/testify/require"
)

func TestPolicyRowSummaries(t *testing.T) {
	m := &model{snapshot: fixture()}
	nodes := m.snapshot.Nodes
	nodes["a"].Status = "inactive"
	nodes["a"].Details = []string{"Rule: hierarchy"}
	nodes["v"].Links = append(nodes["v"].Links, "k")
	nodes["c"] = &console.Node{Kind: "condition", Label: "Staff", Links: []string{"m"}, DynamicUse: true}
	nodes["read"] = &console.Node{Kind: "action", Label: "global / read\x1b]52;c;SECRET\a"}
	nodes["m"].Links = []string{"read", "c", "v", "missing"}
	nodes["p"] = &console.Node{Kind: "provider", Label: "Remote", Links: []string{"k"}, Details: []string{"Configuration: SECRET"}}
	nodes["k"].Status = "rotated"
	nodes["k"].Base = true
	nodes["k"].Details = []string{"Algorithm: ALGORITHM_RSA_2048", "SECRET"}
	nodes["k"].Links = []string{"p", "n", "v"}
	for ref, want := range map[string]string{
		"n": "Engineering  1 attr · 1 key",
		"a": "Clearance [HIERARCHY] ○ inactive  1 value · 1 subj · 0 keys",
		"v": "Secret  1 subj · 1 key",
		"m": "Engineering/Clearance/Secret ← Staff [global / read]",
		"c": "Staff  1 mapping · dynamic use",
		"p": "Remote  1 key",
		"k": "kid RSA_2048 [BASE] ○ rotated  2 maps",
	} {
		require.Equal(t, want, m.rowLabel(nodes[ref]), ref)
	}
	kas := &console.Node{Kind: "kas", Label: "https://user:SECRET@kas.test/path?token=SECRET", Children: []string{"k"}}
	require.Equal(t, "https://kas.test  1 key", m.rowLabel(kas))
}

func TestGroupedSidebarAndCompactFocus(t *testing.T) {
	m, _ := setupModel(t)
	m.width, m.height, m.focus = 132, 24, focusDomains
	view := ansi.Strip(m.View())
	for _, want := range []string{"● NAVIGATION", "POLICY TREE [2 shown]", "› Policy Tree", "Subject Mappings", "KEY MANAGEMENT", "KAS & Keys", "TOOLS", "Access Tester", "Audit", "[1]", "[enter] Browse"} {
		require.Contains(t, view, want)
	}
	require.Equal(t, 3, strings.Count(view, "╭"))
	m.width, m.height = 38, 8
	m.changeDomain(domainForKind("audit"))
	require.Contains(t, ansi.Strip(m.View()), "› Audit")
	m.changeDomain(domainForKind("tester"))
	require.Contains(t, ansi.Strip(m.View()), "[enter] Test access")
	m.focus = focusTree
	view = ansi.Strip(m.View())
	require.Contains(t, view, "Press Enter to test access.")
	require.NotContains(t, view, "NAVIGATION")
	require.Equal(t, 1, strings.Count(view, "╭"))
}

func TestBrowseFrameSizesAndHelp(t *testing.T) {
	m, _ := setupModel(t)
	m.snapshot.Nodes["n"].Label = strings.Repeat("界", 60)
	for _, width := range []int{1, 20, 89, 90, 120} {
		for _, f := range []focus{focusDomains, focusTree, focusDetails} {
			m.width, m.height, m.focus = width, 12, f
			lines := strings.Split(m.View(), "\n")
			require.Len(t, lines, m.height)
			for _, line := range lines {
				require.Equal(t, width, ansi.StringWidth(line))
			}
		}
	}
	m.mode, m.height = modeHelp, 24
	view := ansi.Strip(m.View())
	require.Contains(t, view, "KEYBOARD GUIDE  ·  Policy Tree")
	require.Contains(t, view, "[d] Remove key")
	require.Contains(t, view, "n,c / e,u")
	m.snapshot.Warnings = []string{"partial"}
	require.NotContains(t, ansi.Strip(m.View()), "[d] Remove key")
}

func TestTreeSelectionAndCompactMapping(t *testing.T) {
	m, _ := setupModel(t)
	m.width, m.height = 100, 20
	nodes := m.snapshot.Nodes
	nodes["n"].Status = "active"
	require.Contains(t, ansi.Strip(m.View()), "›▾ Engineering ● active")
	m.treeIndex = 1
	view := ansi.Strip(m.View())
	require.NotContains(t, view, "›▾ Engineering")
	require.Contains(t, view, "›  ▸ Clearance")

	const id = "d73c58a6-50ee-46ae-8557-66ca67886fb1"
	nodes["c"] = &console.Node{Kind: "condition", ID: id, Label: "Engineering / " + id}
	nodes["read"] = &console.Node{Kind: "action", Label: "global / read"}
	nodes["m"].Links = []string{"v", "c", "read"}
	m.changeDomain(domainForKind("mapping"))
	require.Contains(t, ansi.Strip(m.View()), "Clearance/Secret ← d73c58a6… [read]")
	require.Equal(t, "Engineering/Clearance/Secret ← Engineering / "+id+" [global / read]", m.rowLabel(nodes["m"]))
}

func TestFooterKeepsWholeHints(t *testing.T) {
	m, _ := setupModel(t)
	m.width, m.height = 24, 12
	lines := strings.Split(ansi.Strip(m.View()), "\n")
	require.Equal(t, "[n] New  [e] Edit", strings.TrimSpace(lines[len(lines)-2]))
	require.Equal(t, "[enter] Collapse", strings.TrimSpace(lines[len(lines)-1]))
}

func TestMappingActionScopeAcrossMappings(t *testing.T) {
	m := &model{snapshot: fixture()}
	nodes := m.snapshot.Nodes
	nodes["global"] = &console.Node{Kind: "action", Label: "global / read"}
	nodes["local"] = &console.Node{Kind: "action", Label: "Engineering / read"}
	nodes["write"] = &console.Node{Kind: "action", Label: "Engineering / write"}
	nodes["c"] = &console.Node{Kind: "condition", Label: "Staff"}
	mapping := nodes["m"]
	mapping.Links = []string{"v", "c", "global"}
	require.Contains(t, mappingRow(mapping, nodes, 40), "[global / read]")
	mapping.Links = []string{"v", "c", "local"}
	require.Contains(t, mappingRow(mapping, nodes, 40), "[Engineering / read]")
	mapping.Links = []string{"v", "c", "global", "local", "write"}
	require.Contains(t, m.rowLabel(mapping), "[global / read, Engineering / read, Engineering / write]")
	compact := mappingRow(mapping, nodes, 65)
	require.Contains(t, compact, "[global / read, Engineering / read, write]")
	require.LessOrEqual(t, ansi.StringWidth(compact), 65)
}

func TestTesterExplainsUnavailableInventory(t *testing.T) {
	m, _ := setupModel(t)
	m.changeDomain(domainForKind("tester"))
	m.width, m.height, m.status = 60, 14, ""
	for _, f := range []focus{focusDomains, focusTree} {
		m.focus = f
		m.snapshot, m.loading = fixture(), true
		view := ansi.Strip(m.View())
		require.Contains(t, view, "Loading inventory")
		require.NotContains(t, strings.ToLower(view), "enter")
		m.snapshot, m.loading = nil, false
		view = ansi.Strip(m.View())
		require.Contains(t, view, "Inventory unavailable")
		require.NotContains(t, strings.ToLower(view), "enter")
	}
}

func TestDetailsFooterRequiresSelectedLink(t *testing.T) {
	m, _ := setupModel(t)
	m.focus, m.detailIndex = focusDetails, -1
	footer := m.browseFooter(100)
	require.Contains(t, footer, "[↓] To links")
	require.NotContains(t, footer, "[enter] Follow")
	m.detailIndex = 0
	require.Contains(t, m.browseFooter(100), "[enter] Follow")
}
