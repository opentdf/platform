package tui

import (
	"fmt"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
	"github.com/opentdf/platform/otdfctl/tui/console"
	"github.com/stretchr/testify/require"
)

func TestKeyColumns(t *testing.T) {
	m := &model{snapshot: fixture(), domain: domainForKind("kas")}
	k := m.snapshot.Nodes["k"]
	k.KID = strings.Repeat("界", 32)
	k.KeyMode = "KEY_MODE_REMOTE"
	k.Status = "rotated"
	k.Base = true
	for _, tc := range []struct{ algorithm, label string }{
		{"EC_SECP256R1", "EC P-256"}, {"EC_SECP384R1", "EC P-384"}, {"EC_SECP521R1", "EC P-521"},
		{"EC_P256", "EC P-256"}, {"EC_P384", "EC P-384"}, {"EC_P521", "EC P-521"}, {"RSA_2048", "RSA_2048"},
	} {
		t.Run(tc.algorithm, func(t *testing.T) {
			k.Details = []string{"Algorithm: ALGORITHM_" + tc.algorithm}
			for _, width := range []int{47, 64, 86} {
				cols, header := columnsFor("kas", width)
				require.True(t, strings.HasSuffix(header, "MAPS "))
				for _, count := range []int{0, 12} {
					k.Links = make([]string, count)
					for i := range k.Links {
						k.Links[i] = "n"
					}
					line := ansi.Strip(m.treeLine(cols, treeRow{ref: "k", depth: 1}, count == 0))
					require.Equal(t, width, ansi.StringWidth(line))
					require.Contains(t, line, "[BASE] rotated")
					for heading, cell := range map[string]string{"ALG": tc.label, "MODE": "REMOTE"} {
						before, _, found := strings.Cut(line, cell)
						require.True(t, found, line)
						require.Equal(t, strings.Index(header, heading), ansi.StringWidth(before), line)
					}
					require.Equal(t, fmt.Sprintf("%4d ", count), line[len(line)-5:])
				}
			}
		})
	}
}

func TestPolicyColumns(t *testing.T) {
	m := &model{snapshot: fixture(), domain: domainForKind("namespace")}
	attr := m.snapshot.Nodes["a"]
	attr.Label = strings.Repeat("界", 30)
	attr.Status = "inactive"
	attr.Details = []string{"Rule: hierarchy"}
	for _, width := range []int{47, 64, 86} {
		cols, header := columnsFor("namespace", width)
		line := ansi.Strip(m.treeLine(cols, treeRow{ref: "a", depth: 1}, false))
		require.Contains(t, line, "inactive")
		for heading, cell := range map[string]string{"RULE": "HIERARCHY", "SUMMARY": "1 val"} {
			before, _, found := strings.Cut(line, cell)
			require.True(t, found, line)
			require.Equal(t, strings.Index(header, heading), ansi.StringWidth(before), line)
		}
	}
}

func setupTableRows(m *model) {
	const id = "d73c58a6-50ee-46ae-8557-66ca67886fb1"
	nodes := m.snapshot.Nodes
	nodes["c"] = &console.Node{Kind: "condition", ID: id, Label: "Engineering / " + id, Links: []string{"m"}, DynamicUse: true,
		SubjectSets: [][]console.ConditionGroup{{{Operator: "AND", Clauses: []console.Clause{{Selector: ".clientId", Operator: "IN", Values: []string{"opentdf"}}}}}},
	}
	nodes["create"] = &console.Node{Kind: "action", Label: "global / create"}
	nodes["read"] = &console.Node{Kind: "action", Label: "global / read"}
	nodes["m"].Links = []string{"v", "c", "create", "read"}
}

func assertMappingColumns(t *testing.T, header, line, path string) {
	t.Helper()
	for heading, cell := range map[string]string{"VALUE": path, "ACTIONS": "create, read", "WHEN (CONDITION)": `clientId = "opentdf"`} {
		beforeHeader, _, found := strings.Cut(header, heading)
		require.True(t, found, header)
		beforeCell, _, found := strings.Cut(line, cell)
		require.True(t, found, line)
		require.Equal(t, ansi.StringWidth(beforeHeader), ansi.StringWidth(beforeCell), line)
	}
}

func TestMappingTableUnicodeAndClipping(t *testing.T) {
	m := &model{snapshot: fixture(), domain: domainForKind("mapping")}
	setupTableRows(m)
	nodes := m.snapshot.Nodes
	nodes["a"].Label = "権限"
	nodes["v"].Label = "秘密"
	nodes["n"].Label = strings.Repeat("界", 30)
	cols, header := columnsFor("mapping", 53)
	assertMappingColumns(t, header, m.treeLine(cols, treeRow{ref: "m"}, false), "権限/秘密")
	nodes["v"].Label = strings.Repeat("秘", 60)
	nodes["read"].Label = strings.Repeat("読", 60)
	nodes["c"].SubjectSets[0][0].Clauses[0].Values = []string{strings.Repeat("値", 60)}
	for width := 1; width <= 100; width++ {
		cols, header := columnsFor("mapping", width)
		line := m.treeLine(cols, treeRow{ref: "m"}, true)
		require.LessOrEqual(t, ansi.StringWidth(header), width)
		require.LessOrEqual(t, ansi.StringWidth(line), width)
		if width >= 53 {
			require.Equal(t, 3, strings.Count(line, "…"), line)
			require.Equal(t, strings.Index(header, "WHEN"), ansi.StringWidth(strings.Split(line, "clientId")[0]), line)
		}
	}
}

func TestConditionTableUsage(t *testing.T) {
	m := &model{snapshot: fixture(), domain: domainForKind("condition")}
	setupTableRows(m)
	nodes := m.snapshot.Nodes
	nodes["n"].Label, nodes["a"].Label, nodes["v"].Label = "example.com", "cards", "queen"
	c := nodes["c"]
	c.DynamicUse = false
	for _, width := range []int{47, 53, 75} {
		cols, header := columnsFor("condition", width)
		line := ansi.Strip(m.treeLine(cols, treeRow{ref: "c"}, false))
		require.Contains(t, line, `clientId = "opentdf"`)
		require.NotContains(t, line, c.ID[:8])
		before, _, found := strings.Cut(line, "example.com/cards/queen")
		require.True(t, found, line)
		require.Equal(t, strings.Index(header, "USED BY"), ansi.StringWidth(before))
	}
	cols, _ := columnsFor("condition", 53)
	nodes["other"] = &console.Node{Kind: "mapping", Links: []string{"v"}}
	c.Links = append(c.Links, "other")
	require.Contains(t, m.treeLine(cols, treeRow{ref: "c"}, true), "example.com/cards/queen +1")
	c.DynamicUse = true
	require.Contains(t, m.treeLine(cols, treeRow{ref: "c"}, true), "cards/queen +1 · dynamic")
	c.Links = nil
	require.Contains(t, m.treeLine(cols, treeRow{ref: "c"}, true), "Dynamic use")
	c.DynamicUse = false
	require.Contains(t, m.treeLine(cols, treeRow{ref: "c"}, true), "Unused #d73c58a6")
	m.snapshot.Warnings = []string{"partial inventory"}
	require.NotContains(t, m.treeLine(cols, treeRow{ref: "c"}, true), "Unused")
	c.SubjectSets[0][0].Clauses[0].Values = []string{c.ID}
	cols, _ = columnsFor("condition", 100)
	require.Contains(t, m.treeLine(cols, treeRow{ref: "c"}, true), c.ID)
}

func TestIdenticalConditionRowsKeepIDsWhenFiltered(t *testing.T) {
	m := &model{snapshot: fixture(), domain: domainForKind("condition")}
	setupTableRows(m)
	c := m.snapshot.Nodes["c"]
	c.DynamicUse = false
	second := *c
	second.ID = "f1234567-50ee-46ae-8557-66ca67886fb1"
	m.snapshot.Nodes["other"] = &second
	m.snapshot.Roots["condition"] = []string{"c", "other"}
	for _, links := range [][]string{{"m"}, nil} {
		c.Links, second.Links = links, links
		m.query = ""
		view := ansi.Strip(strings.Join(m.treeView(53, 8), "\n"))
		require.Contains(t, view, "#d73c58a6")
		require.Contains(t, view, "#f1234567")
		m.query = "f1234567"
		view = ansi.Strip(strings.Join(m.treeView(53, 8), "\n"))
		require.NotContains(t, view, "#d73c58a6")
		require.Contains(t, view, "#f1234567")
	}
	m.query = ""
	second.ID = "d73c58a6-50ee-46ae-8557-66ca67886fb2"
	view := ansi.Strip(strings.Join(m.treeView(53, 8), "\n"))
	require.Contains(t, view, "#d73c58a6:1")
	require.Contains(t, view, "#d73c58a6:2")
}

func TestInventoryAndAuditColumns(t *testing.T) {
	m := &model{snapshot: fixture()}
	setupTableRows(m)
	nodes := m.snapshot.Nodes
	nodes["p"] = &console.Node{Kind: "provider", Label: "東", Details: []string{"Manager: vault", "Configuration: SECRET"}, Links: []string{"k", "m"}}
	nodes["read"].Links = []string{"m", "k"}
	nodes["custom"] = &console.Node{Kind: "action", Label: "Engineering / approve", NamespaceID: "n-id"}
	nodes["v"].Status = "inactive"
	for _, tc := range []struct{ domain, ref, name, heading, cell, count string }{
		{"action", "read", "read", "TYPE", "Standard", "1"},
		{"action", "custom", "Engineering / approve", "TYPE", "Custom", "0"},
		{"provider", "p", "東", "MANAGER", "vault", "1"},
		{"audit", "v", "Warn No subject mapping", "RESOURCE", "Value: ", ""},
		{"audit", "k", "Warn Key: no policy map", "RESOURCE", "kid", ""},
		{"audit", "c", "Info Orphan condition", "RESOURCE", `clientId = `, ""},
	} {
		m.domain = domainForKind(tc.domain)
		for _, width := range []int{1, 21, 32, 53, 75} {
			cols, header := columnsFor(tc.domain, width)
			line := ansi.Strip(m.treeLine(cols, treeRow{ref: tc.ref}, false))
			require.LessOrEqual(t, ansi.StringWidth(header), width)
			require.LessOrEqual(t, ansi.StringWidth(line), width)
			require.NotContains(t, line, "SECRET")
			require.NotContains(t, line, "inactive")
			if width >= 53 {
				require.Contains(t, line, tc.name)
				if tc.ref == "c" {
					require.Contains(t, line, "#d73c58a6")
				}
				if tc.ref == "v" {
					require.Contains(t, line, "Clearance/Secret")
				}
				before, _, ok := strings.Cut(line, tc.cell)
				require.True(t, ok, line)
				require.Equal(t, strings.Index(header, tc.heading), ansi.StringWidth(before))
				if tc.count != "" {
					require.True(t, strings.HasSuffix(line, " "+tc.count+" "), line)
				}
			}
		}
	}
}

func TestAuditEmptyStatesAndCompactResources(t *testing.T) {
	m := &model{snapshot: fixture(), domain: domainForKind("audit")}
	setupTableRows(m)
	m.snapshot.Roots["audit"] = []string{"v", "k", "c"}
	view := func(width int) string { return ansi.Strip(strings.Join(m.treeView(width, 8), "\n")) }
	for _, width := range []int{10, 16, 21, 31} {
		text := view(width)
		for _, want := range []string{"Secret", "kid", "clientId"} {
			require.Contains(t, text, want)
		}
		if width >= 16 {
			require.Contains(t, text, "Value Secret")
			require.Contains(t, text, "Key   kid")
			require.Contains(t, text, "Cond. clientId")
		}
	}
	m.snapshot.Roots["audit"] = nil
	require.Contains(t, view(53), "No audit findings")
	m.query = "missing"
	require.Contains(t, view(53), "No matches")
	m.snapshot.Warnings = []string{"incomplete"}
	for _, query := range []string{"", "missing"} {
		m.query = query
		require.Contains(t, view(53), "Audit unavailable: incomplete inventory")
		require.NotContains(t, view(53), "No audit findings")
	}
}

func TestListResourceIDsAndManagerLabels(t *testing.T) {
	m := &model{snapshot: fixture()}
	setupTableRows(m)
	nodes := m.snapshot.Nodes
	id := nodes["c"].ID
	nodes["v"].Label = id
	nodes["read"].Label = "global / " + id
	nodes["kas"] = &console.Node{Kind: "kas", Label: "https://" + id + ".example.com?token=SECRET"}
	for _, ref := range []string{"kas", "m"} {
		m.domain = domainForKind(nodes[ref].Kind)
		cols, _ := columnsFor(nodes[ref].Kind, 200)
		line := ansi.Strip(m.treeLine(cols, treeRow{ref: ref}, false))
		require.NotContains(t, line, id)
		require.NotContains(t, line, "SECRET")
		require.Contains(t, line, "d73c58a6…")
		if ref == "m" {
			require.Contains(t, line, "create, d73c58a6…")
		}
	}
	m.domain = domainForKind("provider")
	cols, _ := columnsFor("provider", 140)
	const managerURL = "https://user:SECRET@vault.test/path?token=SECRET"
	for manager, want := range map[string]string{
		"opentdf.io/basic":             "opentdf.io/basic",
		"Bearer\tSECRET":               "[redacted]",
		"Bearer SECRET":                "[redacted]",
		"password: SECRET":             "[redacted]",
		"vault/SECRET":                 "[redacted]",
		"secret://SECRET":              "[redacted]",
		"https://SECRET:99999":         "[redacted]",
		"https://SECRET..test":         "[redacted]",
		"vault-east_2":                 "vault-east_2",
		"KEY_PROVIDER_MANAGER_AWS_KMS": "AWS KMS",
		managerURL:                     "https://vault.test",
		`{"token":"SECRET"}`:           "[redacted]",
		"vault\x1b]52;c;SECRET\a":      "vault",
	} {
		nodes["p"] = &console.Node{Kind: "provider", Label: "East", Details: []string{"Manager: " + manager}}
		line := ansi.Strip(m.treeLine(cols, treeRow{ref: "p"}, true))
		require.Contains(t, line, want)
		require.NotContains(t, line, "SECRET")
		require.NotContains(t, line, "MANAGER_")
	}
}

func TestNarrowConditionOrdinals(t *testing.T) {
	m := &model{snapshot: fixture()}
	setupTableRows(m)
	first := m.snapshot.Nodes["c"]
	first.Links, first.DynamicUse = nil, false
	second := *first
	second.ID = "d73c58a6-50ee-46ae-8557-66ca67886fb2"
	m.snapshot.Nodes["second"] = &second
	m.snapshot.Roots["condition"] = []string{"c", "second"}
	m.snapshot.Roots["audit"] = []string{"second", "c"}
	for _, domain := range []string{"condition", "audit"} {
		m.domain = domainForKind(domain)
		for _, width := range []int{21, 26, 32, 40} {
			m.query = ""
			view := ansi.Strip(strings.Join(m.treeView(width, 8), "\n"))
			require.Contains(t, view, "#1", view)
			require.Contains(t, view, "#2", view)
			m.query = "67886fb2"
			view = ansi.Strip(strings.Join(m.treeView(width, 8), "\n"))
			require.NotContains(t, view, "#1", view)
			require.Contains(t, view, "#2", view)
		}
	}
}
