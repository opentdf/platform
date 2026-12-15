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

func TestConditionTableSummary(t *testing.T) {
	m := &model{snapshot: fixture(), domain: domainForKind("condition")}
	setupTableRows(m)
	c := m.snapshot.Nodes["c"]
	for _, width := range []int{53, 75} {
		cols, header := columnsFor("condition", width)
		line := ansi.Strip(m.treeLine(cols, treeRow{ref: "c"}, false))
		require.Contains(t, line, `clientId = "opentdf"`)
		require.NotContains(t, line, c.ID[:8])
		before, _, found := strings.Cut(line, "1 mapping · dynamic use")
		require.True(t, found, line)
		require.Equal(t, strings.Index(header, "SUMMARY"), ansi.StringWidth(before))
	}
	c.SubjectSets[0][0].Clauses[0].Values = []string{c.ID}
	cols, _ := columnsFor("condition", 100)
	require.Contains(t, m.treeLine(cols, treeRow{ref: "c"}, true), c.ID)
}
