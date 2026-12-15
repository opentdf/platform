package tui

import (
	"fmt"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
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
