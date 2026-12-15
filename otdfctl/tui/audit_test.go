package tui

import (
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
	"github.com/stretchr/testify/require"
)

func TestAuditExplanation(t *testing.T) {
	for _, tc := range []struct{ kind, severity, meaning, impact, fix string }{
		{"value", "Warn", "subject mapping", "still allow access", "Test access"},
		{"condition", "Info", "dynamic value mapping", "future use", "before removing"},
		{"key", "Warn", "no direct policy mappings", "encrypted data", "before retiring"},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			text := ansi.Strip(strings.Join(auditExplanation(tc.kind), "\n"))
			meaning, rest, ok := strings.Cut(text, "Why it matters:")
			require.True(t, ok)
			impact, fix, ok := strings.Cut(rest, "How to fix:")
			require.True(t, ok)
			require.Contains(t, meaning, "Severity: "+tc.severity)
			require.Contains(t, meaning, tc.meaning)
			require.Contains(t, impact, tc.impact)
			require.Contains(t, fix, tc.fix)
		})
	}
	require.Empty(t, auditExplanation("namespace"))
}

func TestAuditPurposeAndPaging(t *testing.T) {
	m := &model{snapshot: fixture(), domain: domainForKind("audit"), width: 100, height: 10, focus: focusTree}
	setupTableRows(m)
	m.snapshot.Roots["audit"] = []string{"v", "c", "k"}
	require.Equal(t, 2, m.pageStep())
	m.treeIndex = m.pageStep()
	lines := m.treeView(53, 4)
	require.Len(t, lines, 4)
	require.Contains(t, ansi.Strip(lines[0]), "Find unmapped values, keys and orphan conditions.")
	require.Contains(t, ansi.Strip(lines[1]), "FINDING")
	require.Contains(t, ansi.Strip(lines[2]), "#d73c58a6")
	require.Contains(t, ansi.Strip(lines[3]), "kid")
	for _, height := range []int{1, 2, 3} {
		lines = m.treeView(53, height)
		require.Contains(t, ansi.Strip(lines[height-1]), "kid")
	}
}
