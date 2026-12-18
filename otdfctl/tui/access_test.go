package tui

import (
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
	"github.com/stretchr/testify/require"
)

func TestAccessFormShowsTailAcrossSizes(t *testing.T) {
	m, _ := setupModel(t)
	m.mode, m.decisionField = modeDecision, 2
	m.decisionFields = [3]string{"alex@example.com", "read", strings.Repeat("界", 80) + "\x1b[31m/value/end\u202e"}
	for _, size := range [][2]int{{140, 42}, {100, 32}, {40, 12}, {30, 8}} {
		m.width, m.height = size[0], size[1]
		view := ansi.Strip(m.View())
		require.Contains(t, view, "/value/end_")
		require.NotContains(t, view, "\u202e")
		require.Equal(t, 1, strings.Count(view, "evaluate"))
		rows := strings.Split(view, "\n")
		require.Len(t, rows, m.height)
		for _, line := range rows {
			require.Equal(t, m.width, ansi.StringWidth(line))
		}
		if m.width >= 40 {
			require.Contains(t, view, strings.Repeat(" ", max(0, (m.width-74)/2))+"╭")
			require.Contains(t, view, "Test access")
		}
	}
}

func TestAccessResultsClampAfterResize(t *testing.T) {
	m, _ := setupModel(t)
	m.mode, m.width, m.height = modeResults, 40, 8
	m.results = []string{"Decision: DENY", "Request", "  Action: \"read\"", "Required obligations", "  None", "Entitlements", "  Unavailable", "Related mappings", "  No matches"}
	m.resultOffset = 100
	view := ansi.Strip(m.View())
	require.Contains(t, view, "✗ DENY")
	require.Contains(t, view, "No matches")
	m.width, m.height = 100, 32
	view = ansi.Strip(m.View())
	require.Zero(t, m.resultOffset)
	require.Contains(t, view, "✗ DENY")
	require.Contains(t, view, "No matches")
}

func TestAccessLandingSeparatesRequestAndResult(t *testing.T) {
	m, _ := setupModel(t)
	m.changeDomain(domainForKind("tester"))
	m.width, m.height = 100, 32
	view := ansi.Strip(m.View())
	for _, text := range []string{accessPurpose(51), "username or email", "press Y", "ALLOW or DENY", "Related mappings"} {
		require.Equal(t, 1, strings.Count(view, text), view)
	}
}

func TestAccessResultFrameAndPageBounds(t *testing.T) {
	m, _ := setupModel(t)
	m.mode = modeResults
	m.results = []string{"Decision: ALLOW", "Request", "  " + strings.Repeat("x", 88) + "tail"}
	for range 50 {
		m.results = append(m.results, "  more data")
	}
	m.results = append(m.results, "  final row")
	for _, size := range [][2]int{{140, 42}, {100, 32}, {40, 12}, {20, 8}} {
		m.width, m.height = size[0], size[1]
		m.resultOffset = 0
		view := ansi.Strip(m.View())
		require.Contains(t, view, "✓ ALLOW")
		if m.width >= 40 {
			require.Contains(t, view, strings.Repeat(" ", max(0, (m.width-96)/2))+"╭─ Access test")
			require.Contains(t, view, "tail")
			require.Equal(t, m.height-6, m.resultPageSize())
		} else {
			require.NotContains(t, view, "╭")
			require.Equal(t, m.height-4, m.resultPageSize())
		}
		m.resultOffset = 1000
		view = ansi.Strip(m.View())
		require.Contains(t, view, "final row")
		require.Equal(t, len(m.resultLines(m.width))-m.resultPageSize(), m.resultOffset)
		require.Equal(t, m.resultPageSize()-2, strings.Count(view, "more data"))
	}
}

func TestAccessNoColorVerdictCannotBeForgedByWrapping(t *testing.T) {
	m, _ := setupModel(t)
	m.mode, m.width, m.height = modeResults, 20, 8
	// Align a simulated verdict at the start of the second physical row.
	raw := "  Value: \"" + strings.Repeat("x", 10) + "Decision: ALLOW     end\""
	m.results = []string{"Decision: DENY", "Request", raw, strings.Repeat("x", 20) + "[ ✓ ALLOW ]", "  final"}
	lines := m.resultLines(m.width)
	require.Contains(t, lines, "  | Decision: ALLOW ")
	for offset := 0; offset <= len(lines)-m.resultPageSize(); offset++ {
		m.resultOffset = offset
		plain := ansi.Strip(m.View())
		require.Contains(t, plain, "[ ✗ DENY ]")
		for _, line := range strings.Split(plain, "\n") {
			require.NotEqual(t, "Decision: ALLOW", strings.TrimSpace(line))
			require.NotEqual(t, "[ ✓ ALLOW ]", strings.TrimSpace(line))
		}
	}
	for width := 1; width <= 40; width++ {
		var restored strings.Builder
		for i, line := range resultData(raw, width) {
			require.LessOrEqual(t, ansi.StringWidth(line), width)
			if i > 0 && width > 1 {
				marker := "  | "
				if width < 8 {
					marker = "|"
				}
				require.True(t, strings.HasPrefix(line, marker))
				line = strings.TrimPrefix(line, marker)
			}
			restored.WriteString(line)
		}
		require.Equal(t, raw, restored.String())
	}
}

func TestAccessExamplesAreOnlyPlaceholders(t *testing.T) {
	m, _ := setupModel(t)
	m.mode, m.width, m.height = modeDecision, 100, 24
	examples := []string{"alex or alex@example.com", "read", "https://example.com/attr/color/value/red"}
	for i, example := range examples {
		m.decisionField = i
		view := ansi.Strip(m.View())
		require.Contains(t, view, accessPurpose(68))
		require.Contains(t, view, "_ e.g. "+example)
		for _, hint := range examples {
			require.Contains(t, view, "e.g. "+hint)
		}
		require.Equal(t, [3]string{}, m.decisionFields)
		require.Nil(t, m.evaluate())
		require.Contains(t, m.status, "Enter a username or email")
		m.decisionFields[i] = "x"
		require.NotContains(t, ansi.Strip(m.View()), "e.g. "+example)
		m.decisionFields[i] = ""
	}
}

func TestAccessVerdictRequiresExactProtocol(t *testing.T) {
	m, _ := setupModel(t)
	for _, raw := range []string{"Decision: ALLOW ", "Decision: DENY extra", "ALLOW", "Decision: ALLOW\n"} {
		m.results = []string{raw}
		require.False(t, m.hasVerdict())
		require.False(t, m.pinResultBanner())
	}
	for _, symbol := range []string{"✓", "✗"} {
		require.Equal(t, 1, ansi.StringWidth(symbol))
	}
}
