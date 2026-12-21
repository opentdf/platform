package cli

import (
	"strings"
	"testing"

	"github.com/charmbracelet/lipgloss"
	"github.com/evertras/bubble-table/table"
	"github.com/opentdf/platform/otdfctl/pkg/config"
	"github.com/opentdf/platform/protocol/go/policy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func sampleNamespaceTableData() ([]table.Column, []table.Row) {
	cols := []table.Column{
		NewUUIDColumn(),
		table.NewFlexColumn("name", "Name", FlexColumnWidthFour),
		table.NewFlexColumn("active", "Active", FlexColumnWidthThree),
		table.NewFlexColumn("labels", "Labels", FlexColumnWidthOne),
		table.NewFlexColumn("created_at", "Created At", FlexColumnWidthOne),
		table.NewFlexColumn("updated_at", "Updated At", FlexColumnWidthOne),
	}
	rows := []table.Row{
		table.NewRow(table.RowData{
			"id":         "12345678-1234-1234-1234-1234567890ab",
			"name":       "opentdf.io",
			"active":     "true",
			"labels":     "env=prod, team=core",
			"created_at": "2026-01-15T10:20:30Z",
			"updated_at": "2026-01-16T11:22:33Z",
		}),
		table.NewRow(table.RowData{
			"id":         "abcdef01-2345-6789-abcd-ef0123456789",
			"name":       "virtru.com",
			"active":     "false",
			"labels":     "env=dev",
			"created_at": "2026-01-10T08:00:00Z",
			"updated_at": "2026-01-11T09:00:00Z",
		}),
	}
	return cols, rows
}

func assertLinesWithinWidth(t *testing.T, view string, maxWidth int) {
	t.Helper()
	for _, line := range strings.Split(view, "\n") {
		assert.LessOrEqual(t, lipgloss.Width(line), maxWidth, "line exceeds maxWidth %d: %q", maxWidth, line)
	}
}

func TestNewTableWithRowsAllColumnsFit(t *testing.T) {
	cols, rows := sampleNamespaceTableData()

	rendered := newTableWithRowsAndWidth(cols, rows, 140).View()

	assertLinesWithinWidth(t, rendered, 140)
	// All headers and full cell values are present with no truncation.
	for _, want := range []string{
		"ID", "Name", "Active", "Labels", "Created At", "Updated At",
		"12345678-1234-1234-1234-1234567890ab",
		"opentdf.io",
		"env=prod, team=core",
		"2026-01-15T10:20:30Z",
		"2026-01-16T11:22:33Z",
	} {
		assert.Contains(t, rendered, want)
	}
	assert.NotContains(t, rendered, "│...│")
	assert.NotContains(t, rendered, "…")
}

func TestNewTableWithRowsTruncatesTrailingColumns(t *testing.T) {
	cols, rows := sampleNamespaceTableData()

	t.Run("80 cols keeps ID Name Active Labels and drops timestamps", func(t *testing.T) {
		rendered := newTableWithRowsAndWidth(cols, rows, 80).View()

		assertLinesWithinWidth(t, rendered, 80)
		// High-priority columns render their full values without value truncation.
		assert.Contains(t, rendered, "12345678-1234-1234-1234-1234567890ab")
		assert.Contains(t, rendered, "abcdef01-2345-6789-abcd-ef0123456789")
		assert.Contains(t, rendered, "opentdf.io")
		assert.Contains(t, rendered, "Active")
		assert.Contains(t, rendered, "env=prod, team=core")
		assert.NotContains(t, rendered, "…", "kept column values must not be truncated")

		// Lower-priority metadata timestamp columns are omitted.
		assert.NotContains(t, rendered, "Created At")
		assert.NotContains(t, rendered, "Updated At")
		assert.NotContains(t, rendered, "2026-01-15T10:20:30Z")

		// Ellipsis indicator finishes header and every data row.
		assert.Equal(t, 3, strings.Count(rendered, "│...│"), "expected header + 2 data rows to end with │...│")
	})

	t.Run("60 cols keeps ID Name Active and drops Labels and timestamps", func(t *testing.T) {
		rendered := newTableWithRowsAndWidth(cols, rows, 60).View()

		assertLinesWithinWidth(t, rendered, 60)
		assert.Contains(t, rendered, "12345678-1234-1234-1234-1234567890ab")
		assert.Contains(t, rendered, "opentdf.io")
		assert.Contains(t, rendered, "Active")
		assert.NotContains(t, rendered, "…")

		assert.NotContains(t, rendered, "Labels")
		assert.NotContains(t, rendered, "Created At")
		assert.NotContains(t, rendered, "Updated At")
		assert.Equal(t, 3, strings.Count(rendered, "│...│"))
	})

	t.Run("does not mutate caller rows", func(t *testing.T) {
		_, ok := rows[0].Data[ellipsisColumnKey]
		assert.False(t, ok, "caller RowData map must not be mutated")
	})
}

func TestNewTableWithRowsVeryNarrowTerminal(t *testing.T) {
	cols, rows := sampleNamespaceTableData()

	// Narrower than the first column (36-char UUID) + ellipsis column.
	rendered := newTableWithRowsAndWidth(cols, rows, 30).View()

	assertLinesWithinWidth(t, rendered, 30)
	assert.Contains(t, rendered, "ID")
	assert.Contains(t, rendered, "12345678-1234-1234")
	assert.NotContains(t, rendered, "Name")
	assert.Equal(t, 3, strings.Count(rendered, "│...│"))
}

func TestNewTableWithRowsSingleColumnNeverAddsEllipsis(t *testing.T) {
	cols := []table.Column{NewUUIDColumn()}
	rows := []table.Row{
		table.NewRow(table.RowData{"id": "12345678-1234-1234-1234-1234567890ab"}),
	}

	rendered := newTableWithRowsAndWidth(cols, rows, 20).View()

	assertLinesWithinWidth(t, rendered, 20)
	assert.Contains(t, rendered, "ID")
	assert.NotContains(t, rendered, "│...│")
}

func TestNewTableWithRowsEmptyRows(t *testing.T) {
	cols, _ := sampleNamespaceTableData()

	rendered := newTableWithRowsAndWidth(cols, nil, 40).View()

	assertLinesWithinWidth(t, rendered, 40)
	assert.Contains(t, rendered, "ID")
	assert.Contains(t, rendered, "Name")
	assert.Contains(t, rendered, "│...│")
}

func TestNewTableWithRowsRespectsTestTerminalWidthEnv(t *testing.T) {
	cols, rows := sampleNamespaceTableData()
	t.Setenv(config.TestTerminalWidth, "60")

	tbl := NewTableWithRows(cols, rows)
	tbl = WithListPaginationFooter(tbl, &policy.PageResponse{Total: 2, CurrentOffset: 0})
	rendered := tbl.View()

	assertLinesWithinWidth(t, rendered, 60)
	assert.Contains(t, rendered, "12345678-1234-1234-1234-1234567890ab")
	assert.Contains(t, rendered, "│...│")
	assert.Contains(t, rendered, "Total: 2")
}

func TestCellDisplayWidthStyledAndMultiline(t *testing.T) {
	styled := table.NewStyledCell("hello-world", lipgloss.NewStyle().Bold(true))
	assert.Equal(t, len("hello-world"), cellDisplayWidth(styled, ""))
	assert.Equal(t, len("first")+1, cellDisplayWidth("first\nsecond line is much longer", ""))
	assert.Equal(t, 0, cellDisplayWidth(nil, ""))
}

func TestNewTabularPreservesValueColumn(t *testing.T) {
	uuid := "12345678-1234-1234-1234-1234567890ab"
	tbl := newTabularWithWidth(60,
		[]string{"Id", uuid},
		[]string{"Name", "opentdf.io"},
		[]string{"Labels", "env=prod"},
	)
	rendered := tbl.View()

	assertLinesWithinWidth(t, rendered, 60)
	require.Contains(t, rendered, "Property")
	require.Contains(t, rendered, "Value")
	assert.Contains(t, rendered, uuid, "Value column must remain visible and untruncated when it fits")
	assert.NotContains(t, rendered, "│...│")
}
