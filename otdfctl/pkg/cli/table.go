package cli

import (
	"fmt"
	"slices"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/evertras/bubble-table/table"
	"github.com/opentdf/platform/protocol/go/policy"
)

const (
	FlexColumnWidthOne   = 1
	FlexColumnWidthTwo   = 2
	FlexColumnWidthThree = 3
	FlexColumnWidthFour  = 4
	FlexColumnWidthFive  = 5

	ellipsisColumnKey = "__otdfctl_ellipsis__"
	ellipsisText      = "..."
)

func NewTable(cols ...table.Column) table.Model {
	return table.New(cols).
		BorderRounded().
		WithBaseStyle(styleTable).
		WithNoPagination().
		WithTargetWidth(TermWidth())
}

// NewTableWithRows builds a styled table sized to the current terminal width.
// Columns are sized to fit their values without truncating cell contents; if
// all columns do not fit within the terminal width, trailing (lower-priority)
// columns are omitted and a trailing "..." column is appended to indicate that
// widening the terminal will reveal more information.
func NewTableWithRows(cols []table.Column, rows []table.Row) table.Model {
	return newTableWithRowsAndWidth(cols, rows, TermWidth())
}

func newTableWithRowsAndWidth(cols []table.Column, rows []table.Row, maxWidth int) table.Model {
	fittedCols, fittedRows := fitColumnsToWidth(cols, rows, maxWidth)
	return table.New(fittedCols).
		BorderRounded().
		WithBaseStyle(styleTable).
		WithNoPagination().
		WithRows(fittedRows)
}

func fitColumnsToWidth(cols []table.Column, rows []table.Row, maxWidth int) ([]table.Column, []table.Row) {
	if len(cols) == 0 {
		return nil, rows
	}
	if maxWidth <= 0 {
		maxWidth = defaultWidth
	}

	natural := make([]int, len(cols))
	totalAll := len(cols) + 1 // vertical borders: one per column plus outer right border
	for i, col := range cols {
		natural[i] = columnNaturalWidth(col, rows)
		totalAll += natural[i]
	}

	if totalAll <= maxWidth {
		widths := slices.Clone(natural)
		distributeExtraWidth(widths, cols, maxWidth-totalAll)
		fittedCols := make([]table.Column, len(cols))
		for i, col := range cols {
			fittedCols[i] = fixedColumn(col, widths[i])
		}
		return fittedCols, rows
	}

	if len(cols) == 1 {
		const outerBorders = 2
		width := max(maxWidth-outerBorders, 1)
		return []table.Column{fixedColumn(cols[0], width)}, rows
	}

	ellipsisWidth := lipgloss.Width(ellipsisText)
	// Reserve left border + ellipsis column + right border.
	usedWidth := 1 + ellipsisWidth + 1
	keptWidths := make([]int, 0, len(cols))

	for i, w := range natural {
		needed := w + 1 // column content + its right border
		if usedWidth+needed <= maxWidth {
			keptWidths = append(keptWidths, w)
			usedWidth += needed
			continue
		}
		if i == 0 {
			// Always render at least the highest-priority column.
			col0Width := max(maxWidth-usedWidth-1, 1)
			keptWidths = append(keptWidths, col0Width)
			usedWidth = maxWidth
		}
		break
	}

	keptCount := len(keptWidths)
	distributeExtraWidth(keptWidths, cols[:keptCount], maxWidth-usedWidth)

	fittedCols := make([]table.Column, 0, keptCount+1)
	for i := range keptCount {
		fittedCols = append(fittedCols, fixedColumn(cols[i], keptWidths[i]))
	}
	fittedCols = append(fittedCols, table.NewColumn(ellipsisColumnKey, ellipsisText, ellipsisWidth))

	fittedRows := make([]table.Row, len(rows))
	for i, r := range rows {
		newData := make(table.RowData, len(r.Data)+1)
		for k, v := range r.Data {
			newData[k] = v
		}
		newData[ellipsisColumnKey] = ellipsisText
		fittedRows[i] = table.NewRow(newData).WithStyle(r.Style)
	}

	return fittedCols, fittedRows
}

func columnNaturalWidth(col table.Column, rows []table.Row) int {
	w := lipgloss.Width(col.Title())
	fmtStr := col.FmtString()
	key := col.Key()
	for _, r := range rows {
		if val, ok := r.Data[key]; ok {
			w = max(w, cellDisplayWidth(val, fmtStr))
		}
	}
	return max(w, 1)
}

func cellDisplayWidth(val any, fmtString string) int {
	if val == nil {
		return 0
	}
	if sc, ok := val.(table.StyledCell); ok {
		val = sc.Data
		if val == nil {
			return 0
		}
	}
	format := "%v"
	if fmtString != "" {
		format = fmtString
	}
	s := fmt.Sprintf(format, val)
	if idx := strings.IndexByte(s, '\n'); idx >= 0 {
		s = s[:idx] + "…"
	}
	return lipgloss.Width(s)
}

func fixedColumn(col table.Column, width int) table.Column {
	c := table.NewColumn(col.Key(), col.Title(), width)
	if col.Filterable() {
		c = c.WithFiltered(true)
	}
	if col.FmtString() != "" {
		c = c.WithFormatString(col.FmtString())
	}
	c = c.WithStyle(col.Style())
	return c
}

func distributeExtraWidth(widths []int, cols []table.Column, extra int) {
	if extra <= 0 || len(widths) == 0 {
		return
	}
	totalWeight := 0
	for _, col := range cols {
		totalWeight += max(col.FlexFactor(), 1)
	}
	remaining := extra
	for i, col := range cols {
		weight := max(col.FlexFactor(), 1)
		share := (extra * weight) / totalWeight
		widths[i] += share
		remaining -= share
	}
	for i := 0; remaining > 0; i = (i + 1) % len(widths) {
		widths[i]++
		remaining--
	}
}

func NewUUIDColumn() table.Column {
	return table.NewFlexColumn("id", "ID", FlexColumnWidthFive)
}

// Adds the page information to the table footer
func WithListPaginationFooter(t table.Model, p *policy.PageResponse) table.Model {
	info := []string{
		fmt.Sprintf("Total: %d", p.GetTotal()),
		fmt.Sprintf("Current Offset: %d", p.GetCurrentOffset()),
	}
	if p.GetNextOffset() > 0 {
		info = append(info, fmt.Sprintf("Next Offset: %d", p.GetNextOffset()))
	}

	content := strings.Join(info, "  |  ")

	leftAligned := lipgloss.NewStyle().Align(lipgloss.Left)
	return t.WithStaticFooter(content).WithBaseStyle(leftAligned)
}
