package tui

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/mattn/go-runewidth"
	"k666s/internal/k8s"
)

type tableView struct {
	list              *k8s.ResourceList
	filtered          []k8s.ResourceItem
	cursor            int
	offset            int
	search            string
	searching         bool
	abnormalOnly      bool
	sortCol           int
	sortDesc          bool
	sortSelecting     bool
	sortCursor        int
	pendingSelectNS   string
	pendingSelectName string
}

func (tv *tableView) setPendingSelect(ns, name string) {
	tv.pendingSelectNS = ns
	tv.pendingSelectName = name
}

func (tv *tableView) resetSort() {
	tv.sortCol = 0
	tv.sortDesc = false
	tv.sortSelecting = false
	tv.sortCursor = 0
}

func (tv *tableView) enterSortMode() {
	tv.sortSelecting = true
	tv.sortCursor = tv.sortCol
}

func (tv *tableView) moveSortCursor(delta int) {
	if tv.list == nil || len(tv.list.Columns) == 0 {
		return
	}
	n := len(tv.list.Columns)
	tv.sortCursor = (tv.sortCursor + delta + n) % n
}

func (tv *tableView) applySortAtCursor() string {
	if tv.list == nil || len(tv.list.Columns) == 0 {
		return ""
	}
	if tv.sortCursor == tv.sortCol {
		tv.sortDesc = !tv.sortDesc
	} else {
		tv.sortCol = tv.sortCursor
		tv.sortDesc = false
	}
	tv.applyFilter()
	return tv.sortLabel()
}

func (tv *tableView) toggleSortOrder() string {
	tv.sortDesc = !tv.sortDesc
	tv.applyFilter()
	return tv.sortLabel()
}

func (tv *tableView) sortLabel() string {
	if tv.list == nil || len(tv.list.Columns) == 0 {
		return ""
	}
	colIdx := tv.sortCol
	if colIdx < 0 || colIdx >= len(tv.list.Columns) {
		colIdx = 0
	}
	arrow := "ASC ▲"
	if tv.sortDesc {
		arrow = "DESC ▼"
	}
	return fmt.Sprintf("%s %s", tv.list.Columns[colIdx].Title, arrow)
}

func (tv *tableView) setData(list *k8s.ResourceList) {
	var targetNS, targetName string
	hasPending := tv.pendingSelectName != ""
	if hasPending {
		targetNS, targetName = tv.pendingSelectNS, tv.pendingSelectName
		tv.pendingSelectNS = ""
		tv.pendingSelectName = ""
	} else if sel := tv.selected(); sel != nil {
		targetNS, targetName = sel.Namespace, sel.Name
	}
	tv.list = list
	if tv.list != nil && tv.sortCol >= len(tv.list.Columns) {
		tv.sortCol = 0
	}
	tv.applyFilter()
	if targetName != "" {
		for i, it := range tv.filtered {
			if it.Name == targetName && (targetNS == "" || it.Namespace == targetNS) {
				tv.cursor = i
				return
			}
		}
	}
	if tv.cursor >= len(tv.filtered) {
		tv.cursor = maxInt(0, len(tv.filtered)-1)
	}
}

func (tv *tableView) applyFilter() {
	if tv.list == nil {
		tv.filtered = nil
		tv.cursor = 0
		tv.offset = 0
		return
	}
	q := strings.ToLower(strings.TrimSpace(tv.search))
	out := make([]k8s.ResourceItem, 0, len(tv.list.Items))
	for _, it := range tv.list.Items {
		if tv.abnormalOnly && (it.Health == k8s.HealthOK || it.Health == k8s.HealthMuted) {
			continue
		}
		if q != "" && !strings.Contains(it.SearchText, q) {
			continue
		}
		out = append(out, it)
	}

	tv.sortItems(out)

	tv.filtered = out
	if tv.cursor >= len(tv.filtered) {
		tv.cursor = maxInt(0, len(tv.filtered)-1)
	}
	if tv.offset > tv.cursor {
		tv.offset = tv.cursor
	}
}

func (tv *tableView) sortItems(items []k8s.ResourceItem) {
	if tv.list == nil || len(tv.list.Columns) == 0 || len(items) <= 1 {
		return
	}
	colIdx := tv.sortCol
	if colIdx < 0 || colIdx >= len(tv.list.Columns) {
		colIdx = 0
	}
	colTitle := strings.ToUpper(tv.list.Columns[colIdx].Title)

	sort.SliceStable(items, func(i, j int) bool {
		cmp := compareItemsByCol(items[i], items[j], colIdx, colTitle)
		if cmp == 0 {
			cmp = strings.Compare(strings.ToLower(items[i].Name), strings.ToLower(items[j].Name))
		}
		if tv.sortDesc {
			return cmp > 0
		}
		return cmp < 0
	})
}

func compareItemsByCol(a, b k8s.ResourceItem, colIdx int, colTitle string) int {
	// Timestamp-backed columns sort accurately by CreatedAt (ASC = oldest -> newest)
	if colTitle == "CREATED" || colTitle == "LAST-SEEN" {
		if a.CreatedAt.Equal(b.CreatedAt) {
			return 0
		}
		if a.CreatedAt.Before(b.CreatedAt) {
			return -1
		}
		return 1
	}
	if colTitle == "AGE" {
		if a.CreatedAt.Equal(b.CreatedAt) {
			return 0
		}
		if a.CreatedAt.After(b.CreatedAt) {
			return -1
		}
		return 1
	}

	va, vb := "", ""
	if colIdx < len(a.Cells) {
		va = a.Cells[colIdx]
	}
	if colIdx < len(b.Cells) {
		vb = b.Cells[colIdx]
	}

	// Numeric-aware comparison for counts/restarts/ready ratios
	if na, okA := parseSortNum(va); okA {
		if nb, okB := parseSortNum(vb); okB {
			if na < nb {
				return -1
			}
			if na > nb {
				return 1
			}
			return 0
		}
	}

	la, lb := strings.ToLower(va), strings.ToLower(vb)
	if la < lb {
		return -1
	}
	if la > lb {
		return 1
	}
	return 0
}

func parseSortNum(s string) (float64, bool) {
	s = strings.TrimSpace(s)
	if s == "" || s == "-" {
		return 0, false
	}
	// Strip trailing annotations like "0 (!)"
	if idx := strings.IndexByte(s, ' '); idx > 0 {
		s = s[:idx]
	}
	// Support ratios like "2/3" -> compare numerator
	if idx := strings.IndexByte(s, '/'); idx > 0 {
		s = s[:idx]
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func (tv *tableView) selected() *k8s.ResourceItem {
	if tv.cursor >= 0 && tv.cursor < len(tv.filtered) {
		it := tv.filtered[tv.cursor]
		return &it
	}
	return nil
}

func (tv *tableView) move(delta, visibleRows int) {
	n := len(tv.filtered)
	if n == 0 {
		tv.cursor = 0
		tv.offset = 0
		return
	}
	if delta == -1 && tv.cursor == 0 {
		tv.cursor = n - 1
	} else if delta == 1 && tv.cursor == n-1 {
		tv.cursor = 0
	} else {
		tv.cursor += delta
		if tv.cursor < 0 {
			tv.cursor = 0
		}
		if tv.cursor >= n {
			tv.cursor = n - 1
		}
	}
	tv.ensureVisible(visibleRows)
}

func (tv *tableView) gotoTop() {
	tv.cursor = 0
	tv.offset = 0
}

func (tv *tableView) gotoBottom(visibleRows int) {
	if len(tv.filtered) == 0 {
		return
	}
	tv.cursor = len(tv.filtered) - 1
	tv.ensureVisible(visibleRows)
}

func (tv *tableView) ensureVisible(visibleRows int) {
	if visibleRows < 1 {
		visibleRows = 1
	}
	if tv.cursor < tv.offset {
		tv.offset = tv.cursor
	}
	if tv.cursor >= tv.offset+visibleRows {
		tv.offset = tv.cursor - visibleRows + 1
	}
	if tv.offset < 0 {
		tv.offset = 0
	}
}

func (tv *tableView) render(width, height int, focused bool, kind k8s.ResourceKind, namespace string) string {
	innerW := width - 2
	innerH := height - 2
	if innerW < 20 || innerH < 5 {
		return ""
	}

	nsLabel := namespace
	if nsLabel == "" || nsLabel == "all" {
		nsLabel = "all"
	}

	totalCount := 0
	if tv.list != nil {
		totalCount = len(tv.list.Items)
	}
	titleLeft := styleTitle.Render(fmt.Sprintf(" %s", kind.DisplayName())) +
		styleMuted.Render(fmt.Sprintf(" (%s | %d/%d)", nsLabel, len(tv.filtered), totalCount))

	var badges []string
	if tv.sortSelecting && tv.list != nil && tv.sortCursor >= 0 && tv.sortCursor < len(tv.list.Columns) {
		colName := tv.list.Columns[tv.sortCursor].Title
		badges = append(badges, styleTabActive.Render("SORT PICK: "+colName+" (<-/-> Col | Space Sort/Flip | Enter Done)"))
	} else if lbl := tv.sortLabel(); lbl != "" {
		badges = append(badges, stylePillOff.Render("SORT:"+lbl))
	}
	if tv.abnormalOnly {
		badges = append(badges, stylePillWarn.Render("! ABNORMAL"))
	}
	if tv.searching {
		badges = append(badges, styleTabActive.Render("/ "+tv.search+"_"))
	} else if tv.search != "" {
		badges = append(badges, stylePillOn.Render("/ "+tv.search))
	}
	topBar := joinLeftRight(titleLeft, strings.Join(badges, " "), innerW)

	bodyH := innerH - 3
	if bodyH < 1 {
		bodyH = 1
	}

	var lines []string
	lines = append(lines, topBar)

	if tv.list == nil {
		lines = append(lines, styleMuted.Render("  Loading resources..."))
	} else {
		colWidths := computeColWidths(tv.list.Columns, innerW-2)
		headerCells := make([]string, len(tv.list.Columns))
		for i, col := range tv.list.Columns {
			title := col.Title
			if i == tv.sortCol {
				if tv.sortDesc {
					title += " ▼"
				} else {
					title += " ▲"
				}
			}
			padded := padTrunc(title, colWidths[i])
			if tv.sortSelecting && i == tv.sortCursor {
				headerCells[i] = styleTabActive.Padding(0, 0).Render(padded)
			} else {
				headerCells[i] = styleTableHeader.Render(padded)
			}
		}
		lines = append(lines, " "+strings.Join(headerCells, " "))
		lines = append(lines, styleMuted.Render(strings.Repeat("─", innerW)))

		if len(tv.filtered) == 0 {
			msg := "  No resources found in current scope"
			if tv.abnormalOnly {
				msg = "  All clear! No abnormal resources found (press '!' to show all)"
			} else if tv.search != "" {
				msg = fmt.Sprintf("  No matches for %q (press Esc to clear filter)", tv.search)
			}
			lines = append(lines, styleMuted.Render(msg))
		} else {
			tv.ensureVisibleWrapped(colWidths, bodyH)
			usedLines := 0
			for i := tv.offset; i < len(tv.filtered) && usedLines < bodyH; i++ {
				it := tv.filtered[i]
				rowLines := renderWrappedTableRow(it, colWidths, i == tv.cursor && focused)
				for _, rl := range rowLines {
					if usedLines >= bodyH {
						break
					}
					lines = append(lines, rl)
					usedLines++
				}
			}
		}
	}

	for len(lines) < innerH {
		lines = append(lines, "")
	}

	box := stylePanel
	if focused {
		box = stylePanelFocus
	}
	return box.Width(innerW).Height(innerH).Render(strings.Join(lines[:innerH], "\n"))
}

func (tv *tableView) ensureVisibleWrapped(colWidths []int, bodyH int) {
	if bodyH < 1 || len(tv.filtered) == 0 {
		return
	}
	if tv.cursor < 0 {
		tv.cursor = 0
	}
	if tv.cursor >= len(tv.filtered) {
		tv.cursor = len(tv.filtered) - 1
	}
	if tv.cursor < tv.offset {
		tv.offset = tv.cursor
	}
	// Walk backwards from cursor at most bodyH screen lines (O(bodyH) instead of O(N^2)).
	needed := 0
	for i := tv.cursor; i >= tv.offset; i-- {
		h := wrappedRowHeight(tv.filtered[i], colWidths)
		if needed+h > bodyH && i < tv.cursor {
			tv.offset = i + 1
			break
		}
		needed += h
	}
	if tv.offset < 0 {
		tv.offset = 0
	}
}

func wrappedRowHeight(it k8s.ResourceItem, colWidths []int) int {
	maxH := 1
	for i, w := range colWidths {
		val := ""
		if i < len(it.Cells) {
			val = it.Cells[i]
		}
		if h := len(wrapCellLines(val, w)); h > maxH {
			maxH = h
		}
	}
	return maxH
}

func renderWrappedTableRow(it k8s.ResourceItem, colWidths []int, selected bool) []string {
	perCol := make([][]string, len(colWidths))
	maxH := 1
	for i, w := range colWidths {
		val := ""
		if i < len(it.Cells) {
			val = it.Cells[i]
		}
		wrapped := wrapCellLines(val, w)
		perCol[i] = wrapped
		if len(wrapped) > maxH {
			maxH = len(wrapped)
		}
	}

	out := make([]string, 0, maxH)
	for lineIdx := 0; lineIdx < maxH; lineIdx++ {
		cells := make([]string, len(colWidths))
		for colIdx, w := range colWidths {
			txt := ""
			if lineIdx < len(perCol[colIdx]) {
				txt = perCol[colIdx][lineIdx]
			}
			cells[colIdx] = padRightExact(txt, w)
		}
		raw := " " + strings.Join(cells, " ")
		if selected {
			out = append(out, styleSelectedRow.Render(raw))
			continue
		}
		switch it.Health {
		case k8s.HealthError:
			out = append(out, lipgloss.NewStyle().Foreground(colorRed).Render(raw))
		case k8s.HealthWarn:
			out = append(out, lipgloss.NewStyle().Foreground(colorYellow).Render(raw))
		case k8s.HealthMuted:
			out = append(out, styleMuted.Render(raw))
		default:
			out = append(out, styleText.Render(raw))
		}
	}
	return out
}

// wrapCellLines wraps cell text across lines of visual width w without ever truncating with ellipsis.
func wrapCellLines(s string, w int) []string {
	if w <= 0 {
		return []string{""}
	}
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\t", " ")
	if len(s) == 0 {
		return []string{""}
	}
	if runewidth.StringWidth(s) <= w {
		return []string{s}
	}
	rs := []rune(s)
	var lines []string
	for len(rs) > 0 {
		curW := 0
		fit := 0
		for fit < len(rs) {
			rw := runewidth.RuneWidth(rs[fit])
			if rw < 0 {
				rw = 0
			}
			if curW+rw > w && fit > 0 {
				break
			}
			curW += rw
			fit++
		}
		if fit >= len(rs) {
			lines = append(lines, string(rs))
			break
		}
		cut := fit
		// Prefer clean break on space, '/', or '-' if in the right half of the fitted slice
		for j := fit; j > fit/2; j-- {
			if rs[j-1] == ' ' || rs[j-1] == '/' || rs[j-1] == '-' {
				cut = j
				break
			}
		}
		part := strings.TrimRight(string(rs[:cut]), " ")
		lines = append(lines, part)
		rs = rs[cut:]
		for len(rs) > 0 && rs[0] == ' ' {
			rs = rs[1:]
		}
	}
	if len(lines) == 0 {
		return []string{""}
	}
	return lines
}

func padRightExact(s string, width int) string {
	if width <= 0 {
		return ""
	}
	w := runewidth.StringWidth(s)
	if w == width {
		return s
	}
	if w > width {
		return runewidth.Truncate(s, width, "")
	}
	return s + strings.Repeat(" ", width-w)
}

func computeColWidths(cols []k8s.TableColumn, totalWidth int) []int {
	n := len(cols)
	if n == 0 {
		return nil
	}
	avail := totalWidth - (n - 1)
	if avail < n*4 {
		avail = n * 4
	}
	totalWeight := 0
	for _, c := range cols {
		totalWeight += maxInt(c.Weight, 1)
	}
	widths := make([]int, n)
	used := 0
	for i, c := range cols {
		w := avail * maxInt(c.Weight, 1) / totalWeight
		if w < c.Min {
			w = c.Min
		}
		widths[i] = w
		used += w
	}
	for used > avail {
		widestIdx := 0
		for i := 1; i < n; i++ {
			if widths[i] > widths[widestIdx] {
				widestIdx = i
			}
		}
		if widths[widestIdx] <= 4 {
			break
		}
		widths[widestIdx]--
		used--
	}
	if used < avail {
		widestIdx := 0
		for i := 1; i < n; i++ {
			if cols[i].Weight > cols[widestIdx].Weight {
				widestIdx = i
			}
		}
		widths[widestIdx] += avail - used
	}
	return widths
}
