package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"k666s/internal/k8s"
)

type tableView struct {
	list          *k8s.ResourceList
	filtered      []k8s.ResourceItem
	cursor        int
	offset        int
	search        string
	searching     bool
	abnormalOnly  bool
}

func (tv *tableView) setData(list *k8s.ResourceList) {
	// Remember selected item across refreshes so cursor doesn't jump
	var prevNS, prevName string
	if sel := tv.selected(); sel != nil {
		prevNS, prevName = sel.Namespace, sel.Name
	}
	tv.list = list
	tv.applyFilter()
	if prevName != "" {
		for i, it := range tv.filtered {
			if it.Namespace == prevNS && it.Name == prevName {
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
	tv.filtered = out
	if tv.cursor >= len(tv.filtered) {
		tv.cursor = maxInt(0, len(tv.filtered)-1)
	}
	if tv.offset > tv.cursor {
		tv.offset = tv.cursor
	}
}

func (tv *tableView) selected() *k8s.ResourceItem {
	if tv.cursor >= 0 && tv.cursor < len(tv.filtered) {
		it := tv.filtered[tv.cursor]
		return &it
	}
	return nil
}

func (tv *tableView) move(delta, visibleRows int) {
	if len(tv.filtered) == 0 {
		tv.cursor = 0
		tv.offset = 0
		return
	}
	tv.cursor += delta
	if tv.cursor < 0 {
		tv.cursor = 0
	}
	if tv.cursor >= len(tv.filtered) {
		tv.cursor = len(tv.filtered) - 1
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
		styleMuted.Render(fmt.Sprintf(" (%s · %d/%d)", nsLabel, len(tv.filtered), totalCount))

	var badges []string
	if tv.abnormalOnly {
		badges = append(badges, stylePillWarn.Render("! 仅看异常"))
	}
	if tv.searching {
		badges = append(badges, styleTabActive.Render("/ "+tv.search+"█"))
	} else if tv.search != "" {
		badges = append(badges, stylePillOn.Render("/ "+tv.search))
	}
	topBar := joinLeftRight(titleLeft, strings.Join(badges, " "), innerW)

	bodyH := innerH - 3 // topBar + colHeader + divider
	if bodyH < 1 {
		bodyH = 1
	}
	tv.ensureVisible(bodyH)

	var lines []string
	lines = append(lines, topBar)

	if tv.list == nil {
		lines = append(lines, styleMuted.Render("  正在加载资源列表..."))
	} else {
		colWidths := computeColWidths(tv.list.Columns, innerW-2)
		headerCells := make([]string, len(tv.list.Columns))
		for i, col := range tv.list.Columns {
			headerCells[i] = padTrunc(col.Title, colWidths[i])
		}
		lines = append(lines, " "+styleTableHeader.Render(strings.Join(headerCells, " ")))
		lines = append(lines, styleMuted.Render(strings.Repeat("─", innerW)))

		if len(tv.filtered) == 0 {
			msg := "  当前范围内没有资源"
			if tv.abnormalOnly {
				msg = "  太棒了！当前范围内没有异常资源（按 ! 恢复显示全部）"
			} else if tv.search != "" {
				msg = fmt.Sprintf("  未匹配到包含 %q 的资源（按 Esc 清空搜索）", tv.search)
			}
			lines = append(lines, styleMuted.Render(msg))
		} else {
			end := minInt(len(tv.filtered), tv.offset+bodyH)
			for i := tv.offset; i < end; i++ {
				it := tv.filtered[i]
				rowStr := renderTableRow(it, colWidths, i == tv.cursor && focused)
				lines = append(lines, rowStr)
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

func renderTableRow(it k8s.ResourceItem, colWidths []int, selected bool) string {
	cells := make([]string, len(colWidths))
	for i, w := range colWidths {
		val := ""
		if i < len(it.Cells) {
			val = it.Cells[i]
		}
		cells[i] = padTrunc(val, w)
	}
	raw := " " + strings.Join(cells, " ")
	if selected {
		return styleSelectedRow.Render(raw)
	}
	// Colorize unhealthy rows subtly while keeping healthy rows crisp
	switch it.Health {
	case k8s.HealthError:
		return lipgloss.NewStyle().Foreground(colorRed).Render(raw)
	case k8s.HealthWarn:
		return lipgloss.NewStyle().Foreground(colorYellow).Render(raw)
	case k8s.HealthMuted:
		return styleMuted.Render(raw)
	default:
		return styleText.Render(raw)
	}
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
	// Shrink widest columns if sum exceeds avail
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
	// Distribute remaining slack to the widest column (usually NAME or MESSAGE)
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
