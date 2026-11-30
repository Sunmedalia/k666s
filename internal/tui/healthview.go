package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"k666s/internal/diag"
)

type healthView struct {
	report *diag.Report
	cursor int
	offset int
}

func (hv *healthView) setReport(rep *diag.Report) {
	hv.report = rep
	if rep == nil || len(rep.Findings) == 0 {
		hv.cursor = 0
		hv.offset = 0
		return
	}
	if hv.cursor >= len(rep.Findings) {
		hv.cursor = len(rep.Findings) - 1
	}
}

func (hv *healthView) selected() *diag.Finding {
	if hv.report == nil || hv.cursor < 0 || hv.cursor >= len(hv.report.Findings) {
		return nil
	}
	f := hv.report.Findings[hv.cursor]
	return &f
}

func (hv *healthView) move(delta, visibleRows int) {
	if hv.report == nil || len(hv.report.Findings) == 0 {
		return
	}
	hv.cursor += delta
	if hv.cursor < 0 {
		hv.cursor = 0
	}
	if hv.cursor >= len(hv.report.Findings) {
		hv.cursor = len(hv.report.Findings) - 1
	}
	if visibleRows < 1 {
		visibleRows = 1
	}
	if hv.cursor < hv.offset {
		hv.offset = hv.cursor
	}
	if hv.cursor >= hv.offset+visibleRows {
		hv.offset = hv.cursor - visibleRows + 1
	}
}

func (hv *healthView) render(width, height int, focused bool) string {
	innerW := width - 2
	innerH := height - 2
	if innerW < 24 || innerH < 8 {
		return ""
	}

	summary := "正在扫描集群健康状态..."
	if hv.report != nil {
		summary = hv.report.Summary()
	}

	var lines []string
	lines = append(lines, styleTitle.Render(" 智能异常诊断 Health")+"  "+styleMuted.Render(summary))
	lines = append(lines, styleMuted.Render(strings.Repeat("─", innerW)))

	if hv.report == nil {
		lines = append(lines, styleMuted.Render("  正在分析集群状态..."))
	} else if len(hv.report.Findings) == 0 {
		lines = append(lines, "")
		lines = append(lines, "  "+styleOK.Render("✓ 恭喜！当前范围内所有节点、Pod、工作负载与 Service 均运行健康。"))
		lines = append(lines, "")
		lines = append(lines, styleMuted.Render("  已自动巡检项："))
		lines = append(lines, styleMuted.Render("   • 节点 Ready 与资源压力 (Disk/Memory/PID/Network)"))
		lines = append(lines, styleMuted.Render("   • Pod 调度失败 Pending / 镜像拉取失败 / OOMKilled / CrashLoopBackOff / 高频重启"))
		lines = append(lines, styleMuted.Render("   • Deployment / StatefulSet / DaemonSet 副本就绪率"))
		lines = append(lines, styleMuted.Render("   • Service 后端 Endpoints 空洞检测"))
	} else {
		detailPaneH := 6
		listH := maxInt(innerH-detailPaneH-4, 3)
		if hv.cursor >= hv.offset+listH {
			hv.offset = hv.cursor - listH + 1
		}
		if hv.cursor < hv.offset {
			hv.offset = hv.cursor
		}

		// Column header
		lines = append(lines, " "+styleTableHeader.Render(
			padTrunc("LEVEL", 10)+" "+
				padTrunc("分类", 16)+" "+
				padTrunc("目标资源", 30)+" "+
				padTrunc("诊断结论", maxInt(innerW-62, 14)),
		))

		end := minInt(len(hv.report.Findings), hv.offset+listH)
		for i := hv.offset; i < end; i++ {
			f := hv.report.Findings[i]
			row := fmt.Sprintf(" %s %s %s %s",
				padTrunc(f.Severity.String(), 10),
				padTrunc(f.Category, 16),
				padTrunc(f.TargetID(), 30),
				padTrunc(f.Title, maxInt(innerW-62, 14)),
			)
			if i == hv.cursor && focused {
				lines = append(lines, styleSelectedRow.Render(row))
			} else {
				switch f.Severity {
				case diag.SeverityCritical:
					lines = append(lines, lipgloss.NewStyle().Foreground(colorRed).Render(row))
				case diag.SeverityWarning:
					lines = append(lines, lipgloss.NewStyle().Foreground(colorYellow).Render(row))
				default:
					lines = append(lines, styleText.Render(row))
				}
			}
		}

		for len(lines) < innerH-detailPaneH-1 {
			lines = append(lines, "")
		}

		// Bottom Root Cause & Suggestion Card
		lines = append(lines, styleMuted.Render(strings.Repeat("─", innerW)))
		if sel := hv.selected(); sel != nil {
			sevStyle := styleWarn
			if sel.Severity == diag.SeverityCritical {
				sevStyle = styleErr
			}
			lines = append(lines, " "+sevStyle.Render("["+sel.Severity.String()+"] "+sel.Category)+"  "+styleTitle.Render(sel.TargetID())+"  "+styleMuted.Render("(Enter 跳详情 · l 看日志)"))
			lines = append(lines, " "+styleSubTitle.Render("根因分析: ")+styleText.Render(padTrunc(sel.RootCause, maxInt(innerW-12, 20))))
			lines = append(lines, " "+styleOK.Render("排查建议: ")+styleText.Render(padTrunc(sel.Suggestion, maxInt(innerW-12, 20))))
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
