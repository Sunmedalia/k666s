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
	n := len(hv.report.Findings)
	if delta == -1 && hv.cursor == 0 {
		hv.cursor = n - 1
	} else if delta == 1 && hv.cursor == n-1 {
		hv.cursor = 0
	} else {
		hv.cursor += delta
		if hv.cursor < 0 {
			hv.cursor = 0
		}
		if hv.cursor >= n {
			hv.cursor = n - 1
		}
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

	summary := "Scanning cluster health..."
	if hv.report != nil {
		summary = hv.report.Summary()
	}

	var lines []string
	lines = append(lines, styleTitle.Render(" Health Diagnostics")+"  "+styleMuted.Render(summary))
	lines = append(lines, styleMuted.Render(strings.Repeat("─", innerW)))

	if hv.report == nil {
		lines = append(lines, styleMuted.Render("  Analyzing cluster state..."))
	} else if len(hv.report.Findings) == 0 {
		lines = append(lines, "")
		lines = append(lines, "  "+styleOK.Render("OK: All nodes, pods, workloads, services, and RBAC bindings look healthy."))
		lines = append(lines, "")
		lines = append(lines, styleMuted.Render("  Active Checks:"))
		lines = append(lines, styleMuted.Render("   - Node Ready & Pressure (Disk / Memory / PID / Network)"))
		lines = append(lines, styleMuted.Render("   - Pod Pending / ImagePull / OOMKilled / CrashLoopBackOff / High Restarts"))
		lines = append(lines, styleMuted.Render("   - Deployment / StatefulSet / DaemonSet replica readiness"))
		lines = append(lines, styleMuted.Render("   - Service empty Endpoints detection"))
		lines = append(lines, styleMuted.Render("   - RBAC dangling RoleRef / missing SA / cluster-admin & default SA exposure"))
	} else {
		detailPaneH := 6
		listH := maxInt(innerH-detailPaneH-4, 3)
		if hv.cursor >= hv.offset+listH {
			hv.offset = hv.cursor - listH + 1
		}
		if hv.cursor < hv.offset {
			hv.offset = hv.cursor
		}

		lines = append(lines, " "+styleTableHeader.Render(
			padTrunc("LEVEL", 10)+" "+
				padTrunc("CATEGORY", 18)+" "+
				padTrunc("TARGET", 30)+" "+
				padTrunc("DIAGNOSIS", maxInt(innerW-64, 14)),
		))

		end := minInt(len(hv.report.Findings), hv.offset+listH)
		for i := hv.offset; i < end; i++ {
			f := hv.report.Findings[i]
			row := fmt.Sprintf(" %s %s %s %s",
				padTrunc(f.Severity.String(), 10),
				padTrunc(f.Category, 18),
				padTrunc(f.TargetID(), 30),
				padTrunc(f.Title, maxInt(innerW-64, 14)),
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

		lines = append(lines, styleMuted.Render(strings.Repeat("─", innerW)))
		if sel := hv.selected(); sel != nil {
			sevStyle := styleWarn
			if sel.Severity == diag.SeverityCritical {
				sevStyle = styleErr
			}
			lines = append(lines, " "+sevStyle.Render("["+sel.Severity.String()+"] "+sel.Category)+"  "+styleTitle.Render(sel.TargetID())+"  "+styleMuted.Render("(Enter: Details | l: Logs)"))
			lines = append(lines, " "+styleSubTitle.Render("Root Cause: ")+styleText.Render(padTrunc(sel.RootCause, maxInt(innerW-14, 20))))
			lines = append(lines, " "+styleOK.Render("Suggestion: ")+styleText.Render(padTrunc(sel.Suggestion, maxInt(innerW-14, 20))))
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
