package pages

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"k666s/internal/diag"
	"k666s/internal/tui/appctx"
	"k666s/internal/tui/keys"
	"k666s/internal/tui/styles"
)

// HealthPage displays cluster diagnostic findings with root cause and suggestions.
type HealthPage struct {
	ctx     *appctx.Context
	report  *diag.Report
	cursor  int
	offset  int
	width   int
	height  int
	focused bool
}

func NewHealthPage(ctx *appctx.Context) *HealthPage {
	return &HealthPage{ctx: ctx, focused: true, width: 96, height: 30}
}

func (hp *HealthPage) Init() tea.Cmd             { return nil }
func (hp *HealthPage) ID() string                { return "health" }
func (hp *HealthPage) Title() string             { return "Health Diagnostics" }
func (hp *HealthPage) Breadcrumb() string        { return "Health" }
func (hp *HealthPage) SetSize(w, h int)          { hp.width = w; hp.height = h }
func (hp *HealthPage) SetFocused(f bool)         { hp.focused = f }
func (hp *HealthPage) CapturingInput() bool      { return false }
func (hp *HealthPage) OnEnter(ctx *appctx.Context) tea.Cmd { hp.ctx = ctx; return nil }
func (hp *HealthPage) OnLeave() tea.Cmd          { return nil }

func (hp *HealthPage) SetReport(rep *diag.Report) {
	hp.report = rep
	if rep == nil || len(rep.Findings) == 0 {
		hp.cursor = 0
		hp.offset = 0
		return
	}
	if hp.cursor >= len(rep.Findings) {
		hp.cursor = len(rep.Findings) - 1
	}
}

func (hp *HealthPage) Selected() *diag.Finding {
	if hp.report == nil || hp.cursor < 0 || hp.cursor >= len(hp.report.Findings) {
		return nil
	}
	f := hp.report.Findings[hp.cursor]
	return &f
}

func (hp *HealthPage) Move(delta, visibleRows int) {
	if hp.report == nil || len(hp.report.Findings) == 0 {
		return
	}
	n := len(hp.report.Findings)
	if delta == -1 && hp.cursor == 0 {
		hp.cursor = n - 1
	} else if delta == 1 && hp.cursor == n-1 {
		hp.cursor = 0
	} else {
		hp.cursor += delta
		if hp.cursor < 0 {
			hp.cursor = 0
		}
		if hp.cursor >= n {
			hp.cursor = n - 1
		}
	}
	if visibleRows < 1 {
		visibleRows = 1
	}
	if hp.cursor < hp.offset {
		hp.offset = hp.cursor
	}
	if hp.cursor >= hp.offset+visibleRows {
		hp.offset = hp.cursor - visibleRows + 1
	}
}

func (hp *HealthPage) HelpBindings(_ bool) []key.Binding {
	return []key.Binding{
		keys.Hint("Up/Dn", "Select"),
		keys.Hint("Space", "QuickInfo"),
		keys.Hint("Enter", "Details"),
		keys.Hint("l", "Logs"),
		keys.Hint("n", "Namespace"),
		keys.Hint("c", "Context"),
		keys.Hint("r", "Refresh"),
		keys.Hint("?", "Help"),
	}
}

func (hp *HealthPage) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	km, ok := msg.(tea.KeyMsg)
	if !ok {
		return hp, nil
	}
	visRows := styles.MaxInt(hp.height-11, 3)
	switch km.String() {
	case "left", "h":
		return hp, appctx.EmitCmd(hp.ctx, appctx.FocusSidebarMsg{})
	case "right":
		return hp, appctx.EmitCmd(hp.ctx, appctx.FocusMainMsg{})
	case "up", "k":
		hp.Move(-1, visRows)
		return hp, syncQuickCmd(hp.ctx)
	case "down", "j":
		hp.Move(1, visRows)
		return hp, syncQuickCmd(hp.ctx)
	case " ":
		return hp, appctx.EmitCmd(hp.ctx, appctx.ToggleQuickPaneMsg{})
	case "esc":
		return hp, appctx.EmitCmd(hp.ctx, appctx.CloseQuickPaneMsg{})
	case "enter", "d":
		if f := hp.Selected(); f != nil {
			return hp, appctx.EmitCmd(hp.ctx, appctx.OpenDetailMsg{Kind: f.Kind, Namespace: f.Namespace, Name: f.Name})
		}
	case "l":
		if f := hp.Selected(); f != nil && f.Kind.SupportsLogs() {
			return hp, appctx.EmitCmd(hp.ctx, appctx.OpenLogsMsg{Kind: f.Kind, Namespace: f.Namespace, Name: f.Name})
		}
		return hp, toastCmd(hp.ctx, "Selected finding does not support logs", true)
	}
	return hp, nil
}

func (hp *HealthPage) View() string {
	innerW := hp.width - 2
	innerH := hp.height - 2
	if innerW < 24 || innerH < 8 {
		return ""
	}

	summary := "Scanning cluster health..."
	if hp.report != nil {
		summary = hp.report.Summary()
	}

	var lines []string
	lines = append(lines, styles.Title.Render(" Health Diagnostics")+"  "+styles.Muted.Render(summary))
	lines = append(lines, styles.Muted.Render(strings.Repeat("─", innerW)))

	if hp.report == nil {
		lines = append(lines, styles.Muted.Render("  Analyzing cluster state..."))
	} else if len(hp.report.Findings) == 0 {
		lines = append(lines, "")
		lines = append(lines, "  "+styles.OK.Render("OK: All nodes, pods, workloads, services, and RBAC bindings look healthy."))
		lines = append(lines, "")
		lines = append(lines, styles.Muted.Render("  Active Checks:"))
		lines = append(lines, styles.Muted.Render("   - Node Ready & Pressure (Disk / Memory / PID / Network)"))
		lines = append(lines, styles.Muted.Render("   - Pod Pending / ImagePull / OOMKilled / CrashLoopBackOff / High Restarts"))
		lines = append(lines, styles.Muted.Render("   - Deployment / StatefulSet / DaemonSet replica readiness"))
		lines = append(lines, styles.Muted.Render("   - Service empty Endpoints detection"))
		lines = append(lines, styles.Muted.Render("   - RBAC dangling RoleRef / missing SA / cluster-admin & default SA exposure"))
	} else {
		detailPaneH := 6
		listH := styles.MaxInt(innerH-detailPaneH-4, 3)
		if hp.cursor >= hp.offset+listH {
			hp.offset = hp.cursor - listH + 1
		}
		if hp.cursor < hp.offset {
			hp.offset = hp.cursor
		}

		lines = append(lines, " "+styles.TableHeader.Render(
			styles.PadTrunc("LEVEL", 10)+" "+
				styles.PadTrunc("CATEGORY", 18)+" "+
				styles.PadTrunc("TARGET", 30)+" "+
				styles.PadTrunc("DIAGNOSIS", styles.MaxInt(innerW-64, 14)),
		))

		end := styles.MinInt(len(hp.report.Findings), hp.offset+listH)
		for i := hp.offset; i < end; i++ {
			f := hp.report.Findings[i]
			row := fmt.Sprintf(" %s %s %s %s",
				styles.PadTrunc(f.Severity.String(), 10),
				styles.PadTrunc(f.Category, 18),
				styles.PadTrunc(f.TargetID(), 30),
				styles.PadTrunc(f.Title, styles.MaxInt(innerW-64, 14)),
			)
			if i == hp.cursor && hp.focused {
				lines = append(lines, styles.SelectedRow.Render(row))
			} else {
				switch f.Severity {
				case diag.SeverityCritical:
					lines = append(lines, lipgloss.NewStyle().Foreground(styles.ColorRed).Render(row))
				case diag.SeverityWarning:
					lines = append(lines, lipgloss.NewStyle().Foreground(styles.ColorYellow).Render(row))
				default:
					lines = append(lines, styles.Text.Render(row))
				}
			}
		}

		for len(lines) < innerH-detailPaneH-1 {
			lines = append(lines, "")
		}

		lines = append(lines, styles.Muted.Render(strings.Repeat("─", innerW)))
		if sel := hp.Selected(); sel != nil {
			sevStyle := styles.Warn
			if sel.Severity == diag.SeverityCritical {
				sevStyle = styles.Err
			}
			lines = append(lines, " "+sevStyle.Render("["+sel.Severity.String()+"] "+sel.Category)+"  "+styles.Title.Render(sel.TargetID())+"  "+styles.Muted.Render("(Enter: Details | l: Logs)"))
			lines = append(lines, " "+styles.SubTitle.Render("Root Cause: ")+styles.Text.Render(styles.PadTrunc(sel.RootCause, styles.MaxInt(innerW-14, 20))))
			lines = append(lines, " "+styles.OK.Render("Suggestion: ")+styles.Text.Render(styles.PadTrunc(sel.Suggestion, styles.MaxInt(innerW-14, 20))))
		}
	}

	for len(lines) < innerH {
		lines = append(lines, "")
	}

	box := styles.Panel
	if hp.focused {
		box = styles.PanelFocus
	}
	return box.Width(innerW).Height(innerH).Render(strings.Join(lines[:innerH], "\n"))
}
