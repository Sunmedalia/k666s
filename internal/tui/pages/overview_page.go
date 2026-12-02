package pages

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	corev1 "k8s.io/api/core/v1"
	"k666s/internal/format"
	"k666s/internal/k8s"
	"k666s/internal/tui/appctx"
	"k666s/internal/tui/keys"
	"k666s/internal/tui/styles"
)

// OverviewPage displays cluster-wide KPIs, node utilization bars, and recent warning events.
type OverviewPage struct {
	ctx     *appctx.Context
	scroll  int
	width   int
	height  int
	focused bool
}

func NewOverviewPage(ctx *appctx.Context) *OverviewPage {
	return &OverviewPage{ctx: ctx, focused: true, width: 96, height: 30}
}

func (op *OverviewPage) Init() tea.Cmd             { return nil }
func (op *OverviewPage) ID() string                { return "overview" }
func (op *OverviewPage) Title() string             { return "Overview" }
func (op *OverviewPage) Breadcrumb() string        { return "Overview" }
func (op *OverviewPage) SetSize(w, h int)          { op.width = w; op.height = h }
func (op *OverviewPage) SetFocused(f bool)         { op.focused = f }
func (op *OverviewPage) CapturingInput() bool      { return false }
func (op *OverviewPage) ResetScroll()              { op.scroll = 0 }
func (op *OverviewPage) OnEnter(ctx *appctx.Context) tea.Cmd { op.ctx = ctx; op.scroll = 0; return nil }
func (op *OverviewPage) OnLeave() tea.Cmd          { return nil }

func (op *OverviewPage) HelpBindings(_ bool) []key.Binding {
	return []key.Binding{
		keys.Hint("Tab", "Sidebar"),
		keys.Hint("2", "Health"),
		keys.Hint("3", "Pods"),
		keys.Hint("9", "SA/RBAC"),
		keys.Hint("n", "Namespace"),
		keys.Hint("c", "Context"),
		keys.Hint("r", "Refresh"),
		keys.Hint("?", "Help"),
	}
}

func (op *OverviewPage) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	km, ok := msg.(tea.KeyMsg)
	if !ok {
		return op, nil
	}
	switch km.String() {
	case "left", "h":
		return op, appctx.EmitCmd(op.ctx, appctx.FocusSidebarMsg{})
	case "right":
		return op, appctx.EmitCmd(op.ctx, appctx.FocusMainMsg{})
	case "up", "k":
		if op.scroll > 0 {
			op.scroll--
		}
	case "down", "j":
		op.scroll++
	case "g":
		op.scroll = 0
	}
	return op, nil
}

func (op *OverviewPage) View() string {
	innerW := op.width - 2
	innerH := op.height - 2
	if innerW < 24 || innerH < 6 {
		return ""
	}

	var lines []string
	lines = append(lines, styles.Title.Render(" Cluster Overview")+"  "+styles.Muted.Render("[2] Health  [3] Pods  [9] ServiceAccounts  [Tab] Sidebar"))
	lines = append(lines, styles.Muted.Render(strings.Repeat("─", innerW)))

	snap := op.ctx.Snapshot
	report := op.ctx.Report

	if snap == nil {
		lines = append(lines, styles.Muted.Render("  Fetching cluster snapshot..."))
	} else {
		readyNodes := 0
		for _, n := range snap.Nodes {
			if st, _ := k8s.NodeStatusSummary(&n); strings.HasPrefix(st, "Ready") {
				readyNodes++
			}
		}
		runPods, pendPods, errPods := 0, 0, 0
		for _, p := range snap.Pods {
			_, _, _, _, hl := k8s.PodStatusSummary(&p)
			switch hl {
			case k8s.HealthOK, k8s.HealthMuted:
				runPods++
			case k8s.HealthWarn:
				pendPods++
			default:
				errPods++
			}
		}
		diagCardVal := "Scanning..."
		diagOK := true
		if report != nil {
			g := report.Grade()
			sc := report.Score()
			diagOK = len(report.Findings) == 0 || g == "A" || g == "B"
			if len(report.Findings) == 0 {
				diagCardVal = fmt.Sprintf("%s · %d/100 (Healthy)", g, sc)
			} else {
				diagCardVal = fmt.Sprintf("%s · %d/100 (%dC %dW)", g, sc, report.CriticalCount, report.WarningCount)
			}
		}

		cardW := styles.MaxInt((innerW-6)/4, 16)
		c1 := renderStatCard("Nodes", fmt.Sprintf("%d / %d Ready", readyNodes, len(snap.Nodes)), readyNodes == len(snap.Nodes), cardW)
		c2 := renderStatCard("Pods", fmt.Sprintf("OK:%d Pend:%d Err:%d", runPods, pendPods, errPods), errPods == 0 && pendPods == 0, cardW)
		c3 := renderStatCard("Workloads / Net", fmt.Sprintf("Dep:%d DS:%d Svc:%d", len(snap.Deployments), len(snap.DaemonSets), len(snap.Services)), true, cardW)
		c4 := renderStatCard("Health Grade", diagCardVal, diagOK, cardW)
		cardsRow := lipgloss.JoinHorizontal(lipgloss.Top, c1, " ", c2, " ", c3, " ", c4)
		lines = append(lines, strings.Split(cardsRow, "\n")...)
		lines = append(lines, "")

		metricsNote := "Capacity & Pod distribution (metrics-server not detected)"
		if snap.HasMetrics {
			metricsNote = "Live CPU & Memory usage (metrics-server active)"
		}
		lines = append(lines, styles.SubTitle.Render(" Nodes & Resources")+"  "+styles.Muted.Render(metricsNote))
		podCountByNode := map[string]int{}
		for _, p := range snap.Pods {
			if p.Spec.NodeName != "" {
				podCountByNode[p.Spec.NodeName]++
			}
		}
		for _, n := range snap.Nodes {
			st, hl := k8s.NodeStatusSummary(&n)
			nm := snap.NodeMetrics[n.Name]
			podCap := n.Status.Capacity.Pods().Value()
			podCnt := podCountByNode[n.Name]
			var usageStr string
			if nm.Available && nm.CPUCapMilli > 0 && nm.MemCapBytes > 0 {
				cpuRatio := float64(nm.CPUMilli) / float64(nm.CPUCapMilli)
				memRatio := float64(nm.MemBytes) / float64(nm.MemCapBytes)
				usageStr = fmt.Sprintf("CPU %s  MEM %s  Pods %d/%d",
					format.ProgressBar(cpuRatio, 10),
					format.ProgressBar(memRatio, 10),
					podCnt, podCap)
			} else {
				podRatio := 0.0
				if podCap > 0 {
					podRatio = float64(podCnt) / float64(podCap)
				}
				usageStr = fmt.Sprintf("CPU %s | MEM %s | Pods %d/%d %s",
					k8s.FormatCPU(nm.CPUCapMilli),
					k8s.FormatMem(nm.MemCapBytes),
					podCnt, podCap,
					format.ProgressBar(podRatio, 10))
			}
			row := fmt.Sprintf("  %s %s %s  %s",
				styles.PadTrunc(n.Name, 14),
				styles.HealthStyle(hl).Render(styles.PadTrunc(st, 12)),
				styles.Muted.Render(styles.PadTrunc(k8s.NodeInternalIP(&n), 15)),
				usageStr,
			)
			lines = append(lines, row)
		}

		lines = append(lines, "")
		lines = append(lines, styles.SubTitle.Render(" Recent Warning Events"))
		warnCnt := 0
		for _, ev := range snap.Events {
			if ev.Type != corev1.EventTypeWarning {
				continue
			}
			warnCnt++
			if warnCnt > 8 {
				break
			}
			age := styles.PadTrunc(k8s.ShortAge(k8s.EventTime(&ev)), 5)
			obj := styles.PadTrunc(ev.InvolvedObject.Kind+"/"+ev.InvolvedObject.Name, 26)
			rsn := styles.PadTrunc(ev.Reason, 18)
			msgW := styles.MaxInt(innerW-56, 16)
			msg := styles.PadTrunc(strings.ReplaceAll(ev.Message, "\n", " "), msgW)
			lines = append(lines, fmt.Sprintf("  %s %s %s %s",
				styles.Muted.Render(age),
				styles.Warn.Render(rsn),
				styles.Text.Render(obj),
				styles.Muted.Render(msg),
			))
		}
		if warnCnt == 0 {
			lines = append(lines, "  "+styles.OK.Render("OK: No recent Warning events"))
		}
	}

	scroll := op.scroll
	if scroll < 0 {
		scroll = 0
	}
	if scroll >= len(lines) {
		scroll = styles.MaxInt(0, len(lines)-1)
	}
	visible := lines[scroll:]
	if len(visible) > innerH {
		visible = visible[:innerH]
	}
	for len(visible) < innerH {
		visible = append(visible, "")
	}

	box := styles.Panel
	if op.focused {
		box = styles.PanelFocus
	}
	return box.Width(innerW).Height(innerH).Render(strings.Join(visible, "\n"))
}

func renderStatCard(title, value string, ok bool, width int) string {
	valStyle := styles.OK
	border := styles.ColorBorder
	if !ok {
		valStyle = styles.Warn
		border = styles.ColorYellow
	}
	content := styles.Muted.Render(styles.PadTrunc(title, width-4)) + "\n" + valStyle.Render(styles.PadTrunc(value, width-4))
	return lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(border).
		Width(width - 2).
		Padding(0, 1).
		Render(content)
}
