package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"
	corev1 "k8s.io/api/core/v1"
	"k666s/internal/diag"
	"k666s/internal/format"
	"k666s/internal/k8s"
)

func renderOverview(width, height int, focused bool, snap *k8s.ClusterSnapshot, report *diag.Report, scroll int) string {
	innerW := width - 2
	innerH := height - 2
	if innerW < 24 || innerH < 6 {
		return ""
	}

	var lines []string
	lines = append(lines, styleTitle.Render(" Cluster Overview")+"  "+styleMuted.Render("[2] Health  [3] Pods  [9] ServiceAccounts  [Tab] Sidebar"))
	lines = append(lines, styleMuted.Render(strings.Repeat("─", innerW)))

	if snap == nil {
		lines = append(lines, styleMuted.Render("  Fetching cluster snapshot..."))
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
			diagOK = len(report.Findings) == 0 || (g == "A" || g == "B")
			if len(report.Findings) == 0 {
				diagCardVal = fmt.Sprintf("%s · %d/100 (Healthy)", g, sc)
			} else {
				diagCardVal = fmt.Sprintf("%s · %d/100 (%dC %dW)", g, sc, report.CriticalCount, report.WarningCount)
			}
		}

		cardW := maxInt((innerW-6)/4, 16)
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
		lines = append(lines, styleSubTitle.Render(" Nodes & Resources")+"  "+styleMuted.Render(metricsNote))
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
				padTrunc(n.Name, 14),
				healthStyle(hl).Render(padTrunc(st, 12)),
				styleMuted.Render(padTrunc(k8s.NodeInternalIP(&n), 15)),
				usageStr,
			)
			lines = append(lines, row)
		}

		lines = append(lines, "")
		lines = append(lines, styleSubTitle.Render(" Recent Warning Events"))
		warnCnt := 0
		for _, ev := range snap.Events {
			if ev.Type != corev1.EventTypeWarning {
				continue
			}
			warnCnt++
			if warnCnt > 8 {
				break
			}
			age := padTrunc(k8s.ShortAge(k8s.EventTime(&ev)), 5)
			obj := padTrunc(ev.InvolvedObject.Kind+"/"+ev.InvolvedObject.Name, 26)
			rsn := padTrunc(ev.Reason, 18)
			msgW := maxInt(innerW-56, 16)
			msg := padTrunc(strings.ReplaceAll(ev.Message, "\n", " "), msgW)
			lines = append(lines, fmt.Sprintf("  %s %s %s %s",
				styleMuted.Render(age),
				styleWarn.Render(rsn),
				styleText.Render(obj),
				styleMuted.Render(msg),
			))
		}
		if warnCnt == 0 {
			lines = append(lines, "  "+styleOK.Render("OK: No recent Warning events"))
		}
	}

	if scroll < 0 {
		scroll = 0
	}
	if scroll >= len(lines) {
		scroll = maxInt(0, len(lines)-1)
	}
	visible := lines[scroll:]
	if len(visible) > innerH {
		visible = visible[:innerH]
	}
	for len(visible) < innerH {
		visible = append(visible, "")
	}

	box := stylePanel
	if focused {
		box = stylePanelFocus
	}
	return box.Width(innerW).Height(innerH).Render(strings.Join(visible, "\n"))
}

func renderStatCard(title, value string, ok bool, width int) string {
	valStyle := styleOK
	border := colorBorder
	if !ok {
		valStyle = styleWarn
		border = colorYellow
	}
	content := styleMuted.Render(padTrunc(title, width-4)) + "\n" + valStyle.Render(padTrunc(value, width-4))
	return lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(border).
		Width(width - 2).
		Padding(0, 1).
		Render(content)
}
