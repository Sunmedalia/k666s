package tui

import (
	"fmt"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"
	"k666s/internal/diag"
	"k666s/internal/k8s"
)

func renderHeader(
	width int,
	ctxName string,
	serverVer string,
	namespace string,
	readOnly bool,
	snap *k8s.ClusterSnapshot,
	report *diag.Report,
	lastRefresh time.Time,
	loading bool,
) string {
	nsLabel := namespace
	if nsLabel == "" || nsLabel == "all" {
		nsLabel = "all"
	}

	left1 := styleBrand.Render("k666s") + " " +
		styleMuted.Render("ctx:") + styleText.Bold(true).Render(ctxName) + "  " +
		styleMuted.Render("ns:") + lipgloss.NewStyle().Foreground(colorCyan).Bold(true).Render(nsLabel)
	if serverVer != "" {
		left1 += "  " + styleMuted.Render(serverVer)
	}
	if readOnly {
		left1 += "  " + styleReadOnly.Render("READ-ONLY")
	}

	refreshBadge := styleMuted.Render("ready")
	if loading {
		refreshBadge = lipgloss.NewStyle().Foreground(colorCyan).Render("syncing...")
	} else if !lastRefresh.IsZero() {
		refreshBadge = styleMuted.Render("sync " + lastRefresh.Format("15:04:05"))
	}

	var stats []string
	if snap != nil {
		readyNodes := 0
		for _, n := range snap.Nodes {
			if st, _ := k8s.NodeStatusSummary(&n); strings.HasPrefix(st, "Ready") {
				readyNodes++
			}
		}
		nodeStyle := styleOK
		if readyNodes < len(snap.Nodes) {
			nodeStyle = styleErr
		}
		stats = append(stats, styleMuted.Render("Nodes:")+nodeStyle.Render(fmt.Sprintf("%d/%d", readyNodes, len(snap.Nodes))))

		okPods, badPods := 0, 0
		for _, p := range snap.Pods {
			_, _, _, _, hl := k8s.PodStatusSummary(&p)
			if hl == k8s.HealthOK || hl == k8s.HealthMuted {
				okPods++
			} else {
				badPods++
			}
		}
		podStyle := styleOK
		if badPods > 0 {
			podStyle = styleWarn
		}
		stats = append(stats, styleMuted.Render("Pods:")+podStyle.Render(fmt.Sprintf("%d/%d", okPods, len(snap.Pods))))
		stats = append(stats, styleMuted.Render("Deploy:")+styleText.Render(fmt.Sprintf("%d", len(snap.Deployments))))
		stats = append(stats, styleMuted.Render("Svc:")+styleText.Render(fmt.Sprintf("%d", len(snap.Services))))
	} else {
		stats = append(stats, styleMuted.Render("Connecting to cluster..."))
	}

	if report != nil {
		if len(report.Findings) == 0 {
			stats = append(stats, styleOK.Render("● Healthy"))
		} else if report.CriticalCount > 0 {
			stats = append(stats, styleErr.Render(fmt.Sprintf("▲ %d Issues (Crit:%d Warn:%d) [2:Health]", len(report.Findings), report.CriticalCount, report.WarningCount)))
		} else {
			stats = append(stats, styleWarn.Render(fmt.Sprintf("▲ %d Warnings [2:Health]", len(report.Findings))))
		}
	}

	line1 := joinLeftRight(left1, refreshBadge, width)
	line2 := joinLeftRight(strings.Join(stats, "   "), styleMuted.Render("[?]Help  [n]Namespace  [c]Context  [q]Quit"), width)

	return styleHeaderBg.Width(width).Render(line1) + "\n" + styleHeaderBg.Width(width).Render(line2)
}

func joinLeftRight(left, right string, width int) string {
	lw := lipgloss.Width(left)
	rw := lipgloss.Width(right)
	gap := width - lw - rw - 2
	if gap < 1 {
		return " " + left
	}
	return " " + left + strings.Repeat(" ", gap) + right + " "
}
