package components

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"k666s/internal/k8s"
	"k666s/internal/tui/appctx"
	"k666s/internal/tui/styles"
)

// RenderHeader renders the top two-line cluster header bar with optional route breadcrumbs,
// watch/poll status badge, active task indicator, and cluster health metrics.
func RenderHeader(ctx *appctx.Context, breadcrumb string) string {
	width := ctx.Width
	if width <= 0 {
		width = 120
	}
	nsLabel := ctx.Namespace
	if nsLabel == "" || nsLabel == "all" {
		nsLabel = "all"
	}

	left1 := styles.Brand.Render("k666s") + " " +
		styles.Muted.Render("ctx:") + styles.Text.Bold(true).Render(ctx.CurrentContextName()) + "  " +
		styles.Muted.Render("ns:") + lipgloss.NewStyle().Foreground(styles.ColorCyan).Bold(true).Render(nsLabel)
	if ver := ctx.ServerVersion(); ver != "" {
		left1 += "  " + styles.Muted.Render(ver)
	}
	if ctx.IsReadOnly() {
		left1 += "  " + styles.ReadOnly.Render("READ-ONLY")
	}
	if breadcrumb != "" {
		left1 += "  " + styles.Muted.Render("|") + " " + styles.SubTitle.Render(breadcrumb)
	}

	var statusParts []string
	switch strings.ToUpper(ctx.DataMode) {
	case "LIVE":
		statusParts = append(statusParts, styles.PillOn.Render("LIVE"))
	case "DEGRADED":
		statusParts = append(statusParts, styles.PillWarn.Render("DEGRADED"))
	case "POLL":
		statusParts = append(statusParts, styles.PillOff.Render("POLL"))
	}
	inFlight := 0
	if ctx.Tasks != nil {
		inFlight = ctx.Tasks.InFlightCount()
	}
	if ctx.Loading || inFlight > 0 {
		lbl := "syncing..."
		if inFlight > 1 {
			lbl = fmt.Sprintf("tasks:%d", inFlight)
		}
		statusParts = append(statusParts, lipgloss.NewStyle().Foreground(styles.ColorCyan).Render(lbl))
	} else if !ctx.LastRefresh.IsZero() {
		statusParts = append(statusParts, styles.Muted.Render("sync "+ctx.LastRefresh.Format("15:04:05")))
	} else {
		statusParts = append(statusParts, styles.Muted.Render("ready"))
	}
	refreshBadge := strings.Join(statusParts, " ")

	var stats []string
	if snap := ctx.Snapshot; snap != nil {
		readyNodes := 0
		for _, n := range snap.Nodes {
			if st, _ := k8s.NodeStatusSummary(&n); strings.HasPrefix(st, "Ready") {
				readyNodes++
			}
		}
		nodeStyle := styles.OK
		if readyNodes < len(snap.Nodes) {
			nodeStyle = styles.Err
		}
		stats = append(stats, styles.Muted.Render("Nodes:")+nodeStyle.Render(fmt.Sprintf("%d/%d", readyNodes, len(snap.Nodes))))

		okPods, badPods := 0, 0
		for _, p := range snap.Pods {
			_, _, _, _, hl := k8s.PodStatusSummary(&p)
			if hl == k8s.HealthOK || hl == k8s.HealthMuted {
				okPods++
			} else {
				badPods++
			}
		}
		podStyle := styles.OK
		if badPods > 0 {
			podStyle = styles.Warn
		}
		stats = append(stats, styles.Muted.Render("Pods:")+podStyle.Render(fmt.Sprintf("%d/%d", okPods, len(snap.Pods))))
		stats = append(stats, styles.Muted.Render("Deploy:")+styles.Text.Render(fmt.Sprintf("%d", len(snap.Deployments))))
		stats = append(stats, styles.Muted.Render("Svc:")+styles.Text.Render(fmt.Sprintf("%d", len(snap.Services))))
	} else {
		stats = append(stats, styles.Muted.Render("Connecting to cluster..."))
	}

	if rep := ctx.Report; rep != nil {
		if len(rep.Findings) == 0 {
			stats = append(stats, styles.OK.Render("● Healthy"))
		} else if rep.CriticalCount > 0 {
			stats = append(stats, styles.Err.Render(fmt.Sprintf("▲ %d Issues (Crit:%d Warn:%d) [2:Health]", len(rep.Findings), rep.CriticalCount, rep.WarningCount)))
		} else {
			stats = append(stats, styles.Warn.Render(fmt.Sprintf("▲ %d Warnings [2:Health]", len(rep.Findings))))
		}
	}
	if len(ctx.Warnings) > 0 {
		stats = append(stats, styles.Warn.Render(fmt.Sprintf("RBAC:%d", len(ctx.Warnings))))
	}

	line1 := styles.JoinLeftRight(left1, refreshBadge, width)
	line2 := styles.JoinLeftRight(strings.Join(stats, "   "), styles.Muted.Render("[?]Help  [n]Namespace  [c]Context  [q]Quit"), width)

	return styles.HeaderBg.Width(width).Render(line1) + "\n" + styles.HeaderBg.Width(width).Render(line2)
}
