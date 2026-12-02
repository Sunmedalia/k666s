package tui

import (
	"fmt"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"
	"k666s/internal/ir"
	"k666s/internal/k8s"
)

type irTabKind int

const (
	irTabFindings irTabKind = iota
	irTabTimeline
	irTabLiveHunt
	irTabNodes
)

var irTabLabels = []string{
	"Findings",
	"Timeline",
	"Live Hunt",
	"Nodes & Contain",
}

var irWindowOptions = []struct {
	label string
	dur   time.Duration
}{
	{"1h", time.Hour},
	{"6h", 6 * time.Hour},
	{"24h", 24 * time.Hour},
	{"7d", 7 * 24 * time.Hour},
	{"All", 0},
}

var irFindingFilters = []string{
	"All",
	"CRIT+HIGH",
	"MITRE",
	"NSA",
	"CIS",
}

type irView struct {
	report         *ir.MultiIRReport
	activeTab      irTabKind
	windowIdx      int
	findingFilter  int
	selectedCtxs   []string
	hunting        bool
	scanning       bool
	cursors        [4]int
	offsets        [4]int
	lastHuntPrompt string
}

func newIRView() irView {
	return irView{
		windowIdx: 2, // default 24h
	}
}

func (v *irView) cycleFindingFilter() string {
	v.findingFilter = (v.findingFilter + 1) % len(irFindingFilters)
	v.cursors[irTabFindings] = 0
	v.offsets[irTabFindings] = 0
	return irFindingFilters[v.findingFilter]
}

func (v *irView) findingFilterLabel() string {
	if v.findingFilter >= 0 && v.findingFilter < len(irFindingFilters) {
		return irFindingFilters[v.findingFilter]
	}
	return "All"
}

func (v *irView) filteredFindings() []ir.IRFinding {
	if v.report == nil || len(v.report.Findings) == 0 {
		return nil
	}
	mode := v.findingFilterLabel()
	if mode == "All" {
		return v.report.Findings
	}
	var out []ir.IRFinding
	for _, f := range v.report.Findings {
		switch mode {
		case "CRIT+HIGH":
			if f.Severity <= ir.SeverityHigh {
				out = append(out, f)
			}
		case "MITRE":
			if f.MITRE != "" || len(f.Frameworks["mitre"]) > 0 {
				out = append(out, f)
			}
		case "NSA":
			if len(f.Frameworks["nsa"]) > 0 {
				out = append(out, f)
			}
		case "CIS":
			if len(f.Frameworks["cis"]) > 0 {
				out = append(out, f)
			}
		}
	}
	return out
}

func (v *irView) windowDuration() time.Duration {
	if v.windowIdx >= 0 && v.windowIdx < len(irWindowOptions) {
		return irWindowOptions[v.windowIdx].dur
	}
	return 24 * time.Hour
}

func (v *irView) windowLabel() string {
	if v.windowIdx >= 0 && v.windowIdx < len(irWindowOptions) {
		return irWindowOptions[v.windowIdx].label
	}
	return "24h"
}

func (v *irView) cycleWindow() string {
	v.windowIdx = (v.windowIdx + 1) % len(irWindowOptions)
	v.cursors[irTabTimeline] = 0
	v.offsets[irTabTimeline] = 0
	return v.windowLabel()
}

func (v *irView) nextTab(delta int) {
	n := len(irTabLabels)
	v.activeTab = irTabKind((int(v.activeTab) + delta + n) % n)
}

func (v *irView) setReport(rep *ir.MultiIRReport) {
	// Preserve previous runtime hunt results only when cluster scope matches (never leak across clusters).
	var prevRT []ir.RuntimeTargetResult
	if v.report != nil && rep != nil && len(v.report.RuntimeResults) > 0 && len(rep.RuntimeResults) == 0 && sameIRClusterScope(v.report, rep) {
		prevRT = v.report.RuntimeResults
	}
	v.report = rep
	if v.report != nil && len(prevRT) > 0 {
		ir.AttachRuntimeResults(v.report, prevRT)
	}
	v.clampCursors()
}

func sameIRClusterScope(a, b *ir.MultiIRReport) bool {
	if a == nil || b == nil || len(a.Clusters) != len(b.Clusters) || len(a.Clusters) == 0 {
		return false
	}
	for i := range a.Clusters {
		if a.Clusters[i].Cluster != b.Clusters[i].Cluster {
			return false
		}
	}
	return true
}

func (v *irView) attachRuntime(results []ir.RuntimeTargetResult, summary string) {
	v.hunting = false
	v.lastHuntPrompt = summary
	if v.report == nil {
		v.report = &ir.MultiIRReport{GeneratedAt: time.Now()}
	}
	ir.AttachRuntimeResults(v.report, results)
	v.activeTab = irTabLiveHunt
	v.cursors[irTabLiveHunt] = 0
	v.offsets[irTabLiveHunt] = 0
	v.clampCursors()
}

func (v *irView) activeLen() int {
	if v.report == nil {
		return 0
	}
	switch v.activeTab {
	case irTabFindings:
		return len(v.filteredFindings())
	case irTabTimeline:
		return len(v.report.Timeline)
	case irTabLiveHunt:
		return len(v.report.RuntimeResults)
	case irTabNodes:
		return len(v.report.NodeRisks)
	default:
		return 0
	}
}

func (v *irView) clampCursors() {
	lens := [4]int{}
	if v.report != nil {
		lens[0] = len(v.filteredFindings())
		lens[1] = len(v.report.Timeline)
		lens[2] = len(v.report.RuntimeResults)
		lens[3] = len(v.report.NodeRisks)
	}
	for i := 0; i < 4; i++ {
		if lens[i] == 0 {
			v.cursors[i] = 0
			v.offsets[i] = 0
		} else if v.cursors[i] >= lens[i] {
			v.cursors[i] = lens[i] - 1
		}
	}
}

func (v *irView) move(delta, visibleRows int) {
	n := v.activeLen()
	if n == 0 {
		return
	}
	idx := int(v.activeTab)
	cur := v.cursors[idx]
	if delta == -1 && cur == 0 {
		cur = n - 1
	} else if delta == 1 && cur == n-1 {
		cur = 0
	} else {
		cur += delta
		if cur < 0 {
			cur = 0
		}
		if cur >= n {
			cur = n - 1
		}
	}
	v.cursors[idx] = cur
	if visibleRows < 1 {
		visibleRows = 1
	}
	if cur < v.offsets[idx] {
		v.offsets[idx] = cur
	}
	if cur >= v.offsets[idx]+visibleRows {
		v.offsets[idx] = cur - visibleRows + 1
	}
}

func (v *irView) selectedFinding() *ir.IRFinding {
	findings := v.filteredFindings()
	if len(findings) == 0 {
		return nil
	}
	i := v.cursors[irTabFindings]
	if i < 0 || i >= len(findings) {
		return nil
	}
	f := findings[i]
	return &f
}

func (v *irView) selectedTimeline() *ir.TimelineEvent {
	if v.report == nil || len(v.report.Timeline) == 0 {
		return nil
	}
	i := v.cursors[irTabTimeline]
	if i < 0 || i >= len(v.report.Timeline) {
		return nil
	}
	e := v.report.Timeline[i]
	return &e
}

func (v *irView) selectedRuntime() *ir.RuntimeTargetResult {
	if v.report == nil || len(v.report.RuntimeResults) == 0 {
		return nil
	}
	i := v.cursors[irTabLiveHunt]
	if i < 0 || i >= len(v.report.RuntimeResults) {
		return nil
	}
	r := v.report.RuntimeResults[i]
	return &r
}

func (v *irView) selectedNodeRisk() *ir.NodeRisk {
	if v.report == nil || len(v.report.NodeRisks) == 0 {
		return nil
	}
	i := v.cursors[irTabNodes]
	if i < 0 || i >= len(v.report.NodeRisks) {
		return nil
	}
	nr := v.report.NodeRisks[i]
	return &nr
}

// selectedJumpTarget returns the cluster + resource reference for Enter jump across any IR tab.
func (v *irView) selectedJumpTarget() (cluster string, ref *k8s.ResourceRef) {
	switch v.activeTab {
	case irTabFindings:
		if f := v.selectedFinding(); f != nil {
			return f.Cluster, &k8s.ResourceRef{Kind: f.Kind, Namespace: f.Namespace, Name: f.Name}
		}
	case irTabTimeline:
		if e := v.selectedTimeline(); e != nil {
			return e.Cluster, &k8s.ResourceRef{Kind: e.Kind, Namespace: e.Namespace, Name: e.Name}
		}
	case irTabLiveHunt:
		if r := v.selectedRuntime(); r != nil {
			kind := k8s.KindPods
			if r.TargetType == "Node" {
				kind = k8s.KindNodes
			}
			return r.Cluster, &k8s.ResourceRef{Kind: kind, Namespace: r.Namespace, Name: r.Name}
		}
	case irTabNodes:
		if nr := v.selectedNodeRisk(); nr != nil {
			return nr.Cluster, &k8s.ResourceRef{Kind: k8s.KindNodes, Name: nr.NodeName}
		}
	}
	return "", nil
}

// selectedPodTarget returns (cluster, namespace, podName) if the currently selected IR row refers to a Pod.
func (v *irView) selectedPodTarget() (cluster, ns, pod string, ok bool) {
	c, ref := v.selectedJumpTarget()
	if ref != nil && ref.Kind == k8s.KindPods && ref.Namespace != "" && ref.Name != "" {
		return c, ref.Namespace, ref.Name, true
	}
	return "", "", "", false
}

func (v *irView) isPodQuarantined(cluster, ns, pod string) bool {
	if v.report == nil {
		return false
	}
	for _, qp := range v.report.QuarantinedPods {
		if (cluster == "" || qp.Cluster == cluster) && qp.Namespace == ns && qp.Name == pod {
			return true
		}
	}
	return false
}

func (v *irView) alertBadgeCount() int {
	if v.report == nil {
		return 0
	}
	return v.report.CriticalCount + v.report.HighCount
}

func (v *irView) render(width, height int, focused bool, currentCtx string) string {
	innerW := width - 2
	innerH := height - 2
	if innerW < 30 || innerH < 10 {
		return ""
	}

	var lines []string

	// Title + Scope summary bar
	scopeDesc := currentCtx
	if len(v.selectedCtxs) > 1 {
		scopeDesc = fmt.Sprintf("%d clusters", len(v.selectedCtxs))
	} else if len(v.selectedCtxs) == 1 {
		scopeDesc = v.selectedCtxs[0]
	}
	statusStr := "Press 'r' to scan"
	if v.scanning {
		statusStr = "Scanning control plane..."
	} else if v.hunting {
		statusStr = "Running concurrent Live Hunt..."
	} else if v.report != nil {
		statusStr = v.report.Summary()
		if len(v.report.Warnings) > 0 {
			statusStr += fmt.Sprintf(" | ! %d RBAC/scan warn(s)", len(v.report.Warnings))
		}
	}
	headerLine := styleTitle.Render(" IR Threat Hunt") + "  " +
		stylePillOn.Render("Scope: "+scopeDesc) + " " +
		stylePillOff.Render("Win: "+v.windowLabel()) + "  " +
		styleMuted.Render(statusStr)
	lines = append(lines, headerLine)

	// Sub-tab bar with hjkl hint
	var tabs []string
	for i, lbl := range irTabLabels {
		count := 0
		if v.report != nil {
			switch irTabKind(i) {
			case irTabFindings:
				count = len(v.report.Findings)
			case irTabTimeline:
				count = len(v.report.Timeline)
			case irTabLiveHunt:
				count = len(v.report.RuntimeResults)
			case irTabNodes:
				count = len(v.report.NodeRisks)
			}
		}
		text := fmt.Sprintf("%s (%d)", lbl, count)
		if irTabKind(i) == v.activeTab {
			tabs = append(tabs, styleTabActive.Render(" "+text+" "))
		} else {
			tabs = append(tabs, styleTabInactive.Render(" "+text+" "))
		}
	}
	tabLine := " " + strings.Join(tabs, " ") + "  " + styleMuted.Render("[h/l: Tab | H: LiveHunt | M: Clusters | W: Window]")
	lines = append(lines, tabLine)
	lines = append(lines, styleMuted.Render(strings.Repeat("─", innerW)))

	remH := maxInt(innerH-len(lines), 4)
	var tabLines []string
	switch v.activeTab {
	case irTabFindings:
		tabLines = v.renderFindingsTab(innerW, remH, focused)
	case irTabTimeline:
		tabLines = v.renderTimelineTab(innerW, remH, focused)
	case irTabLiveHunt:
		tabLines = v.renderLiveHuntTab(innerW, remH, focused)
	case irTabNodes:
		tabLines = v.renderNodesTab(innerW, remH, focused)
	}
	lines = append(lines, tabLines...)

	for len(lines) < innerH {
		lines = append(lines, "")
	}
	if len(lines) > innerH {
		lines = lines[:innerH]
	}

	box := stylePanel
	if focused {
		box = stylePanelFocus
	}
	return box.Width(innerW).Height(innerH).Render(strings.Join(lines, "\n"))
}

func (v *irView) renderFindingsTab(w, h int, focused bool) []string {
	if v.report == nil {
		return []string{"", styleMuted.Render("  Initializing control-plane intrusion scan...")}
	}
	var lines []string
	if len(v.report.Compliance) > 0 || v.findingFilterLabel() != "All" {
		var parts []string
		for _, c := range v.report.Compliance {
			st := styleOK
			if c.ScorePercent < 60 {
				st = styleErr
			} else if c.ScorePercent < 85 {
				st = styleWarn
			}
			parts = append(parts, st.Render(fmt.Sprintf("%s:%.0f%%", strings.ToUpper(c.FrameworkID), c.ScorePercent)))
		}
		filterPill := stylePillOff.Render("Filter(F): " + v.findingFilterLabel())
		if v.findingFilterLabel() != "All" {
			filterPill = stylePillOn.Render("Filter(F): " + v.findingFilterLabel())
		}
		supInfo := ""
		if v.report.SuppressedCount > 0 {
			supInfo = "  " + styleMuted.Render(fmt.Sprintf("Excepted:%d", v.report.SuppressedCount))
		}
		scoreLine := " " + styleSubTitle.Render("Compliance:") + " " + strings.Join(parts, " | ") + "  " + filterPill + supInfo
		lines = append(lines, scoreLine)
	}

	findings := v.filteredFindings()
	if len(findings) == 0 {
		if len(v.report.Findings) > 0 {
			return append(lines,
				"",
				"  "+styleMuted.Render(fmt.Sprintf("No findings match filter [%s]. Press 'F' to cycle filter.", v.findingFilterLabel())),
			)
		}
		return append(lines,
			"",
			"  "+styleOK.Render("OK: No control-plane intrusion indicators detected."),
			"",
			styleMuted.Render("  Active IR Checks (MITRE ATT&CK / NSA-CISA / CIS):"),
			styleMuted.Render("   - Escape & Hardening: privileged, hostNS, hostPath, caps, seccomp, runAsNonRoot, PSA"),
			styleMuted.Render("   - Persistence: rogue Static Pods, suspicious CronJobs/DaemonSets, Admission Webhooks"),
			styleMuted.Render("   - PrivEsc: system:anonymous, wildcard RBAC, indirect privesc, aggregated roles, SA tokens"),
			styleMuted.Render("   - Execution: raw-IP images, curl|sh / reverse-shell / miner cmds, naked Pods"),
			"",
			styleMuted.Render("  Tip: Press 'H' to run a concurrent Multi-Pod / Multi-Node Live Runtime & IOC Hunt."),
		)
	}

	detailH := 6
	extraTop := len(lines)
	listH := maxInt(h-detailH-2-extraTop, 3)
	idx := int(irTabFindings)
	if v.cursors[idx] >= v.offsets[idx]+listH {
		v.offsets[idx] = v.cursors[idx] - listH + 1
	}
	if v.cursors[idx] < v.offsets[idx] {
		v.offsets[idx] = v.cursors[idx]
	}

	titleW := maxInt(w-84, 16)
	lines = append(lines, " "+styleTableHeader.Render(
		padTrunc("SEV", 9)+" "+
			padTrunc("CLUSTER", 14)+" "+
			padTrunc("MITRE", 18)+" "+
			padTrunc("CATEGORY", 12)+" "+
			padTrunc("TARGET", 24)+" "+
			padTrunc("FINDING", titleW),
	))

	end := minInt(len(findings), v.offsets[idx]+listH)
	for i := v.offsets[idx]; i < end; i++ {
		f := findings[i]
		row := fmt.Sprintf(" %s %s %s %s %s %s",
			padTrunc(f.Severity.String(), 9),
			padTrunc(f.Cluster, 14),
			padTrunc(f.MITRE, 18),
			padTrunc(f.Category, 12),
			padTrunc(f.TargetID(), 24),
			padTrunc(f.Title, titleW),
		)
		if i == v.cursors[idx] && focused {
			lines = append(lines, styleSelectedRow.Render(row))
		} else {
			lines = append(lines, styleForIRSeverity(f.Severity).Render(row))
		}
	}
	for len(lines) < h-detailH {
		lines = append(lines, "")
	}

	lines = append(lines, styleMuted.Render(strings.Repeat("─", w)))
	if sel := v.selectedFinding(); sel != nil {
		qTag := ""
		if sel.Kind == k8s.KindPods && v.isPodQuarantined(sel.Cluster, sel.Namespace, sel.Name) {
			qTag = " " + styleErr.Render("[QUARANTINED]")
		}
		ruleTag := ""
		if sel.RuleID != "" {
			ruleTag = " [" + sel.RuleID + "]"
		}
		lines = append(lines, " "+styleForIRSeverity(sel.Severity).Bold(true).Render("["+sel.Severity.String()+"]"+ruleTag+" "+sel.MITRE)+
			"  "+styleTitle.Render(sel.Cluster+"/"+sel.TargetID())+qTag+
			"  "+styleMuted.Render("(Enter: Jump | F: Filter | Q: Quarantine | B: Evidence | E: Report)"))
		lines = append(lines, " "+styleSubTitle.Render("Evidence:    ")+styleText.Render(padTrunc(sel.Evidence, maxInt(w-15, 20))))
		lines = append(lines, " "+styleOK.Render("Remediation: ")+styleText.Render(padTrunc(sel.Remediation, maxInt(w-15, 20))))
	}
	return lines
}

func (v *irView) renderTimelineTab(w, h int, focused bool) []string {
	if v.report == nil || len(v.report.Timeline) == 0 {
		return []string{
			"",
			styleMuted.Render(fmt.Sprintf("  No timeline events in window [%s]. Press 'W' to expand time window (1h/6h/24h/7d/All).", v.windowLabel())),
		}
	}

	listH := maxInt(h-2, 3)
	idx := int(irTabTimeline)
	if v.cursors[idx] >= v.offsets[idx]+listH {
		v.offsets[idx] = v.cursors[idx] - listH + 1
	}
	if v.cursors[idx] < v.offsets[idx] {
		v.offsets[idx] = v.cursors[idx]
	}

	var lines []string
	detailW := maxInt(w-86, 16)
	lines = append(lines, " "+styleTableHeader.Render(
		padTrunc("TIME", 19)+" "+
			padTrunc("CLUSTER", 13)+" "+
			padTrunc("SOURCE", 12)+" "+
			padTrunc("ACTION", 12)+" "+
			padTrunc("TARGET", 24)+" "+
			padTrunc("DETAIL", detailW),
	))

	end := minInt(len(v.report.Timeline), v.offsets[idx]+listH)
	for i := v.offsets[idx]; i < end; i++ {
		e := v.report.Timeline[i]
		row := fmt.Sprintf(" %s %s %s %s %s %s",
			padTrunc(e.Time.Local().Format("2006-01-02 15:04:05"), 19),
			padTrunc(e.Cluster, 13),
			padTrunc(e.Source, 12),
			padTrunc(e.Action, 12),
			padTrunc(e.TargetID(), 24),
			padTrunc(e.Detail, detailW),
		)
		if i == v.cursors[idx] && focused {
			lines = append(lines, styleSelectedRow.Render(row))
		} else {
			lines = append(lines, styleForIRSeverity(e.Severity).Render(row))
		}
	}
	return lines
}

func (v *irView) renderLiveHuntTab(w, h int, focused bool) []string {
	if v.hunting {
		return []string{
			"",
			"  " + styleWarn.Render("Running concurrent runtime hunt across targets..."),
			styleMuted.Render("  Collecting /proc processes, /proc/net/tcp sockets, staged files, and IOC matches."),
		}
	}
	if v.report == nil || len(v.report.RuntimeResults) == 0 {
		return []string{
			"",
			"  " + styleTitle.Render("No Live Runtime Hunt executed yet."),
			"",
			styleMuted.Render("  Press 'H' to launch a concurrent Live Hunt:"),
			styleMuted.Render("   - Multi-Pod SPDY Exec sweep (pure-Go /proc + /proc/net/tcp parser; distroless safely skipped)"),
			styleMuted.Render("   - Multi-Node Deep Host Probe (opt-in read-only /host mount, auto-cleaned on exit)"),
			styleMuted.Render("   - Custom IOC matching (IP/CIDR, remote port, process/file keyword)"),
		}
	}

	detailH := maxInt(h*42/100, 7)
	listH := maxInt(h-detailH-2, 3)
	idx := int(irTabLiveHunt)
	if v.cursors[idx] >= v.offsets[idx]+listH {
		v.offsets[idx] = v.cursors[idx] - listH + 1
	}
	if v.cursors[idx] < v.offsets[idx] {
		v.offsets[idx] = v.cursors[idx]
	}

	var lines []string
	tgtW := maxInt(w-68, 18)
	lines = append(lines, " "+styleTableHeader.Render(
		padTrunc("CLUSTER", 13)+" "+
			padTrunc("TYPE", 6)+" "+
			padTrunc("TARGET", tgtW)+" "+
			padTrunc("STATUS", 20)+" "+
			padTrunc("PROCS", 6)+" "+
			padTrunc("EXT", 5)+" "+
			padTrunc("MS", 6),
	))

	end := minInt(len(v.report.RuntimeResults), v.offsets[idx]+listH)
	for i := v.offsets[idx]; i < end; i++ {
		r := v.report.RuntimeResults[i]
		ext := 0
		for _, c := range r.Connections {
			if c.External {
				ext++
			}
		}
		row := fmt.Sprintf(" %s %s %s %s %s %s %s",
			padTrunc(r.Cluster, 13),
			padTrunc(r.TargetType, 6),
			padTrunc(r.TargetLabel(), tgtW),
			padTrunc(r.Status, 20),
			padTrunc(fmt.Sprintf("%d", len(r.Processes)), 6),
			padTrunc(fmt.Sprintf("%d", ext), 5),
			padTrunc(fmt.Sprintf("%d", r.DurationMs), 6),
		)
		if i == v.cursors[idx] && focused {
			lines = append(lines, styleSelectedRow.Render(row))
		} else if len(r.Alerts) > 0 {
			lines = append(lines, styleErr.Render(row))
		} else if strings.HasPrefix(r.Status, "Skipped") {
			lines = append(lines, styleMuted.Render(row))
		} else if r.Status == "Error" {
			lines = append(lines, styleWarn.Render(row))
		} else {
			lines = append(lines, styleOK.Render(row))
		}
	}
	for len(lines) < h-detailH {
		lines = append(lines, "")
	}

	lines = append(lines, styleMuted.Render(strings.Repeat("─", w)))
	if sel := v.selectedRuntime(); sel != nil {
		modeStr := ""
		if sel.CollectionMode != "" {
			modeStr = " | Mode:" + sel.CollectionMode
		}
		lines = append(lines, " "+styleTitle.Render(sel.TargetLabel())+"  "+styleMuted.Render(fmt.Sprintf("Node:%s%s | Procs:%d | Sockets:%d | Alerts:%d", sel.NodeName, modeStr, len(sel.Processes), len(sel.Connections), len(sel.Alerts))))
		if sel.DegradationReason != "" {
			lines = append(lines, " "+styleWarn.Render("Fallback: "+padTrunc(sel.DegradationReason, maxInt(w-12, 20))))
		}
		if sel.Error != "" {
			lines = append(lines, " "+styleWarn.Render("Note: "+padTrunc(sel.Error, maxInt(w-8, 20))))
		}
		for i, al := range sel.Alerts {
			if i >= 2 {
				break
			}
			lines = append(lines, " "+styleErr.Render("ALERT ["+al.Severity.String()+"] "+padTrunc(al.Title+": "+al.Evidence, maxInt(w-20, 20))))
		}
		shownConn := 0
		for _, c := range sel.Connections {
			if c.State == "ESTABLISHED" || c.State == "LISTEN" || c.Proto == "raw" || c.External {
				tag := ""
				if c.External {
					tag = " [EXT]"
				}
				owner := ""
				if c.PID != "" {
					owner = fmt.Sprintf(" pid=%s(%s)", c.PID, c.Process)
				}
				if c.PodRef != "" {
					owner += " " + c.PodRef
				}
				lines = append(lines, " "+styleSubTitle.Render("NET:  ")+styleText.Render(padTrunc(fmt.Sprintf("%s %s:%d -> %s:%d [%s]%s%s", c.Proto, c.LocalIP, c.LocalPort, c.RemoteIP, c.RemotePort, c.State, tag, owner), maxInt(w-8, 20))))
				shownConn++
				if shownConn >= 2 {
					break
				}
			}
		}
		for i, p := range sel.Processes {
			if i >= 3 {
				break
			}
			delTag := ""
			st := styleText
			if p.MemFD {
				delTag = " [MEMFD]"
				st = styleErr
			} else if p.Deleted {
				delTag = " [DELETED]"
				st = styleErr
			}
			podTag := ""
			if p.PodRef != "" {
				podTag = p.PodRef + " "
			}
			lines = append(lines, " "+styleMuted.Render(fmt.Sprintf("PID %-5s ", p.PID))+st.Render(padTrunc(podTag+p.Cmdline+delTag, maxInt(w-12, 20))))
		}
	}
	return lines
}

func (v *irView) renderNodesTab(w, h int, focused bool) []string {
	if v.report == nil || len(v.report.NodeRisks) == 0 {
		return []string{"", styleMuted.Render("  No node risk data available. Press 'r' to scan.")}
	}

	quarH := 6
	listH := maxInt(h-quarH-2, 3)
	idx := int(irTabNodes)
	if v.cursors[idx] >= v.offsets[idx]+listH {
		v.offsets[idx] = v.cursors[idx] - listH + 1
	}
	if v.cursors[idx] < v.offsets[idx] {
		v.offsets[idx] = v.cursors[idx]
	}

	var lines []string
	riskW := maxInt(w-76, 14)
	lines = append(lines, " "+styleTableHeader.Render(
		padTrunc("CLUSTER", 13)+" "+
			padTrunc("NODE", 16)+" "+
			padTrunc("IP", 15)+" "+
			padTrunc("PODS", 5)+" "+
			padTrunc("PRIV", 5)+" "+
			padTrunc("HPATH", 6)+" "+
			padTrunc("STATIC", 7)+" "+
			padTrunc("RISK SUMMARY", riskW),
	))

	end := minInt(len(v.report.NodeRisks), v.offsets[idx]+listH)
	for i := v.offsets[idx]; i < end; i++ {
		nr := v.report.NodeRisks[i]
		staticStr := fmt.Sprintf("%d(%d)", nr.StaticPods, nr.RogueStatics)
		row := fmt.Sprintf(" %s %s %s %s %s %s %s %s",
			padTrunc(nr.Cluster, 13),
			padTrunc(nr.NodeName, 16),
			padTrunc(nr.InternalIP, 15),
			padTrunc(fmt.Sprintf("%d", nr.TotalPods), 5),
			padTrunc(fmt.Sprintf("%d", nr.PrivilegedPods), 5),
			padTrunc(fmt.Sprintf("%d", nr.HostPathPods), 6),
			padTrunc(staticStr, 7),
			padTrunc(nr.RiskSummary, riskW),
		)
		if i == v.cursors[idx] && focused {
			lines = append(lines, styleSelectedRow.Render(row))
		} else {
			lines = append(lines, styleForIRSeverity(nr.RiskLevel).Render(row))
		}
	}
	for len(lines) < h-quarH {
		lines = append(lines, "")
	}

	lines = append(lines, styleMuted.Render(strings.Repeat("─", w)))
	lines = append(lines, " "+styleSubTitle.Render(fmt.Sprintf("Active Quarantined Pods (%d)", len(v.report.QuarantinedPods)))+
		"  "+styleMuted.Render("(Press 'H' -> Deep Node Probe | 'Q' on a Pod Finding to Quarantine/Unquarantine)"))
	if len(v.report.QuarantinedPods) == 0 {
		lines = append(lines, " "+styleMuted.Render("  None currently quarantined."))
	} else {
		for i, qp := range v.report.QuarantinedPods {
			if i >= 3 {
				break
			}
			lines = append(lines, " "+styleErr.Render(fmt.Sprintf("  [ISOLATED] %s/%s/%s (node=%s phase=%s at=%s)", qp.Cluster, qp.Namespace, qp.Name, qp.NodeName, qp.Phase, qp.QuarantinedAt)))
		}
	}
	return lines
}

func styleForIRSeverity(sev ir.Severity) lipgloss.Style {
	switch sev {
	case ir.SeverityCritical:
		return lipgloss.NewStyle().Foreground(colorRed)
	case ir.SeverityHigh:
		return lipgloss.NewStyle().Foreground(colorYellow)
	case ir.SeverityMedium:
		return lipgloss.NewStyle().Foreground(colorPrimary)
	default:
		return styleText
	}
}
