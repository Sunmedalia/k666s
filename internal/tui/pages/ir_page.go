package pages

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"k666s/internal/ir"
	"k666s/internal/k8s"
	"k666s/internal/tui/appctx"
	"k666s/internal/tui/keys"
	"k666s/internal/tui/styles"
)

// IRTabKind identifies the 4 IR workspace sub-tabs.
type IRTabKind int

const (
	IRTabFindings IRTabKind = iota
	IRTabTimeline
	IRTabLiveHunt
	IRTabNodes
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

// IRPage is the multi-cluster Incident Response & Threat Hunt router.Page.
type IRPage struct {
	ctx            *appctx.Context
	report         *ir.MultiIRReport
	activeTab      IRTabKind
	windowIdx      int
	findingFilter  int
	selectedCtxs   []string
	hunting        bool
	scanning       bool
	cursors        [4]int
	offsets        [4]int
	lastHuntPrompt string

	width   int
	height  int
	focused bool
}

func NewIRPage(ctx *appctx.Context) *IRPage {
	return &IRPage{
		ctx:       ctx,
		windowIdx: 2, // default 24h
		focused:   true,
		width:     96,
		height:    30,
	}
}

func (p *IRPage) Init() tea.Cmd                      { return nil }
func (p *IRPage) ID() string                         { return "ir" }
func (p *IRPage) Title() string                      { return "IR Hunt" }
func (p *IRPage) Breadcrumb() string                 { return "IR Hunt" }
func (p *IRPage) SetSize(w, h int)                   { p.width = w; p.height = h }
func (p *IRPage) SetFocused(f bool)                  { p.focused = f }
func (p *IRPage) CapturingInput() bool               { return false }
func (p *IRPage) OnEnter(ctx *appctx.Context) tea.Cmd { p.ctx = ctx; return nil }
func (p *IRPage) OnLeave() tea.Cmd                   { return nil }

func (p *IRPage) ActiveTab() IRTabKind               { return p.activeTab }
func (p *IRPage) SetActiveTab(t IRTabKind)           { p.activeTab = t }
func (p *IRPage) Report() *ir.MultiIRReport          { return p.report }
func (p *IRPage) ClearReport()                       { p.report = nil }
func (p *IRPage) SetScanning(v bool)                 { p.scanning = v }
func (p *IRPage) SetHunting(v bool)                  { p.hunting = v }
func (p *IRPage) SelectedContexts() []string         { return p.selectedCtxs }
func (p *IRPage) SetSelectedContexts(ctxs []string)  { p.selectedCtxs = ctxs }

func (p *IRPage) WindowDuration() time.Duration {
	if p.windowIdx >= 0 && p.windowIdx < len(irWindowOptions) {
		return irWindowOptions[p.windowIdx].dur
	}
	return 24 * time.Hour
}

func (p *IRPage) WindowLabel() string {
	if p.windowIdx >= 0 && p.windowIdx < len(irWindowOptions) {
		return irWindowOptions[p.windowIdx].label
	}
	return "24h"
}

func (p *IRPage) CycleWindow() string {
	p.windowIdx = (p.windowIdx + 1) % len(irWindowOptions)
	p.cursors[IRTabTimeline] = 0
	p.offsets[IRTabTimeline] = 0
	return p.WindowLabel()
}

func (p *IRPage) CycleFindingFilter() string {
	p.findingFilter = (p.findingFilter + 1) % len(irFindingFilters)
	p.cursors[IRTabFindings] = 0
	p.offsets[IRTabFindings] = 0
	return p.FindingFilterLabel()
}

func (p *IRPage) FindingFilterLabel() string {
	if p.findingFilter >= 0 && p.findingFilter < len(irFindingFilters) {
		return irFindingFilters[p.findingFilter]
	}
	return "All"
}

func (p *IRPage) FilteredFindings() []ir.IRFinding {
	if p.report == nil || len(p.report.Findings) == 0 {
		return nil
	}
	mode := p.FindingFilterLabel()
	if mode == "All" {
		return p.report.Findings
	}
	var out []ir.IRFinding
	for _, f := range p.report.Findings {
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

func (p *IRPage) NextTab(delta int) {
	n := len(irTabLabels)
	p.activeTab = IRTabKind((int(p.activeTab) + delta + n) % n)
}

func (p *IRPage) SetReport(rep *ir.MultiIRReport) {
	var prevRT []ir.RuntimeTargetResult
	if p.report != nil && rep != nil && len(p.report.RuntimeResults) > 0 && len(rep.RuntimeResults) == 0 && sameIRClusterScope(p.report, rep) {
		prevRT = p.report.RuntimeResults
	}
	p.report = rep
	if p.report != nil && len(prevRT) > 0 {
		ir.AttachRuntimeResults(p.report, prevRT)
	}
	p.clampCursors()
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

func (p *IRPage) AttachRuntime(results []ir.RuntimeTargetResult, summary string) {
	p.hunting = false
	p.lastHuntPrompt = summary
	if p.report == nil {
		p.report = &ir.MultiIRReport{GeneratedAt: time.Now()}
	}
	ir.AttachRuntimeResults(p.report, results)
	p.activeTab = IRTabLiveHunt
	p.cursors[IRTabLiveHunt] = 0
	p.offsets[IRTabLiveHunt] = 0
	p.clampCursors()
}

func (p *IRPage) AlertBadgeCount() int {
	if p.report == nil {
		return 0
	}
	return p.report.CriticalCount + p.report.HighCount
}

func (p *IRPage) activeLen() int {
	if p.report == nil {
		return 0
	}
	switch p.activeTab {
	case IRTabFindings:
		return len(p.FilteredFindings())
	case IRTabTimeline:
		return len(p.report.Timeline)
	case IRTabLiveHunt:
		return len(p.report.RuntimeResults)
	case IRTabNodes:
		return len(p.report.NodeRisks)
	default:
		return 0
	}
}

func (p *IRPage) clampCursors() {
	lens := [4]int{}
	if p.report != nil {
		lens[0] = len(p.FilteredFindings())
		lens[1] = len(p.report.Timeline)
		lens[2] = len(p.report.RuntimeResults)
		lens[3] = len(p.report.NodeRisks)
	}
	for i := 0; i < 4; i++ {
		if lens[i] == 0 {
			p.cursors[i] = 0
			p.offsets[i] = 0
		} else if p.cursors[i] >= lens[i] {
			p.cursors[i] = lens[i] - 1
		}
	}
}

func (p *IRPage) Move(delta, visibleRows int) {
	n := p.activeLen()
	if n == 0 {
		return
	}
	idx := int(p.activeTab)
	cur := p.cursors[idx]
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
	p.cursors[idx] = cur
	if visibleRows < 1 {
		visibleRows = 1
	}
	if cur < p.offsets[idx] {
		p.offsets[idx] = cur
	}
	if cur >= p.offsets[idx]+visibleRows {
		p.offsets[idx] = cur - visibleRows + 1
	}
}

func (p *IRPage) selectedFinding() *ir.IRFinding {
	findings := p.FilteredFindings()
	if len(findings) == 0 {
		return nil
	}
	i := p.cursors[IRTabFindings]
	if i < 0 || i >= len(findings) {
		return nil
	}
	f := findings[i]
	return &f
}

func (p *IRPage) selectedTimeline() *ir.TimelineEvent {
	if p.report == nil || len(p.report.Timeline) == 0 {
		return nil
	}
	i := p.cursors[IRTabTimeline]
	if i < 0 || i >= len(p.report.Timeline) {
		return nil
	}
	e := p.report.Timeline[i]
	return &e
}

func (p *IRPage) selectedRuntime() *ir.RuntimeTargetResult {
	if p.report == nil || len(p.report.RuntimeResults) == 0 {
		return nil
	}
	i := p.cursors[IRTabLiveHunt]
	if i < 0 || i >= len(p.report.RuntimeResults) {
		return nil
	}
	r := p.report.RuntimeResults[i]
	return &r
}

func (p *IRPage) selectedNodeRisk() *ir.NodeRisk {
	if p.report == nil || len(p.report.NodeRisks) == 0 {
		return nil
	}
	i := p.cursors[IRTabNodes]
	if i < 0 || i >= len(p.report.NodeRisks) {
		return nil
	}
	nr := p.report.NodeRisks[i]
	return &nr
}

func (p *IRPage) selectedJumpTarget() (cluster string, ref *k8s.ResourceRef) {
	switch p.activeTab {
	case IRTabFindings:
		if f := p.selectedFinding(); f != nil {
			return f.Cluster, &k8s.ResourceRef{Kind: f.Kind, Namespace: f.Namespace, Name: f.Name}
		}
	case IRTabTimeline:
		if e := p.selectedTimeline(); e != nil {
			return e.Cluster, &k8s.ResourceRef{Kind: e.Kind, Namespace: e.Namespace, Name: e.Name}
		}
	case IRTabLiveHunt:
		if r := p.selectedRuntime(); r != nil {
			kind := k8s.KindPods
			if r.TargetType == "Node" {
				kind = k8s.KindNodes
			}
			return r.Cluster, &k8s.ResourceRef{Kind: kind, Namespace: r.Namespace, Name: r.Name}
		}
	case IRTabNodes:
		if nr := p.selectedNodeRisk(); nr != nil {
			return nr.Cluster, &k8s.ResourceRef{Kind: k8s.KindNodes, Name: nr.NodeName}
		}
	}
	return "", nil
}

func (p *IRPage) selectedPodTarget() (cluster, ns, pod string, ok bool) {
	c, ref := p.selectedJumpTarget()
	if ref != nil && ref.Kind == k8s.KindPods && ref.Namespace != "" && ref.Name != "" {
		return c, ref.Namespace, ref.Name, true
	}
	return "", "", "", false
}

func (p *IRPage) isPodQuarantined(cluster, ns, pod string) bool {
	if p.report == nil {
		return false
	}
	for _, qp := range p.report.QuarantinedPods {
		if (cluster == "" || qp.Cluster == cluster) && qp.Namespace == ns && qp.Name == pod {
			return true
		}
	}
	return false
}

func (p *IRPage) HelpBindings(readOnly bool) []key.Binding {
	h := []key.Binding{
		keys.Hint("h/l", "IR Tab"),
		keys.Hint("j/k", "Select"),
		keys.Hint("F", "Filter"),
		keys.Hint("H", "LiveHunt"),
		keys.Hint("M", "Clusters"),
		keys.Hint("W", "Window"),
		keys.Hint("Enter", "Jump"),
		keys.Hint("B", "Evidence"),
		keys.Hint("E", "Report"),
	}
	if !readOnly {
		h = append(h, keys.Hint("Q", "Quarantine"))
	}
	h = append(h, keys.Hint("r", "Rescan"), keys.Hint("?", "Help"))
	return h
}

func defaultProbeImage() string {
	if cfg, err := ir.LoadIRConfig(""); err == nil && cfg != nil {
		return cfg.ResolveProbeImage("", false)
	}
	if v := strings.TrimSpace(os.Getenv("K666S_IR_PROBE_IMAGE")); v != "" {
		return v
	}
	return ir.DefaultProbeImage
}

func (p *IRPage) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	km, ok := msg.(tea.KeyMsg)
	if !ok {
		return p, nil
	}
	visRows := styles.MaxInt(p.height-12, 4)
	switch km.String() {
	case "left", "h", "shift+tab":
		p.NextTab(-1)
		return p, nil
	case "right", "l":
		p.NextTab(1)
		return p, nil
	case "up", "k":
		p.Move(-1, visRows)
		return p, nil
	case "down", "j":
		p.Move(1, visRows)
		return p, nil
	case "W":
		lbl := p.CycleWindow()
		return p, appctx.EmitCmd(p.ctx, appctx.IRWindowCycledMsg{Label: lbl})
	case "F":
		if p.activeTab == IRTabFindings {
			lbl := p.CycleFindingFilter()
			return p, toastCmd(p.ctx, "IR findings filter -> "+lbl, false)
		}
		return p, nil
	case "H":
		return p, appctx.EmitCmd(p.ctx, appctx.OpenIRHuntModalMsg{DefaultProbeImage: defaultProbeImage()})
	case "M":
		return p, appctx.EmitCmd(p.ctx, appctx.OpenIRClustersModalMsg{})
	case "E":
		if p.report == nil {
			return p, toastCmd(p.ctx, "No IR report available to export yet", true)
		}
		return p, appctx.EmitCmd(p.ctx, appctx.ExportIRReportMsg{Report: p.report})
	case "B":
		cluster, ns, pod, ok := p.selectedPodTarget()
		if !ok {
			return p, toastCmd(p.ctx, "Select a Pod finding/event to collect a forensic Evidence Bundle", true)
		}
		return p, appctx.EmitCmd(p.ctx, appctx.CollectEvidenceMsg{Cluster: cluster, Namespace: ns, PodName: pod})
	case "Q":
		if p.ctx != nil && p.ctx.IsReadOnly() {
			return p, toastCmd(p.ctx, k8s.ErrReadOnly.Error(), true)
		}
		cluster, ns, pod, ok := p.selectedPodTarget()
		if !ok {
			return p, toastCmd(p.ctx, "Select a Pod finding/target to Quarantine or Unquarantine", true)
		}
		clusterTag := ""
		if cluster != "" {
			clusterTag = "[" + cluster + "] "
		}
		if p.isPodQuarantined(cluster, ns, pod) {
			return p, appctx.EmitCmd(p.ctx, appctx.OpenConfirmModalMsg{
				Title: "Confirm Unquarantine Pod",
				Action: appctx.ConfirmAction{
					ActionType: "unquarantine",
					Cluster:    cluster,
					Kind:       k8s.KindPods,
					Namespace:  ns,
					Name:       pod,
					Message:    fmt.Sprintf("Remove quarantine label and deny-all NetworkPolicy from %s%s/%s?", clusterTag, ns, pod),
				},
			})
		}
		return p, appctx.EmitCmd(p.ctx, appctx.OpenConfirmModalMsg{
			Title: "Confirm Quarantine Pod",
			Action: appctx.ConfirmAction{
				ActionType: "quarantine",
				Cluster:    cluster,
				Kind:       k8s.KindPods,
				Namespace:  ns,
				Name:       pod,
				Message:    fmt.Sprintf("Isolate Pod %s%s/%s with deny-all Ingress+Egress NetworkPolicy (keeps Pod alive for forensics)?", clusterTag, ns, pod),
			},
		})
	case "L":
		cluster, ref := p.selectedJumpTarget()
		if ref != nil && ref.Kind.SupportsLogs() && ref.Name != "" {
			return p, appctx.EmitCmd(p.ctx, appctx.OpenLogsMsg{Cluster: cluster, Kind: ref.Kind, Namespace: ref.Namespace, Name: ref.Name})
		}
		return p, toastCmd(p.ctx, "Selected IR item does not support logs", true)
	case "enter":
		cluster, ref := p.selectedJumpTarget()
		if ref == nil || ref.Name == "" {
			return p, nil
		}
		return p, appctx.EmitCmd(p.ctx, appctx.JumpRelationMsg{Cluster: cluster, Ref: ref})
	}
	return p, nil
}

func (p *IRPage) View() string {
	innerW := p.width - 2
	innerH := p.height - 2
	if innerW < 30 || innerH < 10 {
		return ""
	}

	currentCtx := "offline"
	if p.ctx != nil {
		currentCtx = p.ctx.CurrentContextName()
	}

	var lines []string
	scopeDesc := currentCtx
	if len(p.selectedCtxs) > 1 {
		scopeDesc = fmt.Sprintf("%d clusters", len(p.selectedCtxs))
	} else if len(p.selectedCtxs) == 1 {
		scopeDesc = p.selectedCtxs[0]
	}
	statusStr := "Press 'r' to scan"
	if p.scanning {
		statusStr = "Scanning control plane..."
	} else if p.hunting {
		statusStr = "Running concurrent Live Hunt..."
	} else if p.report != nil {
		statusStr = p.report.Summary()
		if len(p.report.Warnings) > 0 {
			statusStr += fmt.Sprintf(" | ! %d RBAC/scan warn(s)", len(p.report.Warnings))
		}
	}
	headerLine := styles.Title.Render(" IR Threat Hunt") + "  " +
		styles.PillOn.Render("Scope: "+scopeDesc) + " " +
		styles.PillOff.Render("Win: "+p.WindowLabel()) + "  " +
		styles.Muted.Render(statusStr)
	lines = append(lines, headerLine)

	var tabs []string
	for i, lbl := range irTabLabels {
		count := 0
		if p.report != nil {
			switch IRTabKind(i) {
			case IRTabFindings:
				count = len(p.report.Findings)
			case IRTabTimeline:
				count = len(p.report.Timeline)
			case IRTabLiveHunt:
				count = len(p.report.RuntimeResults)
			case IRTabNodes:
				count = len(p.report.NodeRisks)
			}
		}
		text := fmt.Sprintf("%s (%d)", lbl, count)
		if IRTabKind(i) == p.activeTab {
			tabs = append(tabs, styles.TabActive.Render(" "+text+" "))
		} else {
			tabs = append(tabs, styles.TabInactive.Render(" "+text+" "))
		}
	}
	tabLine := " " + strings.Join(tabs, " ") + "  " + styles.Muted.Render("[h/l: Tab | H: LiveHunt | M: Clusters | W: Window]")
	lines = append(lines, tabLine)
	lines = append(lines, styles.Muted.Render(strings.Repeat("─", innerW)))

	remH := styles.MaxInt(innerH-len(lines), 4)
	var tabLines []string
	switch p.activeTab {
	case IRTabFindings:
		tabLines = p.renderFindingsTab(innerW, remH)
	case IRTabTimeline:
		tabLines = p.renderTimelineTab(innerW, remH)
	case IRTabLiveHunt:
		tabLines = p.renderLiveHuntTab(innerW, remH)
	case IRTabNodes:
		tabLines = p.renderNodesTab(innerW, remH)
	}
	lines = append(lines, tabLines...)

	for len(lines) < innerH {
		lines = append(lines, "")
	}
	if len(lines) > innerH {
		lines = lines[:innerH]
	}

	box := styles.Panel
	if p.focused {
		box = styles.PanelFocus
	}
	return box.Width(innerW).Height(innerH).Render(strings.Join(lines, "\n"))
}

func (p *IRPage) renderFindingsTab(w, h int) []string {
	if p.report == nil {
		return []string{"", styles.Muted.Render("  Initializing control-plane intrusion scan...")}
	}
	var lines []string
	if len(p.report.Compliance) > 0 || p.FindingFilterLabel() != "All" {
		var parts []string
		for _, c := range p.report.Compliance {
			st := styles.OK
			if c.ScorePercent < 60 {
				st = styles.Err
			} else if c.ScorePercent < 85 {
				st = styles.Warn
			}
			parts = append(parts, st.Render(fmt.Sprintf("%s:%.0f%%", strings.ToUpper(c.FrameworkID), c.ScorePercent)))
		}
		filterPill := styles.PillOff.Render("Filter(F): " + p.FindingFilterLabel())
		if p.FindingFilterLabel() != "All" {
			filterPill = styles.PillOn.Render("Filter(F): " + p.FindingFilterLabel())
		}
		supInfo := ""
		if p.report.SuppressedCount > 0 {
			supInfo = "  " + styles.Muted.Render(fmt.Sprintf("Excepted:%d", p.report.SuppressedCount))
		}
		scoreLine := " " + styles.SubTitle.Render("Compliance:") + " " + strings.Join(parts, " | ") + "  " + filterPill + supInfo
		lines = append(lines, scoreLine)
	}

	findings := p.FilteredFindings()
	if len(findings) == 0 {
		if len(p.report.Findings) > 0 {
			return append(lines,
				"",
				"  "+styles.Muted.Render(fmt.Sprintf("No findings match filter [%s]. Press 'F' to cycle filter.", p.FindingFilterLabel())),
			)
		}
		return append(lines,
			"",
			"  "+styles.OK.Render("OK: No control-plane intrusion indicators detected."),
			"",
			styles.Muted.Render("  Active IR Checks (MITRE ATT&CK / NSA-CISA / CIS):"),
			styles.Muted.Render("   - Escape & Hardening: privileged, hostNS, hostPath, caps, seccomp, runAsNonRoot, PSA"),
			styles.Muted.Render("   - Persistence: rogue Static Pods, suspicious CronJobs/DaemonSets, Admission Webhooks"),
			styles.Muted.Render("   - PrivEsc: system:anonymous, wildcard RBAC, indirect privesc, aggregated roles, SA tokens"),
			styles.Muted.Render("   - Execution: raw-IP images, curl|sh / reverse-shell / miner cmds, naked Pods"),
			"",
			styles.Muted.Render("  Tip: Press 'H' to run a concurrent Multi-Pod / Multi-Node Live Runtime & IOC Hunt."),
		)
	}

	detailH := 6
	extraTop := len(lines)
	listH := styles.MaxInt(h-detailH-2-extraTop, 3)
	idx := int(IRTabFindings)
	if p.cursors[idx] >= p.offsets[idx]+listH {
		p.offsets[idx] = p.cursors[idx] - listH + 1
	}
	if p.cursors[idx] < p.offsets[idx] {
		p.offsets[idx] = p.cursors[idx]
	}

	titleW := styles.MaxInt(w-84, 16)
	lines = append(lines, " "+styles.TableHeader.Render(
		styles.PadTrunc("SEV", 9)+" "+
			styles.PadTrunc("CLUSTER", 14)+" "+
			styles.PadTrunc("MITRE", 18)+" "+
			styles.PadTrunc("CATEGORY", 12)+" "+
			styles.PadTrunc("TARGET", 24)+" "+
			styles.PadTrunc("FINDING", titleW),
	))

	end := styles.MinInt(len(findings), p.offsets[idx]+listH)
	for i := p.offsets[idx]; i < end; i++ {
		f := findings[i]
		row := fmt.Sprintf(" %s %s %s %s %s %s",
			styles.PadTrunc(f.Severity.String(), 9),
			styles.PadTrunc(f.Cluster, 14),
			styles.PadTrunc(f.MITRE, 18),
			styles.PadTrunc(f.Category, 12),
			styles.PadTrunc(f.TargetID(), 24),
			styles.PadTrunc(f.Title, titleW),
		)
		if i == p.cursors[idx] && p.focused {
			lines = append(lines, styles.SelectedRow.Render(row))
		} else {
			lines = append(lines, styleForIRSeverity(f.Severity).Render(row))
		}
	}
	for len(lines) < h-detailH {
		lines = append(lines, "")
	}

	lines = append(lines, styles.Muted.Render(strings.Repeat("─", w)))
	if sel := p.selectedFinding(); sel != nil {
		qTag := ""
		if sel.Kind == k8s.KindPods && p.isPodQuarantined(sel.Cluster, sel.Namespace, sel.Name) {
			qTag = " " + styles.Err.Render("[QUARANTINED]")
		}
		ruleTag := ""
		if sel.RuleID != "" {
			ruleTag = " [" + sel.RuleID + "]"
		}
		lines = append(lines, " "+styleForIRSeverity(sel.Severity).Bold(true).Render("["+sel.Severity.String()+"]"+ruleTag+" "+sel.MITRE)+
			"  "+styles.Title.Render(sel.Cluster+"/"+sel.TargetID())+qTag+
			"  "+styles.Muted.Render("(Enter: Jump | F: Filter | Q: Quarantine | B: Evidence | E: Report)"))
		lines = append(lines, " "+styles.SubTitle.Render("Evidence:    ")+styles.Text.Render(styles.PadTrunc(sel.Evidence, styles.MaxInt(w-15, 20))))
		lines = append(lines, " "+styles.OK.Render("Remediation: ")+styles.Text.Render(styles.PadTrunc(sel.Remediation, styles.MaxInt(w-15, 20))))
		if sel.Kind == k8s.KindPods && p.report != nil && len(p.report.PodBlastRadius) > 0 {
			br := p.report.PodBlastRadius[sel.Cluster+"/"+sel.Namespace+"/"+sel.Name]
			if br == "" {
				br = p.report.PodBlastRadius[sel.Namespace+"/"+sel.Name]
			}
			if br != "" {
				lines = append(lines, " "+styles.Err.Render("BlastRadius: ")+styles.Warn.Render(styles.PadTrunc(br, styles.MaxInt(w-15, 20))))
			}
		}
	}
	return lines
}

func (p *IRPage) renderTimelineTab(w, h int) []string {
	if p.report == nil || len(p.report.Timeline) == 0 {
		return []string{
			"",
			styles.Muted.Render(fmt.Sprintf("  No timeline events in window [%s]. Press 'W' to expand time window (1h/6h/24h/7d/All).", p.WindowLabel())),
		}
	}

	listH := styles.MaxInt(h-2, 3)
	idx := int(IRTabTimeline)
	if p.cursors[idx] >= p.offsets[idx]+listH {
		p.offsets[idx] = p.cursors[idx] - listH + 1
	}
	if p.cursors[idx] < p.offsets[idx] {
		p.offsets[idx] = p.cursors[idx]
	}

	var lines []string
	detailW := styles.MaxInt(w-86, 16)
	lines = append(lines, " "+styles.TableHeader.Render(
		styles.PadTrunc("TIME", 19)+" "+
			styles.PadTrunc("CLUSTER", 13)+" "+
			styles.PadTrunc("SOURCE", 12)+" "+
			styles.PadTrunc("ACTION", 12)+" "+
			styles.PadTrunc("TARGET", 24)+" "+
			styles.PadTrunc("DETAIL", detailW),
	))

	end := styles.MinInt(len(p.report.Timeline), p.offsets[idx]+listH)
	for i := p.offsets[idx]; i < end; i++ {
		e := p.report.Timeline[i]
		row := fmt.Sprintf(" %s %s %s %s %s %s",
			styles.PadTrunc(e.Time.Local().Format("2006-01-02 15:04:05"), 19),
			styles.PadTrunc(e.Cluster, 13),
			styles.PadTrunc(e.Source, 12),
			styles.PadTrunc(e.Action, 12),
			styles.PadTrunc(e.TargetID(), 24),
			styles.PadTrunc(e.Detail, detailW),
		)
		if i == p.cursors[idx] && p.focused {
			lines = append(lines, styles.SelectedRow.Render(row))
		} else {
			lines = append(lines, styleForIRSeverity(e.Severity).Render(row))
		}
	}
	return lines
}

func (p *IRPage) renderLiveHuntTab(w, h int) []string {
	if p.hunting {
		return []string{
			"",
			"  " + styles.Warn.Render("Running concurrent runtime hunt across targets..."),
			styles.Muted.Render("  Collecting /proc processes, /proc/net/tcp sockets, staged files, and IOC matches."),
		}
	}
	if p.report == nil || len(p.report.RuntimeResults) == 0 {
		return []string{
			"",
			"  " + styles.Title.Render("No Live Runtime Hunt executed yet."),
			"",
			styles.Muted.Render("  Press 'H' to launch a concurrent Live Hunt:"),
			styles.Muted.Render("   - Multi-Pod SPDY Exec sweep (pure-Go /proc + /proc/net/tcp parser; distroless safely skipped)"),
			styles.Muted.Render("   - Multi-Node Deep Host Probe (opt-in read-only /host mount, auto-cleaned on exit)"),
			styles.Muted.Render("   - Custom IOC matching (IP/CIDR, remote port, process/file keyword)"),
		}
	}

	detailH := styles.MaxInt(h*42/100, 7)
	listH := styles.MaxInt(h-detailH-2, 3)
	idx := int(IRTabLiveHunt)
	if p.cursors[idx] >= p.offsets[idx]+listH {
		p.offsets[idx] = p.cursors[idx] - listH + 1
	}
	if p.cursors[idx] < p.offsets[idx] {
		p.offsets[idx] = p.cursors[idx]
	}

	var lines []string
	tgtW := styles.MaxInt(w-68, 18)
	lines = append(lines, " "+styles.TableHeader.Render(
		styles.PadTrunc("CLUSTER", 13)+" "+
			styles.PadTrunc("TYPE", 6)+" "+
			styles.PadTrunc("TARGET", tgtW)+" "+
			styles.PadTrunc("STATUS", 20)+" "+
			styles.PadTrunc("PROCS", 6)+" "+
			styles.PadTrunc("EXT", 5)+" "+
			styles.PadTrunc("MS", 6),
	))

	end := styles.MinInt(len(p.report.RuntimeResults), p.offsets[idx]+listH)
	for i := p.offsets[idx]; i < end; i++ {
		r := p.report.RuntimeResults[i]
		ext := 0
		for _, c := range r.Connections {
			if c.External {
				ext++
			}
		}
		row := fmt.Sprintf(" %s %s %s %s %s %s %s",
			styles.PadTrunc(r.Cluster, 13),
			styles.PadTrunc(r.TargetType, 6),
			styles.PadTrunc(r.TargetLabel(), tgtW),
			styles.PadTrunc(r.Status, 20),
			styles.PadTrunc(fmt.Sprintf("%d", len(r.Processes)), 6),
			styles.PadTrunc(fmt.Sprintf("%d", ext), 5),
			styles.PadTrunc(fmt.Sprintf("%d", r.DurationMs), 6),
		)
		if i == p.cursors[idx] && p.focused {
			lines = append(lines, styles.SelectedRow.Render(row))
		} else if len(r.Alerts) > 0 {
			lines = append(lines, styles.Err.Render(row))
		} else if strings.HasPrefix(r.Status, "Skipped") {
			lines = append(lines, styles.Muted.Render(row))
		} else if r.Status == "Error" {
			lines = append(lines, styles.Warn.Render(row))
		} else {
			lines = append(lines, styles.OK.Render(row))
		}
	}
	for len(lines) < h-detailH {
		lines = append(lines, "")
	}

	lines = append(lines, styles.Muted.Render(strings.Repeat("─", w)))
	if sel := p.selectedRuntime(); sel != nil {
		modeStr := ""
		if sel.CollectionMode != "" {
			modeStr = " | Mode:" + sel.CollectionMode
		}
		lines = append(lines, " "+styles.Title.Render(sel.TargetLabel())+"  "+styles.Muted.Render(fmt.Sprintf("Node:%s%s | Procs:%d | Sockets:%d | Alerts:%d", sel.NodeName, modeStr, len(sel.Processes), len(sel.Connections), len(sel.Alerts))))
		if sel.DegradationReason != "" {
			lines = append(lines, " "+styles.Warn.Render("Fallback: "+styles.PadTrunc(sel.DegradationReason, styles.MaxInt(w-12, 20))))
		}
		if sel.Error != "" {
			lines = append(lines, " "+styles.Warn.Render("Note: "+styles.PadTrunc(sel.Error, styles.MaxInt(w-8, 20))))
		}
		for i, al := range sel.Alerts {
			if i >= 2 {
				break
			}
			lines = append(lines, " "+styles.Err.Render("ALERT ["+al.Severity.String()+"] "+styles.PadTrunc(al.Title+": "+al.Evidence, styles.MaxInt(w-20, 20))))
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
				lines = append(lines, " "+styles.SubTitle.Render("NET:  ")+styles.Text.Render(styles.PadTrunc(fmt.Sprintf("%s %s:%d -> %s:%d [%s]%s%s", c.Proto, c.LocalIP, c.LocalPort, c.RemoteIP, c.RemotePort, c.State, tag, owner), styles.MaxInt(w-8, 20))))
				shownConn++
				if shownConn >= 2 {
					break
				}
			}
		}
		for i, pr := range sel.Processes {
			if i >= 3 {
				break
			}
			delTag := ""
			st := styles.Text
			if pr.MemFD {
				delTag = " [MEMFD]"
				st = styles.Err
			} else if pr.Deleted {
				delTag = " [DELETED]"
				st = styles.Err
			}
			podTag := ""
			if pr.PodRef != "" {
				podTag = pr.PodRef + " "
			}
			lines = append(lines, " "+styles.Muted.Render(fmt.Sprintf("PID %-5s ", pr.PID))+st.Render(styles.PadTrunc(podTag+pr.Cmdline+delTag, styles.MaxInt(w-12, 20))))
		}
	}
	return lines
}

func (p *IRPage) renderNodesTab(w, h int) []string {
	if p.report == nil || len(p.report.NodeRisks) == 0 {
		return []string{"", styles.Muted.Render("  No node risk data available. Press 'r' to scan.")}
	}

	quarH := 6
	listH := styles.MaxInt(h-quarH-2, 3)
	idx := int(IRTabNodes)
	if p.cursors[idx] >= p.offsets[idx]+listH {
		p.offsets[idx] = p.cursors[idx] - listH + 1
	}
	if p.cursors[idx] < p.offsets[idx] {
		p.offsets[idx] = p.cursors[idx]
	}

	var lines []string
	riskW := styles.MaxInt(w-76, 14)
	lines = append(lines, " "+styles.TableHeader.Render(
		styles.PadTrunc("CLUSTER", 13)+" "+
			styles.PadTrunc("NODE", 16)+" "+
			styles.PadTrunc("IP", 15)+" "+
			styles.PadTrunc("PODS", 5)+" "+
			styles.PadTrunc("PRIV", 5)+" "+
			styles.PadTrunc("HPATH", 6)+" "+
			styles.PadTrunc("STATIC", 7)+" "+
			styles.PadTrunc("RISK SUMMARY", riskW),
	))

	end := styles.MinInt(len(p.report.NodeRisks), p.offsets[idx]+listH)
	for i := p.offsets[idx]; i < end; i++ {
		nr := p.report.NodeRisks[i]
		staticStr := fmt.Sprintf("%d(%d)", nr.StaticPods, nr.RogueStatics)
		row := fmt.Sprintf(" %s %s %s %s %s %s %s %s",
			styles.PadTrunc(nr.Cluster, 13),
			styles.PadTrunc(nr.NodeName, 16),
			styles.PadTrunc(nr.InternalIP, 15),
			styles.PadTrunc(fmt.Sprintf("%d", nr.TotalPods), 5),
			styles.PadTrunc(fmt.Sprintf("%d", nr.PrivilegedPods), 5),
			styles.PadTrunc(fmt.Sprintf("%d", nr.HostPathPods), 6),
			styles.PadTrunc(staticStr, 7),
			styles.PadTrunc(nr.RiskSummary, riskW),
		)
		if i == p.cursors[idx] && p.focused {
			lines = append(lines, styles.SelectedRow.Render(row))
		} else {
			lines = append(lines, styleForIRSeverity(nr.RiskLevel).Render(row))
		}
	}
	for len(lines) < h-quarH {
		lines = append(lines, "")
	}

	lines = append(lines, styles.Muted.Render(strings.Repeat("─", w)))
	lines = append(lines, " "+styles.SubTitle.Render(fmt.Sprintf("Active Quarantined Pods (%d)", len(p.report.QuarantinedPods)))+
		"  "+styles.Muted.Render("(Press 'H' -> Deep Node Probe | 'Q' on a Pod Finding to Quarantine/Unquarantine)"))
	if len(p.report.QuarantinedPods) == 0 {
		lines = append(lines, " "+styles.Muted.Render("  None currently quarantined."))
	} else {
		for i, qp := range p.report.QuarantinedPods {
			if i >= 3 {
				break
			}
			lines = append(lines, " "+styles.Err.Render(fmt.Sprintf("  [ISOLATED] %s/%s/%s (node=%s phase=%s at=%s)", qp.Cluster, qp.Namespace, qp.Name, qp.NodeName, qp.Phase, qp.QuarantinedAt)))
		}
	}
	return lines
}

func styleForIRSeverity(sev ir.Severity) lipgloss.Style {
	switch sev {
	case ir.SeverityCritical:
		return lipgloss.NewStyle().Foreground(styles.ColorRed)
	case ir.SeverityHigh:
		return lipgloss.NewStyle().Foreground(styles.ColorYellow)
	case ir.SeverityMedium:
		return lipgloss.NewStyle().Foreground(styles.ColorPrimary)
	default:
		return styles.Text
	}
}
