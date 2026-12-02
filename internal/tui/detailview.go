package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/bubbles/viewport"
	"github.com/charmbracelet/lipgloss"
	corev1 "k8s.io/api/core/v1"
	"k666s/internal/diag"
	"k666s/internal/format"
	"k666s/internal/k8s"
	"k666s/internal/rbac"
)

type detailTabKind int

const (
	tabSummary detailTabKind = iota
	tabConfig
	tabRules
	tabAttackPaths
	tabYAML
	tabEvents
	tabRelations
)

type detailTabDef struct {
	kind  detailTabKind
	label string
}

type detailView struct {
	detail          *k8s.ResourceDetail
	findings        []diag.Finding
	attackPaths     []*rbac.AttackPath
	subjectScore    *rbac.SubjectRiskScore
	workloadScore   *rbac.WorkloadRiskScore
	tabs            []detailTabDef
	activeTabIdx    int
	vp              viewport.Model
	vpReady         bool
	yaml            yamlView
	configKeyIdx    int
	configKeyOffset int
	revealSecret    bool
	relationIdx     int
	relationOffset  int

	// Content cache prevents re-formatting Summary/Rules/Events/Config on every scroll frame.
	cachedDetail *k8s.ResourceDetail
	cachedTab    detailTabKind
	cachedWidth  int
	cachedKeyIdx int
	cachedReveal bool
}

func newDetailView() detailView {
	return detailView{
		yaml: newYAMLView(),
	}
}

func (dv *detailView) setDetail(d *k8s.ResourceDetail, allFindings []diag.Finding) {
	dv.setDetailWithRBAC(d, allFindings, nil)
}

func (dv *detailView) setDetailWithRBAC(d *k8s.ResourceDetail, allFindings []diag.Finding, rbacRep *rbac.RBACReport) {
	dv.detail = d
	dv.configKeyIdx = 0
	dv.configKeyOffset = 0
	dv.revealSecret = false
	dv.relationIdx = 0
	dv.relationOffset = 0
	dv.cachedDetail = nil
	dv.findings = nil
	dv.attackPaths = nil
	dv.subjectScore = nil
	dv.workloadScore = nil
	if d != nil {
		for _, f := range allFindings {
			if f.Kind == d.Kind && f.Namespace == d.Namespace && f.Name == d.Name {
				dv.findings = append(dv.findings, f)
			}
		}
		dv.yaml.setObject(d.Kind, d.Namespace, d.Name, d.RawObject)
		if rbacRep != nil {
			dv.matchRBACContext(d, rbacRep)
		}
	}

	dv.tabs = []detailTabDef{{kind: tabSummary, label: "Summary"}}
	if d != nil && len(d.ConfigEntries) > 0 {
		lbl := "Config"
		if d.Kind == k8s.KindSecrets {
			lbl = "Secret Data"
		}
		dv.tabs = append(dv.tabs, detailTabDef{kind: tabConfig, label: lbl})
	}
	isRBACObj := d != nil && (d.Kind == k8s.KindServiceAccounts || d.Kind == k8s.KindRoles || d.Kind == k8s.KindClusterRoles || d.Kind == k8s.KindRoleBindings || d.Kind == k8s.KindClusterRoleBindings)
	if d != nil && (len(d.Rules) > 0 || d.Kind == k8s.KindServiceAccounts || d.Kind == k8s.KindRoles || d.Kind == k8s.KindClusterRoles) {
		lbl := fmt.Sprintf("Rules (%d)", len(d.Rules))
		if d.Kind == k8s.KindServiceAccounts {
			lbl = fmt.Sprintf("Effective Rules (%d)", len(d.Rules))
		}
		dv.tabs = append(dv.tabs, detailTabDef{kind: tabRules, label: lbl})
	}
	if isRBACObj {
		dv.tabs = append(dv.tabs, detailTabDef{kind: tabAttackPaths, label: fmt.Sprintf("Attack Paths (%d)", len(dv.attackPaths))})
	}
	dv.tabs = append(dv.tabs,
		detailTabDef{kind: tabYAML, label: "YAML"},
		detailTabDef{kind: tabEvents, label: fmt.Sprintf("Events (%d)", lenSafeEvents(d))},
		detailTabDef{kind: tabRelations, label: fmt.Sprintf("Relations (%d)", lenSafeRels(d))},
	)
	if !isRBACObj && len(dv.attackPaths) > 0 {
		dv.tabs = append(dv.tabs, detailTabDef{kind: tabAttackPaths, label: fmt.Sprintf("Attack Paths (%d)", len(dv.attackPaths))})
	}

	dv.activeTabIdx = 0
	if d != nil && (d.Kind == k8s.KindConfigMaps || d.Kind == k8s.KindSecrets) && len(d.ConfigEntries) > 0 {
		dv.activeTabIdx = 1
	} else if d != nil && (d.Kind == k8s.KindRoles || d.Kind == k8s.KindClusterRoles) && len(d.Rules) > 0 {
		for i, tb := range dv.tabs {
			if tb.kind == tabRules {
				dv.activeTabIdx = i
				break
			}
		}
	}
	if dv.vpReady {
		dv.vp.GotoTop()
	}
}

func (dv *detailView) matchRBACContext(d *k8s.ResourceDetail, rep *rbac.RBACReport) {
	if d == nil || rep == nil {
		return
	}
	for _, p := range rep.Paths {
		for _, n := range p.Nodes {
			if n == nil {
				continue
			}
			if n.ResourceKind == d.Kind && n.Name == d.Name && (!d.Kind.IsNamespaced() || n.Namespace == d.Namespace) {
				dv.attackPaths = append(dv.attackPaths, p)
				break
			}
			// Match Pod to deduplicated Workload samplePods
			if d.Kind == k8s.KindPods && n.Kind == rbac.NodeWorkload && n.Namespace == d.Namespace {
				for _, sp := range n.SamplePods {
					if sp == d.Name {
						dv.attackPaths = append(dv.attackPaths, p)
						break
					}
				}
			}
		}
	}
	if d.Kind == k8s.KindServiceAccounts {
		for i := range rep.SubjectScores {
			sc := rep.SubjectScores[i]
			if sc.Subject.Namespace == d.Namespace && sc.Subject.Name == d.Name {
				cp := sc
				dv.subjectScore = &cp
				break
			}
		}
	} else {
		for i := range rep.WorkloadScores {
			ws := rep.WorkloadScores[i]
			if ws.Namespace == d.Namespace && (ws.Name == d.Name || containsStrSlice(ws.SamplePods, d.Name)) {
				cp := ws
				dv.workloadScore = &cp
				break
			}
		}
	}
}

func containsStrSlice(xs []string, target string) bool {
	for _, x := range xs {
		if x == target {
			return true
		}
	}
	return false
}

func (dv *detailView) activeTab() detailTabKind {
	if dv.activeTabIdx >= 0 && dv.activeTabIdx < len(dv.tabs) {
		return dv.tabs[dv.activeTabIdx].kind
	}
	return tabSummary
}

func (dv *detailView) nextTab(delta int) {
	if len(dv.tabs) == 0 {
		return
	}
	dv.activeTabIdx = (dv.activeTabIdx + delta + len(dv.tabs)) % len(dv.tabs)
	if dv.vpReady {
		dv.vp.GotoTop()
	}
}

func (dv *detailView) selectedRelation() *k8s.ResourceRef {
	if dv.detail == nil || dv.relationIdx < 0 || dv.relationIdx >= len(dv.detail.Relations) {
		return nil
	}
	r := dv.detail.Relations[dv.relationIdx]
	return &r
}

func (dv *detailView) render(width, height int, readOnly bool) string {
	innerW := width - 2
	innerH := height - 2
	if innerW < 24 || innerH < 8 {
		return ""
	}
	if dv.detail == nil {
		return stylePanelFocus.Width(innerW).Height(innerH).Render(styleMuted.Render("  Loading resource details..."))
	}

	id := dv.detail.Name
	if dv.detail.Namespace != "" {
		id = dv.detail.Namespace + "/" + dv.detail.Name
	}
	titleLeft := styleTitle.Render(fmt.Sprintf(" %s  %s", dv.detail.Kind.DisplayName(), id)) +
		"  " + healthStyle(dv.detail.Health).Render("● "+dv.detail.Status)

	var tabParts []string
	for i, tb := range dv.tabs {
		if i == dv.activeTabIdx {
			tabParts = append(tabParts, styleTabActive.Render(tb.label))
		} else {
			tabParts = append(tabParts, styleTabInactive.Render(tb.label))
		}
	}
	tabBar := " " + strings.Join(tabParts, " ")

	bodyH := maxInt(innerH-4, 4)
	var body string
	switch dv.activeTab() {
	case tabYAML:
		body = dv.yaml.render(innerW+2, bodyH+2, false, readOnly)
	case tabConfig:
		body = dv.renderConfigTab(innerW, bodyH)
	case tabRelations:
		body = dv.renderRelationsTab(innerW, bodyH)
	default:
		vpW := maxInt(innerW-2, 20)
		if !dv.vpReady {
			dv.vp = viewport.New(vpW, bodyH)
			dv.vpReady = true
			dv.cachedDetail = nil
		} else {
			dv.vp.Width = vpW
			dv.vp.Height = bodyH
		}
		curTab := dv.activeTab()
		if dv.cachedDetail != dv.detail || dv.cachedTab != curTab || dv.cachedWidth != vpW {
			content := dv.buildSummaryOrEventsContent(vpW)
			dv.vp.SetContent(content)
			dv.cachedDetail = dv.detail
			dv.cachedTab = curTab
			dv.cachedWidth = vpW
		}
		body = dv.vp.View()
	}

	full := titleLeft + "\n" + tabBar + "\n" + styleMuted.Render(strings.Repeat("─", innerW)) + "\n" + body
	return stylePanelFocus.Width(innerW).Height(innerH).Render(full)
}

func (dv *detailView) buildSummaryOrEventsContent(width int) string {
	if dv.activeTab() == tabEvents {
		return dv.buildEventsContent(width)
	}
	if dv.activeTab() == tabRules {
		return dv.buildRulesContent(width)
	}
	if dv.activeTab() == tabAttackPaths {
		return dv.buildAttackPathsContent(width)
	}
	var b strings.Builder

	if len(dv.findings) > 0 {
		b.WriteString(styleErr.Render(" ▲ Diagnostic Alerts"))
		b.WriteString("\n")
		for _, f := range dv.findings {
			b.WriteString(fmt.Sprintf("   %s %s\n", styleErr.Render("["+f.Category+"]"), styleText.Bold(true).Render(f.Title)))
			b.WriteString(fmt.Sprintf("   %s %s\n", styleSubTitle.Render("Root Cause:"), f.RootCause))
			b.WriteString(fmt.Sprintf("   %s %s\n\n", styleOK.Render("Suggestion:"), f.Suggestion))
		}
	}

	for _, sec := range dv.detail.Sections {
		if len(sec.Items) == 0 {
			continue
		}
		b.WriteString(styleSubTitle.Render(" " + sec.Title))
		b.WriteString("\n")
		for _, kv := range sec.Items {
			valStyle := styleText
			if kv.Level != k8s.HealthOK {
				valStyle = healthStyle(kv.Level)
			}
			b.WriteString(fmt.Sprintf("   %s %s\n",
				styleMuted.Render(padTrunc(kv.Key+":", 18)),
				valStyle.Render(kv.Value),
			))
		}
		b.WriteString("\n")
	}

	if len(dv.detail.Containers) > 0 {
		b.WriteString(styleSubTitle.Render(" Containers"))
		b.WriteString("  " + styleMuted.Render("(l: Logs | x: Exec Shell)"))
		b.WriteString("\n")
		for _, c := range dv.detail.Containers {
			role := ""
			if c.IsInit {
				role = "[Init] "
			}
			state := c.State
			if c.StateReason != "" {
				state += " (" + c.StateReason + ")"
			}
			b.WriteString(fmt.Sprintf("   %s %s  %s  Restarts:%d\n",
				healthStyle(c.Health).Render("● "+role+c.Name),
				styleMuted.Render(c.Image),
				healthStyle(c.Health).Render(state),
				c.Restarts,
			))
			b.WriteString(fmt.Sprintf("     CPU Req/Lim: %s/%s   Mem Req/Lim: %s/%s",
				c.CPURequest, c.CPULimit, c.MemRequest, c.MemLimit))
			if c.LastReason != "" {
				b.WriteString("   " + styleErr.Render(fmt.Sprintf("LastTermination: %s (Exit %d)", c.LastReason, c.LastExitCode)))
			}
			b.WriteString("\n")
			if len(c.Command) > 0 {
				for _, line := range wrapLabeledField("     Command: ", formatShellSlice(c.Command), width, styleMuted, styleText) {
					b.WriteString(line + "\n")
				}
			}
			if len(c.Args) > 0 {
				for _, line := range wrapLabeledField("     Args:    ", formatShellSlice(c.Args), width, styleMuted, styleText) {
					b.WriteString(line + "\n")
				}
			}
			if c.StateMessage != "" {
				b.WriteString("     " + styleWarn.Render("Message: "+c.StateMessage) + "\n")
			}
		}
		b.WriteString("\n")
	}

	if len(dv.detail.Events) > 0 {
		b.WriteString(styleSubTitle.Render(fmt.Sprintf(" Recent Events (%d)", len(dv.detail.Events))))
		b.WriteString("\n")
		limit := minInt(len(dv.detail.Events), 6)
		for i := 0; i < limit; i++ {
			ev := dv.detail.Events[i]
			evStyle := styleText
			if ev.Type == corev1.EventTypeWarning {
				evStyle = styleWarn
			}
			b.WriteString(fmt.Sprintf("   %s %s %s\n",
				styleMuted.Render(padTrunc(k8s.ShortAge(k8s.EventTime(&ev)), 5)),
				evStyle.Render(padTrunc(ev.Reason, 20)),
				evStyle.Render(strings.ReplaceAll(ev.Message, "\n", " ")),
			))
		}
	}

	return b.String()
}

func (dv *detailView) buildRulesContent(width int) string {
	if dv.detail == nil || len(dv.detail.Rules) == 0 {
		msg := "No RBAC policy rules defined"
		if dv.detail != nil && dv.detail.Kind == k8s.KindServiceAccounts {
			msg = "This ServiceAccount has no Role/ClusterRole bindings (press 'B' to bind a role, or 'I' to run Can-I)"
		}
		return "\n  " + styleMuted.Render(msg)
	}

	var b strings.Builder
	b.WriteString(" " + styleMuted.Render("Graded Risk: RED=Critical, YELLOW=High, ORANGE=Medium | I: Can-I | W: Who-Can | G: GenPolicy") + "\n")
	sevW := 5
	scopeW := 10
	grpW := 14
	resW := 22
	verbW := 22
	srcW := maxInt(width-sevW-scopeW-grpW-resW-verbW-7, 16)

	b.WriteString(" " + styleTableHeader.Render(
		padTrunc("SEV", sevW)+" "+
			padTrunc("SCOPE", scopeW)+" "+
			padTrunc("API-GROUP", grpW)+" "+
			padTrunc("RESOURCES", resW)+" "+
			padTrunc("VERBS", verbW)+" "+
			padTrunc("SOURCE / ORIGIN", srcW),
	) + "\n")
	b.WriteString(styleMuted.Render(strings.Repeat("─", maxInt(width, 20))) + "\n")

	for _, r := range dv.detail.Rules {
		resText := r.Resources
		if r.ResourceNames != "" && r.ResourceNames != "-" {
			resText += " [" + r.ResourceNames + "]"
		}
		sevTag := "-"
		switch r.RiskSeverity {
		case "CRITICAL":
			sevTag = "CRIT"
		case "HIGH":
			sevTag = "HIGH"
		case "MEDIUM":
			sevTag = "MED"
		case "LOW":
			sevTag = "LOW"
		default:
			if r.HighRisk {
				sevTag = "HIGH"
			}
		}
		line := fmt.Sprintf(" %s %s %s %s %s %s",
			padTrunc(sevTag, sevW),
			padTrunc(r.Scope, scopeW),
			padTrunc(r.APIGroups, grpW),
			padTrunc(resText, resW),
			padTrunc(r.Verbs, verbW),
			padTrunc(r.Source, srcW),
		)
		switch sevTag {
		case "CRIT":
			b.WriteString(lipgloss.NewStyle().Foreground(colorRed).Bold(true).Render(line) + "\n")
		case "HIGH":
			b.WriteString(lipgloss.NewStyle().Foreground(colorYellow).Bold(true).Render(line) + "\n")
		case "MED":
			b.WriteString(lipgloss.NewStyle().Foreground(colorPeach).Render(line) + "\n")
		default:
			b.WriteString(styleText.Render(line) + "\n")
		}
	}
	return b.String()
}

func (dv *detailView) buildAttackPathsContent(width int) string {
	var b strings.Builder

	if dv.subjectScore != nil {
		sc := dv.subjectScore
		b.WriteString(" " + styleSubTitle.Render(fmt.Sprintf("Joint Risk Score: %d/100 [%s]", sc.Score, sc.Severity.String())) + "\n")
		for _, f := range sc.Breakdown {
			b.WriteString(fmt.Sprintf("   %s %s %s\n",
				styleMuted.Render(padTrunc(f.Name+":", 18)),
				styleWarn.Render(padTrunc(f.Impact, 7)),
				styleText.Render(f.Detail),
			))
		}
		b.WriteString("\n")
	} else if dv.workloadScore != nil {
		ws := dv.workloadScore
		b.WriteString(" " + styleSubTitle.Render(fmt.Sprintf("Workload Joint Risk Score: %d/100 [%s]", ws.Score, ws.Severity.String())) + "\n")
		for _, f := range ws.Breakdown {
			b.WriteString(fmt.Sprintf("   %s %s %s\n",
				styleMuted.Render(padTrunc(f.Name+":", 18)),
				styleWarn.Render(padTrunc(f.Impact, 7)),
				styleText.Render(f.Detail),
			))
		}
		b.WriteString("\n")
	}

	if len(dv.attackPaths) == 0 {
		b.WriteString(" " + styleOK.Render("No multi-hop privilege escalation paths traverse this resource.") + "\n")
		return b.String()
	}

	b.WriteString(" " + styleErr.Render(fmt.Sprintf("Multi-Hop Attack Paths (%d)", len(dv.attackPaths))) + "\n")
	b.WriteString(styleMuted.Render(strings.Repeat("─", maxInt(width, 20))) + "\n")
	for _, p := range dv.attackPaths {
		b.WriteString(fmt.Sprintf(" %s  Score:%d Hops:%d Weight:%d  %s -> %s\n",
			styleForRBACSeverity(p.Severity).Bold(true).Render("["+p.Severity.String()+"] "+p.ID),
			p.Score, p.AttackHops, p.TotalWeight, p.Entry.DisplayName(), p.Sink.ID))
		b.WriteString(styleText.Render(rbac.RenderPathASCII(p)) + "\n")
	}
	return b.String()
}

func (dv *detailView) buildEventsContent(width int) string {
	if len(dv.detail.Events) == 0 {
		return "\n  " + styleMuted.Render("No Kubernetes Events found for this resource")
	}
	var b strings.Builder
	b.WriteString(" " + styleTableHeader.Render(padTrunc("AGE", 6)+" "+padTrunc("TYPE", 9)+" "+padTrunc("COUNT", 6)+" "+padTrunc("REASON", 20)+" MESSAGE") + "\n")
	b.WriteString(styleMuted.Render(strings.Repeat("─", maxInt(width, 20))) + "\n")
	for _, ev := range dv.detail.Events {
		st := styleText
		if ev.Type == corev1.EventTypeWarning {
			st = styleWarn
		}
		cnt := ev.Count
		if cnt == 0 {
			cnt = 1
		}
		b.WriteString(" " + st.Render(fmt.Sprintf("%s %s %s %s %s",
			padTrunc(k8s.ShortAge(k8s.EventTime(&ev)), 6),
			padTrunc(ev.Type, 9),
			padTrunc(fmt.Sprintf("%d", cnt), 6),
			padTrunc(ev.Reason, 20),
			strings.ReplaceAll(ev.Message, "\n", " "),
		)) + "\n")
	}
	return b.String()
}

func (dv *detailView) renderConfigTab(width, height int) string {
	entries := dv.detail.ConfigEntries
	if len(entries) == 0 {
		return "\n  " + styleMuted.Render("No Data entries found")
	}
	if dv.configKeyIdx >= len(entries) {
		dv.configKeyIdx = len(entries) - 1
	}
	if dv.configKeyIdx < 0 {
		dv.configKeyIdx = 0
	}

	leftW := minInt(maxInt(width/4, 22), 36)
	rightW := maxInt(width-leftW-3, 20)

	var leftLines []string
	leftLines = append(leftLines, styleSubTitle.Render(padTrunc(" Keys (Up/Down)", leftW)))
	leftLines = append(leftLines, styleMuted.Render(strings.Repeat("─", leftW)))
	keyListH := maxInt(height-2, 1)
	if dv.configKeyIdx < dv.configKeyOffset {
		dv.configKeyOffset = dv.configKeyIdx
	}
	if dv.configKeyIdx >= dv.configKeyOffset+keyListH {
		dv.configKeyOffset = dv.configKeyIdx - keyListH + 1
	}
	if dv.configKeyOffset < 0 {
		dv.configKeyOffset = 0
	}
	endKey := minInt(len(entries), dv.configKeyOffset+keyListH)
	for i := dv.configKeyOffset; i < endKey; i++ {
		e := entries[i]
		tag := fmt.Sprintf(" (%dB)", len(e.RawBytes))
		row := padTrunc(" "+e.Key+tag, leftW)
		if i == dv.configKeyIdx {
			leftLines = append(leftLines, styleSelectedRow.Render(row))
		} else {
			leftLines = append(leftLines, styleText.Render(row))
		}
	}
	for len(leftLines) < height {
		leftLines = append(leftLines, strings.Repeat(" ", leftW))
	}

	sel := entries[dv.configKeyIdx]
	header := styleTitle.Render(" Key: " + sel.Key)
	if sel.IsSecret {
		if dv.revealSecret {
			header += "  " + stylePillWarn.Render("PLAINTEXT (press 'b' to mask)")
		} else {
			header += "  " + stylePillOff.Render("MASKED (press 'b' to decode base64)")
		}
	}
	vpH := maxInt(height-2, 2)
	if !dv.vpReady {
		dv.vp = viewport.New(rightW, vpH)
		dv.vpReady = true
		dv.cachedDetail = nil
	} else {
		dv.vp.Width = rightW
		dv.vp.Height = vpH
	}
	if dv.cachedDetail != dv.detail || dv.cachedTab != tabConfig || dv.cachedWidth != rightW || dv.cachedKeyIdx != dv.configKeyIdx || dv.cachedReveal != dv.revealSecret {
		valText := format.FormatConfigEntry(sel, dv.revealSecret, "")
		dv.vp.SetContent(valText)
		dv.cachedDetail = dv.detail
		dv.cachedTab = tabConfig
		dv.cachedWidth = rightW
		dv.cachedKeyIdx = dv.configKeyIdx
		dv.cachedReveal = dv.revealSecret
	}

	rightPanel := header + "\n" + styleMuted.Render(strings.Repeat("─", rightW)) + "\n" + dv.vp.View()
	divider := strings.Repeat(styleMuted.Render("│")+"\n", maxInt(height-1, 1)) + styleMuted.Render("│")

	return lipgloss.JoinHorizontal(lipgloss.Top, strings.Join(leftLines, "\n"), " ", divider, " ", rightPanel)
}

func (dv *detailView) renderRelationsTab(width, height int) string {
	rels := dv.detail.Relations
	if len(rels) == 0 {
		return "\n  " + styleMuted.Render("No directly related resources found")
	}
	if dv.relationIdx >= len(rels) {
		dv.relationIdx = len(rels) - 1
	}
	if dv.relationIdx < 0 {
		dv.relationIdx = 0
	}
	var lines []string
	lines = append(lines, styleMuted.Render(" Select any related resource and press Enter to jump directly:"))
	lines = append(lines, " "+styleTableHeader.Render(padTrunc("RELATION", 20)+" "+padTrunc("KIND", 18)+" "+padTrunc("TARGET", 34)+" STATUS"))
	lines = append(lines, styleMuted.Render(strings.Repeat("─", width)))

	relListH := maxInt(height-3, 1)
	if dv.relationIdx < dv.relationOffset {
		dv.relationOffset = dv.relationIdx
	}
	if dv.relationIdx >= dv.relationOffset+relListH {
		dv.relationOffset = dv.relationIdx - relListH + 1
	}
	if dv.relationOffset < 0 {
		dv.relationOffset = 0
	}
	endRel := minInt(len(rels), dv.relationOffset+relListH)
	for i := dv.relationOffset; i < endRel; i++ {
		r := rels[i]
		target := r.Name
		if r.Namespace != "" {
			target = r.Namespace + "/" + r.Name
		}
		row := fmt.Sprintf(" %s %s %s %s",
			padTrunc(r.Relation, 20),
			padTrunc(string(r.Kind), 18),
			padTrunc(target, 34),
			padTrunc(r.Status, maxInt(width-78, 10)),
		)
		if i == dv.relationIdx {
			lines = append(lines, styleSelectedRow.Render(row))
		} else {
			lines = append(lines, healthStyle(r.Health).Render(row))
		}
	}
	return strings.Join(lines, "\n")
}

func lenSafeEvents(d *k8s.ResourceDetail) int {
	if d == nil {
		return 0
	}
	return len(d.Events)
}

func lenSafeRels(d *k8s.ResourceDetail) int {
	if d == nil {
		return 0
	}
	return len(d.Relations)
}
