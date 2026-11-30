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
)

type detailTabKind int

const (
	tabSummary detailTabKind = iota
	tabConfig
	tabRules
	tabYAML
	tabEvents
	tabRelations
)

type detailTabDef struct {
	kind  detailTabKind
	label string
}

type detailView struct {
	detail        *k8s.ResourceDetail
	findings      []diag.Finding
	tabs          []detailTabDef
	activeTabIdx  int
	vp            viewport.Model
	vpReady       bool
	yaml          yamlView
	configKeyIdx  int
	revealSecret  bool
	relationIdx   int
}

func newDetailView() detailView {
	return detailView{
		yaml: newYAMLView(),
	}
}

func (dv *detailView) setDetail(d *k8s.ResourceDetail, allFindings []diag.Finding) {
	dv.detail = d
	dv.configKeyIdx = 0
	dv.revealSecret = false
	dv.relationIdx = 0
	dv.findings = nil
	if d != nil {
		for _, f := range allFindings {
			if f.Kind == d.Kind && f.Namespace == d.Namespace && f.Name == d.Name {
				dv.findings = append(dv.findings, f)
			}
		}
		dv.yaml.setObject(d.Kind, d.Namespace, d.Name, d.RawObject)
	}

	dv.tabs = []detailTabDef{{kind: tabSummary, label: "概览 Summary"}}
	if d != nil && len(d.ConfigEntries) > 0 {
		lbl := "配置项 Config"
		if d.Kind == k8s.KindSecrets {
			lbl = "密钥项 Secret"
		}
		dv.tabs = append(dv.tabs, detailTabDef{kind: tabConfig, label: lbl})
	}
	if d != nil && (len(d.Rules) > 0 || d.Kind == k8s.KindServiceAccounts || d.Kind == k8s.KindRoles || d.Kind == k8s.KindClusterRoles) {
		lbl := fmt.Sprintf("权限规则 Rules (%d)", len(d.Rules))
		if d.Kind == k8s.KindServiceAccounts {
			lbl = fmt.Sprintf("有效权限 Rules (%d)", len(d.Rules))
		}
		dv.tabs = append(dv.tabs, detailTabDef{kind: tabRules, label: lbl})
	}
	dv.tabs = append(dv.tabs,
		detailTabDef{kind: tabYAML, label: "YAML 配置"},
		detailTabDef{kind: tabEvents, label: fmt.Sprintf("事件 Events (%d)", lenSafeEvents(d))},
		detailTabDef{kind: tabRelations, label: fmt.Sprintf("关联 Relations (%d)", lenSafeRels(d))},
	)

	// For ConfigMaps/Secrets jump to Config tab; for Roles/ClusterRoles jump to Rules tab!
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
		return stylePanelFocus.Width(innerW).Height(innerH).Render(styleMuted.Render("  正在加载资源详情..."))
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
		content := dv.buildSummaryOrEventsContent(innerW - 2)
		if !dv.vpReady || dv.vp.Width != innerW-2 || dv.vp.Height != bodyH {
			dv.vp = viewport.New(maxInt(innerW-2, 20), bodyH)
			dv.vpReady = true
		}
		dv.vp.SetContent(content)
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
	var b strings.Builder

	// Inline diagnostics alert banner if this resource has findings
	if len(dv.findings) > 0 {
		b.WriteString(styleErr.Render(" ▲ 诊断告警"))
		b.WriteString("\n")
		for _, f := range dv.findings {
			b.WriteString(fmt.Sprintf("   %s %s\n", styleErr.Render("["+f.Category+"]"), styleText.Bold(true).Render(f.Title)))
			b.WriteString(fmt.Sprintf("   %s %s\n", styleSubTitle.Render("根因:"), f.RootCause))
			b.WriteString(fmt.Sprintf("   %s %s\n\n", styleOK.Render("建议:"), f.Suggestion))
		}
	}

	// Structured sections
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

	// Containers table (for Pods)
	if len(dv.detail.Containers) > 0 {
		b.WriteString(styleSubTitle.Render(" 容器列表 Containers"))
		b.WriteString("  " + styleMuted.Render("(按 l 查看日志 · 按 x 进入容器终端)"))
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
			if c.StateMessage != "" {
				b.WriteString("     " + styleWarn.Render("Message: "+c.StateMessage) + "\n")
			}
		}
		b.WriteString("\n")
	}

	// Recent events preview
	if len(dv.detail.Events) > 0 {
		b.WriteString(styleSubTitle.Render(fmt.Sprintf(" 近期事件 (%d)", len(dv.detail.Events))))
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
		msg := "当前未配置任何 RBAC 权限规则"
		if dv.detail != nil && dv.detail.Kind == k8s.KindServiceAccounts {
			msg = "该 ServiceAccount 当前未绑定任何 Role / ClusterRole（按 B 可快速授权绑定，按 I 可执行 Can-I 权限校验）"
		}
		return "\n  " + styleMuted.Render(msg)
	}

	var b strings.Builder
	b.WriteString(" " + styleMuted.Render("高危权限（* 通配、escalate/impersonate 等）已用黄色高亮标注 · 按 I 可即时执行 Can-I 权限验证") + "\n")
	scopeW := 12
	grpW := 14
	resW := 24
	verbW := 28
	srcW := maxInt(width-scopeW-grpW-resW-verbW-6, 16)

	b.WriteString(" " + styleTableHeader.Render(
		padTrunc("SCOPE", scopeW)+" "+
			padTrunc("API-GROUP", grpW)+" "+
			padTrunc("RESOURCES", resW)+" "+
			padTrunc("VERBS", verbW)+" "+
			padTrunc("SOURCE", srcW),
	) + "\n")
	b.WriteString(styleMuted.Render(strings.Repeat("─", maxInt(width, 20))) + "\n")

	for _, r := range dv.detail.Rules {
		resText := r.Resources
		if r.ResourceNames != "" && r.ResourceNames != "-" {
			resText += " [" + r.ResourceNames + "]"
		}
		line := fmt.Sprintf(" %s %s %s %s %s",
			padTrunc(r.Scope, scopeW),
			padTrunc(r.APIGroups, grpW),
			padTrunc(resText, resW),
			padTrunc(r.Verbs, verbW),
			padTrunc(r.Source, srcW),
		)
		if r.HighRisk {
			b.WriteString(lipgloss.NewStyle().Foreground(colorYellow).Bold(true).Render(line) + "\n")
		} else {
			b.WriteString(styleText.Render(line) + "\n")
		}
	}
	return b.String()
}

func (dv *detailView) buildEventsContent(width int) string {
	if len(dv.detail.Events) == 0 {
		return "\n  " + styleMuted.Render("暂无与该资源关联的 Kubernetes Events")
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
		return "\n  " + styleMuted.Render("该资源没有任何 Data 条目")
	}
	if dv.configKeyIdx >= len(entries) {
		dv.configKeyIdx = len(entries) - 1
	}
	if dv.configKeyIdx < 0 {
		dv.configKeyIdx = 0
	}

	leftW := minInt(maxInt(width/4, 22), 36)
	rightW := maxInt(width-leftW-3, 20)

	// Left: Key list
	var leftLines []string
	leftLines = append(leftLines, styleSubTitle.Render(padTrunc(" Keys (↑/↓ 切换)", leftW)))
	leftLines = append(leftLines, styleMuted.Render(strings.Repeat("─", leftW)))
	for i, e := range entries {
		if len(leftLines) >= height {
			break
		}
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

	// Right: Selected entry value
	sel := entries[dv.configKeyIdx]
	header := styleTitle.Render(" Key: " + sel.Key)
	if sel.IsSecret {
		if dv.revealSecret {
			header += "  " + stylePillWarn.Render("明文已显示 (按 b 隐藏)")
		} else {
			header += "  " + stylePillOff.Render("已脱敏 (按 b 显示 Base64 解码明文)")
		}
	}
	valText := format.FormatConfigEntry(sel, dv.revealSecret, "")
	if !dv.vpReady || dv.vp.Width != rightW || dv.vp.Height != maxInt(height-2, 2) {
		dv.vp = viewport.New(rightW, maxInt(height-2, 2))
		dv.vpReady = true
	}
	dv.vp.SetContent(valText)

	rightPanel := header + "\n" + styleMuted.Render(strings.Repeat("─", rightW)) + "\n" + dv.vp.View()
	divider := strings.Repeat(styleMuted.Render("│")+"\n", maxInt(height-1, 1)) + styleMuted.Render("│")

	return lipgloss.JoinHorizontal(lipgloss.Top, strings.Join(leftLines, "\n"), " ", divider, " ", rightPanel)
}

func (dv *detailView) renderRelationsTab(width, height int) string {
	rels := dv.detail.Relations
	if len(rels) == 0 {
		return "\n  " + styleMuted.Render("未检测到直接关联资源")
	}
	if dv.relationIdx >= len(rels) {
		dv.relationIdx = len(rels) - 1
	}
	if dv.relationIdx < 0 {
		dv.relationIdx = 0
	}
	var lines []string
	lines = append(lines, styleMuted.Render(" 选中任意关联资源按 Enter 直接穿透跳转："))
	lines = append(lines, " "+styleTableHeader.Render(padTrunc("关系", 20)+" "+padTrunc("类型", 16)+" "+padTrunc("目标资源", 34)+" 状态"))
	lines = append(lines, styleMuted.Render(strings.Repeat("─", width)))
	for i, r := range rels {
		if len(lines) >= height {
			break
		}
		target := r.Name
		if r.Namespace != "" {
			target = r.Namespace + "/" + r.Name
		}
		row := fmt.Sprintf(" %s %s %s %s",
			padTrunc(r.Relation, 20),
			padTrunc(string(r.Kind), 16),
			padTrunc(target, 34),
			padTrunc(r.Status, maxInt(width-76, 10)),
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
