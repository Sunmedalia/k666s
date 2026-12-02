package pages

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/bubbles/key"
	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	corev1 "k8s.io/api/core/v1"
	"k666s/internal/diag"
	"k666s/internal/format"
	"k666s/internal/k8s"
	"k666s/internal/rbac"
	"k666s/internal/tui/appctx"
	"k666s/internal/tui/keys"
	"k666s/internal/tui/styles"
)

// DetailTabKind identifies tabs inside DetailPage.
type DetailTabKind int

const (
	TabSummary DetailTabKind = iota
	TabConfig
	TabRules
	TabAttackPaths
	TabYAML
	TabEvents
	TabRelations
)

type detailTabDef struct {
	kind  DetailTabKind
	label string
}

// DetailPage displays structured inspection tabs (Summary, Config/Secret, Rules, YAML, Events, Relations).
type DetailPage struct {
	ctx             *appctx.Context
	detail          *k8s.ResourceDetail
	findings        []diag.Finding
	attackPaths     []*rbac.AttackPath
	subjectScore    *rbac.SubjectRiskScore
	workloadScore   *rbac.WorkloadRiskScore
	tabs            []detailTabDef
	activeTabIdx    int
	vp              viewport.Model
	vpReady         bool
	yaml            *YAMLPage
	configKeyIdx    int
	configKeyOffset int
	revealSecret    bool
	relationIdx     int
	relationOffset  int

	cachedDetail *k8s.ResourceDetail
	cachedTab    DetailTabKind
	cachedWidth  int
	cachedKeyIdx int
	cachedReveal bool

	width  int
	height int
}

func NewDetailPage(ctx *appctx.Context) *DetailPage {
	return &DetailPage{
		ctx:    ctx,
		yaml:   NewYAMLPage(ctx, false),
		width:  120,
		height: 33,
	}
}

func (dp *DetailPage) Init() tea.Cmd             { return nil }
func (dp *DetailPage) ID() string                { return "detail" }
func (dp *DetailPage) SetSize(w, h int)          { dp.width = w; dp.height = h }
func (dp *DetailPage) Detail() *k8s.ResourceDetail    { return dp.detail }
func (dp *DetailPage) AttackPaths() []*rbac.AttackPath { return dp.attackPaths }
func (dp *DetailPage) YAMLSubPage() *YAMLPage         { return dp.yaml }
func (dp *DetailPage) InvalidateRenderCache() {
	dp.cachedDetail = nil
	if dp.yaml != nil {
		dp.yaml.RefreshContent()
	}
}
func (dp *DetailPage) OnEnter(ctx *appctx.Context) tea.Cmd { dp.ctx = ctx; dp.yaml.ctx = ctx; return nil }
func (dp *DetailPage) OnLeave() tea.Cmd          { return nil }

func (dp *DetailPage) Title() string {
	if dp.detail == nil {
		return "Detail"
	}
	return dp.detail.Kind.DisplayName() + " " + dp.detail.Name
}

func (dp *DetailPage) Breadcrumb() string {
	if dp.detail == nil {
		return "Detail"
	}
	if dp.detail.Namespace != "" {
		return dp.detail.Namespace + "/" + dp.detail.Name
	}
	return dp.detail.Name
}

func (dp *DetailPage) CapturingInput() bool {
	return dp.ActiveTab() == TabYAML && dp.yaml.Searching()
}

func (dp *DetailPage) SetDetail(d *k8s.ResourceDetail, allFindings []diag.Finding) {
	dp.SetDetailWithRBAC(d, allFindings, nil)
}

func (dp *DetailPage) SetDetailWithRBAC(d *k8s.ResourceDetail, allFindings []diag.Finding, rbacRep *rbac.RBACReport) {
	dp.detail = d
	dp.configKeyIdx = 0
	dp.configKeyOffset = 0
	dp.revealSecret = false
	dp.relationIdx = 0
	dp.relationOffset = 0
	dp.cachedDetail = nil
	dp.findings = nil
	dp.attackPaths = nil
	dp.subjectScore = nil
	dp.workloadScore = nil
	if d != nil {
		for _, f := range allFindings {
			if f.Kind == d.Kind && f.Namespace == d.Namespace && f.Name == d.Name {
				dp.findings = append(dp.findings, f)
			}
		}
		dp.yaml.SetObject(d.Kind, d.Namespace, d.Name, d.RawObject)
		dp.yaml.SetResourceMeta(d.GVR, d.Namespaced, d.IsCRD)
		if rbacRep != nil {
			dp.matchRBACContext(d, rbacRep)
		}
	}

	dp.tabs = []detailTabDef{{kind: TabSummary, label: "Summary"}}
	if d != nil && len(d.ConfigEntries) > 0 {
		lbl := "Config"
		if d.Kind == k8s.KindSecrets {
			lbl = "Secret Data"
		}
		dp.tabs = append(dp.tabs, detailTabDef{kind: TabConfig, label: lbl})
	}
	isRBACObj := d != nil && isRBACTableKind(d.Kind)
	if d != nil && (len(d.Rules) > 0 || d.Kind == k8s.KindServiceAccounts || d.Kind == k8s.KindRoles || d.Kind == k8s.KindClusterRoles) {
		lbl := fmt.Sprintf("Rules (%d)", len(d.Rules))
		if d.Kind == k8s.KindServiceAccounts {
			lbl = fmt.Sprintf("Effective Rules (%d)", len(d.Rules))
		}
		dp.tabs = append(dp.tabs, detailTabDef{kind: TabRules, label: lbl})
	}
	if isRBACObj {
		dp.tabs = append(dp.tabs, detailTabDef{kind: TabAttackPaths, label: fmt.Sprintf("Attack Paths (%d)", len(dp.attackPaths))})
	}
	dp.tabs = append(dp.tabs,
		detailTabDef{kind: TabYAML, label: "YAML"},
		detailTabDef{kind: TabEvents, label: fmt.Sprintf("Events (%d)", lenSafeEvents(d))},
		detailTabDef{kind: TabRelations, label: fmt.Sprintf("Relations (%d)", lenSafeRels(d))},
	)
	if !isRBACObj && len(dp.attackPaths) > 0 {
		dp.tabs = append(dp.tabs, detailTabDef{kind: TabAttackPaths, label: fmt.Sprintf("Attack Paths (%d)", len(dp.attackPaths))})
	}

	dp.activeTabIdx = 0
	if d != nil && (d.Kind == k8s.KindConfigMaps || d.Kind == k8s.KindSecrets) && len(d.ConfigEntries) > 0 {
		dp.activeTabIdx = 1
	} else if d != nil && (d.Kind == k8s.KindRoles || d.Kind == k8s.KindClusterRoles) && len(d.Rules) > 0 {
		for i, tb := range dp.tabs {
			if tb.kind == TabRules {
				dp.activeTabIdx = i
				break
			}
		}
	}
	if dp.vpReady {
		dp.vp.GotoTop()
	}
}

func (dp *DetailPage) matchRBACContext(d *k8s.ResourceDetail, rep *rbac.RBACReport) {
	if d == nil || rep == nil {
		return
	}
	for _, p := range rep.Paths {
		for _, n := range p.Nodes {
			if n == nil {
				continue
			}
			if n.ResourceKind == d.Kind && n.Name == d.Name && (!d.Kind.IsNamespaced() || n.Namespace == d.Namespace) {
				dp.attackPaths = append(dp.attackPaths, p)
				break
			}
			if d.Kind == k8s.KindPods && n.Kind == rbac.NodeWorkload && n.Namespace == d.Namespace {
				matched := false
				for _, sp := range n.SamplePods {
					if sp == d.Name {
						dp.attackPaths = append(dp.attackPaths, p)
						matched = true
						break
					}
				}
				if matched {
					break
				}
			}
		}
	}
	if d.Kind == k8s.KindServiceAccounts {
		for i := range rep.SubjectScores {
			sc := rep.SubjectScores[i]
			if sc.Subject.Namespace == d.Namespace && sc.Subject.Name == d.Name {
				cp := sc
				dp.subjectScore = &cp
				break
			}
		}
	} else {
		for i := range rep.WorkloadScores {
			ws := rep.WorkloadScores[i]
			matched := ws.Namespace == d.Namespace && ws.Name == d.Name
			if !matched && ws.Namespace == d.Namespace {
				for _, sp := range ws.SamplePods {
					if sp == d.Name {
						matched = true
						break
					}
				}
			}
			if matched {
				cp := ws
				dp.workloadScore = &cp
				break
			}
		}
	}
}

func (dp *DetailPage) ActiveTab() DetailTabKind {
	if dp.activeTabIdx >= 0 && dp.activeTabIdx < len(dp.tabs) {
		return dp.tabs[dp.activeTabIdx].kind
	}
	return TabSummary
}

func (dp *DetailPage) NextTab(delta int) {
	if len(dp.tabs) == 0 {
		return
	}
	dp.activeTabIdx = (dp.activeTabIdx + delta + len(dp.tabs)) % len(dp.tabs)
	if dp.vpReady {
		dp.vp.GotoTop()
	}
}

func (dp *DetailPage) SelectedRelation() *k8s.ResourceRef {
	if dp.detail == nil || dp.relationIdx < 0 || dp.relationIdx >= len(dp.detail.Relations) {
		return nil
	}
	r := dp.detail.Relations[dp.relationIdx]
	return &r
}

func (dp *DetailPage) HelpBindings(readOnly bool) []key.Binding {
	var kind k8s.ResourceKind
	if dp.detail != nil {
		kind = dp.detail.Kind
	}
	tab := dp.ActiveTab()
	h := []key.Binding{
		keys.Hint("h/l", "SwitchTab"),
		keys.Hint("j/k", "Scroll"),
	}
	if tab == TabConfig {
		h = append(h, keys.Hint("b", "RevealSecret"))
	}
	if tab == TabYAML {
		h = append(h, keys.Hint("m", "Compact"), keys.Hint("/", "Search"))
		if !readOnly {
			h = append(h, keys.Hint("E", "Edit"))
		}
	}
	if tab == TabRelations {
		h = append(h, keys.Hint("Enter", "Jump"))
	}
	if kind.SupportsLogs() {
		h = append(h, keys.Hint("L", "Logs"))
	}
	if kind == k8s.KindPods && !readOnly {
		h = append(h, keys.Hint("x", "Exec"))
	}
	if kind == k8s.KindServiceAccounts {
		if !readOnly {
			h = append(h, keys.Hint("B", "BindRole"), keys.Hint("T", "Token"))
		}
		h = append(h, keys.Hint("I", "Can-I"))
	} else if kind == k8s.KindRoles || kind == k8s.KindClusterRoles || kind == k8s.KindRoleBindings || kind == k8s.KindClusterRoleBindings {
		h = append(h, keys.Hint("I", "Can-I"))
	}
	h = append(h, keys.Hint("Esc", "Back"))
	return h
}

func (dp *DetailPage) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	km, ok := msg.(tea.KeyMsg)
	if !ok {
		return dp, nil
	}
	if dp.ActiveTab() == TabYAML && dp.yaml.Searching() {
		return dp, dp.yaml.HandleSearchKey(km)
	}

	k := km.String()
	switch k {
	case "esc":
		return dp, appctx.EmitCmd(dp.ctx, appctx.PopPageMsg{})
	case "tab", "right", "l":
		dp.NextTab(1)
		return dp, nil
	case "shift+tab", "left", "h":
		dp.NextTab(-1)
		return dp, nil
	case "L":
		if dp.detail != nil && dp.detail.Kind.SupportsLogs() {
			d := dp.detail
			return dp, appctx.EmitCmd(dp.ctx, appctx.OpenLogsMsg{Kind: d.Kind, Namespace: d.Namespace, Name: d.Name})
		}
	case "x":
		if dp.detail != nil && dp.detail.Kind == k8s.KindPods {
			if dp.ctx != nil && dp.ctx.IsReadOnly() {
				return dp, toastCmd(dp.ctx, k8s.ErrReadOnly.Error(), true)
			}
			d := dp.detail
			return dp, appctx.EmitCmd(dp.ctx, appctx.OpenExecMsg{Kind: d.Kind, Namespace: d.Namespace, Name: d.Name})
		}
	case "B":
		if dp.detail != nil && dp.detail.Kind == k8s.KindServiceAccounts {
			if dp.ctx != nil && dp.ctx.IsReadOnly() {
				return dp, toastCmd(dp.ctx, k8s.ErrReadOnly.Error(), true)
			}
			d := dp.detail
			return dp, appctx.EmitCmd(dp.ctx, appctx.OpenBindSAModalMsg{SANamespace: d.Namespace, SAName: d.Name})
		}
	case "T":
		if dp.detail != nil && dp.detail.Kind == k8s.KindServiceAccounts {
			if dp.ctx != nil && dp.ctx.IsReadOnly() {
				return dp, toastCmd(dp.ctx, k8s.ErrReadOnly.Error(), true)
			}
			d := dp.detail
			return dp, appctx.EmitCmd(dp.ctx, appctx.IssueSATokenMsg{Namespace: d.Namespace, Name: d.Name})
		}
	case "I":
		if dp.detail != nil && dp.detail.Kind == k8s.KindServiceAccounts {
			d := dp.detail
			return dp, appctx.EmitCmd(dp.ctx, appctx.OpenCanIModalMsg{SANamespace: d.Namespace, SAName: d.Name, DefaultNS: d.Namespace})
		}
		ns := "default"
		if dp.ctx != nil {
			ns = dp.ctx.Namespace
		}
		return dp, appctx.EmitCmd(dp.ctx, appctx.OpenCanIModalMsg{DefaultNS: ns})
	case "W":
		ns := "all"
		if dp.detail != nil && dp.detail.Namespace != "" {
			ns = dp.detail.Namespace
		} else if dp.ctx != nil && dp.ctx.Namespace != "" {
			ns = dp.ctx.Namespace
		}
		return dp, appctx.EmitCmd(dp.ctx, appctx.OpenWhoCanModalMsg{DefaultNS: ns})
	case "G":
		// Keep 'G' as GotoBottom() on YAML/Events tabs; open Least-Privilege Policy Preview on RBAC summary/rules/paths tabs.
		if dp.detail != nil && isRBACTableKind(dp.detail.Kind) && dp.ActiveTab() != TabYAML && dp.ActiveTab() != TabEvents {
			return dp, appctx.EmitCmd(dp.ctx, appctx.OpenPolicyPreviewMsg{Detail: dp.detail})
		}
	}

	switch dp.ActiveTab() {
	case TabYAML:
		_, cmd := dp.yaml.Update(km)
		return dp, cmd
	case TabConfig:
		switch k {
		case "b":
			dp.revealSecret = !dp.revealSecret
		case "j", "down":
			if dp.detail != nil && len(dp.detail.ConfigEntries) > 0 {
				dp.configKeyIdx = (dp.configKeyIdx + 1) % len(dp.detail.ConfigEntries)
				if dp.vpReady {
					dp.vp.GotoTop()
				}
			}
		case "k", "up":
			if dp.detail != nil && len(dp.detail.ConfigEntries) > 0 {
				n := len(dp.detail.ConfigEntries)
				dp.configKeyIdx = (dp.configKeyIdx - 1 + n) % n
				if dp.vpReady {
					dp.vp.GotoTop()
				}
			}
		case "pgup", "pgdown":
			var cmd tea.Cmd
			dp.vp, cmd = dp.vp.Update(msg)
			return dp, cmd
		}
	case TabRelations:
		switch k {
		case "j", "down":
			if dp.detail != nil && len(dp.detail.Relations) > 0 {
				dp.relationIdx = (dp.relationIdx + 1) % len(dp.detail.Relations)
			}
		case "k", "up":
			if dp.detail != nil && len(dp.detail.Relations) > 0 {
				n := len(dp.detail.Relations)
				dp.relationIdx = (dp.relationIdx - 1 + n) % n
			}
		case "enter":
			if rel := dp.SelectedRelation(); rel != nil {
				return dp, appctx.EmitCmd(dp.ctx, appctx.JumpRelationMsg{Ref: rel})
			}
		}
	default:
		switch k {
		case "g":
			dp.vp.GotoTop()
		case "G":
			dp.vp.GotoBottom()
		default:
			var cmd tea.Cmd
			dp.vp, cmd = dp.vp.Update(msg)
			return dp, cmd
		}
	}
	return dp, nil
}

func (dp *DetailPage) View() string {
	readOnly := dp.ctx != nil && dp.ctx.IsReadOnly()
	innerW := dp.width - 2
	innerH := dp.height - 2
	if innerW < 24 || innerH < 8 {
		return ""
	}
	if dp.detail == nil {
		return styles.PanelFocus.Width(innerW).Height(innerH).Render(styles.Muted.Render("  Loading resource details..."))
	}

	id := dp.detail.Name
	if dp.detail.Namespace != "" {
		id = dp.detail.Namespace + "/" + dp.detail.Name
	}
	titleLeft := styles.Title.Render(fmt.Sprintf(" %s  %s", dp.detail.Kind.DisplayName(), id)) +
		"  " + styles.HealthStyle(dp.detail.Health).Render("● "+dp.detail.Status)

	var tabParts []string
	for i, tb := range dp.tabs {
		if i == dp.activeTabIdx {
			tabParts = append(tabParts, styles.TabActive.Render(tb.label))
		} else {
			tabParts = append(tabParts, styles.TabInactive.Render(tb.label))
		}
	}
	tabBar := " " + strings.Join(tabParts, " ")

	bodyH := styles.MaxInt(innerH-4, 4)
	var body string
	switch dp.ActiveTab() {
	case TabYAML:
		body = dp.yaml.RenderEmbedded(innerW+2, bodyH+2, false, readOnly)
	case TabConfig:
		body = dp.renderConfigTab(innerW, bodyH)
	case TabRelations:
		body = dp.renderRelationsTab(innerW, bodyH)
	default:
		vpW := styles.MaxInt(innerW-2, 20)
		if !dp.vpReady {
			dp.vp = viewport.New(vpW, bodyH)
			dp.vpReady = true
			dp.cachedDetail = nil
		} else {
			dp.vp.Width = vpW
			dp.vp.Height = bodyH
		}
		curTab := dp.ActiveTab()
		if dp.cachedDetail != dp.detail || dp.cachedTab != curTab || dp.cachedWidth != vpW {
			content := dp.buildSummaryOrEventsContent(vpW)
			dp.vp.SetContent(content)
			dp.cachedDetail = dp.detail
			dp.cachedTab = curTab
			dp.cachedWidth = vpW
		}
		body = dp.vp.View()
	}

	full := titleLeft + "\n" + tabBar + "\n" + styles.Muted.Render(strings.Repeat("─", innerW)) + "\n" + body
	return styles.PanelFocus.Width(innerW).Height(innerH).Render(full)
}

func (dp *DetailPage) buildSummaryOrEventsContent(width int) string {
	if dp.ActiveTab() == TabEvents {
		return dp.buildEventsContent(width)
	}
	if dp.ActiveTab() == TabRules {
		return dp.buildRulesContent(width)
	}
	if dp.ActiveTab() == TabAttackPaths {
		return dp.buildAttackPathsContent(width)
	}
	var b strings.Builder

	if len(dp.findings) > 0 {
		b.WriteString(styles.Err.Render(fmt.Sprintf(" ▲ Diagnostic Alerts (%d)", len(dp.findings))))
		b.WriteString("\n")
		for _, f := range dp.findings {
			sevSt := styleForDiagSeverity(f.Severity).Bold(true)
			badge := "[" + f.Severity.String() + "]"
			if f.RuleID != "" {
				badge += " " + f.RuleID
			}
			if f.Pillar != "" {
				badge += " [" + string(f.Pillar) + "]"
			}
			b.WriteString(fmt.Sprintf("   %s %s %s\n", sevSt.Render(badge), styles.Muted.Render(f.Category), styles.Text.Bold(true).Render(f.Title)))
			b.WriteString(fmt.Sprintf("   %s %s\n", styles.SubTitle.Render("Root Cause:"), f.RootCause))
			if len(f.Evidence) > 0 {
				b.WriteString(fmt.Sprintf("   %s %s\n", styles.Muted.Render("Evidence:  "), strings.Join(f.Evidence, " | ")))
			}
			b.WriteString(fmt.Sprintf("   %s %s\n", styles.OK.Render("Suggestion:"), f.Suggestion))
			if f.Explanation != nil && f.Explanation.Summary != "" {
				b.WriteString(fmt.Sprintf("   %s %s\n", styles.TabActive.Render("AI Explain:"), f.Explanation.Summary))
			}
			b.WriteString("\n")
		}
	}

	for _, sec := range dp.detail.Sections {
		if len(sec.Items) == 0 {
			continue
		}
		b.WriteString(styles.SubTitle.Render(" " + sec.Title))
		b.WriteString("\n")
		for _, kv := range sec.Items {
			valStyle := styles.Text
			if kv.Level != k8s.HealthOK {
				valStyle = styles.HealthStyle(kv.Level)
			}
			b.WriteString(fmt.Sprintf("   %s %s\n",
				styles.Muted.Render(styles.PadTrunc(kv.Key+":", 18)),
				valStyle.Render(kv.Value),
			))
		}
		b.WriteString("\n")
	}

	if len(dp.detail.Containers) > 0 {
		b.WriteString(styles.SubTitle.Render(" Containers"))
		b.WriteString("  " + styles.Muted.Render("(l: Logs | x: Exec Shell)"))
		b.WriteString("\n")
		for _, c := range dp.detail.Containers {
			role := ""
			if c.IsInit {
				role = "[Init] "
			}
			state := c.State
			if c.StateReason != "" {
				state += " (" + c.StateReason + ")"
			}
			b.WriteString(fmt.Sprintf("   %s %s  %s  Restarts:%d\n",
				styles.HealthStyle(c.Health).Render("● "+role+c.Name),
				styles.Muted.Render(c.Image),
				styles.HealthStyle(c.Health).Render(state),
				c.Restarts,
			))
			b.WriteString(fmt.Sprintf("     CPU Req/Lim: %s/%s   Mem Req/Lim: %s/%s",
				c.CPURequest, c.CPULimit, c.MemRequest, c.MemLimit))
			if c.LastReason != "" {
				b.WriteString("   " + styles.Err.Render(fmt.Sprintf("LastTermination: %s (Exit %d)", c.LastReason, c.LastExitCode)))
			}
			b.WriteString("\n")
			if len(c.Command) > 0 {
				for _, line := range styles.WrapLabeledField("     Command: ", styles.FormatShellSlice(c.Command), width, styles.Muted, styles.Text) {
					b.WriteString(line + "\n")
				}
			}
			if len(c.Args) > 0 {
				for _, line := range styles.WrapLabeledField("     Args:    ", styles.FormatShellSlice(c.Args), width, styles.Muted, styles.Text) {
					b.WriteString(line + "\n")
				}
			}
			if c.StateMessage != "" {
				b.WriteString("     " + styles.Warn.Render("Message: "+c.StateMessage) + "\n")
			}
		}
		b.WriteString("\n")
	}

	if len(dp.detail.Events) > 0 {
		b.WriteString(styles.SubTitle.Render(fmt.Sprintf(" Recent Events (%d)", len(dp.detail.Events))))
		b.WriteString("\n")
		limit := styles.MinInt(len(dp.detail.Events), 6)
		for i := 0; i < limit; i++ {
			ev := dp.detail.Events[i]
			evStyle := styles.Text
			if ev.Type == corev1.EventTypeWarning {
				evStyle = styles.Warn
			}
			b.WriteString(fmt.Sprintf("   %s %s %s\n",
				styles.Muted.Render(styles.PadTrunc(k8s.ShortAge(k8s.EventTime(&ev)), 5)),
				evStyle.Render(styles.PadTrunc(ev.Reason, 20)),
				evStyle.Render(strings.ReplaceAll(ev.Message, "\n", " ")),
			))
		}
	}

	return b.String()
}

func (dp *DetailPage) buildRulesContent(width int) string {
	if dp.detail == nil || len(dp.detail.Rules) == 0 {
		msg := "No RBAC policy rules defined"
		if dp.detail != nil && dp.detail.Kind == k8s.KindServiceAccounts {
			msg = "This ServiceAccount has no Role/ClusterRole bindings (press 'B' to bind a role, or 'I' to run Can-I)"
		}
		return "\n  " + styles.Muted.Render(msg)
	}

	var b strings.Builder
	b.WriteString(" " + styles.Muted.Render("High-risk rules (* wildcard, escalate/impersonate) are highlighted in yellow | Press 'I' for Can-I check") + "\n")
	scopeW := 12
	grpW := 14
	resW := 24
	verbW := 28
	srcW := styles.MaxInt(width-scopeW-grpW-resW-verbW-6, 16)

	b.WriteString(" " + styles.TableHeader.Render(
		styles.PadTrunc("SCOPE", scopeW)+" "+
			styles.PadTrunc("API-GROUP", grpW)+" "+
			styles.PadTrunc("RESOURCES", resW)+" "+
			styles.PadTrunc("VERBS", verbW)+" "+
			styles.PadTrunc("SOURCE", srcW),
	) + "\n")
	b.WriteString(styles.Muted.Render(strings.Repeat("─", styles.MaxInt(width, 20))) + "\n")

	for _, r := range dp.detail.Rules {
		resText := r.Resources
		if r.ResourceNames != "" && r.ResourceNames != "-" {
			resText += " [" + r.ResourceNames + "]"
		}
		line := fmt.Sprintf(" %s %s %s %s %s",
			styles.PadTrunc(r.Scope, scopeW),
			styles.PadTrunc(r.APIGroups, grpW),
			styles.PadTrunc(resText, resW),
			styles.PadTrunc(r.Verbs, verbW),
			styles.PadTrunc(r.Source, srcW),
		)
		if r.HighRisk {
			b.WriteString(lipgloss.NewStyle().Foreground(styles.ColorYellow).Bold(true).Render(line) + "\n")
		} else {
			b.WriteString(styles.Text.Render(line) + "\n")
		}
	}
	return b.String()
}

func (dp *DetailPage) buildAttackPathsContent(width int) string {
	var b strings.Builder
	if dp.subjectScore != nil {
		sc := dp.subjectScore
		b.WriteString(fmt.Sprintf(" %s  %s  %s\n",
			styles.Title.Render(fmt.Sprintf("Subject Risk Score: %d/100 [%s]", sc.Score, sc.Severity.String())),
			styles.Muted.Render(fmt.Sprintf("Paths: %d", sc.PathCount)),
			styles.Muted.Render("Sinks: "+strings.Join(sc.ReachableSinks, ", ")),
		))
		for _, f := range sc.Breakdown {
			b.WriteString(fmt.Sprintf("   %s %s %s\n",
				styles.SubTitle.Render(styles.PadTrunc(f.Name, 18)),
				styles.Warn.Render(styles.PadTrunc(f.Impact, 7)),
				styles.Text.Render(f.Detail),
			))
		}
		b.WriteString("\n")
	} else if dp.workloadScore != nil {
		ws := dp.workloadScore
		b.WriteString(fmt.Sprintf(" %s  %s\n",
			styles.Title.Render(fmt.Sprintf("Workload Joint Risk Score: %d/100 [%s]", ws.Score, ws.Severity.String())),
			styles.Muted.Render("Sinks: "+strings.Join(ws.ReachableSinks, ", ")),
		))
		for _, f := range ws.Breakdown {
			b.WriteString(fmt.Sprintf("   %s %s %s\n",
				styles.SubTitle.Render(styles.PadTrunc(f.Name, 18)),
				styles.Warn.Render(styles.PadTrunc(f.Impact, 7)),
				styles.Text.Render(f.Detail),
			))
		}
		b.WriteString("\n")
	}

	if len(dp.attackPaths) == 0 {
		b.WriteString("\n  " + styles.OK.Render("OK: This resource does not participate in any detected privilege escalation attack paths."))
		b.WriteString("\n  " + styles.Muted.Render("Press 'W' for Who-Can lookup or 'G' to generate least-privilege YAML."))
		return b.String()
	}

	b.WriteString(" " + styles.Title.Render(fmt.Sprintf("Participating Attack Paths (%d)", len(dp.attackPaths))) +
		"  " + styles.Muted.Render("(G: Gen Least-Privilege YAML | W: Who-Can)") + "\n")
	b.WriteString(styles.Muted.Render(strings.Repeat("─", styles.MaxInt(width, 20))) + "\n")
	for i, ap := range dp.attackPaths {
		if i >= 12 {
			b.WriteString(styles.Muted.Render(fmt.Sprintf("  ... (%d more path(s); open RBAC Audit for full view)\n", len(dp.attackPaths)-12)))
			break
		}
		b.WriteString(fmt.Sprintf(" %s  %s -> %s  %s\n",
			styleForRBACSeverity(ap.Severity).Bold(true).Render(fmt.Sprintf("[%s %d/100]", shortRBACSevLabel(ap.Severity), ap.Score)),
			styles.Text.Render(ap.Entry.DisplayName()),
			styles.Err.Render(ap.Sink.ID),
			styles.Muted.Render("("+strings.Join(ap.KeyPrimitives, " -> ")+")"),
		))
		for hi, n := range ap.Nodes {
			if hi == 0 {
				b.WriteString("    [1] " + styles.Text.Render(n.DisplayName()) + "\n")
			} else {
				e := ap.Edges[hi-1]
				b.WriteString(fmt.Sprintf("      └─(%s %s)─> [%d] %s\n", e.Kind, e.RuleID, hi+1, n.DisplayName()))
			}
		}
		b.WriteString("\n")
	}
	return b.String()
}

func (dp *DetailPage) buildEventsContent(width int) string {
	if len(dp.detail.Events) == 0 {
		return "\n  " + styles.Muted.Render("No Kubernetes Events found for this resource")
	}
	var b strings.Builder
	b.WriteString(" " + styles.TableHeader.Render(styles.PadTrunc("AGE", 6)+" "+styles.PadTrunc("TYPE", 9)+" "+styles.PadTrunc("COUNT", 6)+" "+styles.PadTrunc("REASON", 20)+" MESSAGE") + "\n")
	b.WriteString(styles.Muted.Render(strings.Repeat("─", styles.MaxInt(width, 20))) + "\n")
	for _, ev := range dp.detail.Events {
		st := styles.Text
		if ev.Type == corev1.EventTypeWarning {
			st = styles.Warn
		}
		cnt := ev.Count
		if cnt == 0 {
			cnt = 1
		}
		b.WriteString(" " + st.Render(fmt.Sprintf("%s %s %s %s %s",
			styles.PadTrunc(k8s.ShortAge(k8s.EventTime(&ev)), 6),
			styles.PadTrunc(ev.Type, 9),
			styles.PadTrunc(fmt.Sprintf("%d", cnt), 6),
			styles.PadTrunc(ev.Reason, 20),
			strings.ReplaceAll(ev.Message, "\n", " "),
		)) + "\n")
	}
	return b.String()
}

func (dp *DetailPage) renderConfigTab(width, height int) string {
	entries := dp.detail.ConfigEntries
	if len(entries) == 0 {
		return "\n  " + styles.Muted.Render("No Data entries found")
	}
	if dp.configKeyIdx >= len(entries) {
		dp.configKeyIdx = len(entries) - 1
	}
	if dp.configKeyIdx < 0 {
		dp.configKeyIdx = 0
	}

	leftW := styles.MinInt(styles.MaxInt(width/4, 22), 36)
	rightW := styles.MaxInt(width-leftW-3, 20)

	var leftLines []string
	leftLines = append(leftLines, styles.SubTitle.Render(styles.PadTrunc(" Keys (Up/Down)", leftW)))
	leftLines = append(leftLines, styles.Muted.Render(strings.Repeat("─", leftW)))
	keyListH := styles.MaxInt(height-2, 1)
	if dp.configKeyIdx < dp.configKeyOffset {
		dp.configKeyOffset = dp.configKeyIdx
	}
	if dp.configKeyIdx >= dp.configKeyOffset+keyListH {
		dp.configKeyOffset = dp.configKeyIdx - keyListH + 1
	}
	if dp.configKeyOffset < 0 {
		dp.configKeyOffset = 0
	}
	endKey := styles.MinInt(len(entries), dp.configKeyOffset+keyListH)
	for i := dp.configKeyOffset; i < endKey; i++ {
		e := entries[i]
		tag := fmt.Sprintf(" (%dB)", len(e.RawBytes))
		row := styles.PadTrunc(" "+e.Key+tag, leftW)
		if i == dp.configKeyIdx {
			leftLines = append(leftLines, styles.SelectedRow.Render(row))
		} else {
			leftLines = append(leftLines, styles.Text.Render(row))
		}
	}
	for len(leftLines) < height {
		leftLines = append(leftLines, strings.Repeat(" ", leftW))
	}

	sel := entries[dp.configKeyIdx]
	header := styles.Title.Render(" Key: " + sel.Key)
	if sel.IsSecret {
		if dp.revealSecret {
			header += "  " + styles.PillWarn.Render("PLAINTEXT (press 'b' to mask)")
		} else {
			header += "  " + styles.PillOff.Render("MASKED (press 'b' to decode base64)")
		}
	}
	vpH := styles.MaxInt(height-2, 2)
	if !dp.vpReady {
		dp.vp = viewport.New(rightW, vpH)
		dp.vpReady = true
		dp.cachedDetail = nil
	} else {
		dp.vp.Width = rightW
		dp.vp.Height = vpH
	}
	if dp.cachedDetail != dp.detail || dp.cachedTab != TabConfig || dp.cachedWidth != rightW || dp.cachedKeyIdx != dp.configKeyIdx || dp.cachedReveal != dp.revealSecret {
		valText := format.FormatConfigEntry(sel, dp.revealSecret, "")
		dp.vp.SetContent(valText)
		dp.cachedDetail = dp.detail
		dp.cachedTab = TabConfig
		dp.cachedWidth = rightW
		dp.cachedKeyIdx = dp.configKeyIdx
		dp.cachedReveal = dp.revealSecret
	}

	rightPanel := header + "\n" + styles.Muted.Render(strings.Repeat("─", rightW)) + "\n" + dp.vp.View()
	divider := strings.Repeat(styles.Muted.Render("│")+"\n", styles.MaxInt(height-1, 1)) + styles.Muted.Render("│")

	return lipgloss.JoinHorizontal(lipgloss.Top, strings.Join(leftLines, "\n"), " ", divider, " ", rightPanel)
}

func (dp *DetailPage) renderRelationsTab(width, height int) string {
	rels := dp.detail.Relations
	if len(rels) == 0 {
		return "\n  " + styles.Muted.Render("No directly related resources found")
	}
	if dp.relationIdx >= len(rels) {
		dp.relationIdx = len(rels) - 1
	}
	if dp.relationIdx < 0 {
		dp.relationIdx = 0
	}
	var lines []string
	lines = append(lines, styles.Muted.Render(" Select any related resource and press Enter to jump directly:"))
	lines = append(lines, " "+styles.TableHeader.Render(styles.PadTrunc("RELATION", 20)+" "+styles.PadTrunc("KIND", 18)+" "+styles.PadTrunc("TARGET", 34)+" STATUS"))
	lines = append(lines, styles.Muted.Render(strings.Repeat("─", width)))

	relListH := styles.MaxInt(height-3, 1)
	if dp.relationIdx < dp.relationOffset {
		dp.relationOffset = dp.relationIdx
	}
	if dp.relationIdx >= dp.relationOffset+relListH {
		dp.relationOffset = dp.relationIdx - relListH + 1
	}
	if dp.relationOffset < 0 {
		dp.relationOffset = 0
	}
	endRel := styles.MinInt(len(rels), dp.relationOffset+relListH)
	for i := dp.relationOffset; i < endRel; i++ {
		r := rels[i]
		target := r.Name
		if r.Namespace != "" {
			target = r.Namespace + "/" + r.Name
		}
		row := fmt.Sprintf(" %s %s %s %s",
			styles.PadTrunc(r.Relation, 20),
			styles.PadTrunc(string(r.Kind), 18),
			styles.PadTrunc(target, 34),
			styles.PadTrunc(r.Status, styles.MaxInt(width-78, 10)),
		)
		if i == dp.relationIdx {
			lines = append(lines, styles.SelectedRow.Render(row))
		} else {
			lines = append(lines, styles.HealthStyle(r.Health).Render(row))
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
