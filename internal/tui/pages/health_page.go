package pages

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"k666s/internal/diag"
	"k666s/internal/format"
	"k666s/internal/k8s"
	"k666s/internal/tui/appctx"
	"k666s/internal/tui/keys"
	"k666s/internal/tui/styles"
)

// HealthTabKind identifies the 4 Health Diagnostics sub-tabs.
type HealthTabKind int

const (
	HealthTabFindings HealthTabKind = iota
	HealthTabScorecard
	HealthTabCorrelations
	HealthTabSuppressed
)

var healthTabLabels = []string{
	"Findings",
	"Scorecard",
	"Correlations",
	"Suppressed",
}

var healthSevFilterLabels = []string{"All", "Critical", "Warning+", "Info"}

var healthPillarFilters = []struct {
	label  string
	pillar diag.Pillar
}{
	{"All", ""},
	{"Availability", diag.PillarAvailability},
	{"Reliability", diag.PillarReliability},
	{"Efficiency", diag.PillarEfficiency},
	{"Network", diag.PillarNetwork},
	{"Security", diag.PillarSecurity},
}

var healthProfileOrder = []diag.Profile{
	diag.ProfileTriage,
	diag.ProfileAudit,
	diag.ProfileStrict,
}

// HealthPage is the modular 4-tab Health Diagnostics workspace (Findings, Scorecard, Correlations, Suppressed).
type HealthPage struct {
	ctx          *appctx.Context
	report       *diag.Report
	activeTab    HealthTabKind
	profile      diag.Profile
	tier2Loaded  bool
	tier2Loading bool

	search       string
	searching    bool
	sevFilter    int
	pillarFilter int

	filtered []diag.Finding
	cursors  [4]int
	offsets  [4]int

	width   int
	height  int
	focused bool
}

func NewHealthPage(ctx *appctx.Context) *HealthPage {
	return &HealthPage{
		ctx:     ctx,
		profile: diag.ProfileTriage, // Low-noise Triage default in TUI; press 'P' for Audit/Strict
		focused: true,
		width:   96,
		height:  30,
	}
}

func (hp *HealthPage) Init() tea.Cmd             { return nil }
func (hp *HealthPage) ID() string                { return "health" }
func (hp *HealthPage) Title() string             { return "Health Diagnostics" }
func (hp *HealthPage) Breadcrumb() string        { return "Health" }
func (hp *HealthPage) SetSize(w, h int)          { hp.width = w; hp.height = h }
func (hp *HealthPage) SetFocused(f bool)         { hp.focused = f }
func (hp *HealthPage) CapturingInput() bool      { return hp.searching }
func (hp *HealthPage) OnEnter(ctx *appctx.Context) tea.Cmd { hp.ctx = ctx; return nil }
func (hp *HealthPage) OnLeave() tea.Cmd          { return nil }

func (hp *HealthPage) ActiveTab() HealthTabKind   { return hp.activeTab }
func (hp *HealthPage) SetActiveTab(t HealthTabKind) { hp.activeTab = t }
func (hp *HealthPage) Profile() diag.Profile      { return hp.profile }
func (hp *HealthPage) SetProfile(p diag.Profile)  { hp.profile = p }
func (hp *HealthPage) Tier2Loaded() bool          { return hp.tier2Loaded }
func (hp *HealthPage) SetTier2Loaded(v bool)      { hp.tier2Loaded = v }
func (hp *HealthPage) Tier2Loading() bool         { return hp.tier2Loading }
func (hp *HealthPage) SetTier2Loading(v bool)     { hp.tier2Loading = v }
func (hp *HealthPage) Filtered() []diag.Finding   { return hp.filtered }
func (hp *HealthPage) SevFilter() int             { return hp.sevFilter }
func (hp *HealthPage) PillarFilter() int          { return hp.pillarFilter }
func (hp *HealthPage) Report() *diag.Report       { return hp.report }

func (hp *HealthPage) SetReport(rep *diag.Report) {
	hp.report = rep
	hp.applyFilter()
	hp.clampCursors()
}

func (hp *HealthPage) applyFilter() {
	if hp.report == nil {
		hp.filtered = nil
		hp.cursors[HealthTabFindings] = 0
		hp.offsets[HealthTabFindings] = 0
		return
	}
	q := strings.ToLower(strings.TrimSpace(hp.search))
	wantPillar := healthPillarFilters[hp.pillarFilter%len(healthPillarFilters)].pillar

	out := make([]diag.Finding, 0, len(hp.report.Findings))
	for _, f := range hp.report.Findings {
		switch hp.sevFilter {
		case 1:
			if f.Severity != diag.SeverityCritical {
				continue
			}
		case 2:
			if f.Severity > diag.SeverityWarning {
				continue
			}
		case 3:
			if f.Severity != diag.SeverityInfo {
				continue
			}
		}
		if wantPillar != "" && f.Pillar != wantPillar {
			continue
		}
		if q != "" {
			hay := strings.ToLower(f.RuleID + " " + string(f.Pillar) + " " + f.Category + " " + f.Namespace + " " + f.Name + " " + f.Title + " " + f.RootCause + " " + f.Container)
			if !strings.Contains(hay, q) {
				continue
			}
		}
		out = append(out, f)
	}
	hp.filtered = out
	hp.clampCursors()
}

func (hp *HealthPage) CycleSeverityFilter() string {
	hp.sevFilter = (hp.sevFilter + 1) % len(healthSevFilterLabels)
	hp.cursors[HealthTabFindings] = 0
	hp.offsets[HealthTabFindings] = 0
	hp.applyFilter()
	return healthSevFilterLabels[hp.sevFilter]
}

func (hp *HealthPage) CyclePillarFilter() string {
	hp.pillarFilter = (hp.pillarFilter + 1) % len(healthPillarFilters)
	hp.cursors[HealthTabFindings] = 0
	hp.offsets[HealthTabFindings] = 0
	hp.applyFilter()
	return healthPillarFilters[hp.pillarFilter].label
}

func (hp *HealthPage) CycleProfile() diag.Profile {
	idx := 0
	for i, p := range healthProfileOrder {
		if p == hp.profile {
			idx = i
			break
		}
	}
	hp.profile = healthProfileOrder[(idx+1)%len(healthProfileOrder)]
	return hp.profile
}

func (hp *HealthPage) NextTab(delta int) {
	n := len(healthTabLabels)
	hp.activeTab = HealthTabKind((int(hp.activeTab) + delta + n) % n)
}

func (hp *HealthPage) activeLen() int {
	if hp.report == nil {
		return 0
	}
	switch hp.activeTab {
	case HealthTabFindings:
		return len(hp.filtered)
	case HealthTabScorecard:
		return styles.MaxInt(len(hp.report.ActiveRules), 1)
	case HealthTabCorrelations:
		return len(hp.report.Correlations)
	case HealthTabSuppressed:
		return len(hp.report.SuppressedFindings)
	default:
		return 0
	}
}

func (hp *HealthPage) clampCursors() {
	lens := [4]int{len(hp.filtered), 0, 0, 0}
	if hp.report != nil {
		lens[HealthTabScorecard] = len(hp.report.ActiveRules)
		lens[HealthTabCorrelations] = len(hp.report.Correlations)
		lens[HealthTabSuppressed] = len(hp.report.SuppressedFindings)
	}
	for i := 0; i < 4; i++ {
		if lens[i] == 0 {
			hp.cursors[i] = 0
			hp.offsets[i] = 0
		} else if hp.cursors[i] >= lens[i] {
			hp.cursors[i] = lens[i] - 1
		}
	}
}

func (hp *HealthPage) Move(delta, visibleRows int) {
	idx := int(hp.activeTab)
	if hp.activeTab == HealthTabScorecard {
		hp.offsets[idx] += delta
		if hp.offsets[idx] < 0 {
			hp.offsets[idx] = 0
		}
		return
	}
	n := hp.activeLen()
	if n == 0 {
		return
	}
	cur := hp.cursors[idx]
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
	hp.cursors[idx] = cur
	if visibleRows < 1 {
		visibleRows = 1
	}
	if cur < hp.offsets[idx] {
		hp.offsets[idx] = cur
	}
	if cur >= hp.offsets[idx]+visibleRows {
		hp.offsets[idx] = cur - visibleRows + 1
	}
}

func (hp *HealthPage) GotoTop() {
	idx := int(hp.activeTab)
	hp.cursors[idx] = 0
	hp.offsets[idx] = 0
}

func (hp *HealthPage) GotoBottom(visibleRows int) {
	idx := int(hp.activeTab)
	n := hp.activeLen()
	if n == 0 {
		return
	}
	hp.cursors[idx] = n - 1
	if visibleRows < 1 {
		visibleRows = 1
	}
	if n > visibleRows {
		hp.offsets[idx] = n - visibleRows
	} else {
		hp.offsets[idx] = 0
	}
}

func (hp *HealthPage) Selected() *diag.Finding {
	if hp.report == nil {
		return nil
	}
	switch hp.activeTab {
	case HealthTabFindings:
		i := hp.cursors[HealthTabFindings]
		if i < 0 || i >= len(hp.filtered) {
			return nil
		}
		f := hp.filtered[i]
		return &f
	case HealthTabCorrelations:
		i := hp.cursors[HealthTabCorrelations]
		if i < 0 || i >= len(hp.report.Correlations) || len(hp.report.Correlations[i].Findings) == 0 {
			return nil
		}
		f := hp.report.Correlations[i].Findings[0]
		return &f
	case HealthTabSuppressed:
		i := hp.cursors[HealthTabSuppressed]
		if i < 0 || i >= len(hp.report.SuppressedFindings) {
			return nil
		}
		f := hp.report.SuppressedFindings[i]
		return &f
	default:
		return nil
	}
}

func (hp *HealthPage) SelectedCorrelation() *diag.CorrelationGroup {
	if hp.report == nil || hp.activeTab != HealthTabCorrelations {
		return nil
	}
	i := hp.cursors[HealthTabCorrelations]
	if i < 0 || i >= len(hp.report.Correlations) {
		return nil
	}
	g := hp.report.Correlations[i]
	return &g
}

func (hp *HealthPage) SelectedJumpTarget() *k8s.ResourceRef {
	if hp.activeTab == HealthTabCorrelations {
		if g := hp.SelectedCorrelation(); g != nil && g.RootTarget.Name != "" {
			ref := g.RootTarget
			return &ref
		}
	}
	if f := hp.Selected(); f != nil && f.Name != "" {
		return &k8s.ResourceRef{
			Relation:  f.Category,
			Kind:      f.Kind,
			Namespace: f.Namespace,
			Name:      f.Name,
			Status:    f.Title,
		}
	}
	return nil
}

func (hp *HealthPage) HelpBindings(_ bool) []key.Binding {
	return []key.Binding{
		keys.Hint("h/l", "Tab"),
		keys.Hint("P", "Profile"),
		keys.Hint("f/p", "Filter"),
		keys.Hint("/", "Search"),
		keys.Hint("Space", "Evidence"),
		keys.Hint("Enter", "Details"),
		keys.Hint("J", "Chain"),
		keys.Hint("L", "Logs"),
		keys.Hint("i", "Mute"),
		keys.Hint("E", "Export"),
		keys.Hint("X", "Explain"),
	}
}

func (hp *HealthPage) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	km, ok := msg.(tea.KeyMsg)
	if !ok {
		return hp, nil
	}
	if hp.searching {
		switch km.Type {
		case tea.KeyEsc:
			hp.searching = false
			hp.search = ""
			hp.applyFilter()
		case tea.KeyEnter:
			hp.searching = false
		case tea.KeyBackspace:
			if len(hp.search) > 0 {
				rs := []rune(hp.search)
				hp.search = string(rs[:len(rs)-1])
				hp.applyFilter()
			}
		case tea.KeyRunes, tea.KeySpace:
			hp.search += km.String()
			hp.applyFilter()
		}
		return hp, nil
	}

	visRows := styles.MaxInt(hp.height-14, 3)
	switch km.String() {
	case "left", "h":
		if hp.activeTab == HealthTabFindings {
			return hp, appctx.EmitCmd(hp.ctx, appctx.FocusSidebarMsg{})
		}
		hp.NextTab(-1)
		return hp, nil
	case "right", "l":
		hp.NextTab(1)
		return hp, nil
	case "up", "k":
		hp.Move(-1, visRows)
		return hp, syncQuickCmd(hp.ctx)
	case "down", "j":
		hp.Move(1, visRows)
		return hp, syncQuickCmd(hp.ctx)
	case "pgup":
		hp.Move(-visRows, visRows)
		return hp, syncQuickCmd(hp.ctx)
	case "pgdown":
		hp.Move(visRows, visRows)
		return hp, syncQuickCmd(hp.ctx)
	case "g":
		hp.GotoTop()
		return hp, syncQuickCmd(hp.ctx)
	case "G":
		hp.GotoBottom(visRows)
		return hp, syncQuickCmd(hp.ctx)
	case "/":
		hp.activeTab = HealthTabFindings
		hp.searching = true
		return hp, nil
	case "esc":
		if hp.search != "" || hp.sevFilter != 0 || hp.pillarFilter != 0 {
			hp.search = ""
			hp.sevFilter = 0
			hp.pillarFilter = 0
			hp.applyFilter()
			return hp, toastCmd(hp.ctx, "Cleared Health filters", false)
		}
		return hp, appctx.EmitCmd(hp.ctx, appctx.CloseQuickPaneMsg{})
	case "f":
		hp.activeTab = HealthTabFindings
		lbl := hp.CycleSeverityFilter()
		return hp, toastCmd(hp.ctx, "Health severity filter -> "+lbl, false)
	case "p":
		hp.activeTab = HealthTabFindings
		lbl := hp.CyclePillarFilter()
		return hp, toastCmd(hp.ctx, "Health pillar filter -> "+lbl, false)
	case "P":
		prof := hp.CycleProfile()
		return hp, appctx.EmitCmd(hp.ctx, appctx.CycleHealthProfileMsg{Profile: prof})
	case " ":
		return hp, appctx.EmitCmd(hp.ctx, appctx.ToggleQuickPaneMsg{})
	case "enter", "d":
		if tgt := hp.SelectedJumpTarget(); tgt != nil {
			return hp, appctx.EmitCmd(hp.ctx, appctx.OpenDetailMsg{
				Kind:      tgt.Kind,
				Namespace: tgt.Namespace,
				Name:      tgt.Name,
			})
		}
	case "y":
		if tgt := hp.SelectedJumpTarget(); tgt != nil {
			return hp, appctx.EmitCmd(hp.ctx, appctx.OpenYAMLMsg{
				Kind:      tgt.Kind,
				Namespace: tgt.Namespace,
				Name:      tgt.Name,
			})
		}
	case "L":
		if f := hp.Selected(); f != nil && f.Kind.SupportsLogs() {
			return hp, appctx.EmitCmd(hp.ctx, appctx.OpenLogsMsg{
				Kind:               f.Kind,
				Namespace:          f.Namespace,
				Name:               f.Name,
				PreferredContainer: f.Container,
			})
		}
		return hp, toastCmd(hp.ctx, "Selected finding does not support logs", true)
	case "J":
		if f := hp.Selected(); f != nil {
			return hp, appctx.EmitCmd(hp.ctx, appctx.OpenHealthJumpModalMsg{Finding: f})
		}
	case "i":
		if f := hp.Selected(); f != nil {
			return hp, appctx.EmitCmd(hp.ctx, appctx.OpenHealthIgnoreModalMsg{Finding: f})
		}
	case "E":
		return hp, appctx.EmitCmd(hp.ctx, appctx.OpenHealthExportModalMsg{})
	case "X":
		if f := hp.Selected(); f != nil {
			return hp, appctx.EmitCmd(hp.ctx, appctx.OpenHealthExplainModalMsg{Finding: f})
		}
		return hp, toastCmd(hp.ctx, "Select a finding to explain", true)
	}
	return hp, nil
}

func (hp *HealthPage) View() string {
	innerW := hp.width - 2
	innerH := hp.height - 2
	if innerW < 28 || innerH < 8 {
		return ""
	}

	var lines []string

	gradeBadge := styles.Muted.Render("SCANNING...")
	pillarCompact := ""
	if hp.report != nil {
		g := hp.report.Grade()
		sc := hp.report.Score()
		gradeBadge = styles.GradeStyle(g).Render(fmt.Sprintf("GRADE %s  %d/100", g, sc))
		var pParts []string
		shortNames := map[diag.Pillar]string{
			diag.PillarAvailability: "Avail",
			diag.PillarReliability:  "Rel",
			diag.PillarEfficiency:   "Eff",
			diag.PillarNetwork:      "Net",
			diag.PillarSecurity:     "Sec",
		}
		for _, ps := range hp.report.Scorecard.Pillars {
			lbl := shortNames[ps.Pillar]
			if !ps.Available {
				pParts = append(pParts, styles.Muted.Render(lbl+":-"))
			} else {
				pParts = append(pParts, styles.GradeStyle(ps.Grade).Render(fmt.Sprintf("%s:%d", lbl, ps.Score)))
			}
		}
		pillarCompact = strings.Join(pParts, " ")
	}

	profTag := styles.PillOn.Render("Profile:" + strings.ToUpper(string(hp.profile)))
	tierTag := ""
	if hp.tier2Loading {
		tierTag = " " + styles.Warn.Render("Tier2...")
	} else if hp.tier2Loaded {
		tierTag = " " + styles.Muted.Render("Full")
	}

	hdrLeft := styles.Title.Render(" Health Diagnostics") + "  " + gradeBadge + "  " + profTag + tierTag
	lines = append(lines, styles.JoinLeftRight(hdrLeft, pillarCompact, innerW))

	var tabs []string
	for i, lbl := range healthTabLabels {
		text := lbl
		if hp.report != nil {
			switch HealthTabKind(i) {
			case HealthTabFindings:
				text = fmt.Sprintf("%s (%d)", lbl, len(hp.filtered))
			case HealthTabCorrelations:
				text = fmt.Sprintf("%s (%d)", lbl, len(hp.report.Correlations))
			case HealthTabSuppressed:
				text = fmt.Sprintf("%s (%d)", lbl, len(hp.report.SuppressedFindings))
			}
		}
		if HealthTabKind(i) == hp.activeTab {
			tabs = append(tabs, styles.TabActive.Render(" "+text+" "))
		} else {
			tabs = append(tabs, styles.TabInactive.Render(" "+text+" "))
		}
	}
	var filterHints []string
	if hp.sevFilter != 0 {
		filterHints = append(filterHints, styles.PillWarn.Render("Sev:"+healthSevFilterLabels[hp.sevFilter]))
	}
	if hp.pillarFilter != 0 {
		filterHints = append(filterHints, styles.PillWarn.Render("Pillar:"+healthPillarFilters[hp.pillarFilter].label))
	}
	if hp.searching {
		filterHints = append(filterHints, styles.TabActive.Render(" /"+hp.search+"_ "))
	} else if hp.search != "" {
		filterHints = append(filterHints, styles.PillOn.Render("/"+hp.search))
	}
	rightTabHint := styles.Muted.Render("[h/l:Tab  P:Profile  /:Search  f/p:Filter]")
	if len(filterHints) > 0 {
		rightTabHint = strings.Join(filterHints, " ")
	}
	lines = append(lines, styles.JoinLeftRight(" "+strings.Join(tabs, " "), rightTabHint, innerW))
	lines = append(lines, styles.Muted.Render(strings.Repeat("─", innerW)))

	remH := styles.MaxInt(innerH-len(lines), 4)
	var bodyLines []string
	switch hp.activeTab {
	case HealthTabFindings:
		bodyLines = hp.renderFindingsTab(innerW, remH)
	case HealthTabScorecard:
		bodyLines = hp.renderScorecardTab(innerW, remH)
	case HealthTabCorrelations:
		bodyLines = hp.renderCorrelationsTab(innerW, remH)
	case HealthTabSuppressed:
		bodyLines = hp.renderSuppressedTab(innerW, remH)
	}
	lines = append(lines, bodyLines...)

	for len(lines) < innerH {
		lines = append(lines, "")
	}
	if len(lines) > innerH {
		lines = lines[:innerH]
	}

	box := styles.Panel
	if hp.focused {
		box = styles.PanelFocus
	}
	return box.Width(innerW).Height(innerH).Render(strings.Join(lines, "\n"))
}

func (hp *HealthPage) renderFindingsTab(w, h int) []string {
	if hp.report == nil {
		return []string{"", styles.Muted.Render("  Analyzing cluster state...")}
	}
	if len(hp.filtered) == 0 {
		if len(hp.report.Findings) > 0 {
			return []string{
				"",
				"  " + styles.Warn.Render("No findings match the current filter."),
				"  " + styles.Muted.Render("Press Esc to clear search/filters, or press 'f'/'p' to change Severity/Pillar filters."),
			}
		}
		var lines []string
		lines = append(lines, "")
		lines = append(lines, "  "+styles.OK.Render("OK: No active diagnostic findings under profile ["+string(hp.profile)+"]."))
		if hp.report.SuppressedCount > 0 {
			lines = append(lines, "  "+styles.Muted.Render(fmt.Sprintf("(%d finding(s) muted via config/annotations — press 'l' to inspect Suppressed tab)", hp.report.SuppressedCount)))
		}
		lines = append(lines, "")
		rules := hp.report.ActiveRules
		if len(rules) == 0 {
			rules = diag.DefaultRegistry().AllRules()
		}
		lines = append(lines, styles.SubTitle.Render(fmt.Sprintf("  Active Checks (%d rules in %s profile — press 'P' for audit/strict):", len(rules), hp.profile)))
		byPillar := make(map[diag.Pillar]int)
		for _, r := range rules {
			byPillar[r.Pillar]++
		}
		for _, p := range diag.AllPillars() {
			if cnt := byPillar[p]; cnt > 0 {
				lines = append(lines, styles.Muted.Render(fmt.Sprintf("   - %-14s : %d active rule(s)", p, cnt)))
			}
		}
		return lines
	}

	detailH := styles.MinInt(styles.MaxInt(h*36/100, 6), 10)
	listH := styles.MaxInt(h-detailH-2, 3)
	idx := int(HealthTabFindings)
	if hp.cursors[idx] >= hp.offsets[idx]+listH {
		hp.offsets[idx] = hp.cursors[idx] - listH + 1
	}
	if hp.cursors[idx] < hp.offsets[idx] {
		hp.offsets[idx] = hp.cursors[idx]
	}

	sevW := 9
	ruleW := 14
	pilW := 12
	tgtW := styles.MinInt(styles.MaxInt(w*26/100, 18), 32)
	diagW := styles.MaxInt(w-sevW-ruleW-pilW-tgtW-6, 14)

	var lines []string
	lines = append(lines, " "+styles.TableHeader.Render(
		styles.PadTrunc("SEV", sevW)+" "+
			styles.PadTrunc("RULE", ruleW)+" "+
			styles.PadTrunc("PILLAR", pilW)+" "+
			styles.PadTrunc("TARGET", tgtW)+" "+
			styles.PadTrunc("DIAGNOSIS", diagW),
	))

	end := styles.MinInt(len(hp.filtered), hp.offsets[idx]+listH)
	for i := hp.offsets[idx]; i < end; i++ {
		f := hp.filtered[i]
		ruleCol := f.RuleID
		if ruleCol == "" {
			ruleCol = f.Category
		}
		pilCol := string(f.Pillar)
		if pilCol == "" {
			pilCol = "-"
		}
		row := fmt.Sprintf(" %s %s %s %s %s",
			styles.PadTrunc(f.Severity.String(), sevW),
			styles.PadTrunc(ruleCol, ruleW),
			styles.PadTrunc(pilCol, pilW),
			styles.PadTrunc(f.TargetID(), tgtW),
			styles.PadTrunc(f.Title, diagW),
		)
		if i == hp.cursors[idx] && hp.focused {
			lines = append(lines, styles.SelectedRow.Render(row))
		} else {
			lines = append(lines, styleForDiagSeverity(f.Severity).Render(row))
		}
	}
	for len(lines) < h-detailH-1 {
		lines = append(lines, "")
	}

	lines = append(lines, styles.Muted.Render(strings.Repeat("─", w)))
	if sel := hp.Selected(); sel != nil {
		lines = append(lines, renderFindingDetailLines(sel, w, detailH)...)
	}
	return lines
}

func renderFindingDetailLines(sel *diag.Finding, w, maxLines int) []string {
	var out []string
	sevStyle := styleForDiagSeverity(sel.Severity).Bold(true)
	tag := "[" + sel.Severity.String() + "] " + sel.Category
	if sel.RuleID != "" {
		tag += " (" + sel.RuleID + ")"
	}
	hdr := " " + sevStyle.Render(tag) + "  " + styles.Title.Render(sel.TargetID())
	if sel.Container != "" {
		hdr += " " + styles.Muted.Render("["+sel.Container+"]")
	}
	hint := styles.Muted.Render("(Enter:Details J:Chain L:Logs y:YAML i:Mute E:Export X:Explain)")
	out = append(out, styles.JoinLeftRight(hdr, hint, w))

	out = append(out, styles.WrapLabeledField(" Root Cause: ", sel.RootCause, w, styles.SubTitle, styles.Text)...)
	if len(sel.Evidence) > 0 && len(out) < maxLines-2 {
		out = append(out, styles.WrapLabeledField(" Evidence:   ", strings.Join(sel.Evidence, " | "), w, styles.Muted, styles.Text)...)
	}
	if len(sel.Related) > 0 && len(out) < maxLines-1 {
		var chain []string
		for _, r := range sel.Related {
			t := r.Name
			if r.Namespace != "" {
				t = r.Namespace + "/" + r.Name
			}
			chain = append(chain, fmt.Sprintf("%s/%s [%s]", r.Kind, t, r.Relation))
		}
		out = append(out, styles.WrapLabeledField(" Related:    ", strings.Join(chain, " -> "), w, styles.KeyHint, styles.Text)...)
	}
	if sel.Suggestion != "" && len(out) < maxLines {
		out = append(out, styles.WrapLabeledField(" Suggestion: ", sel.Suggestion, w, styles.OK, styles.Text)...)
	}
	if sel.Explanation != nil && sel.Explanation.Summary != "" && len(out) < maxLines {
		out = append(out, styles.WrapLabeledField(" AI Explain: ", sel.Explanation.Summary, w, styles.TabActive, styles.Text)...)
	}
	if len(out) > maxLines {
		out = out[:maxLines]
	}
	return out
}

func (hp *HealthPage) renderScorecardTab(w, h int) []string {
	if hp.report == nil {
		return []string{"", styles.Muted.Render("  Scorecard pending...")}
	}
	sc := hp.report.Scorecard
	var all []string
	all = append(all, fmt.Sprintf("  %s  %s  %s",
		styles.GradeStyle(sc.Grade).Render(fmt.Sprintf("OVERALL GRADE %s  %d/100", sc.Grade, sc.Overall)),
		format.ProgressBar(float64(sc.Overall)/100.0, 18),
		styles.Muted.Render(fmt.Sprintf("Runtime:%d  Compliance:%d  Evaluated:%d", sc.RuntimeScore, sc.ComplianceScore, sc.TotalEvaluated)),
	))
	if sc.Capped && sc.CapReason != "" {
		all = append(all, "  "+styles.Warn.Render("Note: "+sc.CapReason))
	}
	all = append(all, "")
	all = append(all, styles.SubTitle.Render("  Five-Pillar Health Scorecard"))
	all = append(all, "  "+styles.TableHeader.Render(
		styles.PadTrunc("PILLAR", 14)+" "+
			styles.PadTrunc("PROGRESS", 16)+" "+
			styles.PadTrunc("SCORE", 11)+" "+
			styles.PadTrunc("WEIGHT", 7)+" "+
			styles.PadTrunc("EVAL", 6)+" "+
			styles.PadTrunc("CRIT", 5)+" "+
			styles.PadTrunc("WARN", 5)+" "+
			styles.PadTrunc("INFO", 5)+" "+
			styles.PadTrunc("SUPP", 5),
	))
	for _, ps := range sc.Pillars {
		bar := styles.Muted.Render(strings.Repeat("─", 14))
		scoreStr := "N/A"
		if ps.Available {
			bar = format.ProgressBar(float64(ps.Score)/100.0, 14)
			scoreStr = fmt.Sprintf("%3d/100 %s", ps.Score, ps.Grade)
		}
		all = append(all, fmt.Sprintf("  %s %s %s %s %s %s %s %s %s",
			styles.PadTrunc(string(ps.Pillar), 14),
			bar,
			styles.GradeStyle(ps.Grade).Render(styles.PadTrunc(scoreStr, 11)),
			styles.PadTrunc(fmt.Sprintf("%d%%", ps.Weight), 7),
			styles.PadTrunc(fmt.Sprintf("%d", ps.Evaluated), 6),
			styles.PadTrunc(fmt.Sprintf("%d", ps.Critical), 5),
			styles.PadTrunc(fmt.Sprintf("%d", ps.Warning), 5),
			styles.PadTrunc(fmt.Sprintf("%d", ps.Info), 5),
			styles.PadTrunc(fmt.Sprintf("%d", ps.Suppressed), 5),
		))
	}

	if len(sc.Kinds) > 0 {
		all = append(all, "")
		all = append(all, styles.SubTitle.Render("  Breakdown by Resource Kind"))
		all = append(all, "  "+styles.TableHeader.Render(
			styles.PadTrunc("RESOURCE KIND", 22)+" "+
				styles.PadTrunc("SCORE", 11)+" "+
				styles.PadTrunc("EVAL", 7)+" "+
				styles.PadTrunc("CRIT", 6)+" "+
				styles.PadTrunc("WARN", 6)+" "+
				styles.PadTrunc("INFO", 6)+" "+
				styles.PadTrunc("SUPP", 6),
		))
		for _, ks := range sc.Kinds {
			all = append(all, fmt.Sprintf("  %s %s %s %s %s %s %s",
				styles.PadTrunc(ks.Kind.DisplayName(), 22),
				styles.GradeStyle(ks.Grade).Render(styles.PadTrunc(fmt.Sprintf("%3d/100 %s", ks.Score, ks.Grade), 11)),
				styles.PadTrunc(fmt.Sprintf("%d", ks.Evaluated), 7),
				styles.PadTrunc(fmt.Sprintf("%d", ks.Critical), 6),
				styles.PadTrunc(fmt.Sprintf("%d", ks.Warning), 6),
				styles.PadTrunc(fmt.Sprintf("%d", ks.Info), 6),
				styles.PadTrunc(fmt.Sprintf("%d", ks.Suppressed), 6),
			))
		}
	}

	rules := hp.report.ActiveRules
	if len(rules) == 0 {
		rules = diag.DefaultRegistry().AllRules()
	}
	all = append(all, "")
	all = append(all, styles.SubTitle.Render(fmt.Sprintf("  Active Rules (%d loaded for profile %s)", len(rules), hp.profile)))
	for _, r := range rules {
		all = append(all, fmt.Sprintf("  %s  %-13s  %-8s  %s",
			styles.KeyHint.Render(styles.PadTrunc(r.ID, 14)),
			styles.PadTrunc(string(r.Pillar), 13),
			styles.PadTrunc(r.DefaultSeverity.String(), 8),
			styles.PadTrunc(r.Name, styles.MaxInt(w-44, 16)),
		))
	}

	if len(hp.report.Warnings) > 0 {
		all = append(all, "")
		all = append(all, styles.Warn.Render(fmt.Sprintf("  Collection / Config Warnings (%d)", len(hp.report.Warnings))))
		for _, wn := range hp.report.Warnings {
			all = append(all, "  "+styles.Warn.Render(" - "+styles.PadTrunc(wn, styles.MaxInt(w-6, 20))))
		}
	}

	off := hp.offsets[HealthTabScorecard]
	if off >= len(all) {
		off = styles.MaxInt(0, len(all)-1)
		hp.offsets[HealthTabScorecard] = off
	}
	vis := all[off:]
	if len(vis) > h {
		vis = vis[:h]
	}
	return vis
}

func (hp *HealthPage) renderCorrelationsTab(w, h int) []string {
	if hp.report == nil || len(hp.report.Correlations) == 0 {
		return []string{
			"",
			"  " + styles.Muted.Render("No multi-resource root-cause correlation groups detected."),
			"  " + styles.Muted.Render("When a NotReady Node, Unbound PVC, Failing Webhook, or Empty Service impacts multiple objects, they collapse here."),
		}
	}

	detailH := styles.MinInt(styles.MaxInt(h*40/100, 6), 10)
	listH := styles.MaxInt(h-detailH-2, 3)
	idx := int(HealthTabCorrelations)
	if hp.cursors[idx] >= hp.offsets[idx]+listH {
		hp.offsets[idx] = hp.cursors[idx] - listH + 1
	}
	if hp.cursors[idx] < hp.offsets[idx] {
		hp.offsets[idx] = hp.cursors[idx]
	}

	var lines []string
	titleW := styles.MaxInt(w-64, 16)
	lines = append(lines, " "+styles.TableHeader.Render(
		styles.PadTrunc("SEV", 9)+" "+
			styles.PadTrunc("COUNT", 6)+" "+
			styles.PadTrunc("PILLAR", 13)+" "+
			styles.PadTrunc("ROOT CAUSE GROUP", 30)+" "+
			styles.PadTrunc("SUMMARY", titleW),
	))
	end := styles.MinInt(len(hp.report.Correlations), hp.offsets[idx]+listH)
	for i := hp.offsets[idx]; i < end; i++ {
		g := hp.report.Correlations[i]
		row := fmt.Sprintf(" %s %s %s %s %s",
			styles.PadTrunc(g.Severity.String(), 9),
			styles.PadTrunc(fmt.Sprintf("%d", g.Count), 6),
			styles.PadTrunc(string(g.Pillar), 13),
			styles.PadTrunc(g.GroupKey, 30),
			styles.PadTrunc(g.Title, titleW),
		)
		if i == hp.cursors[idx] && hp.focused {
			lines = append(lines, styles.SelectedRow.Render(row))
		} else {
			lines = append(lines, styleForDiagSeverity(g.Severity).Render(row))
		}
	}
	for len(lines) < h-detailH-1 {
		lines = append(lines, "")
	}
	lines = append(lines, styles.Muted.Render(strings.Repeat("─", w)))
	if g := hp.SelectedCorrelation(); g != nil {
		tgt := g.RootTarget.Name
		if g.RootTarget.Namespace != "" {
			tgt = g.RootTarget.Namespace + "/" + g.RootTarget.Name
		}
		lines = append(lines, " "+styles.Title.Render("Root Cause: "+string(g.RootTarget.Kind)+"/"+tgt)+"  "+styles.Muted.Render("(Enter: Inspect Root Resource)"))
		for i, cf := range g.Findings {
			if i >= detailH-2 {
				lines = append(lines, styles.Muted.Render(fmt.Sprintf("   ... and %d more correlated finding(s)", len(g.Findings)-i)))
				break
			}
			lines = append(lines, " "+styleForDiagSeverity(cf.Severity).Render(fmt.Sprintf("  - [%s] %s %s — %s", cf.Severity.String(), cf.RuleID, cf.TargetID(), styles.PadTrunc(cf.Title, styles.MaxInt(w-46, 16)))))
		}
	}
	return lines
}

func (hp *HealthPage) renderSuppressedTab(w, h int) []string {
	if hp.report == nil || len(hp.report.SuppressedFindings) == 0 {
		return []string{
			"",
			"  " + styles.Muted.Render("No suppressed findings."),
			"  " + styles.Muted.Render("Press 'i' on any finding to mute it or configure exclusions in .k666s-diag.yaml."),
		}
	}

	detailH := 5
	listH := styles.MaxInt(h-detailH-2, 3)
	idx := int(HealthTabSuppressed)
	if hp.cursors[idx] >= hp.offsets[idx]+listH {
		hp.offsets[idx] = hp.cursors[idx] - listH + 1
	}
	if hp.cursors[idx] < hp.offsets[idx] {
		hp.offsets[idx] = hp.cursors[idx]
	}

	var lines []string
	reasonW := styles.MaxInt(w-74, 16)
	lines = append(lines, " "+styles.TableHeader.Render(
		styles.PadTrunc("RULE", 14)+" "+
			styles.PadTrunc("TARGET", 26)+" "+
			styles.PadTrunc("SOURCE", 18)+" "+
			styles.PadTrunc("EXPIRES", 12)+" "+
			styles.PadTrunc("REASON", reasonW),
	))
	end := styles.MinInt(len(hp.report.SuppressedFindings), hp.offsets[idx]+listH)
	for i := hp.offsets[idx]; i < end; i++ {
		sf := hp.report.SuppressedFindings[i]
		src, exp, rsn := "-", "-", "-"
		if sf.Suppressed != nil {
			src = sf.Suppressed.Source + ":" + sf.Suppressed.RuleName
			if sf.Suppressed.ExpiresAt != "" {
				exp = sf.Suppressed.ExpiresAt
			}
			if sf.Suppressed.Reason != "" {
				rsn = sf.Suppressed.Reason
			}
		}
		row := fmt.Sprintf(" %s %s %s %s %s",
			styles.PadTrunc(sf.RuleID, 14),
			styles.PadTrunc(sf.TargetID(), 26),
			styles.PadTrunc(src, 18),
			styles.PadTrunc(exp, 12),
			styles.PadTrunc(rsn, reasonW),
		)
		if i == hp.cursors[idx] && hp.focused {
			lines = append(lines, styles.SelectedRow.Render(row))
		} else {
			lines = append(lines, styles.Muted.Render(row))
		}
	}
	for len(lines) < h-detailH-1 {
		lines = append(lines, "")
	}
	lines = append(lines, styles.Muted.Render(strings.Repeat("─", w)))
	if sel := hp.Selected(); sel != nil {
		lines = append(lines, " "+styles.Title.Render(sel.RuleID+" "+sel.TargetID())+" — "+styles.Text.Render(styles.PadTrunc(sel.Title, styles.MaxInt(w-40, 16))))
		if sel.Suppressed != nil {
			lines = append(lines, " "+styles.Muted.Render(fmt.Sprintf("Suppressed by %s (%s): %s", sel.Suppressed.Source, sel.Suppressed.RuleName, sel.Suppressed.Reason)))
		}
	}
	return lines
}

func styleForDiagSeverity(sev diag.Severity) lipgloss.Style {
	switch sev {
	case diag.SeverityCritical:
		return lipgloss.NewStyle().Foreground(styles.ColorRed)
	case diag.SeverityWarning:
		return lipgloss.NewStyle().Foreground(styles.ColorYellow)
	default:
		return styles.Text
	}
}
