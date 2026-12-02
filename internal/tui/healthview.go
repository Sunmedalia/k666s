package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"k666s/internal/diag"
	"k666s/internal/format"
	"k666s/internal/k8s"
)

type healthTabKind int

const (
	healthTabFindings healthTabKind = iota
	healthTabScorecard
	healthTabCorrelations
	healthTabSuppressed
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

type healthView struct {
	report       *diag.Report
	activeTab    healthTabKind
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
}

func newHealthView() healthView {
	return healthView{
		profile: diag.ProfileTriage, // Low-noise Triage default in TUI; press 'P' for Audit/Strict
	}
}

func (hv *healthView) setReport(rep *diag.Report) {
	hv.report = rep
	hv.applyFilter()
	hv.clampCursors()
}

func (hv *healthView) applyFilter() {
	if hv.report == nil {
		hv.filtered = nil
		hv.cursors[healthTabFindings] = 0
		hv.offsets[healthTabFindings] = 0
		return
	}
	q := strings.ToLower(strings.TrimSpace(hv.search))
	wantPillar := healthPillarFilters[hv.pillarFilter%len(healthPillarFilters)].pillar

	out := make([]diag.Finding, 0, len(hv.report.Findings))
	for _, f := range hv.report.Findings {
		switch hv.sevFilter {
		case 1: // Critical only
			if f.Severity != diag.SeverityCritical {
				continue
			}
		case 2: // Warning+
			if f.Severity > diag.SeverityWarning {
				continue
			}
		case 3: // Info only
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
	hv.filtered = out
	hv.clampCursors()
}

func (hv *healthView) cycleSeverityFilter() string {
	hv.sevFilter = (hv.sevFilter + 1) % len(healthSevFilterLabels)
	hv.cursors[healthTabFindings] = 0
	hv.offsets[healthTabFindings] = 0
	hv.applyFilter()
	return healthSevFilterLabels[hv.sevFilter]
}

func (hv *healthView) cyclePillarFilter() string {
	hv.pillarFilter = (hv.pillarFilter + 1) % len(healthPillarFilters)
	hv.cursors[healthTabFindings] = 0
	hv.offsets[healthTabFindings] = 0
	hv.applyFilter()
	return healthPillarFilters[hv.pillarFilter].label
}

func (hv *healthView) cycleProfile() diag.Profile {
	idx := 0
	for i, p := range healthProfileOrder {
		if p == hv.profile {
			idx = i
			break
		}
	}
	hv.profile = healthProfileOrder[(idx+1)%len(healthProfileOrder)]
	return hv.profile
}

func (hv *healthView) nextTab(delta int) {
	n := len(healthTabLabels)
	hv.activeTab = healthTabKind((int(hv.activeTab) + delta + n) % n)
}

func (hv *healthView) activeLen() int {
	if hv.report == nil {
		return 0
	}
	switch hv.activeTab {
	case healthTabFindings:
		return len(hv.filtered)
	case healthTabScorecard:
		return maxInt(len(hv.report.ActiveRules), 1)
	case healthTabCorrelations:
		return len(hv.report.Correlations)
	case healthTabSuppressed:
		return len(hv.report.SuppressedFindings)
	default:
		return 0
	}
}

func (hv *healthView) clampCursors() {
	lens := [4]int{
		len(hv.filtered),
		0,
		0,
		0,
	}
	if hv.report != nil {
		lens[healthTabScorecard] = len(hv.report.ActiveRules)
		lens[healthTabCorrelations] = len(hv.report.Correlations)
		lens[healthTabSuppressed] = len(hv.report.SuppressedFindings)
	}
	for i := 0; i < 4; i++ {
		if lens[i] == 0 {
			hv.cursors[i] = 0
			hv.offsets[i] = 0
		} else if hv.cursors[i] >= lens[i] {
			hv.cursors[i] = lens[i] - 1
		}
	}
}

func (hv *healthView) move(delta, visibleRows int) {
	idx := int(hv.activeTab)
	if hv.activeTab == healthTabScorecard {
		hv.offsets[idx] += delta
		if hv.offsets[idx] < 0 {
			hv.offsets[idx] = 0
		}
		return
	}
	n := hv.activeLen()
	if n == 0 {
		return
	}
	cur := hv.cursors[idx]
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
	hv.cursors[idx] = cur
	if visibleRows < 1 {
		visibleRows = 1
	}
	if cur < hv.offsets[idx] {
		hv.offsets[idx] = cur
	}
	if cur >= hv.offsets[idx]+visibleRows {
		hv.offsets[idx] = cur - visibleRows + 1
	}
}

func (hv *healthView) gotoTop() {
	idx := int(hv.activeTab)
	hv.cursors[idx] = 0
	hv.offsets[idx] = 0
}

func (hv *healthView) gotoBottom(visibleRows int) {
	idx := int(hv.activeTab)
	n := hv.activeLen()
	if n == 0 {
		return
	}
	hv.cursors[idx] = n - 1
	if visibleRows < 1 {
		visibleRows = 1
	}
	if n > visibleRows {
		hv.offsets[idx] = n - visibleRows
	} else {
		hv.offsets[idx] = 0
	}
}

func (hv *healthView) selected() *diag.Finding {
	if hv.report == nil {
		return nil
	}
	switch hv.activeTab {
	case healthTabFindings:
		i := hv.cursors[healthTabFindings]
		if i < 0 || i >= len(hv.filtered) {
			return nil
		}
		f := hv.filtered[i]
		return &f
	case healthTabCorrelations:
		i := hv.cursors[healthTabCorrelations]
		if i < 0 || i >= len(hv.report.Correlations) || len(hv.report.Correlations[i].Findings) == 0 {
			return nil
		}
		f := hv.report.Correlations[i].Findings[0]
		return &f
	case healthTabSuppressed:
		i := hv.cursors[healthTabSuppressed]
		if i < 0 || i >= len(hv.report.SuppressedFindings) {
			return nil
		}
		f := hv.report.SuppressedFindings[i]
		return &f
	default:
		return nil
	}
}

func (hv *healthView) selectedCorrelation() *diag.CorrelationGroup {
	if hv.report == nil || hv.activeTab != healthTabCorrelations {
		return nil
	}
	i := hv.cursors[healthTabCorrelations]
	if i < 0 || i >= len(hv.report.Correlations) {
		return nil
	}
	g := hv.report.Correlations[i]
	return &g
}

func (hv *healthView) selectedJumpTarget() *k8s.ResourceRef {
	if hv.activeTab == healthTabCorrelations {
		if g := hv.selectedCorrelation(); g != nil && g.RootTarget.Name != "" {
			ref := g.RootTarget
			return &ref
		}
	}
	if f := hv.selected(); f != nil && f.Name != "" {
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

func gradeLipglossStyle(grade string) lipgloss.Style {
	switch grade {
	case "A", "B":
		return styleOK
	case "C":
		return styleWarn
	default:
		return styleErr
	}
}

func (hv *healthView) render(width, height int, focused bool) string {
	innerW := width - 2
	innerH := height - 2
	if innerW < 28 || innerH < 8 {
		return ""
	}

	var lines []string

	// Row 1: Scorecard Strip (Grade + Score + Profile + Compact Pillar scores)
	gradeBadge := styleMuted.Render("SCANNING...")
	pillarCompact := ""
	if hv.report != nil {
		g := hv.report.Grade()
		sc := hv.report.Score()
		gradeBadge = gradeLipglossStyle(g).Render(fmt.Sprintf("GRADE %s  %d/100", g, sc))
		var pParts []string
		shortNames := map[diag.Pillar]string{
			diag.PillarAvailability: "Avail",
			diag.PillarReliability:  "Rel",
			diag.PillarEfficiency:   "Eff",
			diag.PillarNetwork:      "Net",
			diag.PillarSecurity:     "Sec",
		}
		for _, ps := range hv.report.Scorecard.Pillars {
			lbl := shortNames[ps.Pillar]
			if !ps.Available {
				pParts = append(pParts, styleMuted.Render(lbl+":-"))
			} else {
				pParts = append(pParts, gradeLipglossStyle(ps.Grade).Render(fmt.Sprintf("%s:%d", lbl, ps.Score)))
			}
		}
		pillarCompact = strings.Join(pParts, " ")
	}

	profTag := stylePillOn.Render("Profile:" + strings.ToUpper(string(hv.profile)))
	tierTag := ""
	if hv.tier2Loading {
		tierTag = " " + styleWarn.Render("Tier2...")
	} else if hv.tier2Loaded {
		tierTag = " " + styleMuted.Render("Full")
	}

	hdrLeft := styleTitle.Render(" Health Diagnostics") + "  " + gradeBadge + "  " + profTag + tierTag
	lines = append(lines, joinLeftRight(hdrLeft, pillarCompact, innerW))

	// Row 2: 4-Tab Bar + Active Filter Pills
	var tabs []string
	for i, lbl := range healthTabLabels {
		text := lbl
		if hv.report != nil {
			switch healthTabKind(i) {
			case healthTabFindings:
				text = fmt.Sprintf("%s (%d)", lbl, len(hv.filtered))
			case healthTabCorrelations:
				text = fmt.Sprintf("%s (%d)", lbl, len(hv.report.Correlations))
			case healthTabSuppressed:
				text = fmt.Sprintf("%s (%d)", lbl, len(hv.report.SuppressedFindings))
			}
		}
		if healthTabKind(i) == hv.activeTab {
			tabs = append(tabs, styleTabActive.Render(" "+text+" "))
		} else {
			tabs = append(tabs, styleTabInactive.Render(" "+text+" "))
		}
	}
	var filterHints []string
	if hv.sevFilter != 0 {
		filterHints = append(filterHints, stylePillWarn.Render("Sev:"+healthSevFilterLabels[hv.sevFilter]))
	}
	if hv.pillarFilter != 0 {
		filterHints = append(filterHints, stylePillWarn.Render("Pillar:"+healthPillarFilters[hv.pillarFilter].label))
	}
	if hv.searching {
		filterHints = append(filterHints, styleTabActive.Render(" /"+hv.search+"_ "))
	} else if hv.search != "" {
		filterHints = append(filterHints, stylePillOn.Render("/"+hv.search))
	}
	rightTabHint := styleMuted.Render("[h/l:Tab  P:Profile  /:Search  f/p:Filter]")
	if len(filterHints) > 0 {
		rightTabHint = strings.Join(filterHints, " ")
	}
	lines = append(lines, joinLeftRight(" "+strings.Join(tabs, " "), rightTabHint, innerW))
	lines = append(lines, styleMuted.Render(strings.Repeat("─", innerW)))

	remH := maxInt(innerH-len(lines), 4)
	var bodyLines []string
	switch hv.activeTab {
	case healthTabFindings:
		bodyLines = hv.renderFindingsTab(innerW, remH, focused)
	case healthTabScorecard:
		bodyLines = hv.renderScorecardTab(innerW, remH)
	case healthTabCorrelations:
		bodyLines = hv.renderCorrelationsTab(innerW, remH, focused)
	case healthTabSuppressed:
		bodyLines = hv.renderSuppressedTab(innerW, remH, focused)
	}
	lines = append(lines, bodyLines...)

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

func (hv *healthView) renderFindingsTab(w, h int, focused bool) []string {
	if hv.report == nil {
		return []string{"", styleMuted.Render("  Analyzing cluster state...")}
	}
	if len(hv.filtered) == 0 {
		if len(hv.report.Findings) > 0 {
			return []string{
				"",
				"  " + styleWarn.Render("No findings match the current filter."),
				"  " + styleMuted.Render("Press Esc to clear search/filters, or press 'f'/'p' to change Severity/Pillar filters."),
			}
		}
		var lines []string
		lines = append(lines, "")
		lines = append(lines, "  "+styleOK.Render("OK: No active diagnostic findings under profile ["+string(hv.profile)+"]."))
		if hv.report.SuppressedCount > 0 {
			lines = append(lines, "  "+styleMuted.Render(fmt.Sprintf("(%d finding(s) muted via config/annotations — press 'l' to inspect Suppressed tab)", hv.report.SuppressedCount)))
		}
		lines = append(lines, "")
		rules := hv.report.ActiveRules
		if len(rules) == 0 {
			rules = diag.DefaultRegistry().AllRules()
		}
		lines = append(lines, styleSubTitle.Render(fmt.Sprintf("  Active Checks (%d rules in %s profile — press 'P' for audit/strict):", len(rules), hv.profile)))
		byPillar := make(map[diag.Pillar]int)
		for _, r := range rules {
			byPillar[r.Pillar]++
		}
		for _, p := range diag.AllPillars() {
			if cnt := byPillar[p]; cnt > 0 {
				lines = append(lines, styleMuted.Render(fmt.Sprintf("   - %-14s : %d active rule(s)", p, cnt)))
			}
		}
		return lines
	}

	detailH := minInt(maxInt(h*36/100, 6), 10)
	listH := maxInt(h-detailH-2, 3)
	idx := int(healthTabFindings)
	if hv.cursors[idx] >= hv.offsets[idx]+listH {
		hv.offsets[idx] = hv.cursors[idx] - listH + 1
	}
	if hv.cursors[idx] < hv.offsets[idx] {
		hv.offsets[idx] = hv.cursors[idx]
	}

	sevW := 9
	ruleW := 14
	pilW := 12
	tgtW := minInt(maxInt(w*26/100, 18), 32)
	diagW := maxInt(w-sevW-ruleW-pilW-tgtW-6, 14)

	var lines []string
	lines = append(lines, " "+styleTableHeader.Render(
		padTrunc("SEV", sevW)+" "+
			padTrunc("RULE", ruleW)+" "+
			padTrunc("PILLAR", pilW)+" "+
			padTrunc("TARGET", tgtW)+" "+
			padTrunc("DIAGNOSIS", diagW),
	))

	end := minInt(len(hv.filtered), hv.offsets[idx]+listH)
	for i := hv.offsets[idx]; i < end; i++ {
		f := hv.filtered[i]
		ruleCol := f.RuleID
		if ruleCol == "" {
			ruleCol = f.Category
		}
		pilCol := string(f.Pillar)
		if pilCol == "" {
			pilCol = "-"
		}
		row := fmt.Sprintf(" %s %s %s %s %s",
			padTrunc(f.Severity.String(), sevW),
			padTrunc(ruleCol, ruleW),
			padTrunc(pilCol, pilW),
			padTrunc(f.TargetID(), tgtW),
			padTrunc(f.Title, diagW),
		)
		if i == hv.cursors[idx] && focused {
			lines = append(lines, styleSelectedRow.Render(row))
		} else {
			lines = append(lines, styleForDiagSeverity(f.Severity).Render(row))
		}
	}
	for len(lines) < h-detailH-1 {
		lines = append(lines, "")
	}

	lines = append(lines, styleMuted.Render(strings.Repeat("─", w)))
	if sel := hv.selected(); sel != nil {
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
	hdr := " " + sevStyle.Render(tag) + "  " + styleTitle.Render(sel.TargetID())
	if sel.Container != "" {
		hdr += " " + styleMuted.Render("["+sel.Container+"]")
	}
	hint := styleMuted.Render("(Enter:Details J:Chain L:Logs y:YAML i:Mute E:Export X:Explain)")
	out = append(out, joinLeftRight(hdr, hint, w))

	out = append(out, wrapLabeledField(" Root Cause: ", sel.RootCause, w, styleSubTitle, styleText)...)
	if len(sel.Evidence) > 0 && len(out) < maxLines-2 {
		out = append(out, wrapLabeledField(" Evidence:   ", strings.Join(sel.Evidence, " | "), w, styleMuted, styleText)...)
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
		out = append(out, wrapLabeledField(" Related:    ", strings.Join(chain, " -> "), w, styleKeyHint, styleText)...)
	}
	if sel.Suggestion != "" && len(out) < maxLines {
		out = append(out, wrapLabeledField(" Suggestion: ", sel.Suggestion, w, styleOK, styleText)...)
	}
	if sel.Explanation != nil && sel.Explanation.Summary != "" && len(out) < maxLines {
		out = append(out, wrapLabeledField(" AI Explain: ", sel.Explanation.Summary, w, styleTabActive, styleText)...)
	}
	if len(out) > maxLines {
		out = out[:maxLines]
	}
	return out
}

func (hv *healthView) renderScorecardTab(w, h int) []string {
	if hv.report == nil {
		return []string{"", styleMuted.Render("  Scorecard pending...")}
	}
	sc := hv.report.Scorecard
	var all []string
	all = append(all, fmt.Sprintf("  %s  %s  %s",
		gradeLipglossStyle(sc.Grade).Render(fmt.Sprintf("OVERALL GRADE %s  %d/100", sc.Grade, sc.Overall)),
		format.ProgressBar(float64(sc.Overall)/100.0, 18),
		styleMuted.Render(fmt.Sprintf("Runtime:%d  Compliance:%d  Evaluated:%d", sc.RuntimeScore, sc.ComplianceScore, sc.TotalEvaluated)),
	))
	if sc.Capped && sc.CapReason != "" {
		all = append(all, "  "+styleWarn.Render("Note: "+sc.CapReason))
	}
	all = append(all, "")
	all = append(all, styleSubTitle.Render("  Five-Pillar Health Scorecard"))
	all = append(all, "  "+styleTableHeader.Render(
		padTrunc("PILLAR", 14)+" "+
			padTrunc("PROGRESS", 16)+" "+
			padTrunc("SCORE", 11)+" "+
			padTrunc("WEIGHT", 7)+" "+
			padTrunc("EVAL", 6)+" "+
			padTrunc("CRIT", 5)+" "+
			padTrunc("WARN", 5)+" "+
			padTrunc("INFO", 5)+" "+
			padTrunc("SUPP", 5),
	))
	for _, ps := range sc.Pillars {
		bar := styleMuted.Render(strings.Repeat("─", 14))
		scoreStr := "N/A"
		if ps.Available {
			bar = format.ProgressBar(float64(ps.Score)/100.0, 14)
			scoreStr = fmt.Sprintf("%3d/100 %s", ps.Score, ps.Grade)
		}
		all = append(all, fmt.Sprintf("  %s %s %s %s %s %s %s %s %s",
			padTrunc(string(ps.Pillar), 14),
			bar,
			gradeLipglossStyle(ps.Grade).Render(padTrunc(scoreStr, 11)),
			padTrunc(fmt.Sprintf("%d%%", ps.Weight), 7),
			padTrunc(fmt.Sprintf("%d", ps.Evaluated), 6),
			padTrunc(fmt.Sprintf("%d", ps.Critical), 5),
			padTrunc(fmt.Sprintf("%d", ps.Warning), 5),
			padTrunc(fmt.Sprintf("%d", ps.Info), 5),
			padTrunc(fmt.Sprintf("%d", ps.Suppressed), 5),
		))
	}

	if len(sc.Kinds) > 0 {
		all = append(all, "")
		all = append(all, styleSubTitle.Render("  Breakdown by Resource Kind"))
		all = append(all, "  "+styleTableHeader.Render(
			padTrunc("RESOURCE KIND", 22)+" "+
				padTrunc("SCORE", 11)+" "+
				padTrunc("EVAL", 7)+" "+
				padTrunc("CRIT", 6)+" "+
				padTrunc("WARN", 6)+" "+
				padTrunc("INFO", 6)+" "+
				padTrunc("SUPP", 6),
		))
		for _, ks := range sc.Kinds {
			all = append(all, fmt.Sprintf("  %s %s %s %s %s %s %s",
				padTrunc(ks.Kind.DisplayName(), 22),
				gradeLipglossStyle(ks.Grade).Render(padTrunc(fmt.Sprintf("%3d/100 %s", ks.Score, ks.Grade), 11)),
				padTrunc(fmt.Sprintf("%d", ks.Evaluated), 7),
				padTrunc(fmt.Sprintf("%d", ks.Critical), 6),
				padTrunc(fmt.Sprintf("%d", ks.Warning), 6),
				padTrunc(fmt.Sprintf("%d", ks.Info), 6),
				padTrunc(fmt.Sprintf("%d", ks.Suppressed), 6),
			))
		}
	}

	rules := hv.report.ActiveRules
	if len(rules) == 0 {
		rules = diag.DefaultRegistry().AllRules()
	}
	all = append(all, "")
	all = append(all, styleSubTitle.Render(fmt.Sprintf("  Active Rules (%d loaded for profile %s)", len(rules), hv.profile)))
	for _, r := range rules {
		all = append(all, fmt.Sprintf("  %s  %-13s  %-8s  %s",
			styleKeyHint.Render(padTrunc(r.ID, 14)),
			padTrunc(string(r.Pillar), 13),
			padTrunc(r.DefaultSeverity.String(), 8),
			padTrunc(r.Name, maxInt(w-44, 16)),
		))
	}

	if len(hv.report.Warnings) > 0 {
		all = append(all, "")
		all = append(all, styleWarn.Render(fmt.Sprintf("  Collection / Config Warnings (%d)", len(hv.report.Warnings))))
		for _, wn := range hv.report.Warnings {
			all = append(all, "  "+styleWarn.Render(" - "+padTrunc(wn, maxInt(w-6, 20))))
		}
	}

	off := hv.offsets[healthTabScorecard]
	if off >= len(all) {
		off = maxInt(0, len(all)-1)
		hv.offsets[healthTabScorecard] = off
	}
	vis := all[off:]
	if len(vis) > h {
		vis = vis[:h]
	}
	return vis
}

func (hv *healthView) renderCorrelationsTab(w, h int, focused bool) []string {
	if hv.report == nil || len(hv.report.Correlations) == 0 {
		return []string{
			"",
			"  " + styleMuted.Render("No multi-resource root-cause correlation groups detected."),
			"  " + styleMuted.Render("When a NotReady Node, Unbound PVC, Failing Webhook, or Empty Service impacts multiple objects, they collapse here."),
		}
	}

	detailH := minInt(maxInt(h*40/100, 6), 10)
	listH := maxInt(h-detailH-2, 3)
	idx := int(healthTabCorrelations)
	if hv.cursors[idx] >= hv.offsets[idx]+listH {
		hv.offsets[idx] = hv.cursors[idx] - listH + 1
	}
	if hv.cursors[idx] < hv.offsets[idx] {
		hv.offsets[idx] = hv.cursors[idx]
	}

	var lines []string
	titleW := maxInt(w-64, 16)
	lines = append(lines, " "+styleTableHeader.Render(
		padTrunc("SEV", 9)+" "+
			padTrunc("COUNT", 6)+" "+
			padTrunc("PILLAR", 13)+" "+
			padTrunc("ROOT CAUSE GROUP", 30)+" "+
			padTrunc("SUMMARY", titleW),
	))
	end := minInt(len(hv.report.Correlations), hv.offsets[idx]+listH)
	for i := hv.offsets[idx]; i < end; i++ {
		g := hv.report.Correlations[i]
		row := fmt.Sprintf(" %s %s %s %s %s",
			padTrunc(g.Severity.String(), 9),
			padTrunc(fmt.Sprintf("%d", g.Count), 6),
			padTrunc(string(g.Pillar), 13),
			padTrunc(g.GroupKey, 30),
			padTrunc(g.Title, titleW),
		)
		if i == hv.cursors[idx] && focused {
			lines = append(lines, styleSelectedRow.Render(row))
		} else {
			lines = append(lines, styleForDiagSeverity(g.Severity).Render(row))
		}
	}
	for len(lines) < h-detailH-1 {
		lines = append(lines, "")
	}
	lines = append(lines, styleMuted.Render(strings.Repeat("─", w)))
	if g := hv.selectedCorrelation(); g != nil {
		tgt := g.RootTarget.Name
		if g.RootTarget.Namespace != "" {
			tgt = g.RootTarget.Namespace + "/" + g.RootTarget.Name
		}
		lines = append(lines, " "+styleTitle.Render("Root Cause: "+string(g.RootTarget.Kind)+"/"+tgt)+"  "+styleMuted.Render("(Enter: Inspect Root Resource)"))
		for i, cf := range g.Findings {
			if i >= detailH-2 {
				lines = append(lines, styleMuted.Render(fmt.Sprintf("   ... and %d more correlated finding(s)", len(g.Findings)-i)))
				break
			}
			lines = append(lines, " "+styleForDiagSeverity(cf.Severity).Render(fmt.Sprintf("  - [%s] %s %s — %s", cf.Severity.String(), cf.RuleID, cf.TargetID(), padTrunc(cf.Title, maxInt(w-46, 16)))))
		}
	}
	return lines
}

func (hv *healthView) renderSuppressedTab(w, h int, focused bool) []string {
	if hv.report == nil || len(hv.report.SuppressedFindings) == 0 {
		return []string{
			"",
			"  " + styleMuted.Render("No suppressed findings."),
			"  " + styleMuted.Render("Press 'i' on any finding to mute it or configure exclusions in .k666s-diag.yaml / k666s.io/ignore-rules annotation."),
		}
	}

	detailH := 5
	listH := maxInt(h-detailH-2, 3)
	idx := int(healthTabSuppressed)
	if hv.cursors[idx] >= hv.offsets[idx]+listH {
		hv.offsets[idx] = hv.cursors[idx] - listH + 1
	}
	if hv.cursors[idx] < hv.offsets[idx] {
		hv.offsets[idx] = hv.cursors[idx]
	}

	var lines []string
	reasonW := maxInt(w-74, 16)
	lines = append(lines, " "+styleTableHeader.Render(
		padTrunc("RULE", 14)+" "+
			padTrunc("TARGET", 26)+" "+
			padTrunc("SOURCE", 18)+" "+
			padTrunc("EXPIRES", 12)+" "+
			padTrunc("REASON", reasonW),
	))
	end := minInt(len(hv.report.SuppressedFindings), hv.offsets[idx]+listH)
	for i := hv.offsets[idx]; i < end; i++ {
		sf := hv.report.SuppressedFindings[i]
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
			padTrunc(sf.RuleID, 14),
			padTrunc(sf.TargetID(), 26),
			padTrunc(src, 18),
			padTrunc(exp, 12),
			padTrunc(rsn, reasonW),
		)
		if i == hv.cursors[idx] && focused {
			lines = append(lines, styleSelectedRow.Render(row))
		} else {
			lines = append(lines, styleMuted.Render(row))
		}
	}
	for len(lines) < h-detailH-1 {
		lines = append(lines, "")
	}
	lines = append(lines, styleMuted.Render(strings.Repeat("─", w)))
	if sel := hv.selected(); sel != nil {
		lines = append(lines, " "+styleTitle.Render(sel.RuleID+" "+sel.TargetID())+" — "+styleText.Render(padTrunc(sel.Title, maxInt(w-40, 16))))
		if sel.Suppressed != nil {
			lines = append(lines, " "+styleMuted.Render(fmt.Sprintf("Suppressed by %s (%s): %s", sel.Suppressed.Source, sel.Suppressed.RuleName, sel.Suppressed.Reason)))
		}
	}
	return lines
}

func styleForDiagSeverity(sev diag.Severity) lipgloss.Style {
	switch sev {
	case diag.SeverityCritical:
		return lipgloss.NewStyle().Foreground(colorRed)
	case diag.SeverityWarning:
		return lipgloss.NewStyle().Foreground(colorYellow)
	default:
		return styleText
	}
}
