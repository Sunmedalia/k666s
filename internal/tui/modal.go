package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"k666s/internal/k8s"
	"k666s/internal/rbac"
)

type modalKind int

const (
	modalNone modalKind = iota
	modalHelp
	modalSelectContext
	modalSelectNamespace
	modalSelectContainer
	modalConfirm
	modalScale
	modalCreateSA
	modalBindSA
	modalCanI
	modalWhoCan
	modalRemediation
	modalPolicyPreview
	modalTokenResult
	modalIRHunt
	modalIRClusters
)

type confirmAction struct {
	actionType string // "delete", "restart", "cordon", "uncordon", "quarantine", "unquarantine"
	cluster    string // optional target context for multi-cluster IR actions
	kind       k8s.ResourceKind
	namespace  string
	name       string
	message    string
}

type modalState struct {
	kind    modalKind
	title   string
	options []string
	filter  string
	cursor  int

	confirm  confirmAction
	input    string
	inputErr string

	targetKind k8s.ResourceKind
	targetNS   string
	targetName string
	forExec    bool

	canIResult       *k8s.PermissionCheckResult
	canILocalMatches []rbac.WhoCanMatch
	tokenResult      *k8s.SATokenResult

	whoCanExpandGroups bool
	whoCanQueried      bool
	whoCanMatches      []rbac.WhoCanMatch

	remChoke        *rbac.ChokePoint
	remPlan         *rbac.RemediationPlan
	remDryRunOK     bool
	remDryRunMsg    string
	remConfirmApply bool
	remReadOnly     bool

	policyTitle   string
	policyYAML    string
	policySummary string

	irHuntMode     int // 0=All Pods in NS, 1=Suspicious Pods, 2=Deep Node Probe
	irHuntFocus    int // 0=IOCs input, 1=Probe Image input (when irHuntMode==2)
	irProbeImage   string
	irSelectedCtxs map[string]bool
}

func (m *modalState) openSelect(kind modalKind, title string, opts []string, current string) {
	m.kind = kind
	m.title = title
	m.options = opts
	m.filter = ""
	m.cursor = 0
	for i, o := range opts {
		if o == current {
			m.cursor = i
			break
		}
	}
}

func (m *modalState) openConfirm(title string, act confirmAction) {
	m.kind = modalConfirm
	m.title = title
	m.confirm = act
}

func (m *modalState) openScale(kind k8s.ResourceKind, ns, name string, currentReplicas string) {
	m.kind = modalScale
	m.title = fmt.Sprintf("Scale %s/%s", ns, name)
	m.targetKind = kind
	m.targetNS = ns
	m.targetName = name
	m.input = currentReplicas
	m.inputErr = ""
}

func (m *modalState) openCreateSA(defaultNS string) {
	m.kind = modalCreateSA
	m.title = "Create ServiceAccount"
	if defaultNS == "" || defaultNS == "all" {
		defaultNS = "default"
	}
	m.input = defaultNS + "/"
	m.inputErr = ""
}

func (m *modalState) openBindSA(saNS, saName string) {
	m.kind = modalBindSA
	m.title = fmt.Sprintf("Bind Role to SA (%s/%s)", saNS, saName)
	m.targetNS = saNS
	m.targetName = saName
	m.input = fmt.Sprintf("ClusterRole/view %s", saNS)
	m.inputErr = ""
}

func (m *modalState) openCanI(saNS, saName, defaultNS string) {
	m.kind = modalCanI
	m.targetNS = saNS
	m.targetName = saName
	if saName != "" {
		m.title = fmt.Sprintf("Can-I Permission Check (SA: %s/%s)", saNS, saName)
	} else {
		m.title = "Can-I Permission Check (Current User)"
	}
	nsHint := defaultNS
	if nsHint == "" || nsHint == "all" {
		nsHint = "default"
	}
	m.input = "get pods " + nsHint
	m.inputErr = ""
	m.canIResult = nil
	m.canILocalMatches = nil
}

func (m *modalState) openWhoCan(defaultNS string) {
	m.kind = modalWhoCan
	m.title = "Who-Can Reverse RBAC Lookup (In-Memory)"
	nsHint := defaultNS
	if nsHint == "" || nsHint == "all" {
		nsHint = "all"
	}
	m.input = "get secrets " + nsHint
	m.inputErr = ""
	m.cursor = 0
	m.whoCanExpandGroups = true
	m.whoCanQueried = false
	m.whoCanMatches = nil
}

func (m *modalState) openRemediation(cp *rbac.ChokePoint, plan *rbac.RemediationPlan, readOnly bool) {
	m.kind = modalRemediation
	m.title = "Minimal-Change RBAC Remediation Preview"
	if plan != nil {
		tgt := plan.Name
		if plan.Namespace != "" {
			tgt = plan.Namespace + "/" + plan.Name
		}
		m.title = fmt.Sprintf("Remediation Preview (%s %s)", plan.TargetKind.DisplayName(), tgt)
	}
	m.remChoke = cp
	m.remPlan = plan
	m.remDryRunOK = false
	m.remDryRunMsg = ""
	m.remConfirmApply = false
	m.remReadOnly = readOnly
	m.inputErr = ""
}

func (m *modalState) openPolicyPreview(title, summary, yamlText string) {
	m.kind = modalPolicyPreview
	m.policyTitle = title
	m.policySummary = summary
	m.policyYAML = yamlText
	m.inputErr = ""
}

func (m *modalState) openTokenResult(res *k8s.SATokenResult) {
	m.kind = modalTokenResult
	m.title = fmt.Sprintf("Issued SA Token (%s/%s)", res.Namespace, res.Name)
	m.tokenResult = res
	m.inputErr = ""
}

func (m *modalState) openIRHunt(defaultProbeImage string) {
	m.kind = modalIRHunt
	m.title = "IR Live Runtime & IOC Hunt"
	m.irHuntMode = 0
	m.irHuntFocus = 0
	if strings.TrimSpace(defaultProbeImage) == "" {
		defaultProbeImage = "busybox:1.36"
	}
	m.irProbeImage = strings.TrimSpace(defaultProbeImage)
	m.input = ""
	m.inputErr = ""
}

func (m *modalState) openIRClusters(allCtxs []string, active []string) {
	m.kind = modalIRClusters
	m.title = "Select Target Clusters for IR Scan"
	m.options = allCtxs
	m.cursor = 0
	m.irSelectedCtxs = make(map[string]bool, len(active))
	for _, c := range active {
		m.irSelectedCtxs[c] = true
	}
	if len(m.irSelectedCtxs) == 0 && len(allCtxs) > 0 {
		m.irSelectedCtxs[allCtxs[0]] = true
	}
	m.inputErr = ""
}

func (m *modalState) close() {
	m.kind = modalNone
	m.filter = ""
	m.input = ""
	m.inputErr = ""
	m.canIResult = nil
	m.canILocalMatches = nil
	m.whoCanMatches = nil
	m.whoCanQueried = false
	m.remChoke = nil
	m.remPlan = nil
	m.remDryRunOK = false
	m.remDryRunMsg = ""
	m.remConfirmApply = false
	m.policyYAML = ""
	m.tokenResult = nil
}

func (m *modalState) filteredOptions() []string {
	if m.filter == "" {
		return m.options
	}
	q := strings.ToLower(m.filter)
	var out []string
	for _, o := range m.options {
		if strings.Contains(strings.ToLower(o), q) {
			out = append(out, o)
		}
	}
	return out
}

func (m *modalState) selectedOption() string {
	opts := m.filteredOptions()
	if m.cursor >= 0 && m.cursor < len(opts) {
		return opts[m.cursor]
	}
	return ""
}

func (m *modalState) render(termW, termH int) string {
	if m.kind == modalNone {
		return ""
	}
	var content string
	boxW := minInt(maxInt(termW-16, 48), 86)

	switch m.kind {
	case modalHelp:
		boxW = minInt(maxInt(termW-10, 62), 96)
		lines := strings.Split(fullHelpText, "\n")
		maxH := maxInt(termH-8, 12)
		if len(lines) > maxH {
			lines = lines[:maxH]
		}
		content = styleTitle.Render("k666s Keyboard Shortcuts") + "  " + styleMuted.Render("(Esc / ? to close)") + "\n\n" +
			strings.Join(lines, "\n")

	case modalSelectContext, modalSelectNamespace, modalSelectContainer:
		boxW = minInt(maxInt(termW/2, 42), 64)
		opts := m.filteredOptions()
		if m.cursor >= len(opts) {
			m.cursor = maxInt(0, len(opts)-1)
		}
		var b strings.Builder
		b.WriteString(styleTitle.Render(m.title) + "\n")
		b.WriteString(styleMuted.Render("Filter: ") + styleTabActive.Render(m.filter+"_") + "\n")
		b.WriteString(styleMuted.Render(strings.Repeat("─", boxW-6)) + "\n")
		maxItems := minInt(maxInt(termH-14, 6), 16)
		start := 0
		if m.cursor >= maxItems {
			start = m.cursor - maxItems + 1
		}
		end := minInt(len(opts), start+maxItems)
		if len(opts) == 0 {
			b.WriteString(styleMuted.Render("  No matching options\n"))
		} else {
			for i := start; i < end; i++ {
				row := padTrunc("  "+opts[i], boxW-6)
				if i == m.cursor {
					b.WriteString(styleSelectedRow.Render(row) + "\n")
				} else {
					b.WriteString(styleText.Render(row) + "\n")
				}
			}
		}
		b.WriteString("\n" + styleMuted.Render("Enter: Select  |  Esc: Cancel"))
		content = b.String()

	case modalConfirm:
		boxW = minInt(maxInt(termW/2, 48), 72)
		content = styleErr.Render("! "+m.title) + "\n\n" +
			styleText.Render(m.confirm.message) + "\n\n" +
			stylePillWarn.Render("y / Enter: Confirm") + "   " + stylePillOff.Render("n / Esc: Cancel")

	case modalScale:
		boxW = 54
		var b strings.Builder
		b.WriteString(styleTitle.Render(m.title) + "\n\n")
		b.WriteString(styleText.Render("New Replicas: ") + styleTabActive.Render(m.input+"_") + "\n")
		if m.inputErr != "" {
			b.WriteString("\n" + styleErr.Render(m.inputErr) + "\n")
		}
		b.WriteString("\n" + styleMuted.Render("Enter: Apply  |  Esc: Cancel"))
		content = b.String()

	case modalCreateSA:
		boxW = 62
		var b strings.Builder
		b.WriteString(styleTitle.Render(m.title) + "\n\n")
		b.WriteString(styleText.Render("Target (namespace/name): ") + styleTabActive.Render(m.input+"_") + "\n")
		b.WriteString(styleMuted.Render("Example: default/ci-deployer (or just name for current namespace)") + "\n")
		if m.inputErr != "" {
			b.WriteString("\n" + styleErr.Render(m.inputErr) + "\n")
		}
		b.WriteString("\n" + styleMuted.Render("Enter: Create  |  Esc: Cancel"))
		content = b.String()

	case modalBindSA:
		boxW = 72
		var b strings.Builder
		b.WriteString(styleTitle.Render(m.title) + "\n\n")
		b.WriteString(styleText.Render("Role & Scope: ") + styleTabActive.Render(m.input+"_") + "\n\n")
		b.WriteString(styleMuted.Render("Format: [ClusterRole|Role]/<role-name> [namespace | *]") + "\n")
		b.WriteString(styleMuted.Render("Examples:") + "\n")
		b.WriteString(styleMuted.Render("  ClusterRole/view default  -> read-only in default ns (RoleBinding)") + "\n")
		b.WriteString(styleMuted.Render("  ClusterRole/edit *        -> cluster-wide edit (ClusterRoleBinding)") + "\n")
		b.WriteString(styleMuted.Render("  Role/my-role prod         -> bind custom Role in prod ns") + "\n")
		if m.inputErr != "" {
			b.WriteString("\n" + styleErr.Render(m.inputErr) + "\n")
		}
		b.WriteString("\n" + styleMuted.Render("Enter: Bind  |  Esc: Cancel"))
		content = b.String()

	case modalCanI:
		boxW = minInt(maxInt(termW-10, 72), 92)
		var b strings.Builder
		b.WriteString(styleTitle.Render(m.title) + "\n\n")
		b.WriteString(styleText.Render("Query (<verb> <resource>[/sub] [ns] [name]): ") + styleTabActive.Render(m.input+"_") + "\n")
		b.WriteString(styleMuted.Render("Examples: create pods/exec prod | get secrets kube-system | create serviceaccounts/token default") + "\n")
		if m.inputErr != "" {
			b.WriteString("\n" + styleErr.Render(m.inputErr) + "\n")
		}
		if m.canIResult != nil {
			r := m.canIResult
			b.WriteString("\n" + styleMuted.Render(strings.Repeat("─", boxW-6)) + "\n")
			nsDisp := r.Namespace
			if nsDisp == "" {
				nsDisp = "* (cluster-wide)"
			}
			if r.Allowed {
				b.WriteString(styleOK.Render("APIServer SAR: ALLOWED") + "  ")
			} else {
				b.WriteString(styleErr.Render("APIServer SAR: DENIED (403)") + "  ")
			}
			target := r.Resource
			if r.ResourceName != "" {
				target += "/" + r.ResourceName
			}
			b.WriteString(styleText.Render(fmt.Sprintf("%s %s [ns=%s]", r.Verb, target, nsDisp)) + "\n")
			b.WriteString(styleMuted.Render("Subject: "+r.Subject) + "\n")
			if r.Reason != "" {
				b.WriteString(styleMuted.Render("Reason:  "+r.Reason) + "\n")
			}
		}
		if len(m.canILocalMatches) > 0 {
			b.WriteString("\n" + styleSubTitle.Render(fmt.Sprintf("Local RBAC Rule Trace (%d match(es)):", len(m.canILocalMatches))) + "\n")
			limit := minInt(len(m.canILocalMatches), 4)
			for i := 0; i < limit; i++ {
				lm := m.canILocalMatches[i]
				via := ""
				if lm.ImplicitViaGroup != "" {
					via = " [via " + lm.ImplicitViaGroup + "]"
				}
				b.WriteString("  " + styleText.Render(padTrunc(fmt.Sprintf("%s -> %s (scope=%s)%s", lm.BindingRef(), lm.RoleRef(), lm.ScopeNS, via), boxW-8)) + "\n")
			}
		} else if m.canIResult != nil && m.targetName != "" {
			b.WriteString(styleMuted.Render("Local RBAC Rule Trace: no matching snapshot rule found") + "\n")
		}
		b.WriteString("\n" + styleMuted.Render("Enter: Run Check (stay open for more)  |  Esc: Close"))
		content = b.String()

	case modalWhoCan:
		boxW = minInt(maxInt(termW-8, 76), 102)
		var b strings.Builder
		expTag := stylePillOn.Render("Expand Groups: ON")
		if !m.whoCanExpandGroups {
			expTag = stylePillOff.Render("Expand Groups: OFF")
		}
		b.WriteString(styleTitle.Render(m.title) + "  " + expTag + "\n\n")
		b.WriteString(styleText.Render("Query (<verb> <resource>[/sub] [ns]): ") + styleTabActive.Render(m.input+"_") + "\n")
		b.WriteString(styleMuted.Render("Examples: get secrets kube-system | create pods/exec prod | create serviceaccounts/token all") + "\n")
		if m.inputErr != "" {
			b.WriteString("\n" + styleErr.Render(m.inputErr) + "\n")
		}
		if m.whoCanQueried {
			b.WriteString("\n" + styleMuted.Render(strings.Repeat("─", boxW-6)) + "\n")
			if len(m.whoCanMatches) == 0 {
				b.WriteString(styleOK.Render("  0 non-system subjects match this permission.") + "\n")
			} else {
				if m.cursor >= len(m.whoCanMatches) {
					m.cursor = maxInt(0, len(m.whoCanMatches)-1)
				}
				b.WriteString(styleTableHeader.Render("  "+padTrunc("SUBJECT", 28)+" "+padTrunc("SCOPE", 10)+" "+padTrunc("BINDING", 24)+" ROLE / ORIGIN") + "\n")
				maxRows := minInt(maxInt(termH-18, 4), 10)
				start := 0
				if m.cursor >= maxRows {
					start = m.cursor - maxRows + 1
				}
				end := minInt(len(m.whoCanMatches), start+maxRows)
				for i := start; i < end; i++ {
					wm := m.whoCanMatches[i]
					roleInfo := wm.RoleRef()
					if wm.ImplicitViaGroup != "" {
						roleInfo += " [" + wm.ImplicitViaGroup + "]"
					}
					row := "  " + padTrunc(string(wm.Subject.Key), 28) + " " +
						padTrunc(wm.ScopeNS, 10) + " " +
						padTrunc(wm.BindingRef(), 24) + " " +
						padTrunc(roleInfo, maxInt(boxW-72, 16))
					if i == m.cursor {
						b.WriteString(styleSelectedRow.Render(padTrunc(row, boxW-6)) + "\n")
					} else {
						b.WriteString(styleText.Render(padTrunc(row, boxW-6)) + "\n")
					}
				}
			}
		}
		b.WriteString("\n" + styleMuted.Render("Enter: Query / Jump (Up/Dn select)  |  Tab: Toggle Implicit Groups  |  Esc: Close"))
		content = b.String()

	case modalRemediation:
		boxW = minInt(maxInt(termW-8, 76), 100)
		var b strings.Builder
		b.WriteString(styleTitle.Render(m.title) + "\n\n")
		if m.remPlan != nil {
			p := m.remPlan
			b.WriteString(styleSubTitle.Render("Action:  ") + styleWarn.Render(p.ActionType) + "\n")
			b.WriteString(styleSubTitle.Render("Impact:  ") + styleOK.Render(p.Impact) + "\n")
			b.WriteString(styleSubTitle.Render("Command: ") + styleText.Render(padTrunc(p.KubectlCmd, boxW-16)) + "\n")
			b.WriteString(styleMuted.Render("Safety:  "+padTrunc(p.SafetyNotes, boxW-16)) + "\n")

			preview := p.SuggestedYAML
			if preview == "" && len(p.NativePatch) > 0 {
				preview = string(p.NativePatch)
			}
			if preview != "" {
				b.WriteString("\n" + styleMuted.Render(strings.Repeat("─", boxW-6)) + "\n")
				lines := strings.Split(strings.TrimSpace(preview), "\n")
				maxLines := minInt(len(lines), 9)
				for i := 0; i < maxLines; i++ {
					b.WriteString("  " + styleText.Render(padTrunc(lines[i], boxW-8)) + "\n")
				}
				if len(lines) > maxLines {
					b.WriteString("  " + styleMuted.Render(fmt.Sprintf("... (%d more line(s); press 'w' to export full YAML)", len(lines)-maxLines)) + "\n")
				}
			}
		}
		if m.remDryRunMsg != "" {
			if m.remDryRunOK {
				b.WriteString("\n" + styleOK.Render("Dry-Run: "+m.remDryRunMsg) + "\n")
			} else {
				b.WriteString("\n" + styleErr.Render("Dry-Run: "+m.remDryRunMsg) + "\n")
			}
		}
		if m.inputErr != "" {
			b.WriteString("\n" + styleErr.Render(m.inputErr) + "\n")
		}
		b.WriteString("\n")
		if m.remReadOnly {
			b.WriteString(stylePillOn.Render("w: Export YAML/Patch") + "  " +
				stylePillOff.Render("Apply blocked (--readonly)") + "  " +
				stylePillOff.Render("Esc: Close"))
		} else if m.remConfirmApply && m.remDryRunOK {
			b.WriteString(styleErr.Render("CONFIRM LIVE PATCH: Press 'y' to apply to cluster now, or 'n'/Esc to cancel"))
		} else {
			b.WriteString(stylePillOn.Render("w: Export YAML/Patch") + "  " +
				stylePillWarn.Render("d: Server-Side Dry-Run") + "  " +
				stylePillWarn.Render("a: Dry-Run & Apply") + "  " +
				stylePillOff.Render("Esc: Close"))
		}
		content = b.String()

	case modalPolicyPreview:
		boxW = minInt(maxInt(termW-8, 76), 100)
		var b strings.Builder
		b.WriteString(styleTitle.Render(m.policyTitle) + "\n")
		if m.policySummary != "" {
			b.WriteString(styleMuted.Render(m.policySummary) + "\n")
		}
		b.WriteString(styleMuted.Render(strings.Repeat("─", boxW-6)) + "\n")
		lines := strings.Split(strings.TrimSpace(m.policyYAML), "\n")
		maxLines := minInt(maxInt(termH-14, 8), 18)
		if len(lines) > maxLines {
			for i := 0; i < maxLines; i++ {
				b.WriteString("  " + styleText.Render(padTrunc(lines[i], boxW-8)) + "\n")
			}
			b.WriteString("  " + styleMuted.Render(fmt.Sprintf("... (%d more line(s); press 'w' to save full YAML)", len(lines)-maxLines)) + "\n")
		} else {
			for _, ln := range lines {
				b.WriteString("  " + styleText.Render(padTrunc(ln, boxW-8)) + "\n")
			}
		}
		if m.inputErr != "" {
			b.WriteString("\n" + styleErr.Render(m.inputErr) + "\n")
		}
		b.WriteString("\n" + stylePillOn.Render("w: Save YAML to file") + "   " + stylePillOff.Render("Esc: Close"))
		content = b.String()

	case modalTokenResult:
		boxW = 74
		var b strings.Builder
		b.WriteString(styleTitle.Render(m.title) + "\n\n")
		if m.tokenResult != nil {
			tok := m.tokenResult.Token
			preview := tok
			if len(preview) > 54 {
				preview = preview[:32] + " ... " + preview[len(preview)-16:]
			}
			b.WriteString(styleOK.Render("OK: Token Issued (valid 24h)") + "\n")
			b.WriteString(styleMuted.Render("Expires: ") + styleText.Render(m.tokenResult.ExpiresAt.Local().Format("2006-01-02 15:04:05")) + "\n")
			b.WriteString(styleMuted.Render("JWT:     ") + styleText.Render(preview) + "\n\n")
			b.WriteString(stylePillOn.Render("w: Export standalone kubeconfig") + "   " + stylePillOff.Render("Esc: Close") + "\n")
			b.WriteString("\n" + styleMuted.Render(fmt.Sprintf("Output file: ./kubeconfig-sa-%s-%s.yaml (mode 0600)", m.tokenResult.Namespace, m.tokenResult.Name)))
		}
		if m.inputErr != "" {
			b.WriteString("\n" + styleErr.Render(m.inputErr))
		}
		content = b.String()

	case modalIRHunt:
		boxW = 78
		modes := []string{
			"1. Multi-Pod Runtime Sweep (All Running Pods in scope)",
			"2. Multi-Pod Runtime Sweep (Suspicious / Flagged Pods only)",
			"3. Multi-Node Deep Host Probe (Ephemeral privileged RO /host mount)",
		}
		var b strings.Builder
		b.WriteString(styleTitle.Render(m.title) + "\n\n")
		b.WriteString(styleSubTitle.Render("Target Scope (Up/Down to switch):") + "\n")
		for i, lbl := range modes {
			prefix := "  [ ] "
			rowStyle := styleText
			if i == m.irHuntMode {
				prefix = "  [x] "
				rowStyle = styleSelectedRow
			}
			b.WriteString(rowStyle.Render(padTrunc(prefix+lbl, boxW-6)) + "\n")
		}
		iocVal := m.input
		if m.irHuntMode != 2 || m.irHuntFocus == 0 {
			iocVal = styleTabActive.Render(m.input + "_")
		} else {
			iocVal = styleText.Render(m.input)
		}
		b.WriteString("\n" + styleText.Render("Optional IOCs (comma-separated): ") + iocVal + "\n")
		b.WriteString(styleMuted.Render("Auto-detects IPs/CIDRs, Ports, /Paths, and Process/File keywords") + "\n")
		b.WriteString(styleMuted.Render("Example: 45.33.32.0/24, 3333, xmrig, /tmp/.kworker") + "\n")
		if m.irHuntMode == 2 {
			imgVal := styleText.Render(m.irProbeImage)
			if m.irHuntFocus == 1 {
				imgVal = styleTabActive.Render(m.irProbeImage + "_")
			}
			b.WriteString("\n" + styleText.Render("Trusted Probe Image (Tab to edit): ") + imgVal + "\n")
			b.WriteString(styleWarn.Render("Note: Launches privileged RO /host pods using this explicit image (auto-deleted on exit).") + "\n")
		}
		if m.inputErr != "" {
			b.WriteString("\n" + styleErr.Render(m.inputErr) + "\n")
		}
		hint := "Enter: Start Hunt  |  Up/Down: Mode  |  Esc: Cancel"
		if m.irHuntMode == 2 {
			hint = "Enter: Start Hunt  |  Up/Down: Mode  |  Tab: IOC/Image Field  |  Esc: Cancel"
		}
		b.WriteString("\n" + styleMuted.Render(hint))
		content = b.String()

	case modalIRClusters:
		boxW = minInt(maxInt(termW/2, 46), 68)
		var b strings.Builder
		b.WriteString(styleTitle.Render(m.title) + "\n")
		b.WriteString(styleMuted.Render(strings.Repeat("─", boxW-6)) + "\n")
		maxItems := minInt(maxInt(termH-14, 6), 16)
		start := 0
		if m.cursor >= maxItems {
			start = m.cursor - maxItems + 1
		}
		end := minInt(len(m.options), start+maxItems)
		for i := start; i < end; i++ {
			opt := m.options[i]
			mark := "[ ] "
			if m.irSelectedCtxs[opt] {
				mark = "[x] "
			}
			row := padTrunc("  "+mark+opt, boxW-6)
			if i == m.cursor {
				b.WriteString(styleSelectedRow.Render(row) + "\n")
			} else if m.irSelectedCtxs[opt] {
				b.WriteString(styleOK.Render(row) + "\n")
			} else {
				b.WriteString(styleText.Render(row) + "\n")
			}
		}
		b.WriteString("\n" + styleMuted.Render("Space: Toggle  |  a: Toggle All  |  Enter: Scan Selected  |  Esc: Cancel"))
		content = b.String()
	}

	box := styleModalBox.Width(boxW).Render(content)
	return lipgloss.Place(termW, termH, lipgloss.Center, lipgloss.Center, box,
		lipgloss.WithWhitespaceChars(" "),
		lipgloss.WithWhitespaceForeground(lipgloss.Color("#11111b")))
}
