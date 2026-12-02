package modals

import (
	"fmt"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	rbacv1 "k8s.io/api/rbac/v1"
	"k666s/internal/k8s"
	"k666s/internal/tui/appctx"
	"k666s/internal/tui/styles"
)

func (h *Host) handleCreateSAKey(msg tea.KeyMsg) tea.Cmd {
	switch msg.Type {
	case tea.KeyEsc:
		h.Close()
		return h.closeModalCmd()
	case tea.KeyBackspace:
		if len(h.input) > 0 {
			rs := []rune(h.input)
			h.input = string(rs[:len(rs)-1])
		}
	case tea.KeyEnter:
		raw := strings.TrimSpace(h.input)
		ns := ""
		if h.ctx != nil {
			ns = h.ctx.Namespace
		}
		name := raw
		if parts := strings.SplitN(raw, "/", 2); len(parts) == 2 {
			ns, name = strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
		}
		if ns == "" || ns == "all" {
			ns = "default"
		}
		if name == "" {
			h.inputErr = "ServiceAccount name cannot be empty"
			return nil
		}
		h.Close()
		return tea.Batch(
			h.closeModalCmd(),
			h.emit(appctx.CreateSAMsg{Namespace: ns, Name: name}),
		)
	case tea.KeyRunes:
		h.input += msg.String()
	}
	return nil
}

func (h *Host) renderCreateSA() (int, string) {
	boxW := 62
	var b strings.Builder
	b.WriteString(styles.Title.Render(h.title) + "\n\n")
	b.WriteString(styles.Text.Render("Target (namespace/name): ") + styles.TabActive.Render(h.input+"_") + "\n")
	b.WriteString(styles.Muted.Render("Example: default/ci-deployer (or just name for current namespace)") + "\n")
	if h.inputErr != "" {
		b.WriteString("\n" + styles.Err.Render(h.inputErr) + "\n")
	}
	b.WriteString("\n" + styles.Muted.Render("Enter: Create  |  Esc: Cancel"))
	return boxW, b.String()
}

func (h *Host) handleBindSAKey(msg tea.KeyMsg) tea.Cmd {
	switch msg.Type {
	case tea.KeyEsc:
		h.Close()
		return h.closeModalCmd()
	case tea.KeyBackspace:
		if len(h.input) > 0 {
			rs := []rune(h.input)
			h.input = string(rs[:len(rs)-1])
		}
	case tea.KeyEnter:
		fields := strings.Fields(strings.TrimSpace(h.input))
		if len(fields) == 0 {
			h.inputErr = "Enter role and scope, e.g.: ClusterRole/view default"
			return nil
		}
		roleKind, roleName := "ClusterRole", fields[0]
		if parts := strings.SplitN(fields[0], "/", 2); len(parts) == 2 {
			roleKind = normalizeRoleKind(parts[0])
			roleName = parts[1]
		}
		scopeNS := h.targetNS
		if len(fields) >= 2 {
			scopeNS = fields[1]
		}
		saNS, saName := h.targetNS, h.targetName
		h.Close()
		return tea.Batch(
			h.closeModalCmd(),
			h.emit(appctx.BindSAMsg{
				SANamespace: saNS,
				SAName:      saName,
				RoleKind:    roleKind,
				RoleName:    roleName,
				ScopeNS:     scopeNS,
			}),
		)
	case tea.KeyRunes, tea.KeySpace:
		h.input += msg.String()
	}
	return nil
}

func (h *Host) renderBindSA() (int, string) {
	boxW := 72
	var b strings.Builder
	b.WriteString(styles.Title.Render(h.title) + "\n\n")
	b.WriteString(styles.Text.Render("Role & Scope: ") + styles.TabActive.Render(h.input+"_") + "\n\n")
	b.WriteString(styles.Muted.Render("Format: [ClusterRole|Role]/<role-name> [namespace | *]") + "\n")
	b.WriteString(styles.Muted.Render("Examples:") + "\n")
	b.WriteString(styles.Muted.Render("  ClusterRole/view default  -> read-only in default ns (RoleBinding)") + "\n")
	b.WriteString(styles.Muted.Render("  ClusterRole/edit *        -> cluster-wide edit (ClusterRoleBinding)") + "\n")
	b.WriteString(styles.Muted.Render("  Role/my-role prod         -> bind custom Role in prod ns") + "\n")
	if h.inputErr != "" {
		b.WriteString("\n" + styles.Err.Render(h.inputErr) + "\n")
	}
	b.WriteString("\n" + styles.Muted.Render("Enter: Bind  |  Esc: Cancel"))
	return boxW, b.String()
}

func (h *Host) handleCanIKey(msg tea.KeyMsg) tea.Cmd {
	switch msg.Type {
	case tea.KeyEsc:
		h.Close()
		return h.closeModalCmd()
	case tea.KeyBackspace:
		if len(h.input) > 0 {
			rs := []rune(h.input)
			h.input = string(rs[:len(rs)-1])
		}
	case tea.KeyEnter:
		fields := strings.Fields(strings.TrimSpace(h.input))
		if len(fields) < 2 {
			h.inputErr = "Format: <verb> <resource>[/sub] [namespace] [name], e.g.: create pods/exec prod"
			return nil
		}
		verb, resource := fields[0], fields[1]
		targetNS := ""
		resName := ""
		if len(fields) >= 3 {
			targetNS = fields[2]
		}
		if len(fields) >= 4 {
			resName = fields[3]
		}
		saNS, saName := h.targetNS, h.targetName
		if h.ctx == nil || h.ctx.Client == nil {
			h.inputErr = "Offline mode: cannot run SubjectAccessReview"
			return nil
		}
		return h.emit(appctx.RunCanIMsg{
			SANamespace:  saNS,
			SAName:       saName,
			TargetNS:     targetNS,
			Verb:         verb,
			Resource:     resource,
			ResourceName: resName,
		})
	case tea.KeyRunes, tea.KeySpace:
		h.input += msg.String()
	}
	return nil
}

func (h *Host) renderCanI(termW int) (int, string) {
	boxW := styles.MinInt(styles.MaxInt(termW-10, 72), 92)
	var b strings.Builder
	b.WriteString(styles.Title.Render(h.title) + "\n\n")
	b.WriteString(styles.Text.Render("Query (<verb> <resource>[/sub] [ns] [name]): ") + styles.TabActive.Render(h.input+"_") + "\n")
	b.WriteString(styles.Muted.Render("Examples: create pods/exec prod | get secrets kube-system | create serviceaccounts/token default") + "\n")
	if h.inputErr != "" {
		b.WriteString("\n" + styles.Err.Render(h.inputErr) + "\n")
	}
	if h.canIResult != nil {
		r := h.canIResult
		b.WriteString("\n" + styles.Muted.Render(strings.Repeat("─", boxW-6)) + "\n")
		nsDisp := r.Namespace
		if nsDisp == "" {
			nsDisp = "* (cluster-wide)"
		}
		if r.Allowed {
			b.WriteString(styles.OK.Render("APIServer SAR: ALLOWED") + "  ")
		} else {
			b.WriteString(styles.Err.Render("APIServer SAR: DENIED (403)") + "  ")
		}
		target := r.Resource
		if r.ResourceName != "" {
			target += "/" + r.ResourceName
		}
		b.WriteString(styles.Text.Render(fmt.Sprintf("%s %s [ns=%s]", r.Verb, target, nsDisp)) + "\n")
		b.WriteString(styles.Muted.Render("Subject: "+r.Subject) + "\n")
		if r.Reason != "" {
			b.WriteString(styles.Muted.Render("Reason:  "+r.Reason) + "\n")
		}
	}
	if len(h.canILocalMatches) > 0 {
		b.WriteString("\n" + styles.SubTitle.Render(fmt.Sprintf("Local RBAC Rule Trace (%d match(es)):", len(h.canILocalMatches))) + "\n")
		limit := styles.MinInt(len(h.canILocalMatches), 4)
		for i := 0; i < limit; i++ {
			lm := h.canILocalMatches[i]
			via := ""
			if lm.ImplicitViaGroup != "" {
				via = " [via " + lm.ImplicitViaGroup + "]"
			}
			b.WriteString("  " + styles.Text.Render(styles.PadTrunc(fmt.Sprintf("%s -> %s (scope=%s)%s", lm.BindingRef(), lm.RoleRef(), lm.ScopeNS, via), boxW-8)) + "\n")
		}
	} else if h.canIResult != nil && h.targetName != "" {
		b.WriteString(styles.Muted.Render("Local RBAC Rule Trace: no matching snapshot rule found") + "\n")
	}
	b.WriteString("\n" + styles.Muted.Render("Enter: Run Check (stay open for more)  |  Esc: Close"))
	return boxW, b.String()
}

func (h *Host) handleWhoCanKey(msg tea.KeyMsg) tea.Cmd {
	switch msg.Type {
	case tea.KeyEsc:
		h.Close()
		return h.closeModalCmd()
	case tea.KeyTab:
		h.whoCanExpandGroups = !h.whoCanExpandGroups
		if h.whoCanQueried {
			return h.emit(appctx.RunWhoCanMsg{Query: h.input, ExpandGroups: h.whoCanExpandGroups})
		}
		return nil
	case tea.KeyUp:
		if len(h.whoCanMatches) > 0 {
			h.cursor = (h.cursor - 1 + len(h.whoCanMatches)) % len(h.whoCanMatches)
		}
		return nil
	case tea.KeyDown:
		if len(h.whoCanMatches) > 0 {
			h.cursor = (h.cursor + 1) % len(h.whoCanMatches)
		}
		return nil
	case tea.KeyBackspace:
		if len(h.input) > 0 {
			rs := []rune(h.input)
			h.input = string(rs[:len(rs)-1])
			h.whoCanQueried = false
		}
		return nil
	case tea.KeyEnter:
		if h.whoCanQueried && len(h.whoCanMatches) > 0 && h.cursor >= 0 && h.cursor < len(h.whoCanMatches) {
			wm := h.whoCanMatches[h.cursor]
			if wm.Subject.Kind == rbacv1.ServiceAccountKind {
				h.Close()
				return tea.Batch(
					h.closeModalCmd(),
					h.emit(appctx.JumpRelationMsg{Ref: &k8s.ResourceRef{
						Kind:      k8s.KindServiceAccounts,
						Namespace: wm.Subject.Namespace,
						Name:      wm.Subject.Name,
					}}),
				)
			}
		}
		return h.emit(appctx.RunWhoCanMsg{Query: h.input, ExpandGroups: h.whoCanExpandGroups})
	case tea.KeyRunes, tea.KeySpace:
		h.input += msg.String()
		h.whoCanQueried = false
	}
	return nil
}

func (h *Host) renderWhoCan(termW, termH int) (int, string) {
	boxW := styles.MinInt(styles.MaxInt(termW-8, 76), 102)
	var b strings.Builder
	expTag := styles.PillOn.Render("Expand Groups: ON")
	if !h.whoCanExpandGroups {
		expTag = styles.PillOff.Render("Expand Groups: OFF")
	}
	b.WriteString(styles.Title.Render(h.title) + "  " + expTag + "\n\n")
	b.WriteString(styles.Text.Render("Query (<verb> <resource>[/sub] [ns]): ") + styles.TabActive.Render(h.input+"_") + "\n")
	b.WriteString(styles.Muted.Render("Examples: get secrets kube-system | create pods/exec prod | create serviceaccounts/token all") + "\n")
	if h.inputErr != "" {
		b.WriteString("\n" + styles.Err.Render(h.inputErr) + "\n")
	}
	if h.whoCanQueried {
		b.WriteString("\n" + styles.Muted.Render(strings.Repeat("─", boxW-6)) + "\n")
		if len(h.whoCanMatches) == 0 {
			b.WriteString(styles.OK.Render("  0 non-system subjects match this permission.") + "\n")
		} else {
			if h.cursor >= len(h.whoCanMatches) {
				h.cursor = styles.MaxInt(0, len(h.whoCanMatches)-1)
			}
			b.WriteString(styles.TableHeader.Render("  "+styles.PadTrunc("SUBJECT", 28)+" "+styles.PadTrunc("SCOPE", 10)+" "+styles.PadTrunc("BINDING", 24)+" ROLE / ORIGIN") + "\n")
			maxRows := styles.MinInt(styles.MaxInt(termH-18, 4), 10)
			start := 0
			if h.cursor >= maxRows {
				start = h.cursor - maxRows + 1
			}
			end := styles.MinInt(len(h.whoCanMatches), start+maxRows)
			for i := start; i < end; i++ {
				wm := h.whoCanMatches[i]
				roleInfo := wm.RoleRef()
				if wm.ImplicitViaGroup != "" {
					roleInfo += " [" + wm.ImplicitViaGroup + "]"
				}
				row := "  " + styles.PadTrunc(string(wm.Subject.Key), 28) + " " +
					styles.PadTrunc(wm.ScopeNS, 10) + " " +
					styles.PadTrunc(wm.BindingRef(), 24) + " " +
					styles.PadTrunc(roleInfo, styles.MaxInt(boxW-72, 16))
				if i == h.cursor {
					b.WriteString(styles.SelectedRow.Render(styles.PadTrunc(row, boxW-6)) + "\n")
				} else {
					b.WriteString(styles.Text.Render(styles.PadTrunc(row, boxW-6)) + "\n")
				}
			}
		}
	}
	b.WriteString("\n" + styles.Muted.Render("Enter: Query / Jump (Up/Dn select)  |  Tab: Toggle Implicit Groups  |  Esc: Close"))
	return boxW, b.String()
}

func (h *Host) handleRemediationKey(msg tea.KeyMsg) tea.Cmd {
	switch msg.String() {
	case "esc", "q":
		h.Close()
		return h.closeModalCmd()
	case "n", "N":
		if h.remConfirmApply {
			h.remConfirmApply = false
			return nil
		}
		h.Close()
		return h.closeModalCmd()
	case "w", "W":
		if h.remPlan != nil {
			plan := h.remPlan
			return h.emit(appctx.SaveRemediationMsg{Plan: plan})
		}
	case "d", "D":
		if h.remReadOnly {
			h.inputErr = k8s.ErrReadOnly.Error()
			return nil
		}
		if h.remPlan == nil || (len(h.remPlan.NativePatch) == 0 && !h.remPlan.DeleteTarget) {
			h.inputErr = "This remediation is advisory/GitOps-only (press 'w' to export YAML)"
			return nil
		}
		h.inputErr = ""
		h.remConfirmApply = false
		h.remDryRunOK = false
		h.remDryRunMsg = "Running Server-Side Dry-Run..."
		return h.emit(appctx.RunRemediationMsg{Seq: h.remSeq, Plan: h.remPlan, DryRun: true})
	case "a", "A":
		if h.remReadOnly {
			h.inputErr = k8s.ErrReadOnly.Error()
			return nil
		}
		if h.remPlan == nil || (len(h.remPlan.NativePatch) == 0 && !h.remPlan.DeleteTarget) {
			h.inputErr = "This remediation is advisory/GitOps-only (press 'w' to export YAML)"
			return nil
		}
		h.inputErr = ""
		if !h.remDryRunOK {
			h.remConfirmApply = true
			h.remDryRunMsg = "Running mandatory Server-Side Dry-Run before live apply..."
			return h.emit(appctx.RunRemediationMsg{Seq: h.remSeq, Plan: h.remPlan, DryRun: true})
		}
		h.remConfirmApply = true
		return nil
	case "y", "Y":
		if h.remReadOnly {
			h.inputErr = k8s.ErrReadOnly.Error()
			return nil
		}
		if h.remConfirmApply && h.remDryRunOK && h.remPlan != nil {
			seq := h.remSeq
			plan := h.remPlan
			h.Close()
			return tea.Batch(
				h.closeModalCmd(),
				h.emit(appctx.RunRemediationMsg{Seq: seq, Plan: plan, DryRun: false}),
			)
		}
	}
	return nil
}

func (h *Host) renderRemediation(termW int) (int, string) {
	boxW := styles.MinInt(styles.MaxInt(termW-8, 76), 100)
	var b strings.Builder
	b.WriteString(styles.Title.Render(h.title) + "\n\n")
	if h.remPlan != nil {
		p := h.remPlan
		b.WriteString(styles.SubTitle.Render("Action:  ") + styles.Warn.Render(p.ActionType) + "\n")
		b.WriteString(styles.SubTitle.Render("Impact:  ") + styles.OK.Render(p.Impact) + "\n")
		b.WriteString(styles.SubTitle.Render("Command: ") + styles.Text.Render(styles.PadTrunc(p.KubectlCmd, boxW-16)) + "\n")
		b.WriteString(styles.Muted.Render("Safety:  "+styles.PadTrunc(p.SafetyNotes, boxW-16)) + "\n")

		preview := p.SuggestedYAML
		if preview == "" && len(p.NativePatch) > 0 {
			preview = string(p.NativePatch)
		}
		if preview != "" {
			b.WriteString("\n" + styles.Muted.Render(strings.Repeat("─", boxW-6)) + "\n")
			lines := strings.Split(strings.TrimSpace(preview), "\n")
			maxLines := styles.MinInt(len(lines), 9)
			for i := 0; i < maxLines; i++ {
				b.WriteString("  " + styles.Text.Render(styles.PadTrunc(lines[i], boxW-8)) + "\n")
			}
			if len(lines) > maxLines {
				b.WriteString("  " + styles.Muted.Render(fmt.Sprintf("... (%d more line(s); press 'w' to export full YAML)", len(lines)-maxLines)) + "\n")
			}
		}
	}
	if h.remDryRunMsg != "" {
		if h.remDryRunOK {
			b.WriteString("\n" + styles.OK.Render("Dry-Run: "+h.remDryRunMsg) + "\n")
		} else {
			b.WriteString("\n" + styles.Err.Render("Dry-Run: "+h.remDryRunMsg) + "\n")
		}
	}
	if h.inputErr != "" {
		b.WriteString("\n" + styles.Err.Render(h.inputErr) + "\n")
	}
	b.WriteString("\n")
	if h.remReadOnly {
		b.WriteString(styles.PillOn.Render("w: Export YAML/Patch") + "  " +
			styles.PillOff.Render("Apply blocked (--readonly)") + "  " +
			styles.PillOff.Render("Esc: Close"))
	} else if h.remConfirmApply && h.remDryRunOK {
		b.WriteString(styles.Err.Render("CONFIRM LIVE PATCH: Press 'y' to apply to cluster now, or 'n'/Esc to cancel"))
	} else {
		b.WriteString(styles.PillOn.Render("w: Export YAML/Patch") + "  " +
			styles.PillWarn.Render("d: Server-Side Dry-Run") + "  " +
			styles.PillWarn.Render("a: Dry-Run & Apply") + "  " +
			styles.PillOff.Render("Esc: Close"))
	}
	return boxW, b.String()
}

func (h *Host) handlePolicyPreviewKey(msg tea.KeyMsg) tea.Cmd {
	switch msg.String() {
	case "esc", "q":
		h.Close()
		return h.closeModalCmd()
	case "w", "W":
		if strings.TrimSpace(h.policyYAML) != "" {
			title, y := h.policyTitle, h.policyYAML
			return h.emit(appctx.SavePolicyPreviewMsg{Title: title, YAMLText: y})
		}
	}
	return nil
}

func (h *Host) renderPolicyPreview(termW, termH int) (int, string) {
	boxW := styles.MinInt(styles.MaxInt(termW-8, 76), 100)
	var b strings.Builder
	b.WriteString(styles.Title.Render(h.policyTitle) + "\n")
	if h.policySummary != "" {
		b.WriteString(styles.Muted.Render(h.policySummary) + "\n")
	}
	b.WriteString(styles.Muted.Render(strings.Repeat("─", boxW-6)) + "\n")
	lines := strings.Split(strings.TrimSpace(h.policyYAML), "\n")
	maxLines := styles.MinInt(styles.MaxInt(termH-14, 8), 18)
	if len(lines) > maxLines {
		for i := 0; i < maxLines; i++ {
			b.WriteString("  " + styles.Text.Render(styles.PadTrunc(lines[i], boxW-8)) + "\n")
		}
		b.WriteString("  " + styles.Muted.Render(fmt.Sprintf("... (%d more line(s); press 'w' to save full YAML)", len(lines)-maxLines)) + "\n")
	} else {
		for _, ln := range lines {
			b.WriteString("  " + styles.Text.Render(styles.PadTrunc(ln, boxW-8)) + "\n")
		}
	}
	if h.inputErr != "" {
		b.WriteString("\n" + styles.Err.Render(h.inputErr) + "\n")
	}
	b.WriteString("\n" + styles.PillOn.Render("w: Save YAML to file") + "   " + styles.PillOff.Render("Esc: Close"))
	return boxW, b.String()
}

func (h *Host) handleTokenResultKey(msg tea.KeyMsg) tea.Cmd {
	switch msg.String() {
	case "esc", "q":
		h.Close()
		return h.closeModalCmd()
	case "w", "W", "enter":
		if h.tokenResult != nil {
			res := h.tokenResult
			return h.emit(appctx.ExportSATokenMsg{Result: res})
		}
	}
	return nil
}

func (h *Host) renderTokenResult() (int, string) {
	boxW := 74
	var b strings.Builder
	b.WriteString(styles.Title.Render(h.title) + "\n\n")
	if h.tokenResult != nil {
		tok := h.tokenResult.Token
		preview := tok
		if len(preview) > 54 {
			preview = preview[:32] + " ... " + preview[len(preview)-16:]
		}
		b.WriteString(styles.OK.Render("OK: Token Issued (valid 24h)") + "\n")
		b.WriteString(styles.Muted.Render("Expires: ") + styles.Text.Render(h.tokenResult.ExpiresAt.Local().Format("2006-01-02 15:04:05")) + "\n")
		b.WriteString(styles.Muted.Render("JWT:     ") + styles.Text.Render(preview) + "\n\n")
		b.WriteString(styles.PillOn.Render("w: Export standalone kubeconfig") + "   " + styles.PillOff.Render("Esc: Close") + "\n")
		b.WriteString("\n" + styles.Muted.Render(fmt.Sprintf("Output file: ./kubeconfig-sa-%s-%s.yaml (mode 0600)", h.tokenResult.Namespace, h.tokenResult.Name)))
	}
	if h.inputErr != "" {
		b.WriteString("\n" + styles.Err.Render(h.inputErr))
	}
	return boxW, b.String()
}

func normalizeRoleKind(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "role", "r":
		return "Role"
	default:
		return "ClusterRole"
	}
}
