package modals

import (
	"fmt"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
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
			h.inputErr = "Format: <verb> <resource> [namespace], e.g.: get pods default"
			return nil
		}
		verb, resource := fields[0], fields[1]
		targetNS := ""
		if len(fields) >= 3 {
			targetNS = fields[2]
		}
		saNS, saName := h.targetNS, h.targetName
		if h.ctx == nil || h.ctx.Client == nil {
			h.inputErr = "Offline mode: cannot run SubjectAccessReview"
			return nil
		}
		return h.emit(appctx.RunCanIMsg{
			SANamespace: saNS,
			SAName:      saName,
			TargetNS:    targetNS,
			Verb:        verb,
			Resource:    resource,
		})
	case tea.KeyRunes, tea.KeySpace:
		h.input += msg.String()
	}
	return nil
}

func (h *Host) renderCanI() (int, string) {
	boxW := 74
	var b strings.Builder
	b.WriteString(styles.Title.Render(h.title) + "\n\n")
	b.WriteString(styles.Text.Render("Query (<verb> <resource> [ns]): ") + styles.TabActive.Render(h.input+"_") + "\n")
	b.WriteString(styles.Muted.Render("Examples: get pods default | list secrets prod | delete nodes * | create deployments default") + "\n")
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
			b.WriteString(styles.OK.Render("OK: ALLOWED") + "  ")
		} else {
			b.WriteString(styles.Err.Render("NO: DENIED (403 Forbidden)") + "  ")
		}
		b.WriteString(styles.Text.Render(fmt.Sprintf("%s %s [ns=%s]", r.Verb, r.Resource, nsDisp)) + "\n")
		b.WriteString(styles.Muted.Render("Subject: "+r.Subject) + "\n")
		if r.Reason != "" {
			b.WriteString(styles.Muted.Render("Reason:  "+r.Reason) + "\n")
		}
	}
	b.WriteString("\n" + styles.Muted.Render("Enter: Run Check (stay open for more)  |  Esc: Close"))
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
