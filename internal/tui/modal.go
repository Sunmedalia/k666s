package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"k666s/internal/k8s"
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
	modalTokenResult
)

type confirmAction struct {
	actionType string // "delete", "restart", "cordon", "uncordon"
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

	canIResult  *k8s.PermissionCheckResult
	tokenResult *k8s.SATokenResult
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
}

func (m *modalState) openTokenResult(res *k8s.SATokenResult) {
	m.kind = modalTokenResult
	m.title = fmt.Sprintf("Issued SA Token (%s/%s)", res.Namespace, res.Name)
	m.tokenResult = res
	m.inputErr = ""
}

func (m *modalState) close() {
	m.kind = modalNone
	m.filter = ""
	m.input = ""
	m.inputErr = ""
	m.canIResult = nil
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
		boxW = 74
		var b strings.Builder
		b.WriteString(styleTitle.Render(m.title) + "\n\n")
		b.WriteString(styleText.Render("Query (<verb> <resource> [ns]): ") + styleTabActive.Render(m.input+"_") + "\n")
		b.WriteString(styleMuted.Render("Examples: get pods default | list secrets prod | delete nodes * | create deployments default") + "\n")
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
				b.WriteString(styleOK.Render("OK: ALLOWED") + "  ")
			} else {
				b.WriteString(styleErr.Render("NO: DENIED (403 Forbidden)") + "  ")
			}
			b.WriteString(styleText.Render(fmt.Sprintf("%s %s [ns=%s]", r.Verb, r.Resource, nsDisp)) + "\n")
			b.WriteString(styleMuted.Render("Subject: "+r.Subject) + "\n")
			if r.Reason != "" {
				b.WriteString(styleMuted.Render("Reason:  "+r.Reason) + "\n")
			}
		}
		b.WriteString("\n" + styleMuted.Render("Enter: Run Check (stay open for more)  |  Esc: Close"))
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
	}

	box := styleModalBox.Width(boxW).Render(content)
	return lipgloss.Place(termW, termH, lipgloss.Center, lipgloss.Center, box,
		lipgloss.WithWhitespaceChars(" "),
		lipgloss.WithWhitespaceForeground(lipgloss.Color("#11111b")))
}
