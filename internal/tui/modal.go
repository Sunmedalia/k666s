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
	modalPortForwardCreate
	modalPortForwardList
	modalCreateSA
	modalBindSA
	modalCanI
	modalTokenResult
)

type confirmAction struct {
	actionType string // "delete", "force-delete", "restart", "cordon", "uncordon"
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

	// For container exec vs log picker
	targetKind k8s.ResourceKind
	targetNS   string
	targetName string
	forExec    bool

	// Active port forward snapshot for modalPortForwardList
	pfList []k8s.PortForwardSession

	// RBAC modal state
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
	m.title = fmt.Sprintf("扩缩容 %s/%s", ns, name)
	m.targetKind = kind
	m.targetNS = ns
	m.targetName = name
	m.input = currentReplicas
	m.inputErr = ""
}

func (m *modalState) openPortForward(kind k8s.ResourceKind, ns, name string, defaultRemotePort int) {
	m.kind = modalPortForwardCreate
	m.title = fmt.Sprintf("本地端口转发 %s/%s", ns, name)
	m.targetKind = kind
	m.targetNS = ns
	m.targetName = name
	if defaultRemotePort > 0 {
		localPort := defaultRemotePort
		if localPort < 1024 {
			localPort += 8000
		}
		m.input = fmt.Sprintf("%d:%d", localPort, defaultRemotePort)
	} else {
		m.input = "8080:80"
	}
	m.inputErr = ""
}

func (m *modalState) openPortForwardList(sessions []k8s.PortForwardSession) {
	m.kind = modalPortForwardList
	m.title = "活跃端口转发管理 (Port-Forward)"
	m.pfList = sessions
	m.cursor = 0
}

func (m *modalState) openCreateSA(defaultNS string) {
	m.kind = modalCreateSA
	m.title = "创建 ServiceAccount"
	if defaultNS == "" || defaultNS == "all" {
		defaultNS = "default"
	}
	m.input = defaultNS + "/"
	m.inputErr = ""
}

func (m *modalState) openBindSA(saNS, saName string) {
	m.kind = modalBindSA
	m.title = fmt.Sprintf("为 SA 授权绑定 (%s/%s)", saNS, saName)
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
		m.title = fmt.Sprintf("Can-I 权限校验 (SA: %s/%s)", saNS, saName)
	} else {
		m.title = "Can-I 权限校验 (当前 kubeconfig 用户)"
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
	m.title = fmt.Sprintf("已签发 SA Token (%s/%s)", res.Namespace, res.Name)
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
		content = styleTitle.Render("k666s 快捷键帮助") + "  " + styleMuted.Render("(按 Esc / ? 关闭)") + "\n\n" +
			strings.Join(lines, "\n")

	case modalSelectContext, modalSelectNamespace, modalSelectContainer:
		boxW = minInt(maxInt(termW/2, 42), 64)
		opts := m.filteredOptions()
		if m.cursor >= len(opts) {
			m.cursor = maxInt(0, len(opts)-1)
		}
		var b strings.Builder
		b.WriteString(styleTitle.Render(m.title) + "\n")
		b.WriteString(styleMuted.Render("输入关键词过滤: ") + styleTabActive.Render(m.filter+"█") + "\n")
		b.WriteString(styleMuted.Render(strings.Repeat("─", boxW-6)) + "\n")
		maxItems := minInt(maxInt(termH-14, 6), 16)
		start := 0
		if m.cursor >= maxItems {
			start = m.cursor - maxItems + 1
		}
		end := minInt(len(opts), start+maxItems)
		if len(opts) == 0 {
			b.WriteString(styleMuted.Render("  无匹配项\n"))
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
		b.WriteString("\n" + styleMuted.Render("Enter 确认选择  ·  Esc 取消"))
		content = b.String()

	case modalConfirm:
		boxW = minInt(maxInt(termW/2, 48), 72)
		content = styleErr.Render("⚠ "+m.title) + "\n\n" +
			styleText.Render(m.confirm.message) + "\n\n" +
			stylePillWarn.Render("y / Enter 确认执行") + "   " + stylePillOff.Render("n / Esc 取消")

	case modalScale:
		boxW = 54
		var b strings.Builder
		b.WriteString(styleTitle.Render(m.title) + "\n\n")
		b.WriteString(styleText.Render("请输入新的副本数 (Replicas): ") + styleTabActive.Render(m.input+"█") + "\n")
		if m.inputErr != "" {
			b.WriteString("\n" + styleErr.Render(m.inputErr) + "\n")
		}
		b.WriteString("\n" + styleMuted.Render("Enter 提交  ·  Esc 取消"))
		content = b.String()

	case modalPortForwardCreate:
		boxW = 60
		var b strings.Builder
		b.WriteString(styleTitle.Render(m.title) + "\n\n")
		b.WriteString(styleText.Render("端口映射 (本地端口:目标端口): ") + styleTabActive.Render(m.input+"█") + "\n")
		b.WriteString(styleMuted.Render("例如 8080:80 将本地 127.0.0.1:8080 转发至容器/服务 80 端口") + "\n")
		if m.inputErr != "" {
			b.WriteString("\n" + styleErr.Render(m.inputErr) + "\n")
		}
		b.WriteString("\n" + styleMuted.Render("Enter 启动后台转发  ·  Esc 取消"))
		content = b.String()

	case modalPortForwardList:
		boxW = minInt(maxInt(termW-14, 58), 86)
		var b strings.Builder
		b.WriteString(styleTitle.Render(m.title) + "\n")
		b.WriteString(styleMuted.Render(strings.Repeat("─", boxW-6)) + "\n")
		if len(m.pfList) == 0 {
			b.WriteString(styleMuted.Render("  当前没有运行中的端口转发（在 Pod 或 Service 列表按 P 创建）\n"))
		} else {
			for i, s := range m.pfList {
				line := fmt.Sprintf(" #%d  127.0.0.1:%d → %s/%s:%d  [%s]",
					s.ID, s.LocalPort, s.Namespace, s.PodName, s.RemotePort, s.Status)
				row := padTrunc(line, boxW-6)
				if i == m.cursor {
					b.WriteString(styleSelectedRow.Render(row) + "\n")
				} else {
					b.WriteString(styleOK.Render(row) + "\n")
				}
			}
		}
		b.WriteString("\n" + styleMuted.Render("d 停止选中转发  ·  a 停止全部  ·  Esc 关闭"))
		content = b.String()

	case modalCreateSA:
		boxW = 62
		var b strings.Builder
		b.WriteString(styleTitle.Render(m.title) + "\n\n")
		b.WriteString(styleText.Render("输入 namespace/name: ") + styleTabActive.Render(m.input+"█") + "\n")
		b.WriteString(styleMuted.Render("例如 default/ci-deployer 或直接输入名称（默认创建在当前命名空间）") + "\n")
		if m.inputErr != "" {
			b.WriteString("\n" + styleErr.Render(m.inputErr) + "\n")
		}
		b.WriteString("\n" + styleMuted.Render("Enter 创建  ·  Esc 取消"))
		content = b.String()

	case modalBindSA:
		boxW = 70
		var b strings.Builder
		b.WriteString(styleTitle.Render(m.title) + "\n\n")
		b.WriteString(styleText.Render("角色与作用域: ") + styleTabActive.Render(m.input+"█") + "\n\n")
		b.WriteString(styleMuted.Render("格式: [ClusterRole|Role]/<角色名> [命名空间 | *]") + "\n")
		b.WriteString(styleMuted.Render("示例:") + "\n")
		b.WriteString(styleMuted.Render("  ClusterRole/view default    → 仅在 default 命名空间只读 (RoleBinding)") + "\n")
		b.WriteString(styleMuted.Render("  ClusterRole/edit *          → 全集群可读写 (ClusterRoleBinding)") + "\n")
		b.WriteString(styleMuted.Render("  Role/my-role prod           → 绑定 prod 命名空间的自定义 Role") + "\n")
		if m.inputErr != "" {
			b.WriteString("\n" + styleErr.Render(m.inputErr) + "\n")
		}
		b.WriteString("\n" + styleMuted.Render("Enter 确认绑定  ·  Esc 取消"))
		content = b.String()

	case modalCanI:
		boxW = 72
		var b strings.Builder
		b.WriteString(styleTitle.Render(m.title) + "\n\n")
		b.WriteString(styleText.Render("权限查询 (<verb> <resource> [namespace]): ") + styleTabActive.Render(m.input+"█") + "\n")
		b.WriteString(styleMuted.Render("示例: get pods default  |  list secrets prod  |  delete nodes *  |  create deployments default") + "\n")
		if m.inputErr != "" {
			b.WriteString("\n" + styleErr.Render(m.inputErr) + "\n")
		}
		if m.canIResult != nil {
			r := m.canIResult
			b.WriteString("\n" + styleMuted.Render(strings.Repeat("─", boxW-6)) + "\n")
			nsDisp := r.Namespace
			if nsDisp == "" {
				nsDisp = "* (集群级)"
			}
			if r.Allowed {
				b.WriteString(styleOK.Render("✓ ALLOWED (允许)") + "  ")
			} else {
				b.WriteString(styleErr.Render("✗ DENIED (拒绝 / 403 Forbidden)") + "  ")
			}
			b.WriteString(styleText.Render(fmt.Sprintf("%s %s [ns=%s]", r.Verb, r.Resource, nsDisp)) + "\n")
			b.WriteString(styleMuted.Render("主体: "+r.Subject) + "\n")
			if r.Reason != "" {
				b.WriteString(styleMuted.Render("原因: "+r.Reason) + "\n")
			}
		}
		b.WriteString("\n" + styleMuted.Render("Enter 执行校验（可连续修改测试）  ·  Esc 关闭"))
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
			b.WriteString(styleOK.Render("✓ Token 签发成功 (24h 有效)") + "\n")
			b.WriteString(styleMuted.Render("过期时间: ") + styleText.Render(m.tokenResult.ExpiresAt.Local().Format("2006-01-02 15:04:05")) + "\n")
			b.WriteString(styleMuted.Render("JWT 预览: ") + styleText.Render(preview) + "\n\n")
			b.WriteString(stylePillOn.Render("w 导出独立 kubeconfig 文件") + "   " + stylePillOff.Render("Esc 关闭") + "\n")
			b.WriteString("\n" + styleMuted.Render(fmt.Sprintf("导出路径: ./kubeconfig-sa-%s-%s.yaml (权限 0600)", m.tokenResult.Namespace, m.tokenResult.Name)))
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
