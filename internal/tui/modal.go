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

func (m *modalState) close() {
	m.kind = modalNone
	m.filter = ""
	m.input = ""
	m.inputErr = ""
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
	}

	box := styleModalBox.Width(boxW).Render(content)
	return lipgloss.Place(termW, termH, lipgloss.Center, lipgloss.Center, box,
		lipgloss.WithWhitespaceChars(" "),
		lipgloss.WithWhitespaceForeground(lipgloss.Color("#11111b")))
}
