package tui

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"k666s/internal/diag"
	"k666s/internal/format"
	"k666s/internal/k8s"
)

type viewMode int

const (
	modeMain viewMode = iota
	modeDetail
	modeLogs
	modeYAML
)

type focusArea int

const (
	focusMain focusArea = iota
	focusSidebar
)

// Async Bubble Tea messages
type tickMsg time.Time

type snapshotLoadedMsg struct {
	snap   *k8s.ClusterSnapshot
	report *diag.Report
	err    error
}

type listLoadedMsg struct {
	kind k8s.ResourceKind
	list *k8s.ResourceList
	err  error
}

type detailLoadedMsg struct {
	detail *k8s.ResourceDetail
	toYAML bool
	err    error
}

type namespacesLoadedMsg struct {
	names []string
	err   error
}

type containersLoadedMsg struct {
	kind       k8s.ResourceKind
	namespace  string
	name       string
	containers []string
	forExec    bool
	err        error
}

type logLineMsg struct {
	streamID int
	line     k8s.LogLine
	closed   bool
}

type actionResultMsg struct {
	msg string
	err error
}

type editorFinishedMsg struct {
	kind      k8s.ResourceKind
	namespace string
	name      string
	tempFile  string
	origYAML  string
	err       error
}

type execFinishedMsg struct {
	err error
}

type tokenIssuedMsg struct {
	res *k8s.SATokenResult
	err error
}

type canIResultMsg struct {
	res *k8s.PermissionCheckResult
	err error
}

// App is the root Bubble Tea model for k666s.
type App struct {
	client          *k8s.Client
	namespace       string
	refreshInterval time.Duration

	width  int
	height int

	mode        viewMode
	prevMode    viewMode
	focus       focusArea
	activeKind  k8s.ResourceKind
	sidebar     sidebarModel
	table       tableView
	health      healthView
	detail      detailView
	logs        logView
	yaml        yamlView
	modal       modalState
	overviewScr int

	snapshot    *k8s.ClusterSnapshot
	report      *diag.Report
	namespaces  []string
	lastRefresh time.Time
	loading     bool

	toastText  string
	toastIsErr bool
	toastUntil time.Time
}

// NewApp constructs the root TUI model.
func NewApp(client *k8s.Client, namespace string, refresh time.Duration) *App {
	if namespace == "" {
		namespace = "all"
	}
	if refresh <= 0 {
		refresh = 4 * time.Second
	}
	return &App{
		client:          client,
		namespace:       namespace,
		refreshInterval: refresh,
		width:           120,
		height:          36,
		mode:            modeMain,
		focus:           focusMain,
		activeKind:      k8s.KindPods,
		sidebar:         newSidebarModel(),
		detail:          newDetailView(),
		logs:            newLogView(),
		yaml:            newYAMLView(),
	}
}

// Init kicks off initial cluster snapshot, resource list, and refresh ticker.
func (a *App) Init() tea.Cmd {
	if a.client == nil {
		return nil
	}
	a.loading = true
	return tea.Batch(
		a.fetchSnapshotCmd(),
		a.fetchListCmd(a.activeKind),
		a.fetchNamespacesCmd(),
		a.tickCmd(),
	)
}

func (a *App) tickCmd() tea.Cmd {
	return tea.Tick(a.refreshInterval, func(t time.Time) tea.Msg {
		return tickMsg(t)
	})
}

func (a *App) fetchSnapshotCmd() tea.Cmd {
	if a.client == nil {
		return nil
	}
	ns := a.namespace
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		snap, err := a.client.FetchSnapshot(ctx, ns)
		if err != nil {
			return snapshotLoadedMsg{err: err}
		}
		rep := diag.Analyze(snap)
		return snapshotLoadedMsg{snap: snap, report: rep}
	}
}

func (a *App) fetchListCmd(kind k8s.ResourceKind) tea.Cmd {
	if a.client == nil || kind == k8s.KindOverview || kind == k8s.KindHealth {
		return nil
	}
	ns := a.namespace
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		list, err := a.client.ListResource(ctx, kind, ns)
		return listLoadedMsg{kind: kind, list: list, err: err}
	}
}

func (a *App) fetchNamespacesCmd() tea.Cmd {
	if a.client == nil {
		return nil
	}
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		names, err := a.client.ListNamespaceNames(ctx)
		return namespacesLoadedMsg{names: names, err: err}
	}
}

func (a *App) fetchDetailCmd(kind k8s.ResourceKind, ns, name string, toYAML bool) tea.Cmd {
	if a.client == nil {
		return nil
	}
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		d, err := a.client.GetDetail(ctx, kind, ns, name)
		return detailLoadedMsg{detail: d, toYAML: toYAML, err: err}
	}
}

func (a *App) fetchContainersCmd(kind k8s.ResourceKind, ns, name string, forExec bool) tea.Cmd {
	if a.client == nil {
		return nil
	}
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		if kind != k8s.KindPods {
			return containersLoadedMsg{kind: kind, namespace: ns, name: name, forExec: forExec}
		}
		conts, inits, err := a.client.GetPodContainers(ctx, ns, name)
		if err != nil {
			return containersLoadedMsg{err: err}
		}
		all := append(conts, inits...)
		return containersLoadedMsg{kind: kind, namespace: ns, name: name, containers: all, forExec: forExec}
	}
}

func (a *App) startLogStreamCmd() tea.Cmd {
	if a.client == nil {
		return nil
	}
	a.logs.stop()
	a.logs.rawLines = nil
	a.logs.rebuildContent()

	ctx, cancel := context.WithCancel(context.Background())
	ch := make(chan k8s.LogLine, 256)
	a.logs.cancel = cancel
	a.logs.streamCh = ch
	a.logs.streamID++
	sid := a.logs.streamID
	opts := a.logs.logOptions()

	go func() {
		_ = a.client.StreamLogs(ctx, opts, ch)
	}()

	return waitLogLineCmd(sid, ch)
}

func waitLogLineCmd(streamID int, ch <-chan k8s.LogLine) tea.Cmd {
	return func() tea.Msg {
		line, ok := <-ch
		if !ok {
			return logLineMsg{streamID: streamID, closed: true}
		}
		return logLineMsg{streamID: streamID, line: line}
	}
}

func (a *App) setToast(msg string, isErr bool) {
	a.toastText = msg
	a.toastIsErr = isErr
	a.toastUntil = time.Now().Add(4 * time.Second)
}

func (a *App) mainPaneDims() (sideW, mainW, bodyH int) {
	bodyH = maxInt(a.height-3, 8) // 2 header + 1 footer
	if a.sidebar.collapsed || a.mode != modeMain || a.width < 88 {
		return 0, a.width, bodyH
	}
	sideW = 24
	mainW = maxInt(a.width-sideW, 40)
	return sideW, mainW, bodyH
}

// Update handles all Bubble Tea messages and keyboard events.
func (a *App) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		a.width = msg.Width
		a.height = msg.Height
		if a.mode == modeLogs {
			a.logs.resize(a.width, maxInt(a.height-3, 8))
		} else if a.mode == modeYAML {
			a.yaml.resize(a.width, maxInt(a.height-3, 8))
		}
		return a, nil

	case tickMsg:
		cmds := []tea.Cmd{a.tickCmd()}
		// Pause background list refreshes while typing or viewing a modal
		if a.modal.kind == modalNone && !a.table.searching && !a.logs.searching && !a.yaml.searching {
			cmds = append(cmds, a.fetchSnapshotCmd())
			if a.mode == modeMain && a.activeKind != k8s.KindOverview && a.activeKind != k8s.KindHealth {
				cmds = append(cmds, a.fetchListCmd(a.activeKind))
			}
		}
		return a, tea.Batch(cmds...)

	case snapshotLoadedMsg:
		a.loading = false
		if msg.err != nil {
			a.setToast("集群同步失败: "+msg.err.Error(), true)
			return a, nil
		}
		a.snapshot = msg.snap
		a.report = msg.report
		a.health.setReport(msg.report)
		a.lastRefresh = time.Now()
		return a, nil

	case listLoadedMsg:
		a.loading = false
		if msg.err != nil {
			a.setToast("加载列表失败: "+msg.err.Error(), true)
			return a, nil
		}
		if msg.kind == a.activeKind {
			a.table.setData(msg.list)
			a.lastRefresh = time.Now()
		}
		return a, nil

	case namespacesLoadedMsg:
		if msg.err == nil {
			a.namespaces = msg.names
		}
		return a, nil

	case detailLoadedMsg:
		a.loading = false
		if msg.err != nil {
			a.setToast("加载详情失败: "+msg.err.Error(), true)
			return a, nil
		}
		if msg.toYAML {
			a.prevMode = a.mode
			a.mode = modeYAML
			a.yaml.setObject(msg.detail.Kind, msg.detail.Namespace, msg.detail.Name, msg.detail.RawObject)
			a.yaml.resize(a.width, maxInt(a.height-3, 8))
			return a, nil
		}
		var findings []diag.Finding
		if a.report != nil {
			findings = a.report.Findings
		}
		a.prevMode = modeMain
		a.mode = modeDetail
		a.detail.setDetail(msg.detail, findings)
		return a, nil

	case containersLoadedMsg:
		if msg.err != nil {
			a.setToast("获取容器列表失败: "+msg.err.Error(), true)
			return a, nil
		}
		if msg.forExec {
			if len(msg.containers) == 0 {
				a.setToast("该 Pod 没有可用容器", true)
				return a, nil
			}
			if len(msg.containers) == 1 {
				return a, a.launchExecCmd(msg.namespace, msg.name, msg.containers[0])
			}
			a.modal.targetKind = msg.kind
			a.modal.targetNS = msg.namespace
			a.modal.targetName = msg.name
			a.modal.forExec = true
			a.modal.openSelect(modalSelectContainer, "选择要进入终端的容器", msg.containers, msg.containers[0])
			return a, nil
		}
		a.prevMode = a.mode
		a.mode = modeLogs
		a.logs.open(msg.kind, msg.namespace, msg.name, msg.containers)
		a.logs.resize(a.width, maxInt(a.height-3, 8))
		return a, a.startLogStreamCmd()

	case logLineMsg:
		if msg.streamID != a.logs.streamID {
			return a, nil
		}
		if msg.closed {
			return a, nil
		}
		a.logs.appendLine(msg.line)
		if a.logs.streamCh != nil {
			return a, waitLogLineCmd(msg.streamID, a.logs.streamCh)
		}
		return a, nil

	case actionResultMsg:
		if msg.err != nil {
			a.setToast(msg.err.Error(), true)
			return a, nil
		}
		a.setToast(msg.msg, false)
		return a, tea.Batch(a.fetchSnapshotCmd(), a.fetchListCmd(a.activeKind))

	case execFinishedMsg:
		if msg.err != nil {
			a.setToast("容器终端退出: "+msg.err.Error(), true)
		} else {
			a.setToast("已退出容器终端并返回 k666s", false)
		}
		return a, nil

	case tokenIssuedMsg:
		if msg.err != nil {
			a.setToast(msg.err.Error(), true)
			return a, nil
		}
		a.modal.openTokenResult(msg.res)
		return a, nil

	case canIResultMsg:
		if msg.err != nil {
			a.modal.inputErr = msg.err.Error()
			return a, nil
		}
		a.modal.inputErr = ""
		a.modal.canIResult = msg.res
		return a, nil

	case editorFinishedMsg:
		defer os.Remove(msg.tempFile)
		if msg.err != nil {
			a.setToast("编辑器退出异常: "+msg.err.Error(), true)
			return a, nil
		}
		editedBytes, err := os.ReadFile(msg.tempFile)
		if err != nil {
			a.setToast("读取编辑文件失败: "+err.Error(), true)
			return a, nil
		}
		edited := strings.TrimSpace(string(editedBytes))
		if edited == "" || edited == strings.TrimSpace(msg.origYAML) {
			a.setToast("配置未修改，已跳过提交", false)
			return a, nil
		}
		return a, func() tea.Msg {
			ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			defer cancel()
			if err := a.client.ApplyYAML(ctx, msg.kind, msg.namespace, msg.name, edited); err != nil {
				return actionResultMsg{err: err}
			}
			return actionResultMsg{msg: fmt.Sprintf("已更新 %s/%s 配置", msg.kind, msg.name)}
		}

	case tea.KeyMsg:
		return a.handleKey(msg)
	}
	return a, nil
}

func (a *App) handleKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	k := msg.String()

	// Always allow Ctrl+C clean exit
	if k == "ctrl+c" {
		a.cleanup()
		return a, tea.Quit
	}

	// 1. Active modal intercepts all keys
	if a.modal.kind != modalNone {
		return a.handleModalKey(msg)
	}

	// 2. Active inline search input intercepts keys
	if a.mode == modeMain && a.table.searching {
		return a.handleTableSearchKey(msg)
	}
	if a.mode == modeLogs && a.logs.searching {
		return a.handleLogSearchKey(msg)
	}
	if a.mode == modeYAML && a.yaml.searching {
		return a.handleYAMLSearchKey(msg, &a.yaml)
	}
	if a.mode == modeDetail && a.detail.activeTab() == tabYAML && a.detail.yaml.searching {
		return a.handleYAMLSearchKey(msg, &a.detail.yaml)
	}

	// 3. Global shortcuts
	switch k {
	case "?":
		a.modal.kind = modalHelp
		return a, nil
	case "q":
		if a.mode == modeMain {
			a.cleanup()
			return a, tea.Quit
		}
		a.exitSubMode()
		return a, nil
	case "F":
		if a.mode != modeLogs {
			var list []k8s.PortForwardSession
			if a.client != nil && a.client.PortForwards != nil {
				list = a.client.PortForwards.List()
			}
			a.modal.openPortForwardList(list)
			return a, nil
		}
	}

	// 4. Route by active view mode
	switch a.mode {
	case modeLogs:
		return a.handleLogViewKey(msg)
	case modeYAML:
		return a.handleYAMLViewKey(msg)
	case modeDetail:
		return a.handleDetailViewKey(msg)
	default:
		return a.handleMainViewKey(msg)
	}
}

func (a *App) exitSubMode() {
	if a.mode == modeLogs {
		a.logs.stop()
	}
	if a.prevMode == modeDetail && a.mode != modeDetail {
		a.mode = modeDetail
		a.prevMode = modeMain
		return
	}
	a.mode = modeMain
	a.prevMode = modeMain
}

func (a *App) cleanup() {
	a.logs.stop()
	if a.client != nil && a.client.PortForwards != nil {
		a.client.PortForwards.StopAll()
	}
}

func (a *App) handleMainViewKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	k := msg.String()
	_, _, bodyH := a.mainPaneDims()
	visRows := maxInt(bodyH-5, 4)

	// Quick view jump 1-8
	switch k {
	case "1":
		return a, a.switchKind(k8s.KindOverview)
	case "2":
		return a, a.switchKind(k8s.KindHealth)
	case "3":
		return a, a.switchKind(k8s.KindPods)
	case "4":
		return a, a.switchKind(k8s.KindDeployments)
	case "5":
		return a, a.switchKind(k8s.KindServices)
	case "6":
		return a, a.switchKind(k8s.KindConfigMaps)
	case "7":
		return a, a.switchKind(k8s.KindNodes)
	case "8":
		return a, a.switchKind(k8s.KindEvents)
	case "9":
		return a, a.switchKind(k8s.KindServiceAccounts)
	case "[":
		a.sidebar.collapsed = !a.sidebar.collapsed
		if a.sidebar.collapsed {
			a.focus = focusMain
		}
		return a, nil
	case "tab":
		if !a.sidebar.collapsed {
			if a.focus == focusMain {
				a.focus = focusSidebar
			} else {
				a.focus = focusMain
			}
		}
		return a, nil
	case "left", "h":
		if !a.sidebar.collapsed {
			a.focus = focusSidebar
		}
		return a, nil
	case "right":
		a.focus = focusMain
		return a, nil
	case "n":
		opts := append([]string{"all"}, a.namespaces...)
		a.modal.openSelect(modalSelectNamespace, "切换 Namespace", opts, a.namespace)
		return a, nil
	case "c":
		if a.client != nil {
			a.modal.openSelect(modalSelectContext, "切换 Kubernetes Context", a.client.Contexts(), a.client.CurrentContext())
		}
		return a, nil
	case "r":
		a.loading = true
		a.setToast("正在刷新集群数据...", false)
		return a, tea.Batch(a.fetchSnapshotCmd(), a.fetchListCmd(a.activeKind), a.fetchNamespacesCmd())
	}

	// Sidebar navigation when sidebar is focused
	if a.focus == focusSidebar {
		switch k {
		case "up", "k":
			kind := a.sidebar.move(-1)
			return a, a.switchKind(kind)
		case "down", "j":
			kind := a.sidebar.move(1)
			return a, a.switchKind(kind)
		case "enter":
			a.focus = focusMain
			return a, a.switchKind(a.sidebar.currentKind())
		}
		return a, nil
	}

	// Main pane: Overview
	if a.activeKind == k8s.KindOverview {
		switch k {
		case "up", "k":
			if a.overviewScr > 0 {
				a.overviewScr--
			}
		case "down", "j":
			a.overviewScr++
		case "g":
			a.overviewScr = 0
		}
		return a, nil
	}

	// Main pane: Health diagnostics
	if a.activeKind == k8s.KindHealth {
		switch k {
		case "up", "k":
			a.health.move(-1, maxInt(bodyH-11, 3))
		case "down", "j":
			a.health.move(1, maxInt(bodyH-11, 3))
		case "enter", "d":
			if f := a.health.selected(); f != nil {
				a.loading = true
				return a, a.fetchDetailCmd(f.Kind, f.Namespace, f.Name, false)
			}
		case "l":
			if f := a.health.selected(); f != nil && f.Kind.SupportsLogs() {
				return a, a.fetchContainersCmd(f.Kind, f.Namespace, f.Name, false)
			}
			a.setToast("当前选中的异常对象不支持日志查看", true)
		}
		return a, nil
	}

	// Main pane: Resource table
	switch k {
	case "up", "k":
		a.table.move(-1, visRows)
	case "down", "j":
		a.table.move(1, visRows)
	case "pgup", "ctrl+u":
		a.table.move(-visRows/2, visRows)
	case "pgdown", "ctrl+d":
		if k == "ctrl+d" {
			return a.promptDeleteSelected()
		}
		a.table.move(visRows/2, visRows)
	case "g":
		a.table.gotoTop()
	case "G":
		a.table.gotoBottom(visRows)
	case "/":
		a.table.searching = true
	case "esc":
		if a.table.search != "" || a.table.abnormalOnly {
			a.table.search = ""
			a.table.abnormalOnly = false
			a.table.applyFilter()
		}
	case "!":
		a.table.abnormalOnly = !a.table.abnormalOnly
		a.table.applyFilter()
	case "enter", "d":
		if sel := a.table.selected(); sel != nil {
			a.loading = true
			return a, a.fetchDetailCmd(sel.Kind, sel.Namespace, sel.Name, false)
		}
	case "y":
		if sel := a.table.selected(); sel != nil {
			a.loading = true
			return a, a.fetchDetailCmd(sel.Kind, sel.Namespace, sel.Name, true)
		}
	case "l":
		if sel := a.table.selected(); sel != nil {
			if !sel.Kind.SupportsLogs() {
				a.setToast("当前资源不支持日志查看（支持 Pod / Deployment / StatefulSet / DaemonSet）", true)
				return a, nil
			}
			return a, a.fetchContainersCmd(sel.Kind, sel.Namespace, sel.Name, false)
		}
	case "x":
		if sel := a.table.selected(); sel != nil && sel.Kind == k8s.KindPods {
			if a.isReadOnlyBlocked() {
				return a, nil
			}
			return a, a.fetchContainersCmd(sel.Kind, sel.Namespace, sel.Name, true)
		}
	case "P":
		if sel := a.table.selected(); sel != nil && sel.Kind.SupportsPortForward() {
			if a.isReadOnlyBlocked() {
				return a, nil
			}
			a.modal.openPortForward(sel.Kind, sel.Namespace, sel.Name, 80)
			return a, nil
		}
	case "s":
		if sel := a.table.selected(); sel != nil && sel.Kind.SupportsScale() {
			if a.isReadOnlyBlocked() {
				return a, nil
			}
			cur := "1"
			if len(sel.Cells) > 1 {
				for _, cell := range sel.Cells {
					if parts := strings.Split(cell, "/"); len(parts) == 2 {
						if _, err := strconv.Atoi(parts[1]); err == nil {
							cur = parts[1]
							break
						}
					}
				}
			}
			a.modal.openScale(sel.Kind, sel.Namespace, sel.Name, cur)
			return a, nil
		}
	case "R":
		if sel := a.table.selected(); sel != nil && sel.Kind.SupportsRestart() {
			if a.isReadOnlyBlocked() {
				return a, nil
			}
			a.modal.openConfirm("确认滚动重启", confirmAction{
				actionType: "restart",
				kind:       sel.Kind,
				namespace:  sel.Namespace,
				name:       sel.Name,
				message:    fmt.Sprintf("即将触发 %s %s/%s 的滚动重启 (Rollout Restart)，是否继续？", sel.Kind, sel.Namespace, sel.Name),
			})
			return a, nil
		}
	case "o":
		if sel := a.table.selected(); sel != nil && sel.Kind == k8s.KindNodes {
			if a.isReadOnlyBlocked() {
				return a, nil
			}
			isCordoned := strings.Contains(sel.Status, "SchedulingDisabled")
			act := "cordon"
			title := "确认封锁节点调度 (Cordon)"
			desc := fmt.Sprintf("即将禁止新 Pod 调度到节点 %s，已有 Pod 不受影响，是否继续？", sel.Name)
			if isCordoned {
				act = "uncordon"
				title = "确认恢复节点调度 (Uncordon)"
				desc = fmt.Sprintf("即将恢复节点 %s 接收新 Pod 调度，是否继续？", sel.Name)
			}
			a.modal.openConfirm(title, confirmAction{
				actionType: act,
				kind:       k8s.KindNodes,
				name:       sel.Name,
				message:    desc,
			})
			return a, nil
		}
	case "a":
		if a.activeKind == k8s.KindServiceAccounts {
			if a.isReadOnlyBlocked() {
				return a, nil
			}
			a.modal.openCreateSA(a.namespace)
			return a, nil
		}
	case "B":
		if sel := a.table.selected(); sel != nil && sel.Kind == k8s.KindServiceAccounts {
			if a.isReadOnlyBlocked() {
				return a, nil
			}
			a.modal.openBindSA(sel.Namespace, sel.Name)
			return a, nil
		}
	case "T":
		if sel := a.table.selected(); sel != nil && sel.Kind == k8s.KindServiceAccounts {
			if a.isReadOnlyBlocked() {
				return a, nil
			}
			return a, a.issueSATokenCmd(sel.Namespace, sel.Name)
		}
	case "I":
		if sel := a.table.selected(); sel != nil && sel.Kind == k8s.KindServiceAccounts {
			a.modal.openCanI(sel.Namespace, sel.Name, sel.Namespace)
			return a, nil
		}
		a.modal.openCanI("", "", a.namespace)
		return a, nil
	}
	return a, nil
}

func (a *App) promptDeleteSelected() (tea.Model, tea.Cmd) {
	sel := a.table.selected()
	if sel == nil {
		return a, nil
	}
	if sel.Kind == k8s.KindEvents || sel.Kind == k8s.KindEndpoints || sel.Kind == k8s.KindNodes {
		a.setToast("安全保护：不支持直接删除 "+string(sel.Kind), true)
		return a, nil
	}
	if a.isReadOnlyBlocked() {
		return a, nil
	}
	target := sel.Name
	if sel.Namespace != "" {
		target = sel.Namespace + "/" + sel.Name
	}
	a.modal.openConfirm("危险操作：确认删除资源", confirmAction{
		actionType: "delete",
		kind:       sel.Kind,
		namespace:  sel.Namespace,
		name:       sel.Name,
		message:    fmt.Sprintf("即将永久删除 %s [%s]，此操作不可撤销，确认继续？", sel.Kind.DisplayName(), target),
	})
	return a, nil
}

func (a *App) switchKind(kind k8s.ResourceKind) tea.Cmd {
	if a.activeKind == kind && a.table.list != nil && kind != k8s.KindOverview && kind != k8s.KindHealth {
		return nil
	}
	a.activeKind = kind
	a.sidebar.selectKind(kind)
	a.table.search = ""
	a.table.searching = false
	a.table.abnormalOnly = false
	a.table.cursor = 0
	a.table.offset = 0
	a.overviewScr = 0
	if kind == k8s.KindOverview || kind == k8s.KindHealth {
		return a.fetchSnapshotCmd()
	}
	a.table.list = nil
	a.loading = true
	return a.fetchListCmd(kind)
}

func (a *App) handleDetailViewKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	k := msg.String()
	switch k {
	case "esc":
		a.exitSubMode()
		return a, nil
	case "tab", "right":
		a.detail.nextTab(1)
		return a, nil
	case "shift+tab", "left":
		a.detail.nextTab(-1)
		return a, nil
	case "l":
		if a.detail.detail != nil && a.detail.detail.Kind.SupportsLogs() {
			return a, a.fetchContainersCmd(a.detail.detail.Kind, a.detail.detail.Namespace, a.detail.detail.Name, false)
		}
	case "x":
		if a.detail.detail != nil && a.detail.detail.Kind == k8s.KindPods {
			if a.isReadOnlyBlocked() {
				return a, nil
			}
			return a, a.fetchContainersCmd(a.detail.detail.Kind, a.detail.detail.Namespace, a.detail.detail.Name, true)
		}
	case "P":
		if a.detail.detail != nil && a.detail.detail.Kind.SupportsPortForward() {
			if a.isReadOnlyBlocked() {
				return a, nil
			}
			defPort := 80
			if len(a.detail.detail.DefaultPorts) > 0 {
				defPort = int(a.detail.detail.DefaultPorts[0])
			}
			a.modal.openPortForward(a.detail.detail.Kind, a.detail.detail.Namespace, a.detail.detail.Name, defPort)
			return a, nil
		}
	case "B":
		if a.detail.detail != nil && a.detail.detail.Kind == k8s.KindServiceAccounts {
			if a.isReadOnlyBlocked() {
				return a, nil
			}
			a.modal.openBindSA(a.detail.detail.Namespace, a.detail.detail.Name)
			return a, nil
		}
	case "T":
		if a.detail.detail != nil && a.detail.detail.Kind == k8s.KindServiceAccounts {
			if a.isReadOnlyBlocked() {
				return a, nil
			}
			return a, a.issueSATokenCmd(a.detail.detail.Namespace, a.detail.detail.Name)
		}
	case "I":
		if a.detail.detail != nil && a.detail.detail.Kind == k8s.KindServiceAccounts {
			a.modal.openCanI(a.detail.detail.Namespace, a.detail.detail.Name, a.detail.detail.Namespace)
			return a, nil
		}
		a.modal.openCanI("", "", a.namespace)
		return a, nil
	}

	switch a.detail.activeTab() {
	case tabYAML:
		switch k {
		case "m":
			a.detail.yaml.toggleCompact()
		case "/":
			a.detail.yaml.searching = true
		case "E":
			if !a.isReadOnlyBlocked() && a.detail.detail != nil {
				return a, a.launchEditorCmd(a.detail.detail.Kind, a.detail.detail.Namespace, a.detail.detail.Name, a.detail.yaml.rawYAML)
			}
		case "g":
			a.detail.yaml.vp.GotoTop()
		case "G":
			a.detail.yaml.vp.GotoBottom()
		default:
			var cmd tea.Cmd
			a.detail.yaml.vp, cmd = a.detail.yaml.vp.Update(msg)
			return a, cmd
		}
	case tabConfig:
		switch k {
		case "b":
			a.detail.revealSecret = !a.detail.revealSecret
		case "j", "down":
			if a.detail.detail != nil && a.detail.configKeyIdx < len(a.detail.detail.ConfigEntries)-1 {
				a.detail.configKeyIdx++
				if a.detail.vpReady {
					a.detail.vp.GotoTop()
				}
			}
		case "k", "up":
			if a.detail.configKeyIdx > 0 {
				a.detail.configKeyIdx--
				if a.detail.vpReady {
					a.detail.vp.GotoTop()
				}
			}
		case "pgup", "pgdown":
			var cmd tea.Cmd
			a.detail.vp, cmd = a.detail.vp.Update(msg)
			return a, cmd
		}
	case tabRelations:
		switch k {
		case "j", "down":
			if a.detail.detail != nil && a.detail.relationIdx < len(a.detail.detail.Relations)-1 {
				a.detail.relationIdx++
			}
		case "k", "up":
			if a.detail.relationIdx > 0 {
				a.detail.relationIdx--
			}
		case "enter":
			if rel := a.detail.selectedRelation(); rel != nil {
				a.loading = true
				return a, a.fetchDetailCmd(rel.Kind, rel.Namespace, rel.Name, false)
			}
		}
	default:
		switch k {
		case "g":
			a.detail.vp.GotoTop()
		case "G":
			a.detail.vp.GotoBottom()
		default:
			var cmd tea.Cmd
			a.detail.vp, cmd = a.detail.vp.Update(msg)
			return a, cmd
		}
	}
	return a, nil
}

func (a *App) handleLogViewKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	k := msg.String()
	switch k {
	case "esc":
		if a.logs.search != "" {
			a.logs.search = ""
			a.logs.filterOnly = false
			a.logs.rebuildContent()
			return a, nil
		}
		a.exitSubMode()
		return a, nil
	case "f":
		a.logs.follow = !a.logs.follow
		a.logs.autoScroll = a.logs.follow
		return a, a.startLogStreamCmd()
	case "p":
		a.logs.previous = !a.logs.previous
		return a, a.startLogStreamCmd()
	case "C":
		a.logs.cycleContainer()
		return a, a.startLogStreamCmd()
	case "t":
		a.logs.cycleTail()
		return a, a.startLogStreamCmd()
	case "j":
		a.logs.prettyJSON = !a.logs.prettyJSON
		a.logs.rebuildContent()
		return a, nil
	case "w":
		a.logs.wrap = !a.logs.wrap
		a.logs.rebuildContent()
		return a, nil
	case "/":
		a.logs.searching = true
		return a, nil
	case "F":
		a.logs.filterOnly = !a.logs.filterOnly
		a.logs.rebuildContent()
		return a, nil
	case "S":
		fname, err := a.logs.exportToFile()
		if err != nil {
			a.setToast("导出日志失败: "+err.Error(), true)
		} else {
			a.setToast("已导出日志到 ./"+fname, false)
		}
		return a, nil
	case "g":
		a.logs.autoScroll = false
		a.logs.vp.GotoTop()
		return a, nil
	case "G":
		a.logs.autoScroll = true
		a.logs.vp.GotoBottom()
		return a, nil
	default:
		if k == "up" || k == "pgup" {
			a.logs.autoScroll = false
		}
		var cmd tea.Cmd
		a.logs.vp, cmd = a.logs.vp.Update(msg)
		if a.logs.vp.AtBottom() {
			a.logs.autoScroll = true
		}
		return a, cmd
	}
}

func (a *App) handleYAMLViewKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	k := msg.String()
	switch k {
	case "esc":
		if a.yaml.search != "" {
			a.yaml.search = ""
			a.yaml.refreshContent()
			return a, nil
		}
		a.exitSubMode()
		return a, nil
	case "m":
		a.yaml.toggleCompact()
		return a, nil
	case "/":
		a.yaml.searching = true
		return a, nil
	case "E":
		if !a.isReadOnlyBlocked() {
			return a, a.launchEditorCmd(a.yaml.kind, a.yaml.namespace, a.yaml.name, a.yaml.rawYAML)
		}
		return a, nil
	case "g":
		a.yaml.vp.GotoTop()
		return a, nil
	case "G":
		a.yaml.vp.GotoBottom()
		return a, nil
	default:
		var cmd tea.Cmd
		a.yaml.vp, cmd = a.yaml.vp.Update(msg)
		return a, cmd
	}
}

func (a *App) handleTableSearchKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.Type {
	case tea.KeyEnter:
		a.table.searching = false
	case tea.KeyEsc:
		a.table.searching = false
		a.table.search = ""
		a.table.applyFilter()
	case tea.KeyBackspace:
		if len(a.table.search) > 0 {
			rs := []rune(a.table.search)
			a.table.search = string(rs[:len(rs)-1])
			a.table.applyFilter()
		}
	case tea.KeyRunes, tea.KeySpace:
		a.table.search += msg.String()
		a.table.applyFilter()
	}
	return a, nil
}

func (a *App) handleLogSearchKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.Type {
	case tea.KeyEnter:
		a.logs.searching = false
	case tea.KeyEsc:
		a.logs.searching = false
		a.logs.search = ""
		a.logs.rebuildContent()
	case tea.KeyBackspace:
		if len(a.logs.search) > 0 {
			rs := []rune(a.logs.search)
			a.logs.search = string(rs[:len(rs)-1])
			a.logs.rebuildContent()
		}
	case tea.KeyRunes, tea.KeySpace:
		a.logs.search += msg.String()
		a.logs.rebuildContent()
	}
	return a, nil
}

func (a *App) handleYAMLSearchKey(msg tea.KeyMsg, yv *yamlView) (tea.Model, tea.Cmd) {
	switch msg.Type {
	case tea.KeyEnter:
		yv.searching = false
	case tea.KeyEsc:
		yv.searching = false
		yv.search = ""
		yv.refreshContent()
	case tea.KeyBackspace:
		if len(yv.search) > 0 {
			rs := []rune(yv.search)
			yv.search = string(rs[:len(rs)-1])
			yv.refreshContent()
		}
	case tea.KeyRunes, tea.KeySpace:
		yv.search += msg.String()
		yv.refreshContent()
	}
	return a, nil
}

func (a *App) handleModalKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	k := msg.String()

	switch a.modal.kind {
	case modalHelp:
		if k == "esc" || k == "?" || k == "q" || k == "enter" {
			a.modal.close()
		}
		return a, nil

	case modalConfirm:
		switch k {
		case "esc", "n", "N":
			a.modal.close()
			return a, nil
		case "y", "Y", "enter":
			act := a.modal.confirm
			a.modal.close()
			return a, a.executeConfirmedAction(act)
		}
		return a, nil

	case modalSelectContext, modalSelectNamespace, modalSelectContainer:
		switch msg.Type {
		case tea.KeyEsc:
			a.modal.close()
		case tea.KeyUp:
			if a.modal.cursor > 0 {
				a.modal.cursor--
			}
		case tea.KeyDown:
			if a.modal.cursor < len(a.modal.filteredOptions())-1 {
				a.modal.cursor++
			}
		case tea.KeyBackspace:
			if len(a.modal.filter) > 0 {
				rs := []rune(a.modal.filter)
				a.modal.filter = string(rs[:len(rs)-1])
				a.modal.cursor = 0
			}
		case tea.KeyEnter:
			chosen := a.modal.selectedOption()
			mk := a.modal.kind
			ns, name := a.modal.targetNS, a.modal.targetName
			a.modal.close()
			if chosen == "" {
				return a, nil
			}
			switch mk {
			case modalSelectNamespace:
				a.namespace = chosen
				a.setToast("已切换 Namespace → "+chosen, false)
				a.loading = true
				return a, tea.Batch(a.fetchSnapshotCmd(), a.fetchListCmd(a.activeKind))
			case modalSelectContext:
				if a.client != nil {
					if err := a.client.SwitchContext(chosen); err != nil {
						a.setToast("切换 Context 失败: "+err.Error(), true)
						return a, nil
					}
					a.namespace = "all"
					a.setToast("已切换集群 Context → "+chosen, false)
					a.loading = true
					return a, tea.Batch(a.fetchSnapshotCmd(), a.fetchListCmd(a.activeKind), a.fetchNamespacesCmd())
				}
			case modalSelectContainer:
				return a, a.launchExecCmd(ns, name, chosen)
			}
		case tea.KeyRunes, tea.KeySpace:
			a.modal.filter += msg.String()
			a.modal.cursor = 0
		}
		return a, nil

	case modalScale:
		switch msg.Type {
		case tea.KeyEsc:
			a.modal.close()
		case tea.KeyBackspace:
			if len(a.modal.input) > 0 {
				a.modal.input = a.modal.input[:len(a.modal.input)-1]
			}
		case tea.KeyEnter:
			v, err := strconv.Atoi(strings.TrimSpace(a.modal.input))
			if err != nil || v < 0 {
				a.modal.inputErr = "请输入有效的非负整数"
				return a, nil
			}
			kind, ns, name := a.modal.targetKind, a.modal.targetNS, a.modal.targetName
			a.modal.close()
			return a, func() tea.Msg {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				if err := a.client.Scale(ctx, kind, ns, name, int32(v)); err != nil {
					return actionResultMsg{err: err}
				}
				return actionResultMsg{msg: fmt.Sprintf("已将 %s/%s 副本数调整为 %d", ns, name, v)}
			}
		case tea.KeyRunes:
			for _, r := range msg.Runes {
				if r >= '0' && r <= '9' {
					a.modal.input += string(r)
				}
			}
		}
		return a, nil

	case modalPortForwardCreate:
		switch msg.Type {
		case tea.KeyEsc:
			a.modal.close()
		case tea.KeyBackspace:
			if len(a.modal.input) > 0 {
				a.modal.input = a.modal.input[:len(a.modal.input)-1]
			}
		case tea.KeyEnter:
			parts := strings.Split(strings.TrimSpace(a.modal.input), ":")
			if len(parts) != 2 {
				a.modal.inputErr = "格式应为 本地端口:目标端口，例如 8080:80"
				return a, nil
			}
			lp, err1 := strconv.Atoi(parts[0])
			rp, err2 := strconv.Atoi(parts[1])
			if err1 != nil || err2 != nil || lp <= 0 || rp <= 0 {
				a.modal.inputErr = "请输入合法的端口号 (1-65535)"
				return a, nil
			}
			kind, ns, name := a.modal.targetKind, a.modal.targetNS, a.modal.targetName
			a.modal.close()
			return a, func() tea.Msg {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				sess, err := a.client.PortForwards.Start(ctx, kind, ns, name, lp, rp)
				if err != nil {
					return actionResultMsg{err: err}
				}
				return actionResultMsg{msg: fmt.Sprintf("端口转发已启动: 127.0.0.1:%d → %s:%d (按 F 管理)", sess.LocalPort, sess.PodName, sess.RemotePort)}
			}
		case tea.KeyRunes:
			for _, r := range msg.Runes {
				if (r >= '0' && r <= '9') || r == ':' {
					a.modal.input += string(r)
				}
			}
		}
		return a, nil

	case modalPortForwardList:
		switch k {
		case "esc", "q":
			a.modal.close()
		case "up", "k":
			if a.modal.cursor > 0 {
				a.modal.cursor--
			}
		case "down", "j":
			if a.modal.cursor < len(a.modal.pfList)-1 {
				a.modal.cursor++
			}
		case "d", "x":
			if a.client != nil && a.modal.cursor >= 0 && a.modal.cursor < len(a.modal.pfList) {
				id := a.modal.pfList[a.modal.cursor].ID
				a.client.PortForwards.Stop(id)
				a.modal.pfList = a.client.PortForwards.List()
				if a.modal.cursor >= len(a.modal.pfList) {
					a.modal.cursor = maxInt(0, len(a.modal.pfList)-1)
				}
				a.setToast(fmt.Sprintf("已停止端口转发 #%d", id), false)
			}
		case "a":
			if a.client != nil {
				a.client.PortForwards.StopAll()
				a.modal.pfList = nil
				a.setToast("已停止全部后台端口转发", false)
			}
		}
		return a, nil

	case modalCreateSA:
		switch msg.Type {
		case tea.KeyEsc:
			a.modal.close()
		case tea.KeyBackspace:
			if len(a.modal.input) > 0 {
				rs := []rune(a.modal.input)
				a.modal.input = string(rs[:len(rs)-1])
			}
		case tea.KeyEnter:
			raw := strings.TrimSpace(a.modal.input)
			ns, name := a.namespace, raw
			if parts := strings.SplitN(raw, "/", 2); len(parts) == 2 {
				ns, name = strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
			}
			if ns == "" || ns == "all" {
				ns = "default"
			}
			if name == "" {
				a.modal.inputErr = "请输入有效的 ServiceAccount 名称"
				return a, nil
			}
			a.modal.close()
			return a, func() tea.Msg {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				if err := a.client.CreateServiceAccount(ctx, ns, name); err != nil {
					return actionResultMsg{err: err}
				}
				return actionResultMsg{msg: fmt.Sprintf("已创建 ServiceAccount %s/%s", ns, name)}
			}
		case tea.KeyRunes:
			a.modal.input += msg.String()
		}
		return a, nil

	case modalBindSA:
		switch msg.Type {
		case tea.KeyEsc:
			a.modal.close()
		case tea.KeyBackspace:
			if len(a.modal.input) > 0 {
				rs := []rune(a.modal.input)
				a.modal.input = string(rs[:len(rs)-1])
			}
		case tea.KeyEnter:
			fields := strings.Fields(strings.TrimSpace(a.modal.input))
			if len(fields) == 0 {
				a.modal.inputErr = "请输入角色与作用域，例如: ClusterRole/view default"
				return a, nil
			}
			roleKind, roleName := "ClusterRole", fields[0]
			if parts := strings.SplitN(fields[0], "/", 2); len(parts) == 2 {
				roleKind = normalizeRoleKind(parts[0])
				roleName = parts[1]
			}
			scopeNS := a.modal.targetNS
			if len(fields) >= 2 {
				scopeNS = fields[1]
			}
			saNS, saName := a.modal.targetNS, a.modal.targetName
			a.modal.close()
			return a, func() tea.Msg {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				created, err := a.client.BindServiceAccount(ctx, saNS, saName, roleKind, roleName, scopeNS)
				if err != nil {
					return actionResultMsg{err: err}
				}
				return actionResultMsg{msg: fmt.Sprintf("已授权绑定 %s → %s/%s", created, saNS, saName)}
			}
		case tea.KeyRunes, tea.KeySpace:
			a.modal.input += msg.String()
		}
		return a, nil

	case modalCanI:
		switch msg.Type {
		case tea.KeyEsc:
			a.modal.close()
		case tea.KeyBackspace:
			if len(a.modal.input) > 0 {
				rs := []rune(a.modal.input)
				a.modal.input = string(rs[:len(rs)-1])
			}
		case tea.KeyEnter:
			fields := strings.Fields(strings.TrimSpace(a.modal.input))
			if len(fields) < 2 {
				a.modal.inputErr = "请输入: <verb> <resource> [namespace]，例如 get pods default"
				return a, nil
			}
			verb, resource := fields[0], fields[1]
			targetNS := ""
			if len(fields) >= 3 {
				targetNS = fields[2]
			}
			saNS, saName := a.modal.targetNS, a.modal.targetName
			if a.client == nil {
				a.modal.inputErr = "离线模式下无法执行 SubjectAccessReview"
				return a, nil
			}
			return a, func() tea.Msg {
				ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
				defer cancel()
				res, err := a.client.CheckPermission(ctx, saNS, saName, targetNS, verb, resource, "")
				return canIResultMsg{res: res, err: err}
			}
		case tea.KeyRunes, tea.KeySpace:
			a.modal.input += msg.String()
		}
		return a, nil

	case modalTokenResult:
		switch k {
		case "esc", "q":
			a.modal.close()
		case "w", "W", "enter":
			if a.client != nil && a.modal.tokenResult != nil {
				fname, err := a.client.ExportSAKubeconfig(a.modal.tokenResult)
				if err != nil {
					a.modal.inputErr = "导出失败: " + err.Error()
					return a, nil
				}
				a.modal.close()
				a.setToast("已导出独立 kubeconfig → ./"+fname, false)
			}
		}
		return a, nil
	}
	return a, nil
}

func (a *App) executeConfirmedAction(act confirmAction) tea.Cmd {
	if a.client == nil {
		return nil
	}
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		switch act.actionType {
		case "delete":
			if err := a.client.Delete(ctx, act.kind, act.namespace, act.name, false); err != nil {
				return actionResultMsg{err: err}
			}
			return actionResultMsg{msg: fmt.Sprintf("已删除 %s %s", act.kind, act.name)}
		case "restart":
			if err := a.client.RolloutRestart(ctx, act.kind, act.namespace, act.name); err != nil {
				return actionResultMsg{err: err}
			}
			return actionResultMsg{msg: fmt.Sprintf("已触发滚动重启 %s/%s", act.namespace, act.name)}
		case "cordon":
			if err := a.client.SetNodeUnschedulable(ctx, act.name, true); err != nil {
				return actionResultMsg{err: err}
			}
			return actionResultMsg{msg: fmt.Sprintf("节点 %s 已禁止调度 (Cordon)", act.name)}
		case "uncordon":
			if err := a.client.SetNodeUnschedulable(ctx, act.name, false); err != nil {
				return actionResultMsg{err: err}
			}
			return actionResultMsg{msg: fmt.Sprintf("节点 %s 已恢复调度 (Uncordon)", act.name)}
		default:
			return actionResultMsg{err: fmt.Errorf("未知操作: %s", act.actionType)}
		}
	}
}

func (a *App) issueSATokenCmd(ns, name string) tea.Cmd {
	if a.client == nil {
		return nil
	}
	a.setToast(fmt.Sprintf("正在为 %s/%s 签发短期 Token...", ns, name), false)
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		res, err := a.client.CreateServiceAccountToken(ctx, ns, name, 86400)
		return tokenIssuedMsg{res: res, err: err}
	}
}

func normalizeRoleKind(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "role", "r":
		return "Role"
	default:
		return "ClusterRole"
	}
}

func (a *App) launchExecCmd(ns, podName, container string) tea.Cmd {
	if a.client == nil {
		return nil
	}
	cmd := a.client.NewPodExecCommand(ns, podName, container)
	return tea.Exec(cmd, func(err error) tea.Msg {
		return execFinishedMsg{err: err}
	})
}

func (a *App) launchEditorCmd(kind k8s.ResourceKind, ns, name, yamlContent string) tea.Cmd {
	editor := os.Getenv("EDITOR")
	if editor == "" {
		editor = "vi"
	}
	tmp, err := os.CreateTemp("", fmt.Sprintf("k666s-%s-%s-*.yaml", kind, name))
	if err != nil {
		a.setToast("创建临时编辑文件失败: "+err.Error(), true)
		return nil
	}
	if yamlContent == "" && a.detail.detail != nil {
		yamlContent, _ = format.RenderObjectYAML(a.detail.detail.RawObject, true)
	}
	_, _ = tmp.WriteString(yamlContent)
	_ = tmp.Close()

	c := exec.Command(editor, tmp.Name())
	return tea.ExecProcess(c, func(err error) tea.Msg {
		return editorFinishedMsg{
			kind:      kind,
			namespace: ns,
			name:      name,
			tempFile:  tmp.Name(),
			origYAML:  yamlContent,
			err:       err,
		}
	})
}

func (a *App) isReadOnlyBlocked() bool {
	if a.client != nil && a.client.ReadOnly() {
		a.setToast(k8s.ErrReadOnly.Error(), true)
		return true
	}
	return false
}

// View renders the entire TUI screen.
func (a *App) View() string {
	if a.width < 40 || a.height < 12 {
		return styleWarn.Render("终端窗口过小，请放大窗口以获得最佳体验")
	}

	if a.modal.kind != modalNone {
		return a.modal.render(a.width, a.height)
	}

	ctxName, ver, readOnly, pfCnt := "offline", "", false, 0
	if a.client != nil {
		ctxName = a.client.CurrentContext()
		ver = a.client.ServerVersion()
		readOnly = a.client.ReadOnly()
		if a.client.PortForwards != nil {
			pfCnt = a.client.PortForwards.ActiveCount()
		}
	}

	header := renderHeader(a.width, ctxName, ver, a.namespace, readOnly, pfCnt, a.snapshot, a.report, a.lastRefresh, a.loading)
	sideW, mainW, bodyH := a.mainPaneDims()

	var body string
	switch a.mode {
	case modeLogs:
		body = a.logs.render(a.width, bodyH)
	case modeYAML:
		body = a.yaml.render(a.width, bodyH, true, readOnly)
	case modeDetail:
		body = a.detail.render(a.width, bodyH, readOnly)
	default:
		var mainPanel string
		switch a.activeKind {
		case k8s.KindOverview:
			mainPanel = renderOverview(mainW, bodyH, a.focus == focusMain, a.snapshot, a.report, a.overviewScr)
		case k8s.KindHealth:
			mainPanel = a.health.render(mainW, bodyH, a.focus == focusMain)
		default:
			mainPanel = a.table.render(mainW, bodyH, a.focus == focusMain, a.activeKind, a.namespace)
		}
		if sideW > 0 {
			issues := 0
			if a.report != nil {
				issues = len(a.report.Findings)
			}
			sidePanel := a.sidebar.render(sideW, bodyH, a.focus == focusSidebar, a.activeKind, issues)
			body = lipgloss.JoinHorizontal(lipgloss.Top, sidePanel, mainPanel)
		} else {
			body = mainPanel
		}
	}

	// Footer: contextual hints on left + toast notification on right
	curKind := a.activeKind
	if a.mode == modeDetail && a.detail.detail != nil {
		curKind = a.detail.detail.Kind
	}
	hints := renderKeyHints(hintsForContext(a.mode, curKind, a.detail.activeTab(), readOnly), a.width-4)
	toast := ""
	if a.toastText != "" && time.Now().Before(a.toastUntil) {
		if a.toastIsErr {
			toast = styleToastErr.Render(" " + a.toastText + " ")
		} else {
			toast = styleToastOK.Render(" " + a.toastText + " ")
		}
	}
	footer := styleFooterBg.Width(a.width).Render(joinLeftRight(hints, toast, a.width))

	return header + "\n" + body + "\n" + footer
}
