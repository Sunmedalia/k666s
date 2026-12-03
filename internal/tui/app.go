package tui

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"k666s/internal/config"
	"k666s/internal/diag"
	"k666s/internal/k8s"
	"k666s/internal/k8s/discovery"
	"k666s/internal/k8s/render"
	"k666s/internal/k8s/store"
	"k666s/internal/tui/appctx"
	"k666s/internal/tui/components"
	"k666s/internal/tui/focus"
	"k666s/internal/tui/keys"
	"k666s/internal/tui/modals"
	"k666s/internal/tui/pages"
	"k666s/internal/tui/router"
	"k666s/internal/tui/styles"
	"k666s/internal/tui/task"
)

// AppOptions configures optional runtime behaviors on App.
type AppOptions struct {
	NoWatch        bool
	Config         *config.Config
	Theme          *config.Theme
	Plugins        *config.PluginRegistry
	StartupWarning string
}

// App is the modular RootModel shell orchestrating layout, routing, focus, tasks, and sub-models.
type App struct {
	ctx             *appctx.Context
	router          *router.Stack
	focus           *focus.Stack
	tasks           *task.Manager
	keys            keys.Global
	refreshInterval time.Duration
	noWatch         bool
	watchCh         <-chan store.WatchBatch
	activeKind      k8s.ResourceKind
	activeMeta      *discovery.ResourceMeta
	projector       *render.CompositeProjector

	sidebar  *components.Sidebar
	quick    *components.QuickPane
	palette  *components.CommandPalette
	modal    *modals.Host
	table    *pages.TablePage
	overview *pages.OverviewPage
	health   *pages.HealthPage
	ir       *pages.IRPage
	rbac     *pages.RBACPage
	detail   *pages.DetailPage
	logs     *pages.LogPage
	yaml     *pages.YAMLPage

	diagEngine          *diag.Engine
	diagConfig          *diag.DiagConfig
	diagConfigPath      string
	diagSnapshot        *k8s.DiagSnapshot
	diagTier2At         time.Time
	diagTier2ErrAt      time.Time
	diagSessionExcludes []diag.ExcludeRule
	healthExplanations  map[string]*diag.AIExplanation

	toastText  string
	toastIsErr bool
	toastUntil time.Time
}

// NewApp constructs the modular root TUI model with default options.
func NewApp(client *k8s.Client, namespace string, refresh time.Duration) *App {
	return NewAppWithOptions(client, namespace, refresh, AppOptions{})
}

// NewAppWithOptions constructs the modular root TUI model with explicit runtime options.
func NewAppWithOptions(client *k8s.Client, namespace string, refresh time.Duration, opts AppOptions) *App {
	if namespace == "" {
		namespace = "all"
	}
	if refresh <= 0 {
		refresh = 4 * time.Second
	}
	cfg := opts.Config
	if cfg == nil {
		cfg = config.DefaultConfig()
	}
	th := opts.Theme
	if th == nil {
		th = config.DefaultTheme()
	} else {
		styles.ApplyTheme(th)
	}
	plugins := opts.Plugins
	if plugins == nil {
		plugins = config.NewPluginRegistry(nil)
	}
	tasks := task.NewManager()
	dataMode := "POLL"
	if client != nil && !opts.NoWatch && client.DynamicClient() != nil {
		dataMode = "LIVE"
	}
	ctx := &appctx.Context{
		Client:    client,
		Registry:  discovery.NewRegistry(client),
		Config:    cfg,
		Theme:     th,
		Plugins:   plugins,
		Namespace: namespace,
		ReadOnly:  client != nil && client.ReadOnly(),
		ScopeGen:  1,
		Width:     120,
		Height:    36,
		Tasks:     tasks,
		DataMode:  dataMode,
	}
	tablePage := pages.NewTablePage(ctx, k8s.KindPods)
	logPage := pages.NewLogPage(ctx)
	logPage.SetMaxLines(cfg.Logs.MaxLines)
	logPage.SetMaxStreams(cfg.Logs.MaxStreams)
	logPage.SetDefaultJSONFields(cfg.Logs.DefaultJSONFields)

	diagCfg, diagCfgPath, _ := diag.LoadConfig("")
	if diagCfg == nil {
		diagCfg = diag.DefaultConfig()
	}

	app := &App{
		ctx:                ctx,
		router:             router.New(tablePage),
		focus:              focus.New(),
		tasks:              tasks,
		keys:               keys.DefaultGlobal(),
		refreshInterval:    refresh,
		noWatch:            opts.NoWatch,
		activeKind:         k8s.KindPods,
		projector:          render.NewCompositeProjector(),
		sidebar:            components.NewSidebar(ctx),
		quick:              components.NewQuickPane(ctx),
		palette:            components.NewCommandPalette(ctx),
		modal:              modals.NewHost(ctx),
		table:              tablePage,
		overview:           pages.NewOverviewPage(ctx),
		health:             pages.NewHealthPage(ctx),
		ir:                 pages.NewIRPage(ctx),
		rbac:               pages.NewRBACPage(ctx),
		detail:             pages.NewDetailPage(ctx),
		logs:               logPage,
		yaml:               pages.NewYAMLPage(ctx, true),
		diagEngine:         diag.DefaultEngine(),
		diagConfig:         diagCfg,
		diagConfigPath:     diagCfgPath,
		healthExplanations: make(map[string]*diag.AIExplanation),
	}
	if strings.TrimSpace(opts.StartupWarning) != "" {
		app.setToast(opts.StartupWarning, true)
	}
	return app
}

// Close releases all background Informers, log streams, and in-flight tasks cleanly.
func (a *App) Close() {
	a.cleanup()
}

// Accessors for clean inspection and testing.
func (a *App) Context() *appctx.Context       { return a.ctx }
func (a *App) Router() *router.Stack          { return a.router }
func (a *App) Focus() *focus.Stack            { return a.focus }
func (a *App) Tasks() *task.Manager           { return a.tasks }
func (a *App) ActiveKind() k8s.ResourceKind   { return a.activeKind }
func (a *App) TablePage() *pages.TablePage    { return a.table }
func (a *App) HealthPage() *pages.HealthPage  { return a.health }
func (a *App) IRPage() *pages.IRPage          { return a.ir }
func (a *App) RBACPage() *pages.RBACPage      { return a.rbac }
func (a *App) DetailPage() *pages.DetailPage  { return a.detail }
func (a *App) LogPage() *pages.LogPage        { return a.logs }
func (a *App) YAMLPage() *pages.YAMLPage      { return a.yaml }
func (a *App) QuickPane() *components.QuickPane     { return a.quick }
func (a *App) Sidebar() *components.Sidebar         { return a.sidebar }
func (a *App) Palette() *components.CommandPalette  { return a.palette }
func (a *App) ModalHost() *modals.Host             { return a.modal }
func (a *App) ActiveMeta() *discovery.ResourceMeta { return a.activeMeta }
func (a *App) DiagEngine() *diag.Engine            { return a.diagEngine }

// Init kicks off initial cluster data sync (Informer/Watch by default, or polling with --no-watch).
func (a *App) Init() tea.Cmd {
	if a.ctx.Client == nil {
		return nil
	}
	a.ctx.Loading = true
	if !a.noWatch && a.ctx.Client.DynamicClient() != nil {
		if a.ctx.Store == nil {
			a.ctx.Store = store.NewClusterStore(a.ctx.Client)
		}
		cmds := []tea.Cmd{
			a.startWatchScopeCmd(),
			a.fetchNamespacesCmd(),
			a.refreshDiscoveryCmd(),
		}
		if !isSnapshotBackedKind(a.activeKind) {
			cmds = append(cmds, a.fetchListCmd(a.activeKind))
		}
		return batchCmds(cmds)
	}
	cmds := []tea.Cmd{
		a.fetchSnapshotCmd(),
		a.fetchNamespacesCmd(),
		a.refreshDiscoveryCmd(),
		a.tickCmd(),
	}
	if !isSnapshotBackedKind(a.activeKind) {
		cmds = append(cmds, a.fetchListCmd(a.activeKind))
	}
	return tea.Batch(cmds...)
}

// Update routes Bubble Tea messages through focus/router layers and drains child intents.
func (a *App) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	var cmds []tea.Cmd
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		a.ctx.Width = msg.Width
		a.ctx.Height = msg.Height
		a.modal.SetSize(msg.Width, msg.Height)
		a.palette.SetSize(msg.Width, msg.Height)
		if a.focus.Base() == focus.AreaSidebar && !a.isSidebarVisible() {
			a.focus.SetBase(focus.AreaMain)
		}
		if a.focus.Base() == focus.AreaQuick && !a.isQuickPaneVisible() {
			a.focus.SetBase(focus.AreaMain)
			a.quick.SetActiveSide(0)
		}
		a.syncPageSizes()
		return a, nil
	case tea.KeyMsg:
		if cmd := a.handleKey(msg); cmd != nil {
			cmds = append(cmds, cmd)
		}
	default:
		if cmd := a.handleDomainMsg(msg); cmd != nil {
			cmds = append(cmds, cmd)
		}
	}
	if intentCmd := a.drainIntents(); intentCmd != nil {
		cmds = append(cmds, intentCmd)
	}
	return a, batchCmds(cmds)
}

func (a *App) handleKey(msg tea.KeyMsg) tea.Cmd {
	if key.Matches(msg, a.keys.ForceQuit) {
		a.cleanup()
		return tea.Quit
	}
	// Layer 1: Modal overlay strictly captures all keys.
	if a.modal.IsOpen() || a.focus.Top() == focus.AreaModal {
		_, cmd := a.modal.Update(msg)
		return cmd
	}
	// Layer 1.5: Command Palette (:) strictly captures all keys above pages.
	if a.palette.IsOpen() || a.focus.Top() == focus.AreaPalette {
		_, cmd := a.palette.Update(msg)
		return cmd
	}
	// Layer 2: Active page inline text/sort input captures keys before global hotkeys.
	cur := a.router.Current()
	if cur != nil && cur.CapturingInput() {
		return a.router.UpdateCurrent(msg)
	}
	// Layer 3: Universal shortcuts (?, :, q).
	if key.Matches(msg, a.keys.Help) {
		a.modal.OpenHelp()
		a.focus.Push(focus.AreaModal)
		return nil
	}
	if key.Matches(msg, a.keys.CommandPalette) && a.isRootView() {
		a.palette.SetSize(a.ctx.Width, a.ctx.Height)
		a.palette.Open()
		a.focus.Push(focus.AreaPalette)
		return nil
	}
	if key.Matches(msg, a.keys.Quit) {
		if a.isRootView() {
			a.cleanup()
			return tea.Quit
		}
		return a.popSubPage()
	}
	// Layer 4: Sub-page (Detail / Logs / YAML) handles its own keys directly.
	if !a.isRootView() {
		return a.router.UpdateCurrent(msg)
	}
	// Layer 5: Global root navigation & chrome shortcuts (1-9/0, [, Tab, n, c, r).
	if handled, cmd := a.handleRootGlobalKey(msg); handled {
		return cmd
	}
	// Layer 6: Active base focus pane (QuickPane > Sidebar > MainPage).
	switch a.focus.Base() {
	case focus.AreaQuick:
		_, cmd := a.quick.Update(msg)
		return cmd
	case focus.AreaSidebar:
		_, cmd := a.sidebar.Update(msg)
		return cmd
	default:
		return a.router.UpdateCurrent(msg)
	}
}

func (a *App) handleRootGlobalKey(msg tea.KeyMsg) (bool, tea.Cmd) {
	switch {
	case key.Matches(msg, a.keys.NavOverview):
		return true, a.switchKind(k8s.KindOverview)
	case key.Matches(msg, a.keys.NavHealth):
		return true, a.switchKind(k8s.KindHealth)
	case key.Matches(msg, a.keys.NavIR):
		return true, a.switchKind(k8s.KindIR)
	case key.Matches(msg, a.keys.NavPods):
		return true, a.switchKind(k8s.KindPods)
	case key.Matches(msg, a.keys.NavDeploy):
		return true, a.switchKind(k8s.KindDeployments)
	case key.Matches(msg, a.keys.NavServices):
		return true, a.switchKind(k8s.KindServices)
	case key.Matches(msg, a.keys.NavConfigMaps):
		return true, a.switchKind(k8s.KindConfigMaps)
	case key.Matches(msg, a.keys.NavNodes):
		return true, a.switchKind(k8s.KindNodes)
	case key.Matches(msg, a.keys.NavEvents):
		return true, a.switchKind(k8s.KindEvents)
	case key.Matches(msg, a.keys.NavSA):
		return true, a.switchKind(k8s.KindServiceAccounts)
	case key.Matches(msg, a.keys.ToggleSidebar):
		collapsed := a.sidebar.ToggleCollapse()
		if collapsed && a.focus.Base() == focus.AreaSidebar {
			a.focus.SetBase(focus.AreaMain)
		}
		a.syncPageSizes()
		return true, nil
	case key.Matches(msg, a.keys.FocusCycle):
		a.cycleBaseFocus(1)
		return true, nil
	case key.Matches(msg, a.keys.FocusCyclePrev):
		if a.activeKind == k8s.KindIR && a.focus.Base() == focus.AreaMain {
			return false, nil
		}
		a.cycleBaseFocus(-1)
		return true, nil
	case key.Matches(msg, a.keys.SwitchNS):
		opts := append([]string{"all"}, a.ctx.Namespaces...)
		a.modal.OpenSelect(modals.KindSelectNamespace, "Switch Namespace", opts, a.ctx.Namespace)
		a.focus.Push(focus.AreaModal)
		return true, nil
	case key.Matches(msg, a.keys.SwitchCtx):
		if a.ctx.Client != nil {
			a.modal.OpenSelect(modals.KindSelectContext, "Switch Kubernetes Context", a.ctx.Client.Contexts(), a.ctx.Client.CurrentContext())
			a.focus.Push(focus.AreaModal)
		}
		return true, nil
	case key.Matches(msg, a.keys.Refresh):
		if a.activeKind == k8s.KindIR {
			a.ctx.Loading = true
			a.setToast("Rescanning IR security posture...", false)
			if a.ctx.Store != nil {
				return true, tea.Batch(a.fetchIRScanCmd(), a.refreshFromStoreCmd())
			}
			return true, tea.Batch(a.fetchIRScanCmd(), a.fetchSnapshotCmd())
		}
		if a.activeKind == k8s.KindRBACAudit {
			a.ctx.Loading = true
			a.setToast("Refreshing RBAC attack path graph...", false)
			if a.ctx.Store != nil {
				return true, tea.Batch(a.fetchRBACAuditCmd(), a.refreshFromStoreCmd())
			}
			return true, tea.Batch(a.fetchRBACAuditCmd(), a.fetchSnapshotCmd())
		}
		if a.activeKind == k8s.KindHealth {
			a.ctx.Loading = true
			a.setToast("Running full Tier 1 + Tier 2 diagnostics...", false)
			if a.ctx.Store != nil {
				return true, tea.Batch(a.fetchDiagSnapshotCmd(), a.refreshFromStoreCmd(), a.fetchNamespacesCmd())
			}
			return true, tea.Batch(a.fetchDiagSnapshotCmd(), a.fetchNamespacesCmd())
		}
		if a.ctx.Store != nil {
			a.setToast("Refreshed from live informer cache", false)
			cmds := []tea.Cmd{a.refreshFromStoreCmd(), a.fetchNamespacesCmd()}
			if a.activeMeta != nil || !isSnapshotBackedKind(a.activeKind) {
				cmds = append(cmds, a.fetchActiveListCmd())
			}
			return true, batchCmds(cmds)
		}
		a.ctx.Loading = true
		a.setToast("Refreshing cluster data...", false)
		return true, tea.Batch(a.fetchSnapshotCmd(), a.fetchActiveListCmd(), a.fetchNamespacesCmd())
	}
	return false, nil
}

type focusSlot struct {
	area      focus.Area
	quickSide int
}

func (a *App) isSidebarVisible() bool {
	sideW, _, _ := a.mainPaneDims()
	return sideW > 0
}

func (a *App) isQuickPaneVisible() bool {
	_, _, bodyH := a.mainPaneDims()
	_, bottomH := a.mainSplitHeights(bodyH)
	return bottomH > 0
}

func (a *App) focusRing() []focusSlot {
	slots := []focusSlot{{area: focus.AreaMain}}
	if a.isQuickPaneVisible() {
		slots = append(slots,
			focusSlot{area: focus.AreaQuick, quickSide: 0},
			focusSlot{area: focus.AreaQuick, quickSide: 1},
		)
	}
	if a.isSidebarVisible() {
		slots = append(slots, focusSlot{area: focus.AreaSidebar})
	}
	return slots
}

func (a *App) cycleBaseFocus(delta int) {
	slots := a.focusRing()
	if len(slots) <= 1 {
		a.focus.SetBase(focus.AreaMain)
		a.quick.SetActiveSide(0)
		return
	}
	curArea := a.focus.Base()
	curSide := 0
	if curArea == focus.AreaQuick {
		curSide = a.quick.ActiveSide()
	}
	curIdx := -1
	for i, s := range slots {
		if s.area == curArea && (curArea != focus.AreaQuick || s.quickSide == curSide) {
			curIdx = i
			break
		}
	}
	var next focusSlot
	if curIdx < 0 {
		next = slots[0]
	} else {
		nextIdx := (curIdx + delta + len(slots)) % len(slots)
		next = slots[nextIdx]
	}
	a.focus.SetBase(next.area)
	if next.area == focus.AreaQuick {
		a.quick.SetActiveSide(next.quickSide)
	} else {
		a.quick.SetActiveSide(0)
	}
}

func (a *App) drainIntents() tea.Cmd {
	var cmds []tea.Cmd
	for round := 0; round < 8; round++ {
		intents := a.ctx.DrainIntents()
		if len(intents) == 0 {
			break
		}
		for _, msg := range intents {
			if cmd := a.handleDomainMsg(msg); cmd != nil {
				cmds = append(cmds, cmd)
			}
		}
	}
	return batchCmds(cmds)
}

func (a *App) isRootView() bool {
	return a.router.Depth() <= 1
}

func (a *App) mainPaneDims() (sideW, mainW, bodyH int) {
	bodyH = styles.MaxInt(a.ctx.Height-3, 8)
	if a.sidebar.Collapsed() || !a.isRootView() || a.ctx.Width < 88 {
		return 0, a.ctx.Width, bodyH
	}
	sideW = 24
	mainW = styles.MaxInt(a.ctx.Width-sideW, 40)
	return sideW, mainW, bodyH
}

func (a *App) mainSplitHeights(bodyH int) (topH, bottomH int) {
	if !a.quick.IsOpen() || a.activeKind == k8s.KindOverview || a.activeKind == k8s.KindIR || a.activeKind == k8s.KindRBACAudit || bodyH < 16 {
		return bodyH, 0
	}
	bottomH = styles.MaxInt(bodyH*45/100, 9)
	topH = bodyH - bottomH
	if topH < 7 {
		topH = 7
		bottomH = styles.MaxInt(bodyH-topH, 6)
	}
	return topH, bottomH
}

func (a *App) syncPageSizes() {
	sideW, mainW, bodyH := a.mainPaneDims()
	topH, bottomH := a.mainSplitHeights(bodyH)
	a.sidebar.SetSize(sideW, bodyH)
	a.table.SetSize(mainW, topH)
	a.overview.SetSize(mainW, bodyH)
	a.health.SetSize(mainW, topH)
	a.ir.SetSize(mainW, topH)
	a.rbac.SetSize(mainW, bodyH)
	a.quick.SetSize(mainW, bottomH)
	fullH := styles.MaxInt(a.ctx.Height-3, 8)
	a.detail.SetSize(a.ctx.Width, fullH)
	a.yaml.SetSize(a.ctx.Width, fullH)
	a.logs.SetSize(a.ctx.Width, fullH)
}

func (a *App) setToast(msg string, isErr bool) {
	a.toastText = msg
	a.toastIsErr = isErr
	a.toastUntil = time.Now().Add(4 * time.Second)
}

func (a *App) cleanup() {
	a.logs.Stop()
	a.tasks.CancelAll()
	if a.ctx.Store != nil {
		a.ctx.Store.Shutdown()
	}
}

func (a *App) popSubPage() tea.Cmd {
	if _, cmd := a.router.Pop(a.ctx); cmd != nil {
		return cmd
	}
	if a.ctx.Store != nil {
		return nil
	}
	if a.isRootView() && a.ctx.Client != nil && time.Since(a.ctx.LastRefresh) >= a.refreshInterval && a.activeKind != k8s.KindIR && a.activeKind != k8s.KindRBACAudit {
		if a.activeMeta == nil && (isSnapshotBackedKind(a.activeKind) || a.activeKind == k8s.KindOverview || a.activeKind == k8s.KindHealth) {
			return a.fetchSnapshotCmd()
		}
		return tea.Batch(a.fetchSnapshotCmd(), a.fetchActiveListCmd())
	}
	return nil
}

func (a *App) rootPageForKind(kind k8s.ResourceKind) router.Page {
	switch kind {
	case k8s.KindOverview:
		return a.overview
	case k8s.KindHealth:
		return a.health
	case k8s.KindIR:
		return a.ir
	case k8s.KindRBACAudit:
		return a.rbac
	default:
		a.table.SetKind(kind)
		return a.table
	}
}

func (a *App) switchKind(kind k8s.ResourceKind) tea.Cmd {
	if a.activeKind == kind && a.activeMeta == nil && a.isRootView() && a.table.List() != nil && kind != k8s.KindOverview && kind != k8s.KindHealth && kind != k8s.KindRBACAudit {
		return nil
	}
	a.activeKind = kind
	a.activeMeta = nil
	a.sidebar.SelectKind(kind)
	a.quick.Close()
	a.tasks.Cancel("quick-inspect")
	if a.focus.Base() == focus.AreaQuick {
		a.focus.SetBase(focus.AreaMain)
	}
	a.table.ResetState()
	a.overview.ResetScroll()
	a.router.Reset(a.rootPageForKind(kind), a.ctx)
	a.syncPageSizes()

	if kind == k8s.KindOverview {
		if a.ctx.Store != nil {
			return a.refreshFromStoreCmd()
		}
		return a.fetchSnapshotCmd()
	}
	if kind == k8s.KindHealth {
		var cmds []tea.Cmd
		if a.ctx.Store != nil {
			cmds = append(cmds, a.refreshFromStoreCmd())
		} else if a.ctx.Snapshot == nil {
			cmds = append(cmds, a.fetchSnapshotCmd())
		}
		if a.ctx.Client != nil && !a.health.Tier2Loading() &&
			(a.diagSnapshot == nil || !a.diagSnapshot.Tier2Loaded || time.Since(a.diagTier2At) >= 30*time.Second) &&
			time.Since(a.diagTier2ErrAt) >= 30*time.Second {
			cmds = append(cmds, a.fetchDiagSnapshotCmd())
		}
		return batchCmds(cmds)
	}
	if kind == k8s.KindIR {
		a.ctx.Loading = true
		return a.fetchIRScanCmd()
	}
	if kind == k8s.KindRBACAudit {
		if a.rbac.Report() == nil {
			a.ctx.Loading = true
			return a.fetchRBACAuditCmd()
		}
		return nil
	}
	if a.ctx.Store != nil && isSnapshotBackedKind(kind) {
		snap := a.ctx.Store.SnapshotFromCache(a.ctx.Namespace)
		a.ctx.Snapshot = snap
		if list, ok := k8s.BuildListFromSnapshot(snap, kind, a.ctx.Namespace); ok {
			a.enrichSAListWithRBAC(list)
			a.table.SetData(list)
			return nil
		}
	}
	if list, ok := k8s.BuildListFromSnapshot(a.ctx.Snapshot, kind, a.ctx.Namespace); ok {
		a.enrichSAListWithRBAC(list)
		a.table.SetData(list)
		return nil
	}
	a.table.ClearList()
	a.ctx.Loading = true
	return a.fetchListCmd(kind)
}

func (a *App) switchResourceMeta(meta *discovery.ResourceMeta) tea.Cmd {
	if meta == nil {
		return nil
	}
	if meta.BuiltinKind != "" {
		return a.switchKind(meta.BuiltinKind)
	}
	a.activeKind = k8s.ResourceKind(meta.Plural)
	a.activeMeta = meta
	a.sidebar.SelectKind(a.activeKind)
	a.quick.Close()
	a.tasks.Cancel("quick-inspect")
	if a.focus.Base() == focus.AreaQuick {
		a.focus.SetBase(focus.AreaMain)
	}
	a.table.SetKind(a.activeKind)
	title := meta.DisplayName()
	if meta.GVR.Group != "" {
		title = fmt.Sprintf("%s (%s/%s)", title, meta.GVR.Group, meta.GVR.Version)
	}
	a.table.SetTitleOverride(title)
	a.table.ResetState()
	a.router.Reset(a.table, a.ctx)
	a.syncPageSizes()

	// Prefer live SharedInformer cache when ClusterStore is active; otherwise fetch dynamically.
	if a.ctx.Store != nil {
		_ = a.ctx.Store.EnsureGVR(meta.GVR, meta.Namespaced)
		if objs, _, err := a.ctx.Store.ListUnstructured(meta.GVR, a.ctx.Namespace); err == nil && len(objs) > 0 {
			allNS := a.ctx.Namespace == "" || a.ctx.Namespace == "all"
			a.table.SetData(a.projector.Project(meta, objs, allNS, render.ProjectContext{}))
			return nil
		}
	}
	a.table.ClearList()
	a.ctx.Loading = true
	return a.fetchDynamicListCmd(meta)
}

func (a *App) jumpToRelation(rel *k8s.ResourceRef) tea.Cmd {
	if rel == nil {
		return nil
	}
	a.quick.Close()
	a.tasks.Cancel("quick-inspect")
	a.focus.ResetToMain()
	a.activeKind = rel.Kind
	a.activeMeta = nil
	a.sidebar.SelectKind(rel.Kind)
	a.table.SetKind(rel.Kind)
	a.table.ResetState()
	a.table.SetPendingSelect(rel.Namespace, rel.Name)
	a.router.Reset(a.rootPageForKind(rel.Kind), a.ctx)
	nsChanged := false
	if rel.Namespace != "" && a.ctx.Namespace != "all" && a.ctx.Namespace != rel.Namespace {
		a.ctx.Namespace = rel.Namespace
		a.ctx.BumpScope()
		nsChanged = true
	}
	target := rel.Name
	if rel.Namespace != "" {
		target = rel.Namespace + "/" + rel.Name
	}
	a.setToast(fmt.Sprintf("Jumped to %s: %s", rel.Kind.DisplayName(), target), false)
	a.table.ClearList()
	a.ctx.Loading = true
	a.syncPageSizes()
	if nsChanged && a.ctx.Store != nil {
		return batchCmds([]tea.Cmd{a.startWatchScopeCmd(), a.fetchListCmd(rel.Kind)})
	}
	return a.fetchListCmd(rel.Kind)
}

// View renders the Header, active routed Page (with optional Sidebar & QuickPane), and Footer.
func (a *App) View() string {
	if a.ctx.Width < 40 || a.ctx.Height < 12 {
		return styles.Warn.Render("Terminal window too small; please resize to at least 40x12")
	}
	if a.modal.IsOpen() {
		a.modal.SetSize(a.ctx.Width, a.ctx.Height)
		return a.modal.View()
	}
	if a.palette.IsOpen() {
		a.palette.SetSize(a.ctx.Width, a.ctx.Height)
		return a.palette.View()
	}

	breadcrumb := ""
	if a.router.Depth() > 1 {
		breadcrumb = a.router.BreadcrumbString()
	}
	header := components.RenderHeader(a.ctx, breadcrumb)
	sideW, mainW, bodyH := a.mainPaneDims()
	a.syncPageSizes()

	var body string
	if !a.isRootView() {
		if cur := a.router.Current(); cur != nil {
			cur.SetSize(a.ctx.Width, bodyH)
			body = cur.View()
		}
	} else {
		topH, bottomH := a.mainSplitHeights(bodyH)
		mainFocused := a.focus.Top() == focus.AreaMain
		a.overview.SetFocused(mainFocused)
		a.health.SetFocused(mainFocused)
		a.ir.SetFocused(mainFocused)
		a.rbac.SetFocused(mainFocused)
		a.table.SetFocused(mainFocused)

		var mainPanel string
		if cur := a.router.Current(); cur != nil {
			if a.activeKind == k8s.KindOverview || a.activeKind == k8s.KindRBACAudit {
				cur.SetSize(mainW, bodyH)
			} else {
				cur.SetSize(mainW, topH)
			}
			mainPanel = cur.View()
		}
		if bottomH > 0 {
			a.quick.SetSize(mainW, bottomH)
			a.quick.SetFocused(a.focus.Top() == focus.AreaQuick)
			mainPanel = lipgloss.JoinVertical(lipgloss.Left, mainPanel, a.quick.View())
		}
		if sideW > 0 {
			issues := 0
			if a.ctx.Report != nil {
				issues = len(a.ctx.Report.Findings)
			}
			a.sidebar.SetSize(sideW, bodyH)
			a.sidebar.SetFocused(a.focus.Top() == focus.AreaSidebar)
			a.sidebar.SetBadges(issues, a.ir.AlertBadgeCount())
			a.sidebar.SetRBACCritBadge(a.rbac.CriticalBadgeCount())
			body = lipgloss.JoinHorizontal(lipgloss.Top, a.sidebar.View(), mainPanel)
		} else {
			body = mainPanel
		}
	}

	var bindings []key.Binding
	if a.isRootView() && a.focus.Top() == focus.AreaQuick {
		bindings = a.quick.HelpBindings()
	} else if cur := a.router.Current(); cur != nil {
		bindings = cur.HelpBindings(a.ctx.IsReadOnly())
	}
	hints := keys.RenderBindings(bindings, a.ctx.Width-4)
	toast := ""
	if a.toastText != "" && time.Now().Before(a.toastUntil) {
		if a.toastIsErr {
			toast = styles.ToastErr.Render(" " + a.toastText + " ")
		} else {
			toast = styles.ToastOK.Render(" " + a.toastText + " ")
		}
	}
	footer := styles.FooterBg.Width(a.ctx.Width).Render(styles.JoinLeftRight(hints, toast, a.ctx.Width))
	return header + "\n" + body + "\n" + footer
}

// Helper kept exported/package-level for unit tests.
func parseEditorCommand(raw string) []string {
	parts := strings.Fields(strings.TrimSpace(raw))
	if len(parts) == 0 {
		return []string{"vi"}
	}
	return parts
}

func sanitizeTempToken(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "obj"
	}
	return b.String()
}

func batchCmds(cmds []tea.Cmd) tea.Cmd {
	var nonNil []tea.Cmd
	for _, c := range cmds {
		if c != nil {
			nonNil = append(nonNil, c)
		}
	}
	if len(nonNil) == 0 {
		return nil
	}
	if len(nonNil) == 1 {
		return nonNil[0]
	}
	return tea.Batch(nonNil...)
}

func (a *App) findingsList() []diag.Finding {
	if a.ctx.Report == nil {
		return nil
	}
	return a.ctx.Report.Findings
}

func (a *App) openEditorTemp(kind k8s.ResourceKind, ns, name, yamlContent string, fallbackObj any) (string, string, error) {
	safeName := sanitizeTempToken(name)
	tmp, err := os.CreateTemp("", fmt.Sprintf("k666s-%s-%s-*.yaml", sanitizeTempToken(string(kind)), safeName))
	if err != nil {
		return "", "", err
	}
	_, _ = tmp.WriteString(yamlContent)
	_ = tmp.Close()
	return tmp.Name(), yamlContent, nil
}
