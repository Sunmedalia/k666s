package tui

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"k666s/internal/diag"
	"k666s/internal/diag/explain"
	diagfmt "k666s/internal/diag/format"
	"k666s/internal/format"
	"k666s/internal/ir"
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
	focusQuick
	focusSidebar
)

// Async Bubble Tea messages
type tickMsg time.Time

type snapshotLoadedMsg struct {
	seq    uint64
	snap   *k8s.ClusterSnapshot
	report *diag.Report
	err    error
}

type diagSnapshotLoadedMsg struct {
	seq      uint64
	diagSnap *k8s.DiagSnapshot
	report   *diag.Report
	err      error
}

type healthExplainLoadedMsg struct {
	ruleID   string
	targetID string
	exp      *diag.AIExplanation
	err      error
}

type listLoadedMsg struct {
	seq  uint64
	kind k8s.ResourceKind
	list *k8s.ResourceList
	err  error
}

type detailLoadedMsg struct {
	detail       *k8s.ResourceDetail
	toYAML       bool
	quickInspect bool
	err          error
}

type namespacesLoadedMsg struct {
	seq   uint64
	names []string
	err   error
}

type containersLoadedMsg struct {
	cluster            string
	client             *k8s.Client
	kind               k8s.ResourceKind
	namespace          string
	name               string
	containers         []string
	preferredContainer string
	forExec            bool
	err                error
}

type logLineMsg struct {
	streamID int
	line     k8s.LogLine
	closed   bool
}

type logBatchMsg struct {
	streamID int
	lines    []k8s.LogLine
	closed   bool
}

type contextSwitchedMsg struct {
	contextName string
	jumpRef     *k8s.ResourceRef
	err         error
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

type irScanLoadedMsg struct {
	seq    uint64
	report *ir.MultiIRReport
	err    error
}

type irHuntFinishedMsg struct {
	results []ir.RuntimeTargetResult
	summary string
	err     error
}

// App is the root Bubble Tea model for k666s.
type App struct {
	client          *k8s.Client
	namespace       string
	refreshInterval time.Duration
	scopeSeq        uint64

	width  int
	height int

	mode        viewMode
	prevMode    viewMode
	focus       focusArea
	activeKind  k8s.ResourceKind
	sidebar     sidebarModel
	table       tableView
	health      healthView
	ir          irView
	detail      detailView
	logs        logView
	yaml        yamlView
	quick       quickPane
	modal       modalState
	overviewScr int

	snapshot            *k8s.ClusterSnapshot
	diagSnapshot        *k8s.DiagSnapshot
	diagTier2At         time.Time
	diagConfig          *diag.DiagConfig
	diagSessionExcludes []diag.ExcludeRule
	diagEngine          *diag.Engine
	report              *diag.Report
	namespaces          []string
	lastRefresh         time.Time
	loading             bool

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
	cfg, _, err := diag.LoadConfig("")
	if err != nil || cfg == nil {
		cfg = diag.DefaultConfig()
	}
	return &App{
		client:          client,
		namespace:       namespace,
		refreshInterval: refresh,
		scopeSeq:        1,
		width:           120,
		height:          36,
		mode:            modeMain,
		focus:           focusMain,
		activeKind:      k8s.KindPods,
		sidebar:         newSidebarModel(),
		health:          newHealthView(),
		ir:              newIRView(),
		detail:          newDetailView(),
		logs:            newLogView(),
		yaml:            newYAMLView(),
		diagConfig:      cfg,
		diagEngine:      diag.DefaultEngine(),
	}
}

func (a *App) staleSeq(seq uint64) bool {
	return seq != 0 && seq != a.scopeSeq
}

func (a *App) bumpScope() {
	a.scopeSeq++
}

func isSnapshotBackedKind(kind k8s.ResourceKind) bool {
	switch kind {
	case k8s.KindPods, k8s.KindDeployments, k8s.KindStatefulSets, k8s.KindDaemonSets,
		k8s.KindServices, k8s.KindEndpoints, k8s.KindNodes, k8s.KindEvents,
		k8s.KindServiceAccounts, k8s.KindRoles, k8s.KindClusterRoles,
		k8s.KindRoleBindings, k8s.KindClusterRoleBindings:
		return true
	default:
		return false
	}
}

// Init kicks off initial cluster snapshot, resource list, and refresh ticker.
func (a *App) Init() tea.Cmd {
	if a.client == nil {
		return nil
	}
	a.loading = true
	cmds := []tea.Cmd{
		a.fetchSnapshotCmd(),
		a.fetchNamespacesCmd(),
		a.tickCmd(),
	}
	if !isSnapshotBackedKind(a.activeKind) {
		cmds = append(cmds, a.fetchListCmd(a.activeKind))
	}
	return tea.Batch(cmds...)
}

func (a *App) tickCmd() tea.Cmd {
	return tea.Tick(a.refreshInterval, func(t time.Time) tea.Msg {
		return tickMsg(t)
	})
}

func (a *App) buildDiagRunOptions() []diag.Option {
	var opts []diag.Option
	if a.diagConfig != nil {
		if cfgOpts, err := a.diagConfig.ToRunOptions(); err == nil {
			opts = append(opts, cfgOpts...)
		}
	}
	prof := a.health.profile
	if prof == "" {
		prof = diag.ProfileTriage
	}
	opts = append(opts, diag.WithProfile(prof))
	if len(a.diagSessionExcludes) > 0 {
		opts = append(opts, diag.WithSessionExcludes(a.diagSessionExcludes))
	}
	if a.client != nil && a.client.CurrentContext() != "" {
		opts = append(opts, diag.WithCluster(a.client.CurrentContext()))
	}
	return opts
}

func (a *App) reanalyzeLocal() {
	if a.diagEngine == nil {
		a.diagEngine = diag.DefaultEngine()
	}
	opts := a.buildDiagRunOptions()
	if a.diagSnapshot != nil {
		rep := a.diagEngine.RunDiag(context.Background(), a.diagSnapshot, opts...)
		a.report = rep
		a.health.setReport(rep)
		return
	}
	if a.snapshot != nil {
		rep := a.diagEngine.Run(context.Background(), a.snapshot, opts...)
		a.report = rep
		a.health.setReport(rep)
	}
}

func (a *App) fetchSnapshotCmd() tea.Cmd {
	if a.client == nil {
		return nil
	}
	ns := a.namespace
	seq := a.scopeSeq
	eng := a.diagEngine
	opts := a.buildDiagRunOptions()
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		snap, err := a.client.FetchSnapshot(ctx, ns)
		if err != nil {
			return snapshotLoadedMsg{seq: seq, err: err}
		}
		if eng == nil {
			eng = diag.DefaultEngine()
		}
		rep := eng.Run(ctx, snap, opts...)
		return snapshotLoadedMsg{seq: seq, snap: snap, report: rep}
	}
}

func (a *App) fetchDiagSnapshotCmd() tea.Cmd {
	if a.client == nil {
		return nil
	}
	a.health.tier2Loading = true
	ns := a.namespace
	seq := a.scopeSeq
	eng := a.diagEngine
	opts := a.buildDiagRunOptions()
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 18*time.Second)
		defer cancel()
		ds, err := a.client.FetchDiagSnapshot(ctx, ns, nil)
		if err != nil {
			return diagSnapshotLoadedMsg{seq: seq, err: err}
		}
		if eng == nil {
			eng = diag.DefaultEngine()
		}
		rep := eng.RunDiag(ctx, ds, opts...)
		return diagSnapshotLoadedMsg{seq: seq, diagSnap: ds, report: rep}
	}
}

func (a *App) fetchListCmd(kind k8s.ResourceKind) tea.Cmd {
	if a.client == nil || kind == k8s.KindOverview || kind == k8s.KindHealth || kind == k8s.KindIR {
		return nil
	}
	ns := a.namespace
	seq := a.scopeSeq
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		list, err := a.client.ListResource(ctx, kind, ns)
		return listLoadedMsg{seq: seq, kind: kind, list: list, err: err}
	}
}

func (a *App) copySelectedIRCtxs() []string {
	if len(a.ir.selectedCtxs) == 0 {
		return nil
	}
	cp := make([]string, len(a.ir.selectedCtxs))
	copy(cp, a.ir.selectedCtxs)
	return cp
}

func (a *App) buildIRMultiClient(selectedCtxs []string) *k8s.MultiClient {
	if a.client == nil {
		return nil
	}
	if len(selectedCtxs) == 0 {
		return k8s.NewMultiClientFromSingle(a.client, nil)
	}
	if len(selectedCtxs) == 1 && selectedCtxs[0] == a.client.CurrentContext() {
		return k8s.NewMultiClientFromSingle(a.client, nil)
	}
	mc, err := k8s.NewMultiClient(a.client.KubeconfigPath(), selectedCtxs, false, a.client.ReadOnly())
	if err != nil && mc == nil {
		return k8s.NewMultiClientFromSingle(a.client, nil)
	}
	return mc
}

func (a *App) resolveClusterClient(cluster string) (*k8s.Client, error) {
	if a.client == nil {
		return nil, fmt.Errorf("offline mode: no kubernetes client")
	}
	if cluster == "" || cluster == a.client.CurrentContext() {
		return a.client, nil
	}
	return k8s.NewClient(a.client.KubeconfigPath(), cluster, a.client.ReadOnly())
}

func (a *App) fetchIRScanCmd() tea.Cmd {
	if a.client == nil {
		return nil
	}
	a.ir.scanning = true
	ns := a.namespace
	win := a.ir.windowDuration()
	seq := a.scopeSeq
	ctxs := a.copySelectedIRCtxs()
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		mc := a.buildIRMultiClient(ctxs)
		rep := ir.ScanMultiCluster(ctx, mc, ns, win)
		return irScanLoadedMsg{seq: seq, report: rep}
	}
}

func defaultProbeImage() string {
	if v := strings.TrimSpace(os.Getenv("K666S_IR_PROBE_IMAGE")); v != "" {
		return v
	}
	return "busybox:1.36"
}

func (a *App) runIRHuntCmd(mode int, iocRaw, probeImg string) tea.Cmd {
	if a.client == nil {
		return nil
	}
	a.ir.hunting = true
	ns := a.namespace
	suspSet := ir.SuspiciousPodSet(a.ir.report)
	ioc := parseIOCInput(iocRaw)
	ctxs := a.copySelectedIRCtxs()
	probeImg = strings.TrimSpace(probeImg)
	if probeImg == "" {
		probeImg = defaultProbeImage()
	}
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		mc := a.buildIRMultiClient(ctxs)
		switch mode {
		case 2:
			results := ir.HuntNodesDeep(ctx, mc, ir.NodeHuntOptions{
				ProbeImage:     probeImg,
				IOC:            ioc,
				Concurrency:    4,
				PerNodeTimeout: 30 * time.Second,
			})
			return irHuntFinishedMsg{results: results, summary: "Deep Node Host Probe (" + probeImg + ")"}
		case 1:
			if len(suspSet) == 0 {
				return irHuntFinishedMsg{err: fmt.Errorf("no flagged suspicious pods in current scan; run Mode 1 (All Pods) instead")}
			}
			results := ir.HuntPods(ctx, mc, ir.PodHuntOptions{
				Namespace:      ns,
				SuspiciousOnly: true,
				SuspiciousSet:  suspSet,
				IOC:            ioc,
				Concurrency:    12,
				PerPodTimeout:  6 * time.Second,
			})
			return irHuntFinishedMsg{results: results, summary: "Suspicious Pods Sweep"}
		default:
			results := ir.HuntPods(ctx, mc, ir.PodHuntOptions{
				Namespace:     ns,
				IOC:           ioc,
				Concurrency:   12,
				PerPodTimeout: 6 * time.Second,
			})
			return irHuntFinishedMsg{results: results, summary: "All Pods Sweep"}
		}
	}
}

func parseIOCInput(raw string) *ir.IOCQuery {
	q := &ir.IOCQuery{}
	for _, tok := range strings.Split(raw, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if strings.HasPrefix(tok, "/") {
			q.Paths = append(q.Paths, tok)
			continue
		}
		if port, err := strconv.Atoi(tok); err == nil && port > 0 && port <= 65535 {
			q.Ports = append(q.Ports, port)
			continue
		}
		if strings.Contains(tok, "/") {
			if _, _, err := net.ParseCIDR(tok); err == nil {
				q.IPs = append(q.IPs, tok)
				continue
			}
		}
		if net.ParseIP(tok) != nil {
			q.IPs = append(q.IPs, tok)
			continue
		}
		q.Keywords = append(q.Keywords, tok)
	}
	return q
}

func (a *App) fetchNamespacesCmd() tea.Cmd {
	if a.client == nil {
		return nil
	}
	seq := a.scopeSeq
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		names, err := a.client.ListNamespaceNames(ctx)
		return namespacesLoadedMsg{seq: seq, names: names, err: err}
	}
}

func (a *App) switchContextCmd(ctxName string, jumpRef *k8s.ResourceRef) tea.Cmd {
	if a.client == nil {
		return nil
	}
	return func() tea.Msg {
		err := a.client.SwitchContext(ctxName)
		return contextSwitchedMsg{contextName: ctxName, jumpRef: jumpRef, err: err}
	}
}

func (a *App) fetchDetailCmd(kind k8s.ResourceKind, ns, name string, toYAML bool) tea.Cmd {
	return a.fetchDetailOptsCmd(kind, ns, name, toYAML, false)
}

func (a *App) fetchDetailOptsCmd(kind k8s.ResourceKind, ns, name string, toYAML, quickInspect bool) tea.Cmd {
	if a.client == nil {
		return nil
	}
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		d, err := a.client.GetDetail(ctx, kind, ns, name)
		return detailLoadedMsg{detail: d, toYAML: toYAML, quickInspect: quickInspect, err: err}
	}
}

func (a *App) fetchContainersCmd(kind k8s.ResourceKind, ns, name string, forExec bool) tea.Cmd {
	return a.fetchContainersForClusterWithPreferredCmd("", kind, ns, name, "", forExec)
}

func (a *App) fetchContainersForClusterCmd(cluster string, kind k8s.ResourceKind, ns, name string, forExec bool) tea.Cmd {
	return a.fetchContainersForClusterWithPreferredCmd(cluster, kind, ns, name, "", forExec)
}

func (a *App) fetchContainersForClusterWithPreferredCmd(cluster string, kind k8s.ResourceKind, ns, name, preferred string, forExec bool) tea.Cmd {
	if a.client == nil {
		return nil
	}
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		targetClient, err := a.resolveClusterClient(cluster)
		if err != nil {
			return containersLoadedMsg{err: err}
		}
		if kind != k8s.KindPods {
			return containersLoadedMsg{cluster: cluster, client: targetClient, kind: kind, namespace: ns, name: name, preferredContainer: preferred, forExec: forExec}
		}
		conts, inits, err := targetClient.GetPodContainers(ctx, ns, name)
		if err != nil {
			return containersLoadedMsg{err: err}
		}
		all := append(conts, inits...)
		return containersLoadedMsg{cluster: cluster, client: targetClient, kind: kind, namespace: ns, name: name, containers: all, preferredContainer: preferred, forExec: forExec}
	}
}

func (a *App) startLogStreamCmd() tea.Cmd {
	cl := a.logs.client
	if cl == nil {
		cl = a.client
	}
	if cl == nil {
		return nil
	}
	a.logs.stop()
	a.logs.rawLines = nil
	a.logs.rebuildContent()

	ctx, cancel := context.WithCancel(context.Background())
	ch := make(chan k8s.LogLine, 512)
	a.logs.cancel = cancel
	a.logs.streamCh = ch
	a.logs.streamID++
	sid := a.logs.streamID
	opts := a.logs.logOptions()

	go func() {
		_ = cl.StreamLogs(ctx, opts, ch)
	}()

	return waitLogBatchCmd(sid, ch)
}

// waitLogBatchCmd blocks for the first line, then drains up to 128 additional lines
// arriving within 25ms so high-throughput log streams render in smooth batches instead of O(N^2).
func waitLogBatchCmd(streamID int, ch <-chan k8s.LogLine) tea.Cmd {
	return func() tea.Msg {
		first, ok := <-ch
		if !ok {
			return logBatchMsg{streamID: streamID, closed: true}
		}
		batch := make([]k8s.LogLine, 1, 64)
		batch[0] = first
		timer := time.NewTimer(25 * time.Millisecond)
		defer timer.Stop()
		for len(batch) < 128 {
			select {
			case line, ok := <-ch:
				if !ok {
					return logBatchMsg{streamID: streamID, lines: batch, closed: true}
				}
				batch = append(batch, line)
			case <-timer.C:
				return logBatchMsg{streamID: streamID, lines: batch}
			}
		}
		return logBatchMsg{streamID: streamID, lines: batch}
	}
}

func (a *App) setToast(msg string, isErr bool) {
	a.toastText = msg
	a.toastIsErr = isErr
	a.toastUntil = time.Now().Add(4 * time.Second)
}

func (a *App) mainPaneDims() (sideW, mainW, bodyH int) {
	bodyH = maxInt(a.height-3, 8)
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
		// Pause heavy background polling while inside sub-views (Logs/YAML/Detail), modals, or interactive typing.
		if a.mode == modeMain && a.modal.kind == modalNone && !a.table.searching && !a.table.sortSelecting && !a.health.searching {
			if a.activeKind != k8s.KindIR {
				if a.activeKind == k8s.KindHealth && !a.health.tier2Loading && (a.diagSnapshot == nil || time.Since(a.diagTier2At) >= 30*time.Second) {
					cmds = append(cmds, a.fetchDiagSnapshotCmd())
				} else {
					cmds = append(cmds, a.fetchSnapshotCmd())
				}
				if a.activeKind != k8s.KindOverview && a.activeKind != k8s.KindHealth && !isSnapshotBackedKind(a.activeKind) {
					cmds = append(cmds, a.fetchListCmd(a.activeKind))
				}
			}
		}
		return a, tea.Batch(cmds...)

	case snapshotLoadedMsg:
		if a.staleSeq(msg.seq) {
			return a, nil
		}
		a.loading = false
		if msg.err != nil {
			a.setToast("Cluster sync failed: "+msg.err.Error(), true)
			return a, nil
		}
		a.snapshot = msg.snap
		if a.diagSnapshot != nil && a.diagSnapshot.Tier2Loaded && msg.snap != nil && time.Since(a.diagTier2At) < 30*time.Second {
			a.diagSnapshot.ClusterSnapshot = msg.snap
			a.reanalyzeLocal()
		} else {
			a.report = msg.report
			a.health.setReport(msg.report)
		}
		if a.mode == modeMain && isSnapshotBackedKind(a.activeKind) {
			if list, ok := k8s.BuildListFromSnapshot(msg.snap, a.activeKind, a.namespace); ok {
				a.table.setData(list)
			}
		}
		a.lastRefresh = time.Now()
		return a, nil

	case diagSnapshotLoadedMsg:
		if a.staleSeq(msg.seq) {
			return a, nil
		}
		a.loading = false
		a.health.tier2Loading = false
		if msg.err != nil {
			a.setToast("Diagnostics sync failed: "+msg.err.Error(), true)
			return a, nil
		}
		a.diagSnapshot = msg.diagSnap
		if msg.diagSnap != nil && msg.diagSnap.ClusterSnapshot != nil {
			a.snapshot = msg.diagSnap.ClusterSnapshot
		}
		a.diagTier2At = time.Now()
		a.health.tier2Loaded = true
		a.report = msg.report
		a.health.setReport(msg.report)
		a.lastRefresh = time.Now()
		return a, nil

	case healthExplainLoadedMsg:
		if msg.err != nil {
			if a.modal.kind == modalHealthExplain {
				a.modal.healthExplaining = false
				a.modal.healthExplainErr = msg.err.Error()
			} else {
				a.setToast("AI Explain failed: "+msg.err.Error(), true)
			}
			return a, nil
		}
		if a.report != nil && msg.exp != nil {
			for i := range a.report.Findings {
				if a.report.Findings[i].RuleID == msg.ruleID && a.report.Findings[i].TargetID() == msg.targetID {
					a.report.Findings[i].Explanation = msg.exp
				}
			}
			a.health.setReport(a.report)
		}
		if a.modal.kind == modalHealthExplain && msg.exp != nil {
			a.modal.healthExplaining = false
			a.modal.healthExplainErr = ""
			a.modal.healthExplainOut = formatExplanationForModal(msg.exp)
		}
		return a, nil

	case listLoadedMsg:
		if a.staleSeq(msg.seq) {
			return a, nil
		}
		a.loading = false
		if msg.err != nil {
			a.setToast("List load failed: "+msg.err.Error(), true)
			return a, nil
		}
		if msg.kind == a.activeKind {
			a.table.setData(msg.list)
			a.lastRefresh = time.Now()
		}
		return a, nil

	case namespacesLoadedMsg:
		if a.staleSeq(msg.seq) {
			return a, nil
		}
		if msg.err == nil {
			a.namespaces = msg.names
		}
		return a, nil

	case contextSwitchedMsg:
		a.loading = false
		if msg.err != nil {
			a.setToast("Switch context failed: "+msg.err.Error(), true)
			return a, nil
		}
		a.bumpScope()
		a.snapshot = nil
		a.diagSnapshot = nil
		a.diagTier2At = time.Time{}
		a.health.tier2Loaded = false
		a.health.tier2Loading = false
		a.report = nil
		a.table.list = nil
		a.ir.report = nil
		if msg.jumpRef != nil {
			if msg.jumpRef.Namespace != "" {
				a.namespace = msg.jumpRef.Namespace
			} else {
				a.namespace = "all"
			}
			a.setToast("Switched context -> "+msg.contextName, false)
			return a, tea.Batch(a.jumpToRelation(msg.jumpRef), a.fetchSnapshotCmd(), a.fetchNamespacesCmd())
		}
		a.namespace = "all"
		a.setToast("Switched context -> "+msg.contextName, false)
		a.loading = true
		if a.activeKind == k8s.KindIR {
			return a, tea.Batch(a.fetchSnapshotCmd(), a.fetchIRScanCmd(), a.fetchNamespacesCmd())
		}
		cmds := []tea.Cmd{a.fetchSnapshotCmd(), a.fetchNamespacesCmd()}
		if !isSnapshotBackedKind(a.activeKind) {
			cmds = append(cmds, a.fetchListCmd(a.activeKind))
		}
		return a, tea.Batch(cmds...)

	case detailLoadedMsg:
		a.loading = false
		if msg.err != nil {
			if msg.quickInspect && a.quick.open {
				a.quick.loading = false
				a.quick.rebuildLeft(a.quick.lastLeftW)
			}
			a.setToast("Detail load failed: "+msg.err.Error(), true)
			return a, nil
		}
		if msg.quickInspect {
			if msg.detail != nil && a.quick.matchesTarget(msg.detail.Kind, msg.detail.Namespace, msg.detail.Name) {
				a.quick.setDetail(msg.detail)
			}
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
			a.setToast("Failed to list containers: "+msg.err.Error(), true)
			return a, nil
		}
		if msg.forExec {
			if len(msg.containers) == 0 {
				a.setToast("No containers found in pod", true)
				return a, nil
			}
			if len(msg.containers) == 1 {
				return a, a.launchExecCmd(msg.namespace, msg.name, msg.containers[0])
			}
			a.modal.targetKind = msg.kind
			a.modal.targetNS = msg.namespace
			a.modal.targetName = msg.name
			a.modal.forExec = true
			a.modal.openSelect(modalSelectContainer, "Select Container for Exec", msg.containers, msg.containers[0])
			return a, nil
		}
		a.prevMode = a.mode
		a.mode = modeLogs
		a.logs.openWithContainer(msg.kind, msg.namespace, msg.name, msg.containers, msg.preferredContainer)
		a.logs.cluster = msg.cluster
		a.logs.client = msg.client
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
			return a, waitLogBatchCmd(msg.streamID, a.logs.streamCh)
		}
		return a, nil

	case logBatchMsg:
		if msg.streamID != a.logs.streamID {
			return a, nil
		}
		if len(msg.lines) > 0 {
			a.logs.appendLines(msg.lines)
		}
		if msg.closed {
			return a, nil
		}
		if a.logs.streamCh != nil {
			return a, waitLogBatchCmd(msg.streamID, a.logs.streamCh)
		}
		return a, nil

	case actionResultMsg:
		if msg.err != nil {
			a.setToast(msg.err.Error(), true)
			return a, nil
		}
		a.setToast(msg.msg, false)
		if a.activeKind == k8s.KindIR {
			return a, tea.Batch(a.fetchSnapshotCmd(), a.fetchIRScanCmd())
		}
		return a, tea.Batch(a.fetchSnapshotCmd(), a.fetchListCmd(a.activeKind))

	case execFinishedMsg:
		if msg.err != nil {
			a.setToast("Exec exited: "+msg.err.Error(), true)
		} else {
			a.setToast("Returned from container shell", false)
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

	case irScanLoadedMsg:
		if a.staleSeq(msg.seq) {
			return a, nil
		}
		a.loading = false
		a.ir.scanning = false
		if msg.err != nil {
			a.setToast("IR scan failed: "+msg.err.Error(), true)
			return a, nil
		}
		a.ir.setReport(msg.report)
		a.lastRefresh = time.Now()
		return a, nil

	case irHuntFinishedMsg:
		a.ir.hunting = false
		if msg.err != nil {
			a.setToast("Live Hunt failed: "+msg.err.Error(), true)
			return a, nil
		}
		a.ir.attachRuntime(msg.results, msg.summary)
		alerts := 0
		for _, r := range msg.results {
			alerts += len(r.Alerts)
		}
		a.setToast(fmt.Sprintf("Live Hunt done: %d target(s), %d alert(s)", len(msg.results), alerts), alerts > 0)
		return a, nil

	case editorFinishedMsg:
		defer os.Remove(msg.tempFile)
		if msg.err != nil {
			a.setToast("Editor error: "+msg.err.Error(), true)
			return a, nil
		}
		editedBytes, err := os.ReadFile(msg.tempFile)
		if err != nil {
			a.setToast("Failed to read edited file: "+err.Error(), true)
			return a, nil
		}
		edited := strings.TrimSpace(string(editedBytes))
		if edited == "" || edited == strings.TrimSpace(msg.origYAML) {
			a.setToast("No changes detected; skipped update", false)
			return a, nil
		}
		return a, func() tea.Msg {
			ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			defer cancel()
			if err := a.client.ApplyYAML(ctx, msg.kind, msg.namespace, msg.name, edited); err != nil {
				return actionResultMsg{err: err}
			}
			return actionResultMsg{msg: fmt.Sprintf("Updated %s/%s", msg.kind, msg.name)}
		}

	case tea.KeyMsg:
		return a.handleKey(msg)
	}
	return a, nil
}

func (a *App) handleKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	k := msg.String()

	if k == "ctrl+c" {
		a.cleanup()
		return a, tea.Quit
	}

	if a.modal.kind != modalNone {
		return a.handleModalKey(msg)
	}

	if a.mode == modeMain && a.activeKind == k8s.KindHealth && a.health.searching {
		return a.handleHealthSearchKey(msg)
	}
	if a.mode == modeMain && a.table.searching {
		return a.handleTableSearchKey(msg)
	}
	if a.mode == modeMain && a.table.sortSelecting {
		return a.handleTableSortKey(msg)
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

	switch k {
	case "?":
		a.modal.kind = modalHelp
		return a, nil
	case "q":
		if a.mode == modeMain {
			a.cleanup()
			return a, tea.Quit
		}
		return a, a.exitSubMode()
	}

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

func (a *App) exitSubMode() tea.Cmd {
	if a.mode == modeLogs {
		a.logs.stop()
	}
	if a.prevMode == modeDetail && a.mode != modeDetail {
		a.mode = modeDetail
		a.prevMode = modeMain
		return nil
	}
	a.mode = modeMain
	a.prevMode = modeMain
	if a.client != nil && time.Since(a.lastRefresh) >= a.refreshInterval && a.activeKind != k8s.KindIR {
		if isSnapshotBackedKind(a.activeKind) || a.activeKind == k8s.KindOverview || a.activeKind == k8s.KindHealth {
			return a.fetchSnapshotCmd()
		}
		return tea.Batch(a.fetchSnapshotCmd(), a.fetchListCmd(a.activeKind))
	}
	return nil
}

func (a *App) cleanup() {
	a.logs.stop()
}

func (a *App) mainSplitHeights(bodyH int) (topH, bottomH int) {
	if !a.quick.open || a.activeKind == k8s.KindOverview || a.activeKind == k8s.KindIR || bodyH < 16 {
		return bodyH, 0
	}
	bottomH = maxInt(bodyH*45/100, 9)
	topH = bodyH - bottomH
	if topH < 7 {
		topH = 7
		bottomH = maxInt(bodyH-topH, 6)
	}
	return topH, bottomH
}

func (a *App) syncQuickPaneCmd() tea.Cmd {
	if !a.quick.open {
		return nil
	}
	if a.activeKind == k8s.KindHealth {
		f := a.health.selected()
		if f == nil {
			return nil
		}
		if a.quick.matchesTarget(f.Kind, f.Namespace, f.Name) && a.quick.finding != nil && a.quick.finding.RuleID == f.RuleID {
			return nil
		}
		a.quick.openForFinding(f)
		return a.fetchDetailOptsCmd(f.Kind, f.Namespace, f.Name, false, true)
	}
	sel := a.table.selected()
	if sel == nil {
		return nil
	}
	if a.quick.matchesTarget(sel.Kind, sel.Namespace, sel.Name) {
		return nil
	}
	a.quick.openFor(sel.Kind, sel.Namespace, sel.Name)
	return a.fetchDetailOptsCmd(sel.Kind, sel.Namespace, sel.Name, false, true)
}

func (a *App) jumpToRelation(rel *k8s.ResourceRef) tea.Cmd {
	if rel == nil {
		return nil
	}
	a.quick.close()
	a.focus = focusMain
	// Resources not in sidebar (HPAs, PDBs, ResourceQuotas, LimitRanges, Webhooks) open directly in Detail view.
	if indexOfKind(rel.Kind) < 0 {
		a.loading = true
		return a.fetchDetailCmd(rel.Kind, rel.Namespace, rel.Name, false)
	}
	a.mode = modeMain
	a.prevMode = modeMain
	a.activeKind = rel.Kind
	a.sidebar.selectKind(rel.Kind)
	a.table.search = ""
	a.table.searching = false
	a.table.abnormalOnly = false
	a.table.resetSort()
	a.table.cursor = 0
	a.table.offset = 0
	a.table.setPendingSelect(rel.Namespace, rel.Name)
	if rel.Namespace != "" && a.namespace != "all" && a.namespace != rel.Namespace {
		a.namespace = rel.Namespace
	}
	target := rel.Name
	if rel.Namespace != "" {
		target = rel.Namespace + "/" + rel.Name
	}
	a.setToast(fmt.Sprintf("Jumped to %s: %s", rel.Kind.DisplayName(), target), false)
	a.table.list = nil
	a.loading = true
	return a.fetchListCmd(rel.Kind)
}

func (a *App) toggleQuickPane() tea.Cmd {
	if a.quick.open {
		a.quick.close()
		if a.focus == focusQuick {
			a.focus = focusMain
		}
		return nil
	}
	if a.activeKind == k8s.KindHealth {
		f := a.health.selected()
		if f == nil {
			return nil
		}
		a.quick.openForFinding(f)
		return a.fetchDetailOptsCmd(f.Kind, f.Namespace, f.Name, false, true)
	}
	sel := a.table.selected()
	if sel == nil {
		return nil
	}
	a.quick.openFor(sel.Kind, sel.Namespace, sel.Name)
	return a.fetchDetailOptsCmd(sel.Kind, sel.Namespace, sel.Name, false, true)
}

func (a *App) handleMainViewKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	k := msg.String()
	_, _, bodyH := a.mainPaneDims()
	topH, _ := a.mainSplitHeights(bodyH)
	visRows := maxInt(topH-5, 4)

	switch k {
	case "1":
		return a, a.switchKind(k8s.KindOverview)
	case "2":
		return a, a.switchKind(k8s.KindHealth)
	case "0":
		return a, a.switchKind(k8s.KindIR)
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
		if a.sidebar.collapsed && a.focus == focusSidebar {
			a.focus = focusMain
		}
		return a, nil
	case "tab":
		switch a.focus {
		case focusMain:
			if a.quick.open && a.activeKind != k8s.KindOverview {
				a.focus = focusQuick
			} else if !a.sidebar.collapsed {
				a.focus = focusSidebar
			}
		case focusQuick:
			if !a.sidebar.collapsed {
				a.focus = focusSidebar
			} else {
				a.focus = focusMain
			}
		default:
			a.focus = focusMain
		}
		return a, nil
	case "n":
		opts := append([]string{"all"}, a.namespaces...)
		a.modal.openSelect(modalSelectNamespace, "Switch Namespace", opts, a.namespace)
		return a, nil
	case "c":
		if a.client != nil {
			a.modal.openSelect(modalSelectContext, "Switch Kubernetes Context", a.client.Contexts(), a.client.CurrentContext())
		}
		return a, nil
	case "r":
		a.loading = true
		if a.activeKind == k8s.KindIR {
			a.setToast("Rescanning IR security posture...", false)
			return a, tea.Batch(a.fetchIRScanCmd(), a.fetchSnapshotCmd())
		}
		if a.activeKind == k8s.KindHealth {
			a.setToast("Refreshing full Tier 1 + Tier 2 diagnostics...", false)
			return a, tea.Batch(a.fetchDiagSnapshotCmd(), a.fetchNamespacesCmd())
		}
		a.setToast("Refreshing cluster data...", false)
		return a, tea.Batch(a.fetchSnapshotCmd(), a.fetchListCmd(a.activeKind), a.fetchNamespacesCmd())
	}

	if a.focus == focusQuick {
		switch k {
		case " ", "esc":
			a.quick.close()
			a.focus = focusMain
			return a, nil
		case "left", "h":
			a.quick.activeSide = 0
			return a, nil
		case "right", "l":
			a.quick.activeSide = 1
			return a, nil
		case "up", "k":
			if a.quick.activeSide == 1 {
				a.quick.moveRel(-1)
				return a, nil
			}
			var cmd tea.Cmd
			a.quick.leftVP, cmd = a.quick.leftVP.Update(msg)
			return a, cmd
		case "down", "j":
			if a.quick.activeSide == 1 {
				a.quick.moveRel(1)
				return a, nil
			}
			var cmd tea.Cmd
			a.quick.leftVP, cmd = a.quick.leftVP.Update(msg)
			return a, cmd
		case "g":
			if a.quick.activeSide == 1 {
				a.quick.relCursor = 0
				a.quick.relOffset = 0
			} else {
				a.quick.leftVP.GotoTop()
			}
			return a, nil
		case "G":
			if a.quick.activeSide == 1 && len(a.quick.effectiveRelations()) > 0 {
				a.quick.relCursor = len(a.quick.effectiveRelations()) - 1
			} else {
				a.quick.leftVP.GotoBottom()
			}
			return a, nil
		case "enter":
			if a.quick.activeSide == 1 {
				if rel := a.quick.selectedRelation(); rel != nil {
					return a, a.jumpToRelation(rel)
				}
				return a, nil
			}
			if d := a.quick.detail; d != nil {
				var findings []diag.Finding
				if a.report != nil {
					findings = a.report.Findings
				}
				a.prevMode = modeMain
				a.mode = modeDetail
				a.detail.setDetail(d, findings)
			}
			return a, nil
		case "d":
			if d := a.quick.detail; d != nil {
				var findings []diag.Finding
				if a.report != nil {
					findings = a.report.Findings
				}
				a.prevMode = modeMain
				a.mode = modeDetail
				a.detail.setDetail(d, findings)
			}
			return a, nil
		case "L":
			if d := a.quick.detail; d != nil && d.Kind.SupportsLogs() {
				return a, a.fetchContainersCmd(d.Kind, d.Namespace, d.Name, false)
			}
			return a, nil
		case "y":
			if d := a.quick.detail; d != nil {
				a.prevMode = modeMain
				a.mode = modeYAML
				a.yaml.setObject(d.Kind, d.Namespace, d.Name, d.RawObject)
				a.yaml.resize(a.width, maxInt(a.height-3, 8))
			}
			return a, nil
		default:
			if a.quick.activeSide == 0 {
				var cmd tea.Cmd
				a.quick.leftVP, cmd = a.quick.leftVP.Update(msg)
				return a, cmd
			}
			return a, nil
		}
	}

	if a.focus == focusSidebar {
		switch k {
		case "up", "k":
			kind := a.sidebar.move(-1)
			return a, a.switchKind(kind)
		case "down", "j":
			kind := a.sidebar.move(1)
			return a, a.switchKind(kind)
		case "enter", "right", "l":
			a.focus = focusMain
			return a, a.switchKind(a.sidebar.currentKind())
		}
		return a, nil
	}

	if a.activeKind == k8s.KindIR {
		return a.handleIRViewKey(msg, topH)
	}
	if a.activeKind == k8s.KindHealth {
		return a.handleHealthViewKey(msg, topH)
	}

	switch k {
	case "left", "h":
		if !a.sidebar.collapsed {
			a.focus = focusSidebar
		}
		return a, nil
	case "right":
		a.focus = focusMain
		return a, nil
	}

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

	// Main pane: Resource table
	switch k {
	case "up", "k":
		a.table.move(-1, visRows)
		return a, a.syncQuickPaneCmd()
	case "down", "j":
		a.table.move(1, visRows)
		return a, a.syncQuickPaneCmd()
	case "pgup", "ctrl+u":
		a.table.move(-visRows/2, visRows)
		return a, a.syncQuickPaneCmd()
	case "pgdown":
		a.table.move(visRows/2, visRows)
		return a, a.syncQuickPaneCmd()
	case "ctrl+d":
		return a.promptDeleteSelected()
	case "g":
		a.table.gotoTop()
		return a, a.syncQuickPaneCmd()
	case "G":
		a.table.gotoBottom(visRows)
		return a, a.syncQuickPaneCmd()
	case "S":
		if a.table.list != nil && len(a.table.list.Columns) > 0 {
			a.table.enterSortMode()
		}
	case "O":
		if lbl := a.table.toggleSortOrder(); lbl != "" {
			a.setToast("Sort order: "+lbl, false)
		}
	case "/":
		a.table.searching = true
	case "esc":
		if a.table.search != "" || a.table.abnormalOnly {
			a.table.search = ""
			a.table.abnormalOnly = false
			a.table.applyFilter()
		} else if a.quick.open {
			a.quick.close()
		}
	case "!":
		a.table.abnormalOnly = !a.table.abnormalOnly
		a.table.applyFilter()
	case " ":
		return a, a.toggleQuickPane()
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
	case "l", "L":
		if sel := a.table.selected(); sel != nil {
			if !sel.Kind.SupportsLogs() {
				a.setToast("Logs are supported for Pods, Deployments, StatefulSets, and DaemonSets", true)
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
			a.modal.openConfirm("Confirm Rollout Restart", confirmAction{
				actionType: "restart",
				kind:       sel.Kind,
				namespace:  sel.Namespace,
				name:       sel.Name,
				message:    fmt.Sprintf("Trigger rollout restart for %s %s/%s?", sel.Kind, sel.Namespace, sel.Name),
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
			title := "Confirm Node Cordon"
			desc := fmt.Sprintf("Mark node %s unschedulable (existing pods remain running)?", sel.Name)
			if isCordoned {
				act = "uncordon"
				title = "Confirm Node Uncordon"
				desc = fmt.Sprintf("Restore scheduling on node %s?", sel.Name)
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
		a.setToast("Protected: cannot delete "+string(sel.Kind), true)
		return a, nil
	}
	if a.isReadOnlyBlocked() {
		return a, nil
	}
	target := sel.Name
	if sel.Namespace != "" {
		target = sel.Namespace + "/" + sel.Name
	}
	a.modal.openConfirm("Confirm Resource Deletion", confirmAction{
		actionType: "delete",
		kind:       sel.Kind,
		namespace:  sel.Namespace,
		name:       sel.Name,
		message:    fmt.Sprintf("Permanently delete %s [%s]? This action cannot be undone.", sel.Kind.DisplayName(), target),
	})
	return a, nil
}

func (a *App) switchKind(kind k8s.ResourceKind) tea.Cmd {
	if a.activeKind == kind && a.table.list != nil && kind != k8s.KindOverview && kind != k8s.KindHealth {
		return nil
	}
	a.activeKind = kind
	a.sidebar.selectKind(kind)
	a.quick.close()
	if a.focus == focusQuick {
		a.focus = focusMain
	}
	a.table.search = ""
	a.table.searching = false
	a.table.abnormalOnly = false
	a.table.resetSort()
	a.table.cursor = 0
	a.table.offset = 0
	a.overviewScr = 0
	if kind == k8s.KindOverview {
		return a.fetchSnapshotCmd()
	}
	if kind == k8s.KindHealth {
		if a.diagSnapshot == nil || !a.diagSnapshot.Tier2Loaded || time.Since(a.diagTier2At) >= 30*time.Second {
			return a.fetchDiagSnapshotCmd()
		}
		return a.fetchSnapshotCmd()
	}
	if kind == k8s.KindIR {
		a.loading = true
		return a.fetchIRScanCmd()
	}
	if list, ok := k8s.BuildListFromSnapshot(a.snapshot, kind, a.namespace); ok {
		a.table.setData(list)
		return nil
	}
	a.table.list = nil
	a.loading = true
	return a.fetchListCmd(kind)
}

func (a *App) handleHealthViewKey(msg tea.KeyMsg, paneH int) (tea.Model, tea.Cmd) {
	k := msg.String()
	visRows := maxInt(paneH-12, 4)

	switch k {
	case "left", "h", "shift+tab":
		if a.health.activeTab == healthTabFindings && !a.sidebar.collapsed {
			a.focus = focusSidebar
			return a, nil
		}
		a.health.nextTab(-1)
		return a, nil
	case "right", "l":
		a.health.nextTab(1)
		return a, nil
	case "up", "k":
		a.health.move(-1, visRows)
		return a, a.syncQuickPaneCmd()
	case "down", "j":
		a.health.move(1, visRows)
		return a, a.syncQuickPaneCmd()
	case "pgup", "ctrl+u":
		a.health.move(-maxInt(visRows/2, 1), visRows)
		return a, a.syncQuickPaneCmd()
	case "pgdown":
		a.health.move(maxInt(visRows/2, 1), visRows)
		return a, a.syncQuickPaneCmd()
	case "g":
		a.health.gotoTop()
		return a, a.syncQuickPaneCmd()
	case "G":
		a.health.gotoBottom(visRows)
		return a, a.syncQuickPaneCmd()
	case "/":
		a.health.activeTab = healthTabFindings
		a.health.searching = true
		return a, nil
	case "f":
		a.health.activeTab = healthTabFindings
		lbl := a.health.cycleSeverityFilter()
		a.setToast("Severity filter -> "+lbl, false)
		return a, nil
	case "p":
		a.health.activeTab = healthTabFindings
		lbl := a.health.cyclePillarFilter()
		a.setToast("Pillar filter -> "+lbl, false)
		return a, nil
	case "P":
		prof := a.health.cycleProfile()
		a.reanalyzeLocal()
		a.setToast("Diagnostic profile -> "+strings.ToUpper(string(prof)), false)
		return a, nil
	case "esc":
		if a.health.search != "" || a.health.sevFilter != 0 || a.health.pillarFilter != 0 {
			a.health.search = ""
			a.health.sevFilter = 0
			a.health.pillarFilter = 0
			a.health.applyFilter()
			a.setToast("Cleared Health view filters", false)
			return a, nil
		}
		if a.quick.open {
			a.quick.close()
		}
		return a, nil
	case " ":
		return a, a.toggleQuickPane()
	case "enter", "d":
		if ref := a.health.selectedJumpTarget(); ref != nil && ref.Name != "" {
			a.loading = true
			return a, a.fetchDetailCmd(ref.Kind, ref.Namespace, ref.Name, false)
		}
		return a, nil
	case "y":
		if ref := a.health.selectedJumpTarget(); ref != nil && ref.Name != "" {
			a.loading = true
			return a, a.fetchDetailCmd(ref.Kind, ref.Namespace, ref.Name, true)
		}
		return a, nil
	case "J":
		if f := a.health.selected(); f != nil {
			a.modal.openHealthJump(f)
			return a, nil
		}
		a.setToast("No finding selected", true)
		return a, nil
	case "L":
		if f := a.health.selected(); f != nil && f.Kind.SupportsLogs() {
			return a, a.fetchContainersForClusterWithPreferredCmd("", f.Kind, f.Namespace, f.Name, f.Container, false)
		}
		a.setToast("Selected finding does not support logs", true)
		return a, nil
	case "i":
		if f := a.health.selected(); f != nil {
			a.modal.openHealthIgnore(f)
			return a, nil
		}
		a.setToast("Select a finding to generate ignore rule or mute", true)
		return a, nil
	case "E":
		if a.report == nil {
			a.setToast("No diagnostic report available to export yet", true)
			return a, nil
		}
		a.modal.openHealthExport()
		return a, nil
	case "X":
		return a.triggerHealthExplain()
	}
	return a, nil
}

func (a *App) handleHealthSearchKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.Type {
	case tea.KeyEnter:
		a.health.searching = false
	case tea.KeyEsc:
		a.health.searching = false
		a.health.search = ""
		a.health.applyFilter()
	case tea.KeyBackspace:
		if len(a.health.search) > 0 {
			rs := []rune(a.health.search)
			a.health.search = string(rs[:len(rs)-1])
			a.health.applyFilter()
		}
	case tea.KeyRunes, tea.KeySpace:
		a.health.search += msg.String()
		a.health.applyFilter()
	}
	return a, nil
}

func (a *App) triggerHealthExplain() (tea.Model, tea.Cmd) {
	f := a.health.selected()
	if f == nil {
		a.setToast("Select a finding to explain", true)
		return a, nil
	}
	if f.Explanation != nil && f.Explanation.Summary != "" {
		a.modal.openHealthExplain(f, false, formatExplanationForModal(f.Explanation), "")
		return a, nil
	}
	if a.diagConfig == nil || !a.diagConfig.Explain.Enabled {
		a.modal.openHealthExplain(f, false, "",
			"AI Root-Cause Explain is disabled by default (zero external requests). "+
				"To enable, configure explain.enabled=true, explain.endpoint, and explain.model in .k666s-diag.yaml, "+
				"or preview anonymized prompts with: k666s doctor --explain --explain-dry-run")
		return a, nil
	}
	expCfg := explain.ConfigFromDiag(a.diagConfig.Explain, a.diagConfig.ExplainAnonymize())
	explainer, err := explain.NewExplainer(expCfg)
	if err != nil {
		a.modal.openHealthExplain(f, false, "", "AI Explain configuration error: "+err.Error())
		return a, nil
	}
	findingCopy := *f
	a.modal.openHealthExplain(f, true, "", "")
	return a, func() tea.Msg {
		timeout := expCfg.Timeout
		if timeout <= 0 {
			timeout = 25 * time.Second
		}
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		res, err := explainer.Explain(ctx, findingCopy)
		return healthExplainLoadedMsg{
			ruleID:   findingCopy.RuleID,
			targetID: findingCopy.TargetID(),
			exp:      res,
			err:      err,
		}
	}
}

func formatExplanationForModal(exp *diag.AIExplanation) string {
	if exp == nil {
		return ""
	}
	var b strings.Builder
	meta := fmt.Sprintf("Provider: %s | Model: %s | Anonymized: %v", exp.Provider, exp.Model, exp.Anonymized)
	if exp.Cached {
		meta += " (cached)"
	}
	b.WriteString(meta + "\n\n")
	b.WriteString("Summary:\n" + exp.Summary + "\n")
	if len(exp.Steps) > 0 {
		b.WriteString("\nRecommended Steps:\n")
		for i, st := range exp.Steps {
			b.WriteString(fmt.Sprintf("%d. %s\n", i+1, st))
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

func (a *App) handleIRViewKey(msg tea.KeyMsg, paneH int) (tea.Model, tea.Cmd) {
	k := msg.String()
	visRows := maxInt(paneH-12, 4)
	switch k {
	case "left", "h", "shift+tab":
		a.ir.nextTab(-1)
		return a, nil
	case "right", "l":
		a.ir.nextTab(1)
		return a, nil
	case "up", "k":
		a.ir.move(-1, visRows)
		return a, nil
	case "down", "j":
		a.ir.move(1, visRows)
		return a, nil
	case "W":
		lbl := a.ir.cycleWindow()
		a.setToast("IR timeline window -> "+lbl, false)
		return a, a.fetchIRScanCmd()
	case "H":
		a.modal.openIRHunt(defaultProbeImage())
		return a, nil
	case "M":
		if a.client != nil {
			active := a.ir.selectedCtxs
			if len(active) == 0 {
				active = []string{a.client.CurrentContext()}
			}
			a.modal.openIRClusters(a.client.Contexts(), active)
		} else {
			a.modal.openIRClusters([]string{"offline"}, []string{"offline"})
		}
		return a, nil
	case "E":
		if a.ir.report == nil {
			a.setToast("No IR report available to export yet", true)
			return a, nil
		}
		outPath, err := ir.ExportReport(a.ir.report, "md", "")
		if err != nil {
			a.setToast("Export failed: "+err.Error(), true)
		} else {
			a.setToast("Exported IR report -> ./"+outPath, false)
		}
		return a, nil
	case "B":
		cluster, ns, pod, ok := a.ir.selectedPodTarget()
		if !ok {
			a.setToast("Select a Pod finding/event to collect a forensic Evidence Bundle", true)
			return a, nil
		}
		if a.client == nil {
			a.setToast("Offline mode: cannot collect evidence", true)
			return a, nil
		}
		a.setToast(fmt.Sprintf("Collecting evidence bundle for %s/%s...", ns, pod), false)
		return a, func() tea.Msg {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			targetClient, cerr := a.resolveClusterClient(cluster)
			if cerr != nil {
				return actionResultMsg{err: cerr}
			}
			man, err := ir.CollectPodEvidence(ctx, targetClient, ns, pod, "ir-evidence")
			if err != nil {
				return actionResultMsg{err: err}
			}
			return actionResultMsg{msg: fmt.Sprintf("Evidence saved (%d files + SHA256SUMS) -> %s", len(man.Files), man.BundleDir)}
		}
	case "Q":
		if a.isReadOnlyBlocked() {
			return a, nil
		}
		cluster, ns, pod, ok := a.ir.selectedPodTarget()
		if !ok {
			a.setToast("Select a Pod finding/target to Quarantine or Unquarantine", true)
			return a, nil
		}
		clusterTag := ""
		if cluster != "" {
			clusterTag = "[" + cluster + "] "
		}
		if a.ir.isPodQuarantined(cluster, ns, pod) {
			a.modal.openConfirm("Confirm Unquarantine Pod", confirmAction{
				actionType: "unquarantine",
				cluster:    cluster,
				kind:       k8s.KindPods,
				namespace:  ns,
				name:       pod,
				message:    fmt.Sprintf("Remove quarantine label and deny-all NetworkPolicy from %s%s/%s?", clusterTag, ns, pod),
			})
		} else {
			a.modal.openConfirm("Confirm Quarantine Pod", confirmAction{
				actionType: "quarantine",
				cluster:    cluster,
				kind:       k8s.KindPods,
				namespace:  ns,
				name:       pod,
				message:    fmt.Sprintf("Isolate Pod %s%s/%s with deny-all Ingress+Egress NetworkPolicy (keeps Pod alive for forensics)?", clusterTag, ns, pod),
			})
		}
		return a, nil
	case "L":
		cluster, ref := a.ir.selectedJumpTarget()
		if ref != nil && ref.Kind.SupportsLogs() && ref.Name != "" {
			return a, a.fetchContainersForClusterCmd(cluster, ref.Kind, ref.Namespace, ref.Name, false)
		}
		a.setToast("Selected IR item does not support logs", true)
		return a, nil
	case "enter":
		cluster, ref := a.ir.selectedJumpTarget()
		if ref == nil || ref.Name == "" {
			return a, nil
		}
		if a.client != nil && cluster != "" && cluster != a.client.CurrentContext() {
			a.loading = true
			a.setToast("Switching context to "+cluster+"...", false)
			return a, a.switchContextCmd(cluster, ref)
		}
		return a, a.jumpToRelation(ref)
	}
	return a, nil
}

func (a *App) handleDetailViewKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	k := msg.String()
	switch k {
	case "esc":
		return a, a.exitSubMode()
	case "tab", "right", "l":
		a.detail.nextTab(1)
		return a, nil
	case "shift+tab", "left", "h":
		a.detail.nextTab(-1)
		return a, nil
	case "L":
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
			if a.detail.detail != nil && len(a.detail.detail.ConfigEntries) > 0 {
				a.detail.configKeyIdx = (a.detail.configKeyIdx + 1) % len(a.detail.detail.ConfigEntries)
				if a.detail.vpReady {
					a.detail.vp.GotoTop()
				}
			}
		case "k", "up":
			if a.detail.detail != nil && len(a.detail.detail.ConfigEntries) > 0 {
				n := len(a.detail.detail.ConfigEntries)
				a.detail.configKeyIdx = (a.detail.configKeyIdx - 1 + n) % n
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
			if a.detail.detail != nil && len(a.detail.detail.Relations) > 0 {
				a.detail.relationIdx = (a.detail.relationIdx + 1) % len(a.detail.detail.Relations)
			}
		case "k", "up":
			if a.detail.detail != nil && len(a.detail.detail.Relations) > 0 {
				n := len(a.detail.detail.Relations)
				a.detail.relationIdx = (a.detail.relationIdx - 1 + n) % n
			}
		case "enter":
			if rel := a.detail.selectedRelation(); rel != nil {
				return a, a.jumpToRelation(rel)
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
			a.logs.rebuildContent()
			return a, nil
		}
		return a, a.exitSubMode()
	// Pagination keys (hjkl: h=prev page, l=next page)
	case "left", "h", "pgup", "[", "b":
		a.logs.prevPage()
		return a, nil
	case "right", "l", "pgdown", "]", " ":
		a.logs.nextPage()
		return a, nil
	case "g":
		a.logs.firstPage()
		return a, nil
	case "G":
		a.logs.lastPage()
		return a, nil
	// Highlight search & match jump
	case "/":
		a.logs.searching = true
		return a, nil
	case "n":
		a.logs.jumpMatch(1)
		return a, nil
	case "N":
		a.logs.jumpMatch(-1)
		return a, nil
	// Stream & formatting controls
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
	case "J":
		a.logs.prettyJSON = !a.logs.prettyJSON
		a.logs.rebuildContent()
		return a, nil
	case "w":
		a.logs.wrap = !a.logs.wrap
		a.logs.rebuildContent()
		return a, nil
	case "S":
		fname, err := a.logs.exportToFile()
		if err != nil {
			a.setToast("Export failed: "+err.Error(), true)
		} else {
			a.setToast("Saved logs to ./"+fname, false)
		}
		return a, nil
	default:
		if k == "up" || k == "k" {
			a.logs.autoScroll = false
		}
		var cmd tea.Cmd
		a.logs.vp, cmd = a.logs.vp.Update(msg)
		if a.logs.vp.AtBottom() && a.logs.follow {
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
		return a, a.exitSubMode()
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

func (a *App) handleTableSortKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "left", "h":
		a.table.moveSortCursor(-1)
	case "right", "l":
		a.table.moveSortCursor(1)
	case " ":
		if lbl := a.table.applySortAtCursor(); lbl != "" {
			a.setToast("Sorted by "+lbl, false)
		}
	case "enter", "esc", "S", "s":
		a.table.sortSelecting = false
	}
	return a, nil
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
		a.logs.matchIdx = -1
		if len(a.logs.matchLines) > 0 {
			a.logs.jumpMatch(1)
		}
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
			opts := a.modal.filteredOptions()
			if len(opts) > 0 {
				a.modal.cursor = (a.modal.cursor - 1 + len(opts)) % len(opts)
			}
		case tea.KeyDown:
			opts := a.modal.filteredOptions()
			if len(opts) > 0 {
				a.modal.cursor = (a.modal.cursor + 1) % len(opts)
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
				a.bumpScope()
				a.namespace = chosen
				a.snapshot = nil
				a.diagSnapshot = nil
				a.diagTier2At = time.Time{}
				a.health.tier2Loaded = false
				a.health.tier2Loading = false
				a.setToast("Switched namespace -> "+chosen, false)
				a.loading = true
				if a.activeKind == k8s.KindIR {
					return a, tea.Batch(a.fetchSnapshotCmd(), a.fetchIRScanCmd())
				}
				if a.activeKind == k8s.KindHealth {
					return a, a.fetchDiagSnapshotCmd()
				}
				cmds := []tea.Cmd{a.fetchSnapshotCmd()}
				if !isSnapshotBackedKind(a.activeKind) {
					cmds = append(cmds, a.fetchListCmd(a.activeKind))
				}
				return a, tea.Batch(cmds...)
			case modalSelectContext:
				if a.client != nil {
					a.loading = true
					a.setToast("Switching context -> "+chosen+"...", false)
					return a, a.switchContextCmd(chosen, nil)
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
				a.modal.inputErr = "Enter a valid non-negative integer"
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
				return actionResultMsg{msg: fmt.Sprintf("Scaled %s/%s to %d replicas", ns, name, v)}
			}
		case tea.KeyRunes:
			for _, r := range msg.Runes {
				if r >= '0' && r <= '9' {
					a.modal.input += string(r)
				}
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
				a.modal.inputErr = "ServiceAccount name cannot be empty"
				return a, nil
			}
			a.modal.close()
			return a, func() tea.Msg {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				if err := a.client.CreateServiceAccount(ctx, ns, name); err != nil {
					return actionResultMsg{err: err}
				}
				return actionResultMsg{msg: fmt.Sprintf("Created ServiceAccount %s/%s", ns, name)}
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
				a.modal.inputErr = "Enter role and scope, e.g.: ClusterRole/view default"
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
				return actionResultMsg{msg: fmt.Sprintf("Bound %s -> %s/%s", created, saNS, saName)}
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
				a.modal.inputErr = "Format: <verb> <resource> [namespace], e.g.: get pods default"
				return a, nil
			}
			verb, resource := fields[0], fields[1]
			targetNS := ""
			if len(fields) >= 3 {
				targetNS = fields[2]
			}
			saNS, saName := a.modal.targetNS, a.modal.targetName
			if a.client == nil {
				a.modal.inputErr = "Offline mode: cannot run SubjectAccessReview"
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
					a.modal.inputErr = "Export failed: " + err.Error()
					return a, nil
				}
				a.modal.close()
				a.setToast("Exported kubeconfig -> ./"+fname, false)
			}
		}
		return a, nil

	case modalIRHunt:
		switch msg.Type {
		case tea.KeyEsc:
			a.modal.close()
		case tea.KeyDown:
			a.modal.irHuntMode = (a.modal.irHuntMode + 1) % 3
			if a.modal.irHuntMode != 2 {
				a.modal.irHuntFocus = 0
			}
			a.modal.inputErr = ""
		case tea.KeyUp:
			a.modal.irHuntMode = (a.modal.irHuntMode + 2) % 3
			if a.modal.irHuntMode != 2 {
				a.modal.irHuntFocus = 0
			}
			a.modal.inputErr = ""
		case tea.KeyTab, tea.KeyShiftTab:
			if a.modal.irHuntMode == 2 {
				a.modal.irHuntFocus = (a.modal.irHuntFocus + 1) % 2
			} else {
				a.modal.irHuntMode = (a.modal.irHuntMode + 1) % 3
			}
			a.modal.inputErr = ""
		case tea.KeyBackspace:
			if a.modal.irHuntMode == 2 && a.modal.irHuntFocus == 1 {
				if len(a.modal.irProbeImage) > 0 {
					rs := []rune(a.modal.irProbeImage)
					a.modal.irProbeImage = string(rs[:len(rs)-1])
				}
			} else if len(a.modal.input) > 0 {
				rs := []rune(a.modal.input)
				a.modal.input = string(rs[:len(rs)-1])
			}
		case tea.KeyEnter:
			mode := a.modal.irHuntMode
			iocRaw := a.modal.input
			probeImg := strings.TrimSpace(a.modal.irProbeImage)
			if mode == 2 && a.client != nil && a.client.ReadOnly() {
				a.modal.inputErr = k8s.ErrReadOnly.Error()
				return a, nil
			}
			if mode == 2 && probeImg == "" {
				a.modal.inputErr = "Trusted probe image cannot be empty (e.g. busybox:1.36)"
				return a, nil
			}
			a.modal.close()
			a.ir.activeTab = irTabLiveHunt
			a.setToast("Starting concurrent Live Runtime Hunt...", false)
			return a, a.runIRHuntCmd(mode, iocRaw, probeImg)
		case tea.KeyRunes, tea.KeySpace:
			if a.modal.irHuntMode == 2 && a.modal.irHuntFocus == 1 {
				if msg.Type == tea.KeyRunes {
					a.modal.irProbeImage += msg.String()
				}
			} else {
				a.modal.input += msg.String()
			}
		}
		return a, nil

	case modalIRClusters:
		switch k {
		case "esc":
			a.modal.close()
		case "up", "k":
			if len(a.modal.options) > 0 {
				a.modal.cursor = (a.modal.cursor - 1 + len(a.modal.options)) % len(a.modal.options)
			}
		case "down", "j":
			if len(a.modal.options) > 0 {
				a.modal.cursor = (a.modal.cursor + 1) % len(a.modal.options)
			}
		case " ":
			if a.modal.cursor >= 0 && a.modal.cursor < len(a.modal.options) {
				opt := a.modal.options[a.modal.cursor]
				a.modal.irSelectedCtxs[opt] = !a.modal.irSelectedCtxs[opt]
			}
		case "a", "A":
			allOn := true
			for _, o := range a.modal.options {
				if !a.modal.irSelectedCtxs[o] {
					allOn = false
					break
				}
			}
			for _, o := range a.modal.options {
				a.modal.irSelectedCtxs[o] = !allOn
			}
		case "enter":
			var chosen []string
			for _, o := range a.modal.options {
				if a.modal.irSelectedCtxs[o] {
					chosen = append(chosen, o)
				}
			}
			sort.Strings(chosen)
			a.ir.selectedCtxs = chosen
			a.modal.close()
			if len(chosen) > 0 {
				a.setToast(fmt.Sprintf("IR cluster scope -> %d cluster(s)", len(chosen)), false)
			} else {
				a.setToast("IR cluster scope -> current context", false)
			}
			return a, a.fetchIRScanCmd()
		}
		return a, nil

	case modalHealthExport:
		switch k {
		case "esc":
			a.modal.close()
		case "up", "k":
			if len(a.modal.options) > 0 {
				a.modal.cursor = (a.modal.cursor - 1 + len(a.modal.options)) % len(a.modal.options)
			}
		case "down", "j":
			if len(a.modal.options) > 0 {
				a.modal.cursor = (a.modal.cursor + 1) % len(a.modal.options)
			}
		case "enter":
			formats := []string{"md", "json", "html", "sarif", "junit"}
			idx := a.modal.cursor
			if idx < 0 || idx >= len(formats) {
				idx = 0
			}
			chosenFmt := formats[idx]
			a.modal.close()
			if a.report == nil {
				a.setToast("No diagnostic report available", true)
				return a, nil
			}
			multi := diag.WrapSingleReport(a.report)
			saved, err := diagfmt.ExportToFile(multi, chosenFmt, "", diagfmt.FormatOptions{ShowSuppressed: true})
			if err != nil {
				a.setToast("Export failed: "+err.Error(), true)
			} else {
				a.setToast("Exported diagnostics ("+chosenFmt+") -> ./"+saved, false)
			}
		}
		return a, nil

	case modalHealthJump:
		switch k {
		case "esc":
			a.modal.close()
		case "up", "k":
			if len(a.modal.healthRefs) > 0 {
				a.modal.cursor = (a.modal.cursor - 1 + len(a.modal.healthRefs)) % len(a.modal.healthRefs)
			}
		case "down", "j":
			if len(a.modal.healthRefs) > 0 {
				a.modal.cursor = (a.modal.cursor + 1) % len(a.modal.healthRefs)
			}
		case "enter":
			if a.modal.cursor >= 0 && a.modal.cursor < len(a.modal.healthRefs) {
				ref := a.modal.healthRefs[a.modal.cursor]
				a.modal.close()
				a.loading = true
				return a, a.fetchDetailCmd(ref.Kind, ref.Namespace, ref.Name, false)
			}
			a.modal.close()
		}
		return a, nil

	case modalHealthIgnore:
		switch k {
		case "esc", "q":
			a.modal.close()
		case "enter":
			f := a.modal.healthFinding
			a.modal.close()
			if f != nil {
				ex := diag.ExcludeRule{
					Name:   fmt.Sprintf("session-mute-%s-%s", strings.ToLower(f.RuleID), f.Name),
					Kinds:  []string{string(f.Kind)},
					Names:  []string{f.Name},
					Rules:  []string{f.RuleID},
					Reason: "Muted in current TUI session",
				}
				if f.Namespace != "" {
					ex.Namespaces = []string{f.Namespace}
				}
				a.diagSessionExcludes = append(a.diagSessionExcludes, ex)
				if a.diagSnapshot != nil || a.snapshot != nil {
					a.reanalyzeLocal()
				}
				a.setToast(fmt.Sprintf("Muted %s on %s for this session", f.RuleID, f.TargetID()), false)
			}
		}
		return a, nil

	case modalHealthExplain:
		if k == "esc" || k == "enter" || k == "q" {
			a.modal.close()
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
			return actionResultMsg{msg: fmt.Sprintf("Deleted %s %s", act.kind, act.name)}
		case "restart":
			if err := a.client.RolloutRestart(ctx, act.kind, act.namespace, act.name); err != nil {
				return actionResultMsg{err: err}
			}
			return actionResultMsg{msg: fmt.Sprintf("Triggered rollout restart for %s/%s", act.namespace, act.name)}
		case "cordon":
			if err := a.client.SetNodeUnschedulable(ctx, act.name, true); err != nil {
				return actionResultMsg{err: err}
			}
			return actionResultMsg{msg: fmt.Sprintf("Cordoned node %s", act.name)}
		case "uncordon":
			if err := a.client.SetNodeUnschedulable(ctx, act.name, false); err != nil {
				return actionResultMsg{err: err}
			}
			return actionResultMsg{msg: fmt.Sprintf("Uncordoned node %s", act.name)}
		case "quarantine":
			targetClient, cerr := a.resolveClusterClient(act.cluster)
			if cerr != nil {
				return actionResultMsg{err: cerr}
			}
			res, err := targetClient.QuarantinePod(ctx, act.namespace, act.name)
			if err != nil {
				return actionResultMsg{err: err}
			}
			msg := fmt.Sprintf("Quarantined %s/%s (NetworkPolicy/%s)", res.Namespace, res.PodName, res.PolicyName)
			if act.cluster != "" {
				msg = "[" + act.cluster + "] " + msg
			}
			if res.CNIWarning != "" {
				msg += " | WARN: " + res.CNIWarning
			}
			return actionResultMsg{msg: msg}
		case "unquarantine":
			targetClient, cerr := a.resolveClusterClient(act.cluster)
			if cerr != nil {
				return actionResultMsg{err: cerr}
			}
			if err := targetClient.UnquarantinePod(ctx, act.namespace, act.name); err != nil {
				return actionResultMsg{err: err}
			}
			msg := fmt.Sprintf("Unquarantined %s/%s", act.namespace, act.name)
			if act.cluster != "" {
				msg = "[" + act.cluster + "] " + msg
			}
			return actionResultMsg{msg: msg}
		default:
			return actionResultMsg{err: fmt.Errorf("unknown action: %s", act.actionType)}
		}
	}
}

func (a *App) issueSATokenCmd(ns, name string) tea.Cmd {
	if a.client == nil {
		return nil
	}
	a.setToast(fmt.Sprintf("Issuing short-lived token for %s/%s...", ns, name), false)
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
	editorParts := parseEditorCommand(os.Getenv("EDITOR"))
	safeName := sanitizeTempToken(name)
	tmp, err := os.CreateTemp("", fmt.Sprintf("k666s-%s-%s-*.yaml", sanitizeTempToken(string(kind)), safeName))
	if err != nil {
		a.setToast("Failed to create temp file: "+err.Error(), true)
		return nil
	}
	if yamlContent == "" && a.detail.detail != nil {
		yamlContent, _ = format.RenderObjectYAML(a.detail.detail.RawObject, true)
	}
	_, _ = tmp.WriteString(yamlContent)
	_ = tmp.Close()

	args := append(editorParts[1:], tmp.Name())
	c := exec.Command(editorParts[0], args...)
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
		return styleWarn.Render("Terminal window too small; please resize to at least 40x12")
	}

	if a.modal.kind != modalNone {
		return a.modal.render(a.width, a.height)
	}

	ctxName, ver, readOnly := "offline", "", false
	if a.client != nil {
		ctxName = a.client.CurrentContext()
		ver = a.client.ServerVersion()
		readOnly = a.client.ReadOnly()
	}

	header := renderHeader(a.width, ctxName, ver, a.namespace, readOnly, a.snapshot, a.report, a.lastRefresh, a.loading)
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
		topH, bottomH := a.mainSplitHeights(bodyH)
		var mainPanel string
		switch a.activeKind {
		case k8s.KindOverview:
			mainPanel = renderOverview(mainW, bodyH, a.focus == focusMain, a.snapshot, a.report, a.overviewScr)
		case k8s.KindHealth:
			mainPanel = a.health.render(mainW, topH, a.focus == focusMain)
		case k8s.KindIR:
			mainPanel = a.ir.render(mainW, topH, a.focus == focusMain, ctxName)
		default:
			mainPanel = a.table.render(mainW, topH, a.focus == focusMain, a.activeKind, a.namespace)
		}
		if bottomH > 0 {
			quickPanel := a.quick.render(mainW, bottomH, a.focus == focusQuick)
			mainPanel = lipgloss.JoinVertical(lipgloss.Left, mainPanel, quickPanel)
		}
		if sideW > 0 {
			issues := 0
			if a.report != nil {
				issues = len(a.report.Findings)
			}
			sidePanel := a.sidebar.render(sideW, bodyH, a.focus == focusSidebar, a.activeKind, issues, a.ir.alertBadgeCount())
			body = lipgloss.JoinHorizontal(lipgloss.Top, sidePanel, mainPanel)
		} else {
			body = mainPanel
		}
	}

	curKind := a.activeKind
	if a.mode == modeDetail && a.detail.detail != nil {
		curKind = a.detail.detail.Kind
	}
	var hintPairs []keyPair
	if a.mode == modeMain && a.table.sortSelecting {
		hintPairs = []keyPair{
			{"<-/->", "Pick Column"},
			{"Space", "Sort / Flip ASC-DESC"},
			{"Enter/Esc", "Done"},
		}
	} else {
		hintPairs = hintsForContext(a.mode, curKind, a.detail.activeTab(), readOnly)
	}
	hints := renderKeyHints(hintPairs, a.width-4)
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
