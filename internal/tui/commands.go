package tui

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/yaml"
	"k666s/internal/config"
	"k666s/internal/diag"
	"k666s/internal/diag/explain"
	diagfmt "k666s/internal/diag/format"
	"k666s/internal/format"
	"k666s/internal/ir"
	"k666s/internal/ir/policy"
	"k666s/internal/k8s"
	"k666s/internal/k8s/discovery"
	"k666s/internal/k8s/logstream"
	"k666s/internal/k8s/render"
	"k666s/internal/k8s/store"
	"k666s/internal/rbac"
	"k666s/internal/tui/appctx"
	"k666s/internal/tui/focus"
	"k666s/internal/tui/modals"
	"k666s/internal/tui/pages"
	"k666s/internal/tui/styles"
)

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

func (a *App) handleDomainMsg(msg tea.Msg) tea.Cmd {
	switch msg := msg.(type) {
	case appctx.TickMsg:
		if a.ctx.Store != nil {
			return nil
		}
		cmds := []tea.Cmd{a.tickCmd()}
		if a.isRootView() && !a.modal.IsOpen() && !a.table.CapturingInput() {
			if a.activeKind != k8s.KindIR && a.activeKind != k8s.KindRBACAudit {
				if a.activeKind == k8s.KindHealth && !a.health.Tier2Loading() &&
					time.Since(a.diagTier2At) >= 30*time.Second && time.Since(a.diagTier2ErrAt) >= 30*time.Second {
					cmds = append(cmds, a.fetchDiagSnapshotCmd())
				} else {
					cmds = append(cmds, a.fetchSnapshotCmd())
				}
				if a.activeKind != k8s.KindOverview && a.activeKind != k8s.KindHealth && (a.activeMeta != nil || !isSnapshotBackedKind(a.activeKind)) {
					cmds = append(cmds, a.fetchActiveListCmd())
				}
			}
		}
		return tea.Batch(cmds...)

	case appctx.WatchScopeStartedMsg:
		if a.ctx.StaleScope(msg.Gen) {
			return nil
		}
		if msg.Err != nil {
			a.ctx.DataMode = "POLL"
			a.setToast("Watch init failed; using polling: "+msg.Err.Error(), true)
			return tea.Batch(a.fetchSnapshotCmd(), a.tickCmd())
		}
		a.watchCh = msg.Ch
		a.ctx.DataMode = "LIVE"
		return waitWatchBatchCmd(msg.Gen, msg.Ch)

	case appctx.LogStreamStartedMsg:
		if msg.Err != nil {
			if msg.Cancel != nil {
				msg.Cancel()
			}
			if !a.ctx.StaleScope(msg.Seq) {
				a.setToast("Log stream error: "+msg.Err.Error(), true)
			}
			return nil
		}
		if a.ctx.StaleScope(msg.Seq) || !a.logs.BindAggregatorStream(msg.StreamID, msg.Cancel, msg.Ch, msg.Agg) {
			if msg.Cancel != nil {
				msg.Cancel()
			}
			return nil
		}
		return waitLogEntryBatchCmd(msg.StreamID, msg.Ch)

	case appctx.WatchBatchMsg:
		if msg.Closed || a.ctx.StaleScope(msg.Batch.Generation) {
			return nil
		}
		a.ctx.Loading = false
		if msg.Batch.DataMode != "" {
			a.ctx.DataMode = msg.Batch.DataMode
		}
		a.ctx.Warnings = msg.Batch.Warnings
		if !msg.Batch.SyncedAt.IsZero() {
			a.ctx.LastRefresh = msg.Batch.SyncedAt
		}
		var cmds []tea.Cmd
		if a.ctx.Store != nil {
			snap := a.ctx.Store.SnapshotFromCache(a.ctx.Namespace)
			a.ctx.Snapshot = snap
			if a.isRootView() && a.activeMeta != nil {
				if _, dirty := msg.Batch.DirtyGVRs[a.activeMeta.GVR]; dirty || a.table.List() == nil {
					if objs, _, err := a.ctx.Store.ListUnstructured(a.activeMeta.GVR, a.ctx.Namespace); err == nil {
						allNS := a.ctx.Namespace == "" || a.ctx.Namespace == "all"
						a.table.SetData(a.projector.Project(a.activeMeta, objs, allNS, render.ProjectContext{}))
					}
				}
			} else if a.isRootView() && isSnapshotBackedKind(a.activeKind) {
				activeGVR, _, okGVR := k8s.ResourceKindToGVR(a.activeKind)
				_, dirty := msg.Batch.DirtyGVRs[activeGVR]
				// Also refresh Services when Endpoints change and ServiceAccounts when bindings change.
				if !dirty && a.activeKind == k8s.KindServices {
					_, dirty = msg.Batch.DirtyGVRs[k8sGVR("", "v1", "endpoints")]
				}
				if !dirty && a.activeKind == k8s.KindServiceAccounts {
					_, dirtyRB := msg.Batch.DirtyGVRs[k8sGVR("rbac.authorization.k8s.io", "v1", "rolebindings")]
					_, dirtyCRB := msg.Batch.DirtyGVRs[k8sGVR("rbac.authorization.k8s.io", "v1", "clusterrolebindings")]
					dirty = dirtyRB || dirtyCRB
				}
				if !okGVR || dirty || a.table.List() == nil {
					if list, ok := k8s.BuildListFromSnapshot(snap, a.activeKind, a.ctx.Namespace); ok {
						a.enrichSAListWithRBAC(list)
						a.table.SetData(list)
					}
				}
			}
			cmds = append(cmds, a.scheduleDebouncedDiagCmd(snap, a.ctx.ScopeGen))
			if a.activeKind == k8s.KindRBACAudit || a.rbac.Report() != nil {
				cmds = append(cmds, a.scheduleDebouncedRBACCmd(snap, a.ctx.ScopeGen))
			}
		}
		if a.watchCh != nil {
			cmds = append(cmds, waitWatchBatchCmd(msg.Batch.Generation, a.watchCh))
		}
		return batchCmds(cmds)

	case appctx.DiscoveryLoadedMsg:
		if a.ctx.StaleScope(msg.Seq) || msg.Err != nil {
			return nil
		}
		if a.ctx.Registry != nil {
			a.sidebar.SetCRDs(a.ctx.Registry.CRDs())
		}
		return nil

	case appctx.DiagAnalyzedMsg:
		if a.ctx.StaleScope(msg.Seq) {
			return nil
		}
		a.applyCachedExplanations(msg.Report)
		a.ctx.Report = msg.Report
		a.health.SetReport(msg.Report)
		return nil

	case appctx.DiagSnapshotLoadedMsg:
		if a.ctx.StaleScope(msg.Seq) {
			a.health.SetTier2Loading(false)
			return nil
		}
		a.ctx.Loading = false
		a.health.SetTier2Loading(false)
		if msg.Err != nil {
			a.diagTier2ErrAt = time.Now()
			a.setToast("Diagnostics Tier 2 sync failed: "+msg.Err.Error(), true)
			return nil
		}
		a.diagSnapshot = msg.DiagSnap
		if msg.DiagSnap != nil && msg.DiagSnap.ClusterSnapshot != nil {
			a.ctx.Snapshot = msg.DiagSnap.ClusterSnapshot
		}
		a.diagTier2At = time.Now()
		a.diagTier2ErrAt = time.Time{}
		a.health.SetTier2Loaded(true)
		a.applyCachedExplanations(msg.Report)
		a.ctx.Report = msg.Report
		a.health.SetReport(msg.Report)
		a.ctx.LastRefresh = time.Now()
		return nil

	case appctx.HealthExplainLoadedMsg:
		if msg.Err != nil {
			if !a.modal.SetHealthExplainResult(msg.RuleID, msg.TargetID, msg.Container, msg.Title, "", msg.Err.Error()) {
				a.setToast("AI Explain failed: "+msg.Err.Error(), true)
			}
			return nil
		}
		if msg.Exp != nil {
			key := findingExplainKey(msg.RuleID, msg.Cluster, msg.TargetID, msg.Container, msg.Title)
			a.healthExplanations[key] = msg.Exp
			if a.ctx.Report != nil {
				for i := range a.ctx.Report.Findings {
					f := &a.ctx.Report.Findings[i]
					if matchesExplainTarget(f, msg.RuleID, msg.Cluster, msg.TargetID, msg.Container, msg.Title) {
						f.Explanation = msg.Exp
					}
				}
				a.health.SetReport(a.ctx.Report)
			}
			a.modal.SetHealthExplainResult(msg.RuleID, msg.TargetID, msg.Container, msg.Title, formatAIExplanation(msg.Exp), "")
		}
		return nil

	case appctx.SnapshotLoadedMsg:
		if a.ctx.StaleScope(msg.Seq) {
			return nil
		}
		a.ctx.Loading = false
		if msg.Err != nil {
			a.setToast("Cluster sync failed: "+msg.Err.Error(), true)
			return nil
		}
		a.ctx.Snapshot = msg.Snap
		if msg.Snap != nil {
			a.ctx.Warnings = msg.Snap.Warnings
		}
		if a.diagSnapshot != nil && a.diagSnapshot.Tier2Loaded && msg.Snap != nil && time.Since(a.diagTier2At) < 30*time.Second {
			a.diagSnapshot.ClusterSnapshot = msg.Snap
			a.ctx.LastRefresh = time.Now()
			if a.isRootView() && isSnapshotBackedKind(a.activeKind) {
				if list, ok := k8s.BuildListFromSnapshot(msg.Snap, a.activeKind, a.ctx.Namespace); ok {
					a.enrichSAListWithRBAC(list)
					a.table.SetData(list)
				}
			}
			cmds := []tea.Cmd{a.scheduleDebouncedDiagCmd(msg.Snap, a.ctx.ScopeGen)}
			if a.rbac.Report() == nil {
				cmds = append(cmds, a.scheduleDebouncedRBACCmd(msg.Snap, a.ctx.ScopeGen))
			}
			return batchCmds(cmds)
		}
		a.applyCachedExplanations(msg.Report)
		a.ctx.Report = msg.Report
		a.health.SetReport(msg.Report)
		if a.isRootView() && isSnapshotBackedKind(a.activeKind) {
			if list, ok := k8s.BuildListFromSnapshot(msg.Snap, a.activeKind, a.ctx.Namespace); ok {
				a.enrichSAListWithRBAC(list)
				a.table.SetData(list)
			}
		}
		a.ctx.LastRefresh = time.Now()
		if a.rbac.Report() == nil && msg.Snap != nil {
			return a.scheduleDebouncedRBACCmd(msg.Snap, a.ctx.ScopeGen)
		}
		return nil

	case appctx.RBACReportLoadedMsg:
		if a.ctx.StaleScope(msg.Seq) {
			return nil
		}
		a.ctx.Loading = false
		a.rbac.SetScanning(false)
		if msg.Err != nil {
			a.setToast("RBAC Audit failed: "+msg.Err.Error(), true)
			return nil
		}
		a.ctx.RBACReport = msg.Report
		a.rbac.SetReport(msg.Report, msg.Matrix)
		if a.isRootView() && a.activeKind == k8s.KindServiceAccounts {
			if list := a.table.List(); list != nil {
				a.enrichSAListWithRBAC(list)
				a.table.SetData(list)
			}
		}
		return nil

	case appctx.RemediationResultMsg:
		matched := a.modal.SetRemediationResult(msg.Seq, msg.DryRun, msg.Msg, msg.Err)
		if msg.Err != nil {
			if !matched {
				a.setToast("RBAC remediation failed: "+msg.Err.Error(), true)
			}
			return nil
		}
		if msg.DryRun {
			return nil
		}
		if matched {
			a.modal.Close()
			a.focus.Remove(focus.AreaModal)
		}
		a.setToast(msg.Msg, false)
		if a.ctx.Store != nil {
			return tea.Batch(a.fetchRBACAuditCmd(), a.refreshFromStoreCmd())
		}
		return tea.Batch(a.fetchRBACAuditCmd(), a.fetchSnapshotCmd())

	case appctx.ListLoadedMsg:
		if a.ctx.StaleScope(msg.Seq) {
			return nil
		}
		a.ctx.Loading = false
		if msg.Err != nil {
			a.setToast("List load failed: "+msg.Err.Error(), true)
			return nil
		}
		if msg.Kind == a.activeKind {
			a.enrichSAListWithRBAC(msg.List)
			a.table.SetData(msg.List)
			a.ctx.LastRefresh = time.Now()
		}
		return nil

	case appctx.NamespacesLoadedMsg:
		if a.ctx.StaleScope(msg.Seq) {
			return nil
		}
		if msg.Err == nil {
			a.ctx.Namespaces = msg.Names
		}
		return nil

	case appctx.ContextSwitchedMsg:
		a.ctx.Loading = false
		if msg.Err != nil {
			a.setToast("Switch context failed: "+msg.Err.Error(), true)
			return nil
		}
		a.tasks.CancelAll()
		a.watchCh = nil
		if a.ctx.Registry != nil {
			a.ctx.Registry.Invalidate()
			a.sidebar.SetCRDs(nil)
		}
		a.activeMeta = nil
		a.ctx.BumpScope()
		a.ctx.Snapshot = nil
		a.ctx.Report = nil
		a.ctx.RBACReport = nil
		a.ctx.Warnings = nil
		a.diagSnapshot = nil
		a.diagTier2At = time.Time{}
		a.diagTier2ErrAt = time.Time{}
		a.health.SetTier2Loaded(false)
		a.health.SetTier2Loading(false)
		a.table.ClearList()
		a.ir.ClearReport()
		a.rbac.ClearReport()
		if msg.JumpRef != nil {
			if msg.JumpRef.Namespace != "" {
				a.ctx.Namespace = msg.JumpRef.Namespace
			} else {
				a.ctx.Namespace = "all"
			}
			a.setToast("Switched context -> "+msg.ContextName, false)
			if a.ctx.Store != nil {
				return batchCmds([]tea.Cmd{a.startWatchScopeCmd(), a.jumpToRelation(msg.JumpRef), a.fetchNamespacesCmd(), a.refreshDiscoveryCmd()})
			}
			return tea.Batch(a.jumpToRelation(msg.JumpRef), a.fetchSnapshotCmd(), a.fetchNamespacesCmd(), a.refreshDiscoveryCmd())
		}
		a.ctx.Namespace = "all"
		a.setToast("Switched context -> "+msg.ContextName, false)
		a.ctx.Loading = true
		if a.ctx.Store != nil {
			cmds := []tea.Cmd{a.startWatchScopeCmd(), a.fetchNamespacesCmd(), a.refreshDiscoveryCmd()}
			if a.activeKind == k8s.KindIR {
				cmds = append(cmds, a.fetchIRScanCmd())
			} else if a.activeKind == k8s.KindRBACAudit {
				cmds = append(cmds, a.fetchRBACAuditCmd())
			} else if !isSnapshotBackedKind(a.activeKind) {
				cmds = append(cmds, a.fetchActiveListCmd())
			}
			return batchCmds(cmds)
		}
		if a.activeKind == k8s.KindIR {
			return tea.Batch(a.fetchSnapshotCmd(), a.fetchIRScanCmd(), a.fetchNamespacesCmd(), a.refreshDiscoveryCmd())
		}
		if a.activeKind == k8s.KindRBACAudit {
			return tea.Batch(a.fetchSnapshotCmd(), a.fetchRBACAuditCmd(), a.fetchNamespacesCmd(), a.refreshDiscoveryCmd())
		}
		cmds := []tea.Cmd{a.fetchSnapshotCmd(), a.fetchNamespacesCmd(), a.refreshDiscoveryCmd()}
		if !isSnapshotBackedKind(a.activeKind) {
			cmds = append(cmds, a.fetchActiveListCmd())
		}
		return tea.Batch(cmds...)

	case appctx.DetailLoadedMsg:
		if msg.QuickInspect {
			if !a.tasks.IsCurrent("quick-inspect", msg.ReqID) {
				return nil
			}
			if msg.Err != nil {
				if a.quick.IsOpen() {
					a.quick.SetLoadError()
				}
				a.setToast("Detail load failed: "+msg.Err.Error(), true)
				return nil
			}
			if msg.Detail != nil && a.quick.MatchesTarget(msg.Detail.Kind, msg.Detail.Namespace, msg.Detail.Name) {
				a.quick.SetDetail(msg.Detail)
			}
			return nil
		}
		if !a.tasks.IsCurrent("detail", msg.ReqID) {
			return nil
		}
		a.ctx.Loading = false
		if msg.Err != nil {
			a.setToast("Detail load failed: "+msg.Err.Error(), true)
			return nil
		}
		if msg.ToYAML {
			a.yaml.SetObject(msg.Detail.Kind, msg.Detail.Namespace, msg.Detail.Name, msg.Detail.RawObject)
			a.yaml.SetResourceMeta(msg.Detail.GVR, msg.Detail.Namespaced, msg.Detail.IsCRD)
			a.yaml.Resize(a.ctx.Width, a.ctx.Height-3)
			return a.router.Push(a.yaml, a.ctx)
		}
		a.detail.SetDetailWithRBAC(msg.Detail, a.findingsList(), a.rbac.Report())
		return a.router.Push(a.detail, a.ctx)

	case appctx.ContainersLoadedMsg:
		if a.ctx.StaleScope(msg.Seq) {
			return nil
		}
		if msg.Err != nil {
			a.setToast("Failed to list containers: "+msg.Err.Error(), true)
			return nil
		}
		if msg.ForExec {
			if len(msg.Containers) == 0 {
				a.setToast("No containers found in pod", true)
				return nil
			}
			if len(msg.Containers) == 1 {
				return a.launchExecCmd(msg.Namespace, msg.Name, msg.Containers[0])
			}
			a.modal.OpenSelectContainer(msg.Kind, msg.Namespace, msg.Name, msg.Containers, true)
			a.focus.Push(focus.AreaModal)
			return nil
		}
		a.logs.OpenWithContainer(msg.Kind, msg.Namespace, msg.Name, msg.Containers, msg.PreferredContainer)
		a.logs.SetStreamTarget(msg.Cluster, msg.Client)
		a.logs.Resize(a.ctx.Width, a.ctx.Height-3)
		a.router.Push(a.logs, a.ctx)
		return a.startLogStreamCmd()

	case appctx.LogLineMsg:
		if msg.StreamID != a.logs.StreamID() || msg.Closed {
			return nil
		}
		a.logs.AppendLine(msg.Line)
		if ch := a.logs.StreamChan(); ch != nil {
			return waitLogBatchCmd(msg.StreamID, ch)
		}
		return nil

	case appctx.LogBatchMsg:
		if msg.StreamID != a.logs.StreamID() {
			return nil
		}
		if len(msg.Lines) > 0 {
			a.logs.AppendLines(msg.Lines)
		}
		if msg.Closed {
			return nil
		}
		if ch := a.logs.StreamChan(); ch != nil {
			return waitLogBatchCmd(msg.StreamID, ch)
		}
		return nil

	case appctx.LogEntryBatchMsg:
		if msg.StreamID != a.logs.StreamID() {
			return nil
		}
		if len(msg.Entries) > 0 {
			a.logs.AppendEntries(msg.Entries)
		}
		if msg.Closed {
			return nil
		}
		if ch := a.logs.EntryChan(); ch != nil {
			return waitLogEntryBatchCmd(msg.StreamID, ch)
		}
		return nil

	case appctx.ActionResultMsg:
		if msg.Err != nil {
			a.setToast(msg.Err.Error(), true)
			return nil
		}
		a.setToast(msg.Msg, false)
		if a.activeKind == k8s.KindIR {
			if a.ctx.Store != nil {
				return tea.Batch(a.refreshFromStoreCmd(), a.fetchIRScanCmd())
			}
			return tea.Batch(a.fetchSnapshotCmd(), a.fetchIRScanCmd())
		}
		if a.activeKind == k8s.KindRBACAudit {
			if a.ctx.Store != nil {
				return tea.Batch(a.refreshFromStoreCmd(), a.fetchRBACAuditCmd())
			}
			return tea.Batch(a.fetchSnapshotCmd(), a.fetchRBACAuditCmd())
		}
		if a.ctx.Store != nil {
			if a.activeMeta == nil && isSnapshotBackedKind(a.activeKind) {
				return nil // Informer Watch event will push the mutation automatically
			}
			return a.fetchActiveListCmd()
		}
		return tea.Batch(a.fetchSnapshotCmd(), a.fetchActiveListCmd())

	case appctx.ExecFinishedMsg:
		if msg.Err != nil {
			a.setToast("Exec exited: "+msg.Err.Error(), true)
		} else {
			a.setToast("Returned from container shell", false)
		}
		return nil

	case appctx.PluginFinishedMsg:
		if msg.Err != nil {
			detail := msg.Err.Error()
			if msg.Output != "" {
				detail = detail + ": " + msg.Output
			}
			a.setToast(fmt.Sprintf("Plugin %s failed: %s", msg.Name, detail), true)
			return nil
		}
		if msg.Output != "" {
			a.setToast(fmt.Sprintf("Plugin %s: %s", msg.Name, msg.Output), false)
		} else {
			a.setToast(fmt.Sprintf("Plugin %s completed", msg.Name), false)
		}
		return nil

	case appctx.TokenIssuedMsg:
		if msg.Err != nil {
			a.setToast(msg.Err.Error(), true)
			return nil
		}
		a.modal.OpenTokenResult(msg.Res)
		a.focus.Push(focus.AreaModal)
		return nil

	case appctx.CanIResultMsg:
		if msg.Err != nil {
			a.modal.SetInputError(msg.Err.Error())
			return nil
		}
		a.modal.SetCanIResultWithTrace(msg.Res, msg.LocalMatches)
		return nil

	case appctx.IRScanLoadedMsg:
		if a.ctx.StaleScope(msg.Seq) {
			return nil
		}
		a.ctx.Loading = false
		a.ir.SetScanning(false)
		if msg.Err != nil {
			a.setToast("IR scan failed: "+msg.Err.Error(), true)
			return nil
		}
		a.ir.SetReport(msg.Report)
		a.ctx.LastRefresh = time.Now()
		return nil

	case appctx.IRHuntFinishedMsg:
		if a.ctx.StaleScope(msg.Seq) {
			return nil
		}
		a.ir.SetHunting(false)
		if msg.Err != nil {
			a.setToast("Live Hunt failed: "+msg.Err.Error(), true)
			return nil
		}
		a.ir.AttachRuntime(msg.Results, msg.Summary)
		alerts := 0
		for _, r := range msg.Results {
			alerts += len(r.Alerts)
		}
		a.setToast(fmt.Sprintf("Live Hunt done: %d target(s), %d alert(s)", len(msg.Results), alerts), alerts > 0)
		return nil

	case appctx.QuarantinePreviewMsg:
		if msg.Preview != nil {
			var notes []string
			if msg.Preview.CNIType != "" {
				notes = append(notes, "CNI="+msg.Preview.CNIType)
			}
			if len(msg.Preview.ConflictingPolicies) > 0 {
				notes = append(notes, "Conflicting allow NetPols: "+strings.Join(msg.Preview.ConflictingPolicies, ", "))
			}
			if msg.Preview.CNIWarning != "" {
				notes = append(notes, msg.Preview.CNIWarning)
			}
			a.modal.SetQuarantinePreview(msg.Cluster, msg.Namespace, msg.PodName, strings.Join(notes, " | "))
		}
		return nil

	case appctx.EditorFinishedMsg:
		defer os.Remove(msg.TempFile)
		if msg.Err != nil {
			a.setToast("Editor error: "+msg.Err.Error(), true)
			return nil
		}
		editedBytes, err := os.ReadFile(msg.TempFile)
		if err != nil {
			a.setToast("Failed to read edited file: "+err.Error(), true)
			return nil
		}
		edited := strings.TrimSpace(string(editedBytes))
		if edited == "" || edited == strings.TrimSpace(msg.OrigYAML) {
			a.setToast("No changes detected; skipped update", false)
			return nil
		}
		return a.tasks.Run("apply-yaml", 12*time.Second, func(ctx context.Context, _ uint64) tea.Msg {
			var aerr error
			if msg.GVR.Resource != "" && (msg.IsCRD || !isBuiltinEditKind(msg.Kind)) {
				aerr = a.ctx.Client.ApplyYAMLDynamic(ctx, msg.GVR, msg.Namespaced, msg.Namespace, msg.Name, edited)
			} else {
				aerr = a.ctx.Client.ApplyYAML(ctx, msg.Kind, msg.Namespace, msg.Name, edited)
			}
			if aerr != nil {
				return appctx.ActionResultMsg{Err: aerr}
			}
			return appctx.ActionResultMsg{Msg: fmt.Sprintf("Updated %s/%s", msg.Kind, msg.Name)}
		})

	// ---- Child UI Intents ----

	case appctx.ToastMsg:
		a.setToast(msg.Text, msg.IsErr)
		return nil

	case appctx.CloseModalMsg:
		a.focus.Remove(focus.AreaModal)
		return nil

	case appctx.FocusSidebarMsg:
		if a.isSidebarVisible() {
			a.focus.SetBase(focus.AreaSidebar)
		}
		return nil

	case appctx.FocusMainMsg:
		a.focus.SetBase(focus.AreaMain)
		return nil

	case appctx.NavigateKindMsg:
		return a.switchKind(msg.Kind)

	case appctx.NavigateResourceMsg:
		return a.switchResourceMeta(msg.Meta)

	case appctx.ClosePaletteMsg:
		a.focus.Remove(focus.AreaPalette)
		return nil

	case appctx.OpenNamespacePickerMsg:
		opts := append([]string{"all"}, a.ctx.Namespaces...)
		a.modal.OpenSelect(modals.KindSelectNamespace, "Switch Namespace", opts, a.ctx.Namespace)
		a.focus.Push(focus.AreaModal)
		return nil

	case appctx.OpenContextPickerMsg:
		if a.ctx.Client != nil {
			a.modal.OpenSelect(modals.KindSelectContext, "Switch Kubernetes Context", a.ctx.Client.Contexts(), a.ctx.Client.CurrentContext())
			a.focus.Push(focus.AreaModal)
		}
		return nil

	case appctx.SwitchSkinMsg:
		return a.handleSwitchSkin(msg.SkinName)

	case appctx.TriggerPluginMsg:
		return a.runPluginCmd(msg.Spec, msg.ExpandedArgs, msg.PluginEnv)

	case appctx.OpenSelectorLogsMsg:
		query := strings.TrimSpace(msg.Query)
		if query == "" {
			a.setToast("Usage: :logs app=payments  or  :logs payments-.*", true)
			return nil
		}
		a.logs.OpenSelector(a.ctx.Namespace, query)
		a.logs.SetStreamTarget("", a.ctx.Client)
		a.logs.Resize(a.ctx.Width, a.ctx.Height-3)
		a.router.Push(a.logs, a.ctx)
		return a.startLogStreamCmd()

	case appctx.QuitAppMsg:
		a.cleanup()
		return tea.Quit

	case appctx.PopPageMsg:
		return a.popSubPage()

	case appctx.ToggleQuickPaneMsg:
		return a.toggleQuickPane()

	case appctx.CloseQuickPaneMsg:
		if a.quick.IsOpen() || a.focus.Base() == focus.AreaQuick {
			a.quick.Close()
			a.tasks.Cancel("quick-inspect")
			if a.focus.Base() == focus.AreaQuick {
				a.focus.SetBase(focus.AreaMain)
			}
		}
		return nil

	case appctx.SyncQuickPaneMsg:
		return a.syncQuickPaneCmd()

	case appctx.OpenDetailMsg:
		if msg.Detail != nil {
			a.detail.SetDetailWithRBAC(msg.Detail, a.findingsList(), a.rbac.Report())
			return a.router.Push(a.detail, a.ctx)
		}
		a.ctx.Loading = true
		return a.fetchDetailTargetCmd(msg.Kind, msg.GVR, msg.Namespaced, msg.IsCRD, msg.Namespace, msg.Name, false, false)

	case appctx.OpenYAMLMsg:
		if msg.RawObj != nil {
			a.yaml.SetObject(msg.Kind, msg.Namespace, msg.Name, msg.RawObj)
			a.yaml.SetResourceMeta(msg.GVR, msg.Namespaced, msg.IsCRD)
			a.yaml.Resize(a.ctx.Width, a.ctx.Height-3)
			return a.router.Push(a.yaml, a.ctx)
		}
		a.ctx.Loading = true
		return a.fetchDetailTargetCmd(msg.Kind, msg.GVR, msg.Namespaced, msg.IsCRD, msg.Namespace, msg.Name, true, false)

	case appctx.OpenLogsMsg:
		return a.fetchContainersForClusterWithPreferredCmd(msg.Cluster, msg.Kind, msg.Namespace, msg.Name, msg.PreferredContainer, false)

	case appctx.OpenExecMsg:
		return a.fetchContainersForClusterWithPreferredCmd("", msg.Kind, msg.Namespace, msg.Name, "", true)

	case appctx.JumpRelationMsg:
		if msg.Ref == nil {
			return nil
		}
		if a.ctx.Client != nil && msg.Cluster != "" && msg.Cluster != a.ctx.Client.CurrentContext() {
			a.ctx.Loading = true
			a.setToast("Switching context to "+msg.Cluster+"...", false)
			return a.switchContextCmd(msg.Cluster, msg.Ref)
		}
		return a.jumpToRelation(msg.Ref)

	case appctx.OpenConfirmModalMsg:
		a.modal.OpenConfirm(msg.Title, msg.Action)
		a.focus.Push(focus.AreaModal)
		if msg.Action.ActionType == "quarantine" && a.ctx.Client != nil {
			baseClient := a.ctx.Client
			cluster := msg.Action.Cluster
			ns := msg.Action.Namespace
			pod := msg.Action.Name
			return a.tasks.Run("quarantine-preview", 6*time.Second, func(ctx context.Context, _ uint64) tea.Msg {
				targetClient, cerr := resolveClusterClientFrom(baseClient, cluster)
				if cerr != nil {
					return nil
				}
				prev, perr := targetClient.PreviewQuarantineImpact(ctx, ns, pod)
				if perr != nil {
					return nil
				}
				return appctx.QuarantinePreviewMsg{Cluster: cluster, Namespace: ns, PodName: pod, Preview: prev}
			})
		}
		return nil

	case appctx.ExecuteConfirmActionMsg:
		return a.executeConfirmedAction(msg.Action)

	case appctx.OpenScaleModalMsg:
		a.modal.OpenScale(msg.Kind, msg.Namespace, msg.Name, msg.CurrentReplicas)
		a.focus.Push(focus.AreaModal)
		return nil

	case appctx.ScaleWorkloadMsg:
		if a.ctx.Client == nil {
			return nil
		}
		return a.tasks.Run("scale", 10*time.Second, func(ctx context.Context, _ uint64) tea.Msg {
			if err := a.ctx.Client.Scale(ctx, msg.Kind, msg.Namespace, msg.Name, msg.Replicas); err != nil {
				return appctx.ActionResultMsg{Err: err}
			}
			return appctx.ActionResultMsg{Msg: fmt.Sprintf("Scaled %s/%s to %d replicas", msg.Namespace, msg.Name, msg.Replicas)}
		})

	case appctx.OpenCreateSAModalMsg:
		a.modal.OpenCreateSA(msg.DefaultNS)
		a.focus.Push(focus.AreaModal)
		return nil

	case appctx.CreateSAMsg:
		if a.ctx.Client == nil {
			return nil
		}
		return a.tasks.Run("create-sa", 10*time.Second, func(ctx context.Context, _ uint64) tea.Msg {
			if err := a.ctx.Client.CreateServiceAccount(ctx, msg.Namespace, msg.Name); err != nil {
				return appctx.ActionResultMsg{Err: err}
			}
			return appctx.ActionResultMsg{Msg: fmt.Sprintf("Created ServiceAccount %s/%s", msg.Namespace, msg.Name)}
		})

	case appctx.OpenBindSAModalMsg:
		a.modal.OpenBindSA(msg.SANamespace, msg.SAName)
		a.focus.Push(focus.AreaModal)
		return nil

	case appctx.BindSAMsg:
		if a.ctx.Client == nil {
			return nil
		}
		return a.tasks.Run("bind-sa", 10*time.Second, func(ctx context.Context, _ uint64) tea.Msg {
			created, err := a.ctx.Client.BindServiceAccount(ctx, msg.SANamespace, msg.SAName, msg.RoleKind, msg.RoleName, msg.ScopeNS)
			if err != nil {
				return appctx.ActionResultMsg{Err: err}
			}
			return appctx.ActionResultMsg{Msg: fmt.Sprintf("Bound %s -> %s/%s", created, msg.SANamespace, msg.SAName)}
		})

	case appctx.OpenCanIModalMsg:
		a.modal.OpenCanI(msg.SANamespace, msg.SAName, msg.DefaultNS)
		a.focus.Push(focus.AreaModal)
		return nil

	case appctx.RunCanIMsg:
		if a.ctx.Client == nil {
			return nil
		}
		localMatches := a.lookupLocalCanITrace(msg.SANamespace, msg.SAName, msg.TargetNS, msg.Verb, msg.Resource, msg.ResourceName)
		return a.tasks.Run("cani", 8*time.Second, func(ctx context.Context, _ uint64) tea.Msg {
			res, err := a.ctx.Client.CheckPermissionWithName(ctx, msg.SANamespace, msg.SAName, msg.TargetNS, msg.Verb, msg.Resource, "", msg.ResourceName)
			return appctx.CanIResultMsg{Res: res, LocalMatches: localMatches, Err: err}
		})

	case appctx.OpenWhoCanModalMsg:
		ns := msg.DefaultNS
		if ns == "" {
			ns = a.ctx.Namespace
		}
		a.modal.OpenWhoCan(ns)
		a.focus.Push(focus.AreaModal)
		return nil

	case appctx.RunWhoCanMsg:
		fields := strings.Fields(strings.TrimSpace(msg.Query))
		if len(fields) < 2 {
			a.modal.SetWhoCanMatches(nil, "Format: <verb> <resource>[/sub] [namespace] [name], e.g.: get secrets kube-system")
			return nil
		}
		idx := a.rbacIndex()
		if idx == nil {
			a.modal.SetWhoCanMatches(nil, "No RBAC snapshot loaded yet; press 'r' to sync cluster first")
			return nil
		}
		ns := a.ctx.Namespace
		if len(fields) >= 3 {
			ns = fields[2]
		}
		resName := ""
		if len(fields) >= 4 {
			resName = fields[3]
		}
		matches := rbac.WhoCan(idx, rbac.WhoCanQuery{
			Verb:         fields[0],
			Resource:     fields[1],
			Namespace:    ns,
			ResourceName: resName,
			ExpandGroups: msg.ExpandGroups,
		})
		a.modal.SetWhoCanMatches(matches, "")
		return nil

	case appctx.OpenRemediationModalMsg:
		a.modal.OpenRemediation(msg.ChokePoint, msg.Plan, a.ctx.IsReadOnly())
		a.focus.Push(focus.AreaModal)
		return nil

	case appctx.RunRemediationMsg:
		if a.ctx.Client == nil || msg.Plan == nil {
			return nil
		}
		if a.ctx.IsReadOnly() {
			a.modal.SetRemediationResult(msg.Seq, msg.DryRun, "", k8s.ErrReadOnly)
			return nil
		}
		plan := msg.Plan
		dryRun := msg.DryRun
		seq := msg.Seq
		return a.tasks.Run("rbac-remediate", 12*time.Second, func(ctx context.Context, _ uint64) tea.Msg {
			out, err := a.ctx.Client.ApplyRBACRemediation(ctx, plan.TargetKind, plan.Namespace, plan.Name, plan.PatchType, plan.NativePatch, plan.DeleteTarget, dryRun)
			return appctx.RemediationResultMsg{Seq: seq, DryRun: dryRun, Msg: out, Err: err}
		})

	case appctx.SaveRemediationMsg:
		if msg.Plan == nil {
			return nil
		}
		plan := msg.Plan
		a.modal.Close()
		a.focus.Remove(focus.AreaModal)
		return a.tasks.Run("rbac-save-remediation", 5*time.Second, func(_ context.Context, _ uint64) tea.Msg {
			fname, err := saveRemediationToFile(plan)
			if err != nil {
				return appctx.ToastMsg{Text: "Export failed: " + err.Error(), IsErr: true}
			}
			return appctx.ToastMsg{Text: "Saved remediation -> ./" + fname, IsErr: false}
		})

	case appctx.OpenPolicyPreviewMsg:
		if msg.Detail == nil {
			return nil
		}
		a.openTightenedPolicyPreview(msg.Detail)
		a.focus.Push(focus.AreaModal)
		return nil

	case appctx.SavePolicyPreviewMsg:
		yamlText := strings.TrimSpace(msg.YAMLText)
		if yamlText == "" {
			return nil
		}
		a.modal.Close()
		a.focus.Remove(focus.AreaModal)
		return a.tasks.Run("rbac-save-policy", 5*time.Second, func(_ context.Context, _ uint64) tea.Msg {
			fname := fmt.Sprintf("k666s-least-priv-policy-%s.yaml", time.Now().Format("20060102-150405"))
			if err := os.WriteFile(fname, []byte(yamlText+"\n"), 0o600); err != nil {
				return appctx.ToastMsg{Text: "Save failed: " + err.Error(), IsErr: true}
			}
			return appctx.ToastMsg{Text: "Saved least-privilege YAML -> ./" + fname, IsErr: false}
		})

	case appctx.ExportRBACReportMsg:
		rep := msg.Report
		if rep == nil {
			a.setToast("No RBAC report loaded yet", true)
			return nil
		}
		return a.tasks.Run("rbac-export", 10*time.Second, func(_ context.Context, _ uint64) tea.Msg {
			out, err := rbac.ExportReport(rep, "markdown", "")
			if err != nil {
				return appctx.ToastMsg{Text: "Export RBAC report failed: " + err.Error(), IsErr: true}
			}
			return appctx.ToastMsg{Text: "Exported RBAC Markdown report -> ./" + out, IsErr: false}
		})

	case appctx.IssueSATokenMsg:
		return a.issueSATokenCmd(msg.Namespace, msg.Name)

	case appctx.ExportSATokenMsg:
		if a.ctx.Client != nil && msg.Result != nil {
			fname, err := a.ctx.Client.ExportSAKubeconfig(msg.Result)
			if err != nil {
				a.modal.SetInputError("Export failed: " + err.Error())
				return nil
			}
			a.modal.Close()
			a.focus.Remove(focus.AreaModal)
			a.setToast("Exported kubeconfig -> ./"+fname, false)
		}
		return nil

	case appctx.OpenIRHuntModalMsg:
		a.modal.OpenIRHunt(msg.DefaultProbeImage)
		a.focus.Push(focus.AreaModal)
		return nil

	case appctx.RunIRHuntMsg:
		a.ir.SetActiveTab(pages.IRTabLiveHunt)
		a.setToast("Starting concurrent Live Runtime Hunt...", false)
		return a.runIRHuntCmd(msg.Mode, msg.IOCRaw, msg.ProbeImage, msg.EphemeralFallback, msg.NodeEBPF, msg.EBPFDuration)

	case appctx.ExportIRReportMsg:
		if msg.Report == nil {
			return nil
		}
		rep := msg.Report
		a.setToast("Exporting IR Markdown report...", false)
		return a.tasks.Run("ir-export", 15*time.Second, func(_ context.Context, _ uint64) tea.Msg {
			outPath, err := ir.ExportReport(rep, "md", "")
			if err != nil {
				return appctx.ActionResultMsg{Err: fmt.Errorf("export IR report: %w", err)}
			}
			return appctx.ActionResultMsg{Msg: "Exported IR report -> ./" + outPath}
		})

	case appctx.OpenIRClustersModalMsg:
		if a.ctx.Client != nil {
			active := a.ir.SelectedContexts()
			if len(active) == 0 {
				active = []string{a.ctx.Client.CurrentContext()}
			}
			a.modal.OpenIRClusters(a.ctx.Client.Contexts(), active)
		} else {
			a.modal.OpenIRClusters([]string{"offline"}, []string{"offline"})
		}
		a.focus.Push(focus.AreaModal)
		return nil

	case appctx.IRClustersSelectedMsg:
		a.ir.SetSelectedContexts(msg.Contexts)
		if len(msg.Contexts) > 0 {
			a.setToast(fmt.Sprintf("IR cluster scope -> %d cluster(s)", len(msg.Contexts)), false)
		} else {
			a.setToast("IR cluster scope -> current context", false)
		}
		return a.fetchIRScanCmd()

	case appctx.IRWindowCycledMsg:
		a.setToast("IR timeline window -> "+msg.Label, false)
		return a.fetchIRScanCmd()

	case appctx.CollectEvidenceMsg:
		if a.ctx.Client == nil {
			a.setToast("Offline mode: cannot collect evidence", true)
			return nil
		}
		baseClient := a.ctx.Client
		a.setToast(fmt.Sprintf("Collecting evidence bundle for %s/%s...", msg.Namespace, msg.PodName), false)
		return a.tasks.Run("ir-evidence", 20*time.Second, func(ctx context.Context, _ uint64) tea.Msg {
			targetClient, cerr := resolveClusterClientFrom(baseClient, msg.Cluster)
			if cerr != nil {
				return appctx.ActionResultMsg{Err: cerr}
			}
			man, err := ir.CollectPodEvidence(ctx, targetClient, msg.Namespace, msg.PodName, "ir-evidence")
			if err != nil {
				return appctx.ActionResultMsg{Err: err}
			}
			return appctx.ActionResultMsg{Msg: fmt.Sprintf("Evidence saved (%d files + SHA256SUMS) -> %s", len(man.Files), man.BundleDir)}
		})

	case appctx.LaunchEditorMsg:
		return a.launchEditorCmd(msg.Kind, msg.GVR, msg.Namespaced, msg.IsCRD, msg.Namespace, msg.Name, msg.YAMLContent, msg.FallbackObj)

	case appctx.SwitchNamespaceMsg:
		a.tasks.CancelAll()
		a.ctx.BumpScope()
		a.ctx.Namespace = msg.Namespace
		a.ctx.RBACReport = nil
		a.rbac.ClearReport()
		a.diagSnapshot = nil
		a.diagTier2At = time.Time{}
		a.diagTier2ErrAt = time.Time{}
		a.health.SetTier2Loaded(false)
		a.health.SetTier2Loading(false)
		a.setToast("Switched namespace -> "+msg.Namespace, false)
		if a.ctx.Store != nil {
			cmds := []tea.Cmd{a.startWatchScopeCmd()}
			if a.activeKind == k8s.KindIR {
				cmds = append(cmds, a.fetchIRScanCmd())
			} else if a.activeKind == k8s.KindRBACAudit {
				cmds = append(cmds, a.fetchRBACAuditCmd())
			} else if a.activeKind == k8s.KindHealth {
				cmds = append(cmds, a.fetchDiagSnapshotCmd())
			} else if a.activeMeta != nil || !isSnapshotBackedKind(a.activeKind) {
				a.table.ClearList()
				cmds = append(cmds, a.fetchActiveListCmd())
			}
			return batchCmds(cmds)
		}
		a.ctx.Snapshot = nil
		a.ctx.Loading = true
		if a.activeKind == k8s.KindIR {
			return tea.Batch(a.fetchSnapshotCmd(), a.fetchIRScanCmd())
		}
		if a.activeKind == k8s.KindRBACAudit {
			return tea.Batch(a.fetchSnapshotCmd(), a.fetchRBACAuditCmd())
		}
		if a.activeKind == k8s.KindHealth {
			return a.fetchDiagSnapshotCmd()
		}
		cmds := []tea.Cmd{a.fetchSnapshotCmd()}
		if a.activeMeta != nil || !isSnapshotBackedKind(a.activeKind) {
			cmds = append(cmds, a.fetchActiveListCmd())
		}
		return tea.Batch(cmds...)

	case appctx.CycleHealthProfileMsg:
		a.setToast("Health profile -> "+strings.ToUpper(string(msg.Profile)), false)
		a.reanalyzeLocal()
		return nil

	case appctx.OpenHealthExportModalMsg:
		a.modal.OpenHealthExport()
		a.focus.Push(focus.AreaModal)
		return nil

	case appctx.ExportHealthReportMsg:
		if a.ctx.Report == nil {
			a.setToast("No diagnostic report available to export", true)
			return nil
		}
		repCopy := diag.WrapSingleReport(a.ctx.Report)
		fmtName := msg.Format
		return a.tasks.Run("health-export", 10*time.Second, func(_ context.Context, _ uint64) tea.Msg {
			ext := fmtName
			if fmtName == "junit" {
				ext = "xml"
			}
			fname := fmt.Sprintf("k666s-health-%s.%s", time.Now().Format("20060102-150405"), ext)
			saved, err := diagfmt.ExportToFile(repCopy, fmtName, fname, diagfmt.FormatOptions{
				ShowSuppressed: true,
				NoColor:        true,
			})
			if err != nil {
				return appctx.ToastMsg{Text: "Export failed: " + err.Error(), IsErr: true}
			}
			return appctx.ToastMsg{Text: "Exported health report -> ./" + saved, IsErr: false}
		})

	case appctx.OpenHealthJumpModalMsg:
		a.modal.OpenHealthJump(msg.Finding)
		a.focus.Push(focus.AreaModal)
		return nil

	case appctx.OpenHealthIgnoreModalMsg:
		a.modal.OpenHealthIgnore(msg.Finding)
		a.focus.Push(focus.AreaModal)
		return nil

	case appctx.MuteHealthFindingMsg:
		f := msg.Finding
		ex := diag.ExcludeRule{
			Name:   "session-mute-" + strings.ToLower(f.RuleID),
			Rules:  []string{f.RuleID},
			Reason: "Muted in current TUI session",
		}
		if f.Namespace != "" {
			ex.Namespaces = []string{f.Namespace}
		}
		if f.Kind != "" {
			ex.Kinds = []string{string(f.Kind)}
		}
		if f.Name != "" {
			ex.Names = []string{f.Name}
		}
		a.diagSessionExcludes = append(a.diagSessionExcludes, ex)
		a.reanalyzeLocal()
		a.setToast(fmt.Sprintf("Muted %s on %s for this session", f.RuleID, f.TargetID()), false)
		return nil

	case appctx.OpenHealthExplainModalMsg:
		if msg.Finding == nil {
			return nil
		}
		f := *msg.Finding
		if f.Explanation != nil && f.Explanation.Summary != "" {
			a.modal.OpenHealthExplain(&f, false, formatAIExplanation(f.Explanation), "")
			a.focus.Push(focus.AreaModal)
			return nil
		}
		if a.diagConfig == nil || a.diagConfig.LoadedFromLocal || !a.diagConfig.Explain.Enabled {
			a.modal.OpenHealthExplain(&f, false, "", "AI Explain is opt-in and disabled by default.\nConfigure explain settings in ~/.config/k666s/diag.yaml (not repo-local ./.k666s-diag.yaml) or run 'k666s doctor --explain --explain-endpoint ... --explain-model ...'.")
			a.focus.Push(focus.AreaModal)
			return nil
		}
		a.modal.OpenHealthExplain(&f, true, "", "")
		a.focus.Push(focus.AreaModal)
		return a.runHealthExplainCmd(f)

	case appctx.SwitchContextMsg:
		if a.ctx.Client == nil {
			return nil
		}
		a.ctx.Loading = true
		a.setToast("Switching context -> "+msg.ContextName+"...", false)
		return a.switchContextCmd(msg.ContextName, msg.JumpRef)

	case appctx.LaunchExecContainerMsg:
		return a.launchExecCmd(msg.Namespace, msg.PodName, msg.Container)

	case appctx.RestartLogStreamMsg:
		return a.startLogStreamCmd()
	}
	return nil
}

// ---- Async Task Commands ----

func k8sGVR(group, version, resource string) schema.GroupVersionResource {
	return schema.GroupVersionResource{Group: group, Version: version, Resource: resource}
}

func (a *App) fetchActiveListCmd() tea.Cmd {
	if a.activeMeta != nil {
		return a.fetchDynamicListCmd(a.activeMeta)
	}
	return a.fetchListCmd(a.activeKind)
}

func (a *App) startWatchScopeCmd() tea.Cmd {
	if a.ctx.Store == nil {
		return nil
	}
	st := a.ctx.Store
	gen := a.ctx.ScopeGen
	ns := a.ctx.Namespace
	return func() tea.Msg {
		ch, err := st.StartScope(context.Background(), gen, ns)
		return appctx.WatchScopeStartedMsg{Gen: gen, Ch: ch, Err: err}
	}
}

func waitWatchBatchCmd(gen uint64, ch <-chan store.WatchBatch) tea.Cmd {
	return func() tea.Msg {
		batch, ok := <-ch
		if !ok {
			return appctx.WatchBatchMsg{Batch: store.WatchBatch{Generation: gen}, Closed: true}
		}
		return appctx.WatchBatchMsg{Batch: batch}
	}
}

// scheduleDebouncedDiagCmd runs the diagnostic engine asynchronously after a 500ms debounce window
// so bursty Informer watch batches never block the main UI render loop.
func (a *App) scheduleDebouncedDiagCmd(snap *k8s.ClusterSnapshot, seq uint64) tea.Cmd {
	if snap == nil {
		return nil
	}
	eng := a.diagEngine
	if eng == nil {
		eng = diag.DefaultEngine()
	}
	opts := a.BuildDiagRunOptions()
	var diagSnapCopy *k8s.DiagSnapshot
	if a.diagSnapshot != nil && a.diagSnapshot.Tier2Loaded {
		cp := *a.diagSnapshot
		cp.ClusterSnapshot = snap
		diagSnapCopy = &cp
	}
	return a.tasks.Run("diag-analyze", 10*time.Second, func(ctx context.Context, _ uint64) tea.Msg {
		timer := time.NewTimer(500 * time.Millisecond)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return nil
		case <-timer.C:
		}
		var rep *diag.Report
		if diagSnapCopy != nil {
			rep = eng.RunDiag(ctx, diagSnapCopy, opts...)
		} else {
			rep = eng.Run(ctx, snap, opts...)
		}
		return appctx.DiagAnalyzedMsg{Seq: seq, Report: rep}
	})
}

func (a *App) refreshFromStoreCmd() tea.Cmd {
	if a.ctx.Store == nil {
		return nil
	}
	snap := a.ctx.Store.SnapshotFromCache(a.ctx.Namespace)
	a.ctx.Snapshot = snap
	a.ctx.Warnings = a.ctx.Store.Warnings()
	a.ctx.LastRefresh = time.Now()
	if a.isRootView() && isSnapshotBackedKind(a.activeKind) {
		if list, ok := k8s.BuildListFromSnapshot(snap, a.activeKind, a.ctx.Namespace); ok {
			a.enrichSAListWithRBAC(list)
			a.table.SetData(list)
		}
	}
	seq := a.ctx.ScopeGen
	eng := a.diagEngine
	if eng == nil {
		eng = diag.DefaultEngine()
	}
	opts := a.BuildDiagRunOptions()
	var diagSnapCopy *k8s.DiagSnapshot
	if a.diagSnapshot != nil && a.diagSnapshot.Tier2Loaded {
		cp := *a.diagSnapshot
		cp.ClusterSnapshot = snap
		diagSnapCopy = &cp
	}
	return a.tasks.Run("diag-analyze", 10*time.Second, func(ctx context.Context, _ uint64) tea.Msg {
		var rep *diag.Report
		if diagSnapCopy != nil {
			rep = eng.RunDiag(ctx, diagSnapCopy, opts...)
		} else {
			rep = eng.Run(ctx, snap, opts...)
		}
		return appctx.DiagAnalyzedMsg{Seq: seq, Report: rep}
	})
}

func (a *App) tickCmd() tea.Cmd {
	return tea.Tick(a.refreshInterval, func(t time.Time) tea.Msg {
		return appctx.TickMsg(t)
	})
}

func (a *App) fetchSnapshotCmd() tea.Cmd {
	if a.ctx.Client == nil {
		return nil
	}
	ns := a.ctx.Namespace
	seq := a.ctx.ScopeGen
	eng := a.diagEngine
	if eng == nil {
		eng = diag.DefaultEngine()
	}
	opts := a.BuildDiagRunOptions()
	cl := a.ctx.Client
	return a.tasks.Run("snapshot", 10*time.Second, func(ctx context.Context, _ uint64) tea.Msg {
		snap, err := cl.FetchSnapshot(ctx, ns)
		if err != nil {
			return appctx.SnapshotLoadedMsg{Seq: seq, Err: err}
		}
		rep := eng.Run(ctx, snap, opts...)
		return appctx.SnapshotLoadedMsg{Seq: seq, Snap: snap, Report: rep}
	})
}

func (a *App) fetchListCmd(kind k8s.ResourceKind) tea.Cmd {
	if a.ctx.Client == nil || kind == k8s.KindOverview || kind == k8s.KindHealth || kind == k8s.KindIR || kind == k8s.KindRBACAudit {
		return nil
	}
	ns := a.ctx.Namespace
	seq := a.ctx.ScopeGen
	return a.tasks.Run("list", 10*time.Second, func(ctx context.Context, _ uint64) tea.Msg {
		list, err := a.ctx.Client.ListResource(ctx, kind, ns)
		return appctx.ListLoadedMsg{Seq: seq, Kind: kind, List: list, Err: err}
	})
}

func (a *App) fetchNamespacesCmd() tea.Cmd {
	if a.ctx.Client == nil {
		return nil
	}
	seq := a.ctx.ScopeGen
	return a.tasks.Run("namespaces", 8*time.Second, func(ctx context.Context, _ uint64) tea.Msg {
		names, err := a.ctx.Client.ListNamespaceNames(ctx)
		return appctx.NamespacesLoadedMsg{Seq: seq, Names: names, Err: err}
	})
}

func (a *App) refreshDiscoveryCmd() tea.Cmd {
	if a.ctx.Client == nil || a.ctx.Registry == nil {
		return nil
	}
	seq := a.ctx.ScopeGen
	reg := a.ctx.Registry
	return a.tasks.Run("discovery", 10*time.Second, func(ctx context.Context, _ uint64) tea.Msg {
		err := reg.Refresh(ctx)
		return appctx.DiscoveryLoadedMsg{Seq: seq, Err: err}
	})
}

func (a *App) fetchDynamicListCmd(meta *discovery.ResourceMeta) tea.Cmd {
	if a.ctx.Client == nil || a.ctx.Client.DynamicClient() == nil || meta == nil {
		return nil
	}
	ns := k8s.NormalizeNamespace(a.ctx.Namespace)
	allNS := ns == metav1.NamespaceAll
	seq := a.ctx.ScopeGen
	return a.tasks.Run("list", 10*time.Second, func(ctx context.Context, _ uint64) tea.Msg {
		dyn := a.ctx.Client.DynamicClient()
		var uList *unstructured.UnstructuredList
		var err error
		if meta.Namespaced && !allNS {
			uList, err = dyn.Resource(meta.GVR).Namespace(ns).List(ctx, metav1.ListOptions{})
		} else {
			uList, err = dyn.Resource(meta.GVR).List(ctx, metav1.ListOptions{})
		}
		if err != nil {
			return appctx.ListLoadedMsg{Seq: seq, Kind: k8s.ResourceKind(meta.Plural), Err: err}
		}
		ptrs := make([]*unstructured.Unstructured, len(uList.Items))
		for i := range uList.Items {
			ptrs[i] = &uList.Items[i]
		}
		rl := a.projector.Project(meta, ptrs, allNS, render.ProjectContext{})
		return appctx.ListLoadedMsg{Seq: seq, Kind: rl.Kind, List: rl}
	})
}

func isBuiltinEditKind(kind k8s.ResourceKind) bool {
	_, _, ok := k8s.ResourceKindToGVR(kind)
	return ok
}

func (a *App) switchContextCmd(ctxName string, jumpRef *k8s.ResourceRef) tea.Cmd {
	if a.ctx.Client == nil {
		return nil
	}
	return a.tasks.Run("switch-ctx", 15*time.Second, func(_ context.Context, _ uint64) tea.Msg {
		err := a.ctx.Client.SwitchContext(ctxName)
		return appctx.ContextSwitchedMsg{ContextName: ctxName, JumpRef: jumpRef, Err: err}
	})
}

func (a *App) fetchDetailOptsCmd(kind k8s.ResourceKind, ns, name string, toYAML, quickInspect bool) tea.Cmd {
	return a.fetchDetailTargetCmd(kind, schema.GroupVersionResource{}, ns != "", false, ns, name, toYAML, quickInspect)
}

func (a *App) fetchDetailTargetCmd(kind k8s.ResourceKind, gvr schema.GroupVersionResource, namespaced, isCRD bool, ns, name string, toYAML, quickInspect bool) tea.Cmd {
	if a.ctx.Client == nil {
		return nil
	}
	taskKey := "detail"
	if quickInspect {
		taskKey = "quick-inspect"
	}
	var meta *discovery.ResourceMeta
	if a.activeMeta != nil && (gvr == a.activeMeta.GVR || isCRD) {
		meta = a.activeMeta
	} else if gvr.Resource != "" && a.ctx.Registry != nil {
		if m, ok := a.ctx.Registry.ByGVR(gvr); ok {
			meta = m
		}
	}
	if meta == nil && gvr.Resource != "" && (isCRD || !isBuiltinEditKind(kind)) {
		meta = &discovery.ResourceMeta{
			GVR:        gvr,
			Plural:     gvr.Resource,
			Kind:       string(kind),
			Namespaced: namespaced,
			IsCRD:      true,
		}
	}
	return a.tasks.Run(taskKey, 10*time.Second, func(ctx context.Context, reqID uint64) tea.Msg {
		if meta != nil && meta.BuiltinKind == "" {
			builder := render.NewGenericDetailBuilder(a.ctx.Client, a.ctx.Store)
			d, err := builder.Build(ctx, meta, ns, name)
			return appctx.DetailLoadedMsg{ReqID: reqID, Detail: d, ToYAML: toYAML, QuickInspect: quickInspect, Err: err}
		}
		d, err := a.ctx.Client.GetDetail(ctx, kind, ns, name)
		return appctx.DetailLoadedMsg{ReqID: reqID, Detail: d, ToYAML: toYAML, QuickInspect: quickInspect, Err: err}
	})
}

func (a *App) toggleQuickPane() tea.Cmd {
	if a.quick.IsOpen() {
		a.quick.Close()
		a.tasks.Cancel("quick-inspect")
		if a.focus.Base() == focus.AreaQuick {
			a.focus.SetBase(focus.AreaMain)
		}
		return nil
	}
	if a.activeKind == k8s.KindHealth {
		f := a.health.Selected()
		if f == nil {
			return nil
		}
		a.quick.OpenForFinding(f)
		return a.fetchDetailOptsCmd(f.Kind, f.Namespace, f.Name, false, true)
	}
	sel := a.table.Selected()
	if sel == nil {
		return nil
	}
	a.quick.OpenFor(sel.Kind, sel.Namespace, sel.Name)
	return a.fetchDetailTargetCmd(sel.Kind, sel.GVR, sel.Namespaced, sel.IsCRD, sel.Namespace, sel.Name, false, true)
}

func (a *App) syncQuickPaneCmd() tea.Cmd {
	if !a.quick.IsOpen() {
		return nil
	}
	if a.activeKind == k8s.KindHealth {
		f := a.health.Selected()
		if f == nil {
			return nil
		}
		if curF := a.quick.Finding(); curF != nil && curF.RuleID == f.RuleID && curF.TargetID() == f.TargetID() && curF.Title == f.Title {
			return nil
		}
		a.quick.OpenForFinding(f)
		return a.fetchDetailOptsCmd(f.Kind, f.Namespace, f.Name, false, true)
	}
	sel := a.table.Selected()
	if sel == nil || a.quick.MatchesTarget(sel.Kind, sel.Namespace, sel.Name) {
		return nil
	}
	a.quick.OpenFor(sel.Kind, sel.Namespace, sel.Name)
	return a.fetchDetailTargetCmd(sel.Kind, sel.GVR, sel.Namespaced, sel.IsCRD, sel.Namespace, sel.Name, false, true)
}

func (a *App) fetchContainersForClusterCmd(cluster string, kind k8s.ResourceKind, ns, name string, forExec bool) tea.Cmd {
	return a.fetchContainersForClusterWithPreferredCmd(cluster, kind, ns, name, "", forExec)
}

func (a *App) fetchContainersForClusterWithPreferredCmd(cluster string, kind k8s.ResourceKind, ns, name, preferred string, forExec bool) tea.Cmd {
	if a.ctx.Client == nil {
		return nil
	}
	seq := a.ctx.ScopeGen
	return a.tasks.Run("containers", 8*time.Second, func(ctx context.Context, _ uint64) tea.Msg {
		targetClient, err := a.resolveClusterClient(cluster)
		if err != nil {
			return appctx.ContainersLoadedMsg{Seq: seq, Err: err}
		}
		if kind != k8s.KindPods {
			return appctx.ContainersLoadedMsg{Seq: seq, Cluster: cluster, Client: targetClient, Kind: kind, Namespace: ns, Name: name, PreferredContainer: preferred, ForExec: forExec}
		}
		conts, inits, err := targetClient.GetPodContainers(ctx, ns, name)
		if err != nil {
			return appctx.ContainersLoadedMsg{Seq: seq, Err: err}
		}
		all := append(conts, inits...)
		return appctx.ContainersLoadedMsg{Seq: seq, Cluster: cluster, Client: targetClient, Kind: kind, Namespace: ns, Name: name, Containers: all, PreferredContainer: preferred, ForExec: forExec}
	})
}

func (a *App) startLogStreamCmd() tea.Cmd {
	cl := a.logs.StreamClient()
	if cl == nil {
		cl = a.ctx.Client
	}
	if cl == nil {
		return nil
	}
	// Reuse active ClusterStore for dynamic Pod Watch when streaming against the primary client.
	var st store.ClusterStore
	if cl == a.ctx.Client {
		st = a.ctx.Store
	}
	seq := a.ctx.ScopeGen
	sid := a.logs.BeginPendingStream()
	query := a.logs.StreamQuery()
	return func() tea.Msg {
		ctx, cancel := context.WithCancel(context.Background())
		agg := logstream.NewAggregator(cl, st)
		ch, err := agg.Start(ctx, query)
		if err != nil {
			cancel()
			return appctx.LogStreamStartedMsg{Seq: seq, StreamID: sid, Err: err}
		}
		return appctx.LogStreamStartedMsg{
			Seq:      seq,
			StreamID: sid,
			Cancel:   cancel,
			Ch:       ch,
			Agg:      agg,
		}
	}
}

func waitLogEntryBatchCmd(streamID int, ch <-chan logstream.LogEntry) tea.Cmd {
	return func() tea.Msg {
		first, ok := <-ch
		if !ok {
			return appctx.LogEntryBatchMsg{StreamID: streamID, Closed: true}
		}
		batch := make([]logstream.LogEntry, 1, 64)
		batch[0] = first
		timer := time.NewTimer(25 * time.Millisecond)
		defer timer.Stop()
		for len(batch) < 128 {
			select {
			case entry, ok := <-ch:
				if !ok {
					return appctx.LogEntryBatchMsg{StreamID: streamID, Entries: batch, Closed: true}
				}
				batch = append(batch, entry)
			case <-timer.C:
				return appctx.LogEntryBatchMsg{StreamID: streamID, Entries: batch}
			}
		}
		return appctx.LogEntryBatchMsg{StreamID: streamID, Entries: batch}
	}
}

func waitLogBatchCmd(streamID int, ch <-chan k8s.LogLine) tea.Cmd {
	return func() tea.Msg {
		first, ok := <-ch
		if !ok {
			return appctx.LogBatchMsg{StreamID: streamID, Closed: true}
		}
		batch := make([]k8s.LogLine, 1, 64)
		batch[0] = first
		timer := time.NewTimer(25 * time.Millisecond)
		defer timer.Stop()
		for len(batch) < 128 {
			select {
			case line, ok := <-ch:
				if !ok {
					return appctx.LogBatchMsg{StreamID: streamID, Lines: batch, Closed: true}
				}
				batch = append(batch, line)
			case <-timer.C:
				return appctx.LogBatchMsg{StreamID: streamID, Lines: batch}
			}
		}
		return appctx.LogBatchMsg{StreamID: streamID, Lines: batch}
	}
}

func buildIRMultiClientFrom(baseClient *k8s.Client, selectedCtxs []string) *k8s.MultiClient {
	if baseClient == nil {
		return nil
	}
	if len(selectedCtxs) == 0 || (len(selectedCtxs) == 1 && selectedCtxs[0] == baseClient.CurrentContext()) {
		return k8s.NewMultiClientFromSingle(baseClient, nil)
	}
	mc, err := k8s.NewMultiClient(baseClient.KubeconfigPath(), selectedCtxs, false, baseClient.ReadOnly())
	if err != nil && mc == nil {
		return k8s.NewMultiClientFromSingle(baseClient, nil)
	}
	return mc
}

func resolveClusterClientFrom(baseClient *k8s.Client, cluster string) (*k8s.Client, error) {
	if baseClient == nil {
		return nil, fmt.Errorf("offline mode: no kubernetes client")
	}
	if cluster == "" || cluster == baseClient.CurrentContext() {
		return baseClient, nil
	}
	return k8s.NewClient(baseClient.KubeconfigPath(), cluster, baseClient.ReadOnly())
}

func (a *App) resolveClusterClient(cluster string) (*k8s.Client, error) {
	return resolveClusterClientFrom(a.ctx.Client, cluster)
}

func (a *App) fetchIRScanCmd() tea.Cmd {
	if a.ctx.Client == nil {
		return nil
	}
	a.ir.SetScanning(true)
	baseClient := a.ctx.Client
	ns := a.ctx.Namespace
	win := a.ir.WindowDuration()
	seq := a.ctx.ScopeGen
	ctxs := append([]string(nil), a.ir.SelectedContexts()...)
	return a.tasks.Run("ir-scan", 20*time.Second, func(ctx context.Context, _ uint64) tea.Msg {
		mc := buildIRMultiClientFrom(baseClient, ctxs)
		cfg, _ := ir.LoadIRConfig("")
		scanOpts := ir.ScanOptions{Window: win}
		if cfg != nil {
			scanOpts.PolicyDir = cfg.PolicyDir
			scanOpts.ExceptionFiles = cfg.Exceptions
			scanOpts.Frameworks = cfg.Frameworks
		}
		rep := ir.ScanMultiClusterWithOptions(ctx, mc, ns, scanOpts)
		return appctx.IRScanLoadedMsg{Seq: seq, Report: rep}
	})
}

func (a *App) runIRHuntCmd(mode int, iocRaw, probeImg string, ephemeralFallback, nodeEBPF bool, ebpfDurStr string) tea.Cmd {
	if a.ctx.Client == nil {
		return nil
	}
	a.ir.SetHunting(true)
	baseClient := a.ctx.Client
	ns := a.ctx.Namespace
	seq := a.ctx.ScopeGen
	suspSet := ir.SuspiciousPodSet(a.ir.Report())
	ioc := parseIOCInput(iocRaw)
	ctxs := append([]string(nil), a.ir.SelectedContexts()...)
	probeImg = strings.TrimSpace(probeImg)
	if probeImg == "" {
		probeImg = ir.DefaultProbeImage
	}
	ebpfDur := 20 * time.Second
	if parsed, err := time.ParseDuration(strings.TrimSpace(ebpfDurStr)); err == nil && parsed > 0 {
		ebpfDur = parsed
	}
	return a.tasks.Run("ir-hunt", 90*time.Second, func(ctx context.Context, _ uint64) tea.Msg {
		mc := buildIRMultiClientFrom(baseClient, ctxs)
		cfg, _ := ir.LoadIRConfig("")
		var runtimePack *policy.RuntimeSignaturePack
		if cfg != nil && cfg.PolicyDir != "" {
			runtimePack, _ = policy.LoadBuiltinRuntimePack(cfg.PolicyDir)
		}
		switch mode {
		case 2:
			nodeMode := "static"
			summary := "Deep Node Host Probe (" + probeImg + ")"
			ebpfImg := ir.DefaultEBPFImage
			if cfg != nil {
				ebpfImg = cfg.ResolveEBPFImage("", false)
			}
			if nodeEBPF {
				nodeMode = "ebpf"
				summary = fmt.Sprintf("Deep Node eBPF Window (%s, %s)", ebpfDur, ebpfImg)
			}
			results := ir.HuntNodesDeep(ctx, mc, ir.NodeHuntOptions{
				ProbeImage:     probeImg,
				Mode:           nodeMode,
				Duration:       ebpfDur,
				EBPFImage:      ebpfImg,
				IOC:            ioc,
				RuntimePack:    runtimePack,
				Concurrency:    4,
				PerNodeTimeout: ebpfDur + 30*time.Second,
			})
			return appctx.IRHuntFinishedMsg{Seq: seq, Results: results, Summary: summary}
		case 1:
			if len(suspSet) == 0 {
				return appctx.IRHuntFinishedMsg{Seq: seq, Err: fmt.Errorf("no flagged suspicious pods in current scan; run Mode 1 (All Pods) instead")}
			}
			results := ir.HuntPods(ctx, mc, ir.PodHuntOptions{
				Namespace:         ns,
				SuspiciousOnly:    true,
				SuspiciousSet:     suspSet,
				IOC:               ioc,
				RuntimePack:       runtimePack,
				Concurrency:       12,
				PerPodTimeout:     6 * time.Second,
				EphemeralFallback: ephemeralFallback,
				DebugImage:        probeImg,
			})
			return appctx.IRHuntFinishedMsg{Seq: seq, Results: results, Summary: "Suspicious Pods Sweep"}
		default:
			results := ir.HuntPods(ctx, mc, ir.PodHuntOptions{
				Namespace:         ns,
				IOC:               ioc,
				RuntimePack:       runtimePack,
				Concurrency:       12,
				PerPodTimeout:     6 * time.Second,
				EphemeralFallback: ephemeralFallback,
				DebugImage:        probeImg,
			})
			return appctx.IRHuntFinishedMsg{Seq: seq, Results: results, Summary: "All Pods Sweep"}
		}
	})
}

func (a *App) executeConfirmedAction(act appctx.ConfirmAction) tea.Cmd {
	if act.ActionType == "plugin" {
		if act.PluginSpec == nil {
			return nil
		}
		return a.runPluginCmd(*act.PluginSpec, act.PluginArgs, act.PluginEnv)
	}
	if a.ctx.Client == nil {
		return nil
	}
	baseClient := a.ctx.Client
	return a.tasks.Run("action", 12*time.Second, func(ctx context.Context, _ uint64) tea.Msg {
		switch act.ActionType {
		case "delete":
			var derr error
			if act.GVR.Resource != "" && (act.IsCRD || !isBuiltinEditKind(act.Kind)) {
				derr = baseClient.DeleteDynamic(ctx, act.GVR, act.Namespaced, act.Namespace, act.Name, false)
			} else {
				derr = baseClient.Delete(ctx, act.Kind, act.Namespace, act.Name, false)
			}
			if derr != nil {
				return appctx.ActionResultMsg{Err: derr}
			}
			return appctx.ActionResultMsg{Msg: fmt.Sprintf("Deleted %s %s", act.Kind, act.Name)}
		case "restart":
			if err := baseClient.RolloutRestart(ctx, act.Kind, act.Namespace, act.Name); err != nil {
				return appctx.ActionResultMsg{Err: err}
			}
			return appctx.ActionResultMsg{Msg: fmt.Sprintf("Triggered rollout restart for %s/%s", act.Namespace, act.Name)}
		case "cordon":
			if err := baseClient.SetNodeUnschedulable(ctx, act.Name, true); err != nil {
				return appctx.ActionResultMsg{Err: err}
			}
			return appctx.ActionResultMsg{Msg: fmt.Sprintf("Cordoned node %s", act.Name)}
		case "uncordon":
			if err := baseClient.SetNodeUnschedulable(ctx, act.Name, false); err != nil {
				return appctx.ActionResultMsg{Err: err}
			}
			return appctx.ActionResultMsg{Msg: fmt.Sprintf("Uncordoned node %s", act.Name)}
		case "quarantine":
			targetClient, cerr := resolveClusterClientFrom(baseClient, act.Cluster)
			if cerr != nil {
				return appctx.ActionResultMsg{Err: cerr}
			}
			res, err := targetClient.QuarantinePodWithOptions(ctx, act.Namespace, act.Name, k8s.QuarantineOptions{
				DetachFromServices: act.QuarDetachLabels,
				CNINativeDeny:      act.QuarCNINativeDeny,
			})
			if err != nil {
				return appctx.ActionResultMsg{Err: err}
			}
			msg := fmt.Sprintf("Quarantined %s/%s (NetworkPolicy/%s)", res.Namespace, res.PodName, res.PolicyName)
			if act.Cluster != "" {
				msg = "[" + act.Cluster + "] " + msg
			}
			if len(res.DetachedLabels) > 0 {
				msg += fmt.Sprintf(" [detached %d labels]", len(res.DetachedLabels))
			}
			if res.CNINativePolicy != "" {
				msg += " [" + res.CNINativePolicy + "]"
			}
			if res.CNIWarning != "" {
				msg += " | WARN: " + res.CNIWarning
			}
			return appctx.ActionResultMsg{Msg: msg}
		case "unquarantine":
			targetClient, cerr := resolveClusterClientFrom(baseClient, act.Cluster)
			if cerr != nil {
				return appctx.ActionResultMsg{Err: cerr}
			}
			if err := targetClient.UnquarantinePod(ctx, act.Namespace, act.Name); err != nil {
				return appctx.ActionResultMsg{Err: err}
			}
			msg := fmt.Sprintf("Unquarantined %s/%s", act.Namespace, act.Name)
			if act.Cluster != "" {
				msg = "[" + act.Cluster + "] " + msg
			}
			return appctx.ActionResultMsg{Msg: msg}
		default:
			return appctx.ActionResultMsg{Err: fmt.Errorf("unknown action: %s", act.ActionType)}
		}
	})
}

func (a *App) issueSATokenCmd(ns, name string) tea.Cmd {
	if a.ctx.Client == nil {
		return nil
	}
	a.setToast(fmt.Sprintf("Issuing short-lived token for %s/%s...", ns, name), false)
	return a.tasks.Run("sa-token", 10*time.Second, func(ctx context.Context, _ uint64) tea.Msg {
		res, err := a.ctx.Client.CreateServiceAccountToken(ctx, ns, name, 86400)
		return appctx.TokenIssuedMsg{Res: res, Err: err}
	})
}

func (a *App) launchExecCmd(ns, podName, container string) tea.Cmd {
	if a.ctx.Client == nil {
		return nil
	}
	cmd := a.ctx.Client.NewPodExecCommand(ns, podName, container)
	return tea.Exec(cmd, func(err error) tea.Msg {
		return appctx.ExecFinishedMsg{Err: err}
	})
}

func (a *App) launchEditorCmd(kind k8s.ResourceKind, gvr schema.GroupVersionResource, namespaced, isCRD bool, ns, name, yamlContent string, fallbackObj any) tea.Cmd {
	editorParts := parseEditorCommand(os.Getenv("EDITOR"))
	if yamlContent == "" && fallbackObj != nil {
		yamlContent, _ = format.RenderObjectYAML(fallbackObj, true)
	}
	tmpPath, orig, err := a.openEditorTemp(kind, ns, name, yamlContent, fallbackObj)
	if err != nil {
		a.setToast("Failed to create temp file: "+err.Error(), true)
		return nil
	}
	args := append(editorParts[1:], tmpPath)
	c := exec.Command(editorParts[0], args...)
	return tea.ExecProcess(c, func(err error) tea.Msg {
		return appctx.EditorFinishedMsg{
			Kind:       kind,
			GVR:        gvr,
			Namespaced: namespaced,
			IsCRD:      isCRD,
			Namespace:  ns,
			Name:       name,
			TempFile:   tmpPath,
			OrigYAML:   orig,
			Err:        err,
		}
	})
}

func (a *App) handleSwitchSkin(requested string) tea.Cmd {
	cfgDir := ""
	if a.ctx.Config != nil {
		cfgDir = a.ctx.Config.ConfigDir
	}
	avail := config.AvailableSkins(cfgDir)
	req := strings.ToLower(strings.TrimSpace(requested))
	if req == "" {
		cur := ""
		if a.ctx.Theme != nil {
			cur = a.ctx.Theme.Name
		}
		a.modal.OpenSelect(modals.KindSelectSkin, "Select Color Skin", avail, cur)
		a.focus.Push(focus.AreaModal)
		return nil
	}

	resolved := ""
	var prefixMatches []string
	for _, s := range avail {
		ls := strings.ToLower(s)
		if ls == req {
			resolved = s
			break
		}
		if strings.HasPrefix(ls, req) {
			prefixMatches = append(prefixMatches, s)
		}
	}
	if resolved == "" && len(prefixMatches) == 1 {
		resolved = prefixMatches[0]
	}
	if resolved == "" {
		a.setToast("Unknown skin "+requested+" (available: "+strings.Join(avail, ", ")+")", true)
		return nil
	}

	th, err := config.LoadTheme(cfgDir, resolved)
	if err != nil {
		a.setToast("Failed to load skin "+resolved+": "+err.Error(), true)
		return nil
	}
	a.ctx.Theme = th
	if a.ctx.Config != nil {
		a.ctx.Config.Skin = th.Name
	}
	styles.ApplyTheme(th)
	a.yaml.RefreshContent()
	a.detail.InvalidateRenderCache()
	a.setToast("Switched skin -> "+th.Name, false)
	return nil
}

type limitedBuffer struct {
	buf bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	rem := l.max - l.buf.Len()
	if rem > 0 {
		if len(p) <= rem {
			_, _ = l.buf.Write(p)
		} else {
			_, _ = l.buf.Write(p[:rem])
		}
	}
	return len(p), nil
}

func (a *App) runPluginCmd(spec config.PluginSpec, args []string, pluginEnv []string) tea.Cmd {
	if a.ctx.IsReadOnly() && !spec.ReadOnly {
		a.setToast(k8s.ErrReadOnly.Error(), true)
		return nil
	}
	if strings.TrimSpace(spec.Command) == "" {
		a.setToast("Plugin "+spec.Name+" has empty command", true)
		return nil
	}
	fullEnv := append(os.Environ(), pluginEnv...)
	if !spec.Background {
		c := exec.Command(spec.Command, args...)
		c.Env = fullEnv
		return tea.ExecProcess(c, func(err error) tea.Msg {
			return appctx.PluginFinishedMsg{Name: spec.Name, Err: err}
		})
	}
	a.setToast("Running plugin "+spec.Name+"...", false)
	cmdArgs := append([]string(nil), args...)
	return a.tasks.Run("plugin:"+spec.Name, 30*time.Second, func(ctx context.Context, _ uint64) tea.Msg {
		c := exec.CommandContext(ctx, spec.Command, cmdArgs...)
		c.Env = fullEnv
		outBuf := &limitedBuffer{max: 64 * 1024}
		c.Stdout = outBuf
		c.Stderr = outBuf
		err := c.Run()
		summary := firstNonEmptyLine(outBuf.buf.String())
		if len(summary) > 100 {
			summary = summary[:100]
		}
		return appctx.PluginFinishedMsg{
			Name:   spec.Name,
			Output: summary,
			Err:    err,
		}
	})
}

func firstNonEmptyLine(s string) string {
	for _, line := range strings.Split(s, "\n") {
		if t := strings.TrimSpace(line); t != "" {
			return t
		}
	}
	return ""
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

func (a *App) fetchRBACAuditCmd() tea.Cmd {
	if a.ctx.Client == nil {
		return nil
	}
	a.rbac.SetScanning(true)
	ns := a.ctx.Namespace
	seq := a.ctx.ScopeGen
	cl := a.ctx.Client
	return a.tasks.Run("rbac-audit", 20*time.Second, func(ctx context.Context, _ uint64) tea.Msg {
		snap, err := cl.FetchRBACSnapshot(ctx, ns, false)
		if err != nil {
			return appctx.RBACReportLoadedMsg{Seq: seq, Err: err}
		}
		rep := rbac.Analyze(rbac.InputFromIRSnapshot(snap), rbac.AnalyzeOptions{
			MaxDepth:       6,
			MaxTotalPaths:  150,
			TopChokePoints: 10,
		})
		var mat *rbac.AccessMatrix
		if rep != nil && rep.Index != nil {
			mat = rbac.BuildAccessMatrix(rep.Index, rbac.MatrixOptions{
				Namespace:     rep.Namespace,
				OnlyRisky:     false,
				ExpandGroups:  true,
				IncludeSystem: false,
			})
		}
		return appctx.RBACReportLoadedMsg{Seq: seq, Report: rep, Matrix: mat}
	})
}

// scheduleDebouncedRBACCmd recomputes the RBAC attack graph & matrix asynchronously from an
// existing ClusterSnapshot so WatchBatch events never block the UI event loop.
func (a *App) scheduleDebouncedRBACCmd(snap *k8s.ClusterSnapshot, seq uint64) tea.Cmd {
	if snap == nil {
		return nil
	}
	ctxName := "offline"
	if a.ctx.Client != nil {
		ctxName = a.ctx.Client.CurrentContext()
	}
	return a.tasks.Run("rbac-analyze", 12*time.Second, func(ctx context.Context, _ uint64) tea.Msg {
		timer := time.NewTimer(600 * time.Millisecond)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return nil
		case <-timer.C:
		}
		rep := rbac.Analyze(rbac.InputFromClusterSnapshot(ctxName, snap), rbac.AnalyzeOptions{
			MaxDepth:       6,
			MaxTotalPaths:  150,
			TopChokePoints: 10,
		})
		var mat *rbac.AccessMatrix
		if rep != nil && rep.Index != nil {
			mat = rbac.BuildAccessMatrix(rep.Index, rbac.MatrixOptions{
				Namespace:     rep.Namespace,
				OnlyRisky:     false,
				ExpandGroups:  true,
				IncludeSystem: false,
			})
		}
		return appctx.RBACReportLoadedMsg{Seq: seq, Report: rep, Matrix: mat}
	})
}

func (a *App) rbacIndex() *rbac.IndexedRBAC {
	if rep := a.rbac.Report(); rep != nil && rep.Index != nil {
		return rep.Index
	}
	if a.ctx.Snapshot != nil {
		ctxName := "offline"
		if a.ctx.Client != nil {
			ctxName = a.ctx.Client.CurrentContext()
		}
		return rbac.BuildIndex(rbac.InputFromClusterSnapshot(ctxName, a.ctx.Snapshot))
	}
	return nil
}

func (a *App) lookupLocalCanITrace(saNS, saName, targetNS, verb, resource, resName string) []rbac.WhoCanMatch {
	idx := a.rbacIndex()
	if idx == nil {
		return nil
	}
	matches := rbac.WhoCan(idx, rbac.WhoCanQuery{
		Verb:          verb,
		Resource:      resource,
		Namespace:     targetNS,
		ResourceName:  resName,
		ExpandGroups:  true,
		IncludeSystem: true,
	})
	if saName == "" {
		return matches
	}
	if saNS == "" {
		saNS = "default"
	}
	wantKey := rbac.CanonicalSubjectKey(rbacv1.ServiceAccountKind, saNS, saName)
	var out []rbac.WhoCanMatch
	for _, m := range matches {
		if m.Subject.Key == wantKey {
			out = append(out, m)
		}
	}
	return out
}

func (a *App) enrichSAListWithRBAC(list *k8s.ResourceList) {
	rep := a.rbac.Report()
	if list == nil || list.Kind != k8s.KindServiceAccounts || rep == nil {
		return
	}
	for _, c := range list.Columns {
		if c.Title == "RISK" {
			return
		}
	}
	scoreBySA := make(map[string]rbac.SubjectRiskScore, len(rep.SubjectScores))
	for _, sc := range rep.SubjectScores {
		if sc.Subject.Kind == rbacv1.ServiceAccountKind {
			scoreBySA[sc.Subject.Namespace+"/"+sc.Subject.Name] = sc
		}
	}
	list.Columns = append(list.Columns,
		k8s.TableColumn{Title: "RISK", Weight: 8, Min: 6},
		k8s.TableColumn{Title: "PATHS", Weight: 7, Min: 6},
	)
	for i := range list.Items {
		it := &list.Items[i]
		sc, ok := scoreBySA[it.Namespace+"/"+it.Name]
		if !ok {
			it.Cells = append(it.Cells, "0", "0")
			continue
		}
		it.Cells = append(it.Cells, fmt.Sprintf("%d", sc.Score), fmt.Sprintf("%d", sc.PathCount))
		if !sc.IsSystem && sc.Score >= 75 {
			it.Health = k8s.HealthError
		} else if !sc.IsSystem && sc.Score >= 50 && it.Health == k8s.HealthOK {
			it.Health = k8s.HealthWarn
		}
	}
}

func saveRemediationToFile(plan *rbac.RemediationPlan) (string, error) {
	if plan == nil {
		return "", fmt.Errorf("no remediation plan available")
	}
	safeName := sanitizeTempToken(plan.Name)
	var content strings.Builder
	ext := "yaml"
	if plan.SuggestedYAML != "" {
		content.WriteString("# k666s Minimal-Change RBAC Remediation\n")
		content.WriteString("# Action: " + plan.ActionType + "\n")
		content.WriteString("# Impact: " + plan.Impact + "\n")
		content.WriteString("# Command: " + plan.KubectlCmd + "\n")
		content.WriteString("# Safety: " + plan.SafetyNotes + "\n---\n")
		content.WriteString(plan.SuggestedYAML)
		if !strings.HasSuffix(plan.SuggestedYAML, "\n") {
			content.WriteString("\n")
		}
	} else {
		ext = "sh"
		content.WriteString("#!/usr/bin/env sh\n")
		content.WriteString("# k666s Minimal-Change RBAC Remediation\n")
		content.WriteString("# Action: " + plan.ActionType + "\n")
		content.WriteString("# Impact: " + plan.Impact + "\n")
		content.WriteString("# Safety: " + plan.SafetyNotes + "\n")
		content.WriteString(plan.KubectlCmd + "\n")
	}
	fname := fmt.Sprintf("k666s-remediation-%s-%s.%s", safeName, time.Now().Format("20060102-150405"), ext)
	if err := os.WriteFile(fname, []byte(content.String()), 0o600); err != nil {
		return "", err
	}
	return fname, nil
}

func (a *App) openTightenedPolicyPreview(d *k8s.ResourceDetail) {
	if d == nil {
		return
	}
	switch obj := d.RawObject.(type) {
	case *rbacv1.Role:
		safeRules, stripped := rbac.StripHighRiskRules(obj.Rules, false)
		rCopy := obj.DeepCopy()
		rCopy.ManagedFields = nil
		rCopy.ResourceVersion = ""
		rCopy.UID = ""
		rCopy.Rules = safeRules
		rCopy.TypeMeta = metav1.TypeMeta{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "Role"}
		y, _ := yaml.Marshal(rCopy)
		a.modal.OpenPolicyPreview(
			fmt.Sprintf("Least-Privilege Role YAML (%s/%s)", obj.Namespace, obj.Name),
			fmt.Sprintf("Stripped %d high-risk rule(s); kept %d least-privilege rule(s).", stripped, len(safeRules)),
			string(y),
		)
	case *rbacv1.ClusterRole:
		safeRules, stripped := rbac.StripHighRiskRules(obj.Rules, true)
		crCopy := obj.DeepCopy()
		crCopy.ManagedFields = nil
		crCopy.ResourceVersion = ""
		crCopy.UID = ""
		crCopy.Rules = safeRules
		crCopy.TypeMeta = metav1.TypeMeta{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "ClusterRole"}
		y, _ := yaml.Marshal(crCopy)
		a.modal.OpenPolicyPreview(
			fmt.Sprintf("Least-Privilege ClusterRole YAML (%s)", obj.Name),
			fmt.Sprintf("Stripped %d high-risk rule(s); kept %d least-privilege rule(s).", stripped, len(safeRules)),
			string(y),
		)
	default:
		ns := d.Namespace
		if ns == "" {
			ns = "default"
		}
		var safeRules []rbacv1.PolicyRule
		stripped := 0
		if idx := a.rbacIndex(); idx != nil && d.Kind == k8s.KindServiceAccounts {
			eff := idx.EffectiveRulesForSubject(rbac.CanonicalSubject{
				Key:       rbac.CanonicalSubjectKey(rbacv1.ServiceAccountKind, d.Namespace, d.Name),
				Kind:      rbacv1.ServiceAccountKind,
				Namespace: d.Namespace,
				Name:      d.Name,
			}, false)
			raw := make([]rbacv1.PolicyRule, 0, len(eff))
			for _, er := range eff {
				raw = append(raw, er.Rule)
			}
			safeRules, stripped = rbac.StripHighRiskRules(raw, false)
		}
		if len(safeRules) == 0 {
			if genRes, gerr := rbac.GenerateLeastPrivilegePolicy(rbac.PolicyGenOptions{
				Kind:                   "Role",
				Namespace:              ns,
				Name:                   d.Name + "-least-priv",
				AllowVerbs:             []string{"get", "list", "watch"},
				IncludeDefaultDenylist: true,
			}, rbac.DefaultK8sAPIResources); gerr == nil {
				a.modal.OpenPolicyPreview(
					fmt.Sprintf("Least-Privilege Policy Suggestion (%s/%s)", ns, d.Name),
					fmt.Sprintf("Stripped %d high-risk rule(s); %s", stripped, genRes.Summary),
					genRes.YAML,
				)
				return
			}
			safeRules = []rbacv1.PolicyRule{
				{APIGroups: []string{""}, Resources: []string{"pods", "services", "endpoints", "events"}, Verbs: []string{"get", "list", "watch"}},
			}
		}
		roleObj := &rbacv1.Role{
			TypeMeta:   metav1.TypeMeta{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "Role"},
			ObjectMeta: metav1.ObjectMeta{Name: d.Name + "-least-priv", Namespace: ns},
			Rules:      safeRules,
		}
		y, _ := yaml.Marshal(roleObj)
		a.modal.OpenPolicyPreview(
			fmt.Sprintf("Least-Privilege Policy Suggestion (%s/%s)", ns, d.Name),
			fmt.Sprintf("Stripped %d high-risk rule(s); generated safe Role template without secrets/exec/wildcards.", stripped),
			string(y),
		)
	}
}

// ---- Health Diagnostics Tier 2, Profile, Session Mute & AI Explain ----

func (a *App) BuildDiagRunOptions() []diag.Option {
	var opts []diag.Option
	if a.diagConfig != nil {
		if cfgOpts, err := a.diagConfig.ToRunOptions(); err == nil {
			opts = append(opts, cfgOpts...)
		}
	}
	opts = append(opts, diag.WithProfile(a.health.Profile()))
	if a.ctx.Client != nil {
		opts = append(opts, diag.WithCluster(a.ctx.Client.CurrentContext()))
	}
	if len(a.diagSessionExcludes) > 0 {
		opts = append(opts, diag.WithSessionExcludes(a.diagSessionExcludes))
	}
	return opts
}

func (a *App) reanalyzeLocal() {
	eng := a.diagEngine
	if eng == nil {
		eng = diag.DefaultEngine()
	}
	opts := a.BuildDiagRunOptions()
	var rep *diag.Report
	if a.diagSnapshot != nil {
		rep = eng.RunDiag(context.Background(), a.diagSnapshot, opts...)
	} else if a.ctx.Snapshot != nil {
		rep = eng.Run(context.Background(), a.ctx.Snapshot, opts...)
	} else {
		return
	}
	a.applyCachedExplanations(rep)
	a.ctx.Report = rep
	a.health.SetReport(rep)
}

func (a *App) fetchDiagSnapshotCmd() tea.Cmd {
	if a.ctx.Client == nil {
		return nil
	}
	a.health.SetTier2Loading(true)
	ns := a.ctx.Namespace
	seq := a.ctx.ScopeGen
	eng := a.diagEngine
	if eng == nil {
		eng = diag.DefaultEngine()
	}
	opts := a.BuildDiagRunOptions()
	cl := a.ctx.Client
	// Reuse existing Tier 1 snapshot when namespace matches so Tier 2 refresh avoids redundant Tier 1 lists.
	var baseSnap *k8s.ClusterSnapshot
	if a.ctx.Snapshot != nil && a.ctx.Snapshot.Namespace == ns {
		baseSnap = a.ctx.Snapshot
	}
	return a.tasks.Run("diag-tier2", 18*time.Second, func(ctx context.Context, _ uint64) tea.Msg {
		ds, err := cl.FetchDiagSnapshot(ctx, ns, baseSnap)
		if err != nil {
			return appctx.DiagSnapshotLoadedMsg{Seq: seq, Err: err}
		}
		rep := eng.RunDiag(ctx, ds, opts...)
		return appctx.DiagSnapshotLoadedMsg{Seq: seq, DiagSnap: ds, Report: rep}
	})
}

func (a *App) runHealthExplainCmd(f diag.Finding) tea.Cmd {
	if a.diagConfig == nil || a.diagConfig.LoadedFromLocal {
		return nil
	}
	expCfg := explain.ConfigFromDiag(a.diagConfig.Explain, a.diagConfig.ExplainAnonymize())
	expCfg.Enabled = true
	return a.tasks.Run("health-explain", 30*time.Second, func(ctx context.Context, _ uint64) tea.Msg {
		exp, err := explain.NewExplainer(expCfg)
		if err != nil {
			return appctx.HealthExplainLoadedMsg{
				RuleID: f.RuleID, Cluster: f.Cluster, TargetID: f.TargetID(),
				Container: f.Container, Title: f.Title, Err: err,
			}
		}
		res, err := exp.Explain(ctx, f)
		return appctx.HealthExplainLoadedMsg{
			RuleID: f.RuleID, Cluster: f.Cluster, TargetID: f.TargetID(),
			Container: f.Container, Title: f.Title, Exp: res, Err: err,
		}
	})
}

func findingExplainKey(ruleID, cluster, targetID, container, title string) string {
	return ruleID + "|" + cluster + "|" + targetID + "|" + container + "|" + title
}

func matchesExplainTarget(f *diag.Finding, ruleID, cluster, targetID, container, title string) bool {
	if f == nil || f.RuleID != ruleID || f.TargetID() != targetID {
		return false
	}
	if cluster != "" && f.Cluster != "" && f.Cluster != cluster {
		return false
	}
	if container != "" && f.Container != container {
		return false
	}
	if title != "" && f.Title != title {
		return false
	}
	return true
}

func (a *App) applyCachedExplanations(rep *diag.Report) {
	if rep == nil || len(a.healthExplanations) == 0 {
		return
	}
	for i := range rep.Findings {
		f := &rep.Findings[i]
		if f.Explanation != nil {
			continue
		}
		if exp, ok := a.healthExplanations[findingExplainKey(f.RuleID, f.Cluster, f.TargetID(), f.Container, f.Title)]; ok {
			f.Explanation = exp
		}
	}
}

func formatAIExplanation(exp *diag.AIExplanation) string {
	if exp == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString("Summary:\n")
	b.WriteString(exp.Summary + "\n")
	if len(exp.Steps) > 0 {
		b.WriteString("\nRecommended Steps:\n")
		for i, st := range exp.Steps {
			b.WriteString(fmt.Sprintf("%d. %s\n", i+1, st))
		}
	}
	meta := fmt.Sprintf("\n[provider=%s model=%s anonymized=%v cached=%v]", exp.Provider, exp.Model, exp.Anonymized, exp.Cached)
	b.WriteString(meta)
	return b.String()
}
