package appctx

import (
	"context"
	"time"

	"k8s.io/apimachinery/pkg/runtime/schema"
	"k666s/internal/config"
	"k666s/internal/diag"
	"k666s/internal/ir"
	"k666s/internal/k8s"
	"k666s/internal/k8s/discovery"
	"k666s/internal/k8s/logstream"
	"k666s/internal/k8s/store"
	"k666s/internal/rbac"
)

// ---- Inbound Async Results ----

type TickMsg time.Time

type WatchScopeStartedMsg struct {
	Gen uint64
	Ch  <-chan store.WatchBatch
	Err error
}

type LogStreamStartedMsg struct {
	Seq      uint64
	StreamID int
	Cancel   context.CancelFunc
	Ch       <-chan logstream.LogEntry
	Agg      logstream.Aggregator
	Err      error
}

type DiscoveryLoadedMsg struct {
	Seq uint64
	Err error
}

type WatchBatchMsg struct {
	Batch  store.WatchBatch
	Closed bool
}

type DiagAnalyzedMsg struct {
	Seq    uint64
	Report *diag.Report
}

type SnapshotLoadedMsg struct {
	Seq    uint64
	Snap   *k8s.ClusterSnapshot
	Report *diag.Report
	Err    error
}

type ListLoadedMsg struct {
	Seq  uint64
	Kind k8s.ResourceKind
	List *k8s.ResourceList
	Err  error
}

type DetailLoadedMsg struct {
	ReqID        uint64
	Detail       *k8s.ResourceDetail
	ToYAML       bool
	QuickInspect bool
	Err          error
}

type NamespacesLoadedMsg struct {
	Seq   uint64
	Names []string
	Err   error
}

type ContainersLoadedMsg struct {
	Seq                uint64
	Cluster            string
	Client             *k8s.Client
	Kind               k8s.ResourceKind
	Namespace          string
	Name               string
	Containers         []string
	PreferredContainer string
	ForExec            bool
	Err                error
}

type LogLineMsg struct {
	StreamID int
	Line     k8s.LogLine
	Closed   bool
}

type LogBatchMsg struct {
	StreamID int
	Lines    []k8s.LogLine
	Closed   bool
}

type LogEntryBatchMsg struct {
	StreamID int
	Entries  []logstream.LogEntry
	Closed   bool
}

type ContextSwitchedMsg struct {
	ContextName string
	JumpRef     *k8s.ResourceRef
	Err         error
}

type ActionResultMsg struct {
	Msg string
	Err error
}

type EditorFinishedMsg struct {
	Kind       k8s.ResourceKind
	GVR        schema.GroupVersionResource
	Namespaced bool
	IsCRD      bool
	Namespace  string
	Name       string
	TempFile   string
	OrigYAML   string
	Err        error
}

type ExecFinishedMsg struct {
	Err error
}

type PluginFinishedMsg struct {
	Name   string
	Output string
	Err    error
}

type TokenIssuedMsg struct {
	Res *k8s.SATokenResult
	Err error
}

type CanIResultMsg struct {
	Res          *k8s.PermissionCheckResult
	LocalMatches []rbac.WhoCanMatch
	Err          error
}

type RBACReportLoadedMsg struct {
	Seq    uint64
	Report *rbac.RBACReport
	Matrix *rbac.AccessMatrix
	Err    error
}

type RemediationResultMsg struct {
	Seq    uint64
	DryRun bool
	Msg    string
	Err    error
}

type IRScanLoadedMsg struct {
	Seq    uint64
	Report *ir.MultiIRReport
	Err    error
}

type IRHuntFinishedMsg struct {
	Seq     uint64
	Results []ir.RuntimeTargetResult
	Summary string
	Err     error
}

type QuarantinePreviewMsg struct {
	Cluster   string
	Namespace string
	PodName   string
	Preview   *k8s.QuarantineResult
}

// ---- Outbound Child -> Root Intents ----

type ToastMsg struct {
	Text  string
	IsErr bool
}

type NavigateKindMsg struct {
	Kind k8s.ResourceKind
}

type NavigateResourceMsg struct {
	Meta *discovery.ResourceMeta
}

type ClosePaletteMsg struct{}

type OpenNamespacePickerMsg struct{}

type OpenContextPickerMsg struct{}

type SwitchSkinMsg struct {
	SkinName string
}

type OpenSelectorLogsMsg struct {
	Query string
}

type QuitAppMsg struct{}

type OpenDetailMsg struct {
	Kind       k8s.ResourceKind
	GVR        schema.GroupVersionResource
	Namespaced bool
	IsCRD      bool
	Namespace  string
	Name       string
	Detail     *k8s.ResourceDetail // optional already-loaded detail (e.g., from QuickPane)
}

type OpenYAMLMsg struct {
	Kind       k8s.ResourceKind
	GVR        schema.GroupVersionResource
	Namespaced bool
	IsCRD      bool
	Namespace  string
	Name       string
	RawObj     any // optional already-loaded object
}

type OpenLogsMsg struct {
	Cluster            string
	Kind               k8s.ResourceKind
	Namespace          string
	Name               string
	PreferredContainer string
}

type OpenExecMsg struct {
	Kind      k8s.ResourceKind
	Namespace string
	Name      string
}

type JumpRelationMsg struct {
	Cluster string // optional target cluster when jumping from multi-cluster IR
	Ref     *k8s.ResourceRef
}

type PopPageMsg struct{}

type ToggleQuickPaneMsg struct{}

type CloseQuickPaneMsg struct{}

type SyncQuickPaneMsg struct{}

type FocusSidebarMsg struct{}

type FocusMainMsg struct{}

type ConfirmAction struct {
	ActionType         string // "delete", "restart", "cordon", "uncordon", "quarantine", "unquarantine", "plugin"
	Cluster            string
	Kind               k8s.ResourceKind
	GVR                schema.GroupVersionResource
	Namespaced         bool
	IsCRD              bool
	Namespace          string
	Name               string
	Message            string
	QuarDetachLabels   bool
	QuarCNINativeDeny  bool
	QuarPreviewWarning string
	PluginSpec         *config.PluginSpec
	PluginArgs         []string
	PluginEnv          []string
}

type TriggerPluginMsg struct {
	Spec         config.PluginSpec
	ExpandedArgs []string
	PluginEnv    []string
}

type OpenConfirmModalMsg struct {
	Title  string
	Action ConfirmAction
}

type ExecuteConfirmActionMsg struct {
	Action ConfirmAction
}

type OpenScaleModalMsg struct {
	Kind            k8s.ResourceKind
	Namespace       string
	Name            string
	CurrentReplicas string
}

type ScaleWorkloadMsg struct {
	Kind      k8s.ResourceKind
	Namespace string
	Name      string
	Replicas  int32
}

type OpenCreateSAModalMsg struct {
	DefaultNS string
}

type CreateSAMsg struct {
	Namespace string
	Name      string
}

type OpenBindSAModalMsg struct {
	SANamespace string
	SAName      string
}

type BindSAMsg struct {
	SANamespace string
	SAName      string
	RoleKind    string
	RoleName    string
	ScopeNS     string
}

type OpenCanIModalMsg struct {
	SANamespace string
	SAName      string
	DefaultNS   string
}

type RunCanIMsg struct {
	SANamespace  string
	SAName       string
	TargetNS     string
	Verb         string
	Resource     string
	ResourceName string
}

type OpenWhoCanModalMsg struct {
	DefaultNS string
}

type RunWhoCanMsg struct {
	Query        string
	ExpandGroups bool
}

type OpenRemediationModalMsg struct {
	ChokePoint *rbac.ChokePoint
	Plan       *rbac.RemediationPlan
}

type RunRemediationMsg struct {
	Seq    uint64
	Plan   *rbac.RemediationPlan
	DryRun bool
}

type SaveRemediationMsg struct {
	Plan *rbac.RemediationPlan
}

type OpenPolicyPreviewMsg struct {
	Detail *k8s.ResourceDetail
}

type SavePolicyPreviewMsg struct {
	Title    string
	YAMLText string
}

type ExportRBACReportMsg struct {
	Report *rbac.RBACReport
}

type IssueSATokenMsg struct {
	Namespace string
	Name      string
}

type ExportSATokenMsg struct {
	Result *k8s.SATokenResult
}

type OpenIRHuntModalMsg struct {
	DefaultProbeImage string
}

type RunIRHuntMsg struct {
	Mode              int
	IOCRaw            string
	ProbeImage        string
	EphemeralFallback bool
	NodeEBPF          bool
	EBPFDuration      string
}

type ExportIRReportMsg struct {
	Report *ir.MultiIRReport
}

type OpenIRClustersModalMsg struct{}

type IRClustersSelectedMsg struct {
	Contexts []string
}

type IRWindowCycledMsg struct {
	Label string
}

type CollectEvidenceMsg struct {
	Cluster   string
	Namespace string
	PodName   string
}

type LaunchEditorMsg struct {
	Kind        k8s.ResourceKind
	GVR         schema.GroupVersionResource
	Namespaced  bool
	IsCRD       bool
	Namespace   string
	Name        string
	YAMLContent string
	FallbackObj any
}

type SwitchNamespaceMsg struct {
	Namespace string
}

type SwitchContextMsg struct {
	ContextName string
	JumpRef     *k8s.ResourceRef
}

type LaunchExecContainerMsg struct {
	Namespace string
	PodName   string
	Container string
}

type RestartLogStreamMsg struct{}

type CloseModalMsg struct{}

// ---- Health Diagnostics (Tier 2 / Modals / AI Explain) ----

type DiagSnapshotLoadedMsg struct {
	Seq      uint64
	DiagSnap *k8s.DiagSnapshot
	Report   *diag.Report
	Err      error
}

type HealthExplainLoadedMsg struct {
	RuleID    string
	Cluster   string
	TargetID  string
	Container string
	Title     string
	Exp       *diag.AIExplanation
	Err       error
}

type CycleHealthProfileMsg struct {
	Profile diag.Profile
}

type OpenHealthExportModalMsg struct{}

type ExportHealthReportMsg struct {
	Format string
}

type OpenHealthJumpModalMsg struct {
	Finding *diag.Finding
}

type OpenHealthIgnoreModalMsg struct {
	Finding *diag.Finding
}

type MuteHealthFindingMsg struct {
	Finding diag.Finding
}

type OpenHealthExplainModalMsg struct {
	Finding *diag.Finding
}
