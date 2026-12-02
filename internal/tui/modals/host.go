package modals

import (
	"fmt"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"k666s/internal/diag"
	"k666s/internal/k8s"
	"k666s/internal/rbac"
	"k666s/internal/tui/appctx"
	"k666s/internal/tui/styles"
)

// Kind identifies which overlay modal is currently active.
type Kind int

const (
	KindNone Kind = iota
	KindHelp
	KindSelectContext
	KindSelectNamespace
	KindSelectContainer
	KindSelectSkin
	KindConfirm
	KindScale
	KindCreateSA
	KindBindSA
	KindCanI
	KindWhoCan
	KindRemediation
	KindPolicyPreview
	KindTokenResult
	KindIRHunt
	KindIRClusters
	KindHealthExport
	KindHealthJump
	KindHealthIgnore
	KindHealthExplain
)

// Host is a self-contained tea.Model managing all TUI overlay modals.
type Host struct {
	ctx     *appctx.Context
	kind    Kind
	title   string
	options []string
	filter  string
	cursor  int

	confirm  appctx.ConfirmAction
	input    string
	inputErr string

	targetKind k8s.ResourceKind
	targetNS   string
	targetName string
	forExec    bool

	canIResult       *k8s.PermissionCheckResult
	canILocalMatches []rbac.WhoCanMatch
	tokenResult      *k8s.SATokenResult

	whoCanExpandGroups bool
	whoCanQueried      bool
	whoCanMatches      []rbac.WhoCanMatch

	remSeq          uint64
	remChoke        *rbac.ChokePoint
	remPlan         *rbac.RemediationPlan
	remDryRunOK     bool
	remDryRunMsg    string
	remConfirmApply bool
	remReadOnly     bool

	policyTitle   string
	policyYAML    string
	policySummary string

	irHuntMode          int // 0=All Pods in NS, 1=Suspicious Pods, 2=Deep Node Probe
	irHuntFocus         int // 0=IOCs input, 1=Probe/Debug Image input
	irProbeImage        string
	irEphemeralFallback bool
	irNodeEBPF          bool
	irEBPFDuration      string
	irSelectedCtxs      map[string]bool

	healthRefs       []k8s.ResourceRef
	healthFinding    *diag.Finding
	healthSnippet    string
	healthExplainOut string
	healthExplainErr string
	healthExplaining bool

	width  int
	height int
}

// NewHost creates a closed modal Host bound to shared appctx.Context.
func NewHost(ctx *appctx.Context) *Host {
	return &Host{ctx: ctx, width: 120, height: 36}
}

func (h *Host) Init() tea.Cmd             { return nil }
func (h *Host) IsOpen() bool              { return h.kind != KindNone }
func (h *Host) Kind() Kind                { return h.kind }
func (h *Host) SetSize(w, height int)     { h.width = w; h.height = height }
func (h *Host) Confirm() appctx.ConfirmAction { return h.confirm }
func (h *Host) IRHuntMode() int           { return h.irHuntMode }
func (h *Host) IRHuntFocus() int          { return h.irHuntFocus }
func (h *Host) IRProbeImage() string      { return h.irProbeImage }
func (h *Host) IREphemeralFallback() bool { return h.irEphemeralFallback }
func (h *Host) IRNodeEBPF() bool          { return h.irNodeEBPF }
func (h *Host) IREBPFDuration() string    { return h.irEBPFDuration }

// SetQuarantinePreview attaches CNI/Additive-NetPol preflight warnings only if the matching quarantine confirm modal is still open.
func (h *Host) SetQuarantinePreview(cluster, ns, pod, warn string) {
	if h.kind != KindConfirm || h.confirm.ActionType != "quarantine" {
		return
	}
	if h.confirm.Cluster != cluster || h.confirm.Namespace != ns || h.confirm.Name != pod {
		return
	}
	h.confirm.QuarPreviewWarning = warn
}

func (h *Host) SetInputError(msg string)           { h.inputErr = msg }
func (h *Host) InputErr() string                   { return h.inputErr }
func (h *Host) WhoCanMatches() []rbac.WhoCanMatch  { return h.whoCanMatches }
func (h *Host) RemReadOnly() bool                  { return h.remReadOnly }
func (h *Host) RemPlan() *rbac.RemediationPlan     { return h.remPlan }
func (h *Host) RemSeq() uint64                     { return h.remSeq }

func (h *Host) SetCanIResult(res *k8s.PermissionCheckResult) {
	h.SetCanIResultWithTrace(res, nil)
}

func (h *Host) SetCanIResultWithTrace(res *k8s.PermissionCheckResult, localMatches []rbac.WhoCanMatch) {
	h.inputErr = ""
	h.canIResult = res
	h.canILocalMatches = localMatches
}

func (h *Host) SetWhoCanMatches(matches []rbac.WhoCanMatch, errMsg string) {
	h.inputErr = errMsg
	if errMsg == "" {
		h.whoCanQueried = true
		h.cursor = 0
		h.whoCanMatches = matches
	}
}

// SetRemediationResult updates dry-run/apply status ONLY if the modal is still open on the matching request seq.
func (h *Host) SetRemediationResult(seq uint64, dryRun bool, msg string, err error) (matched bool) {
	if h.kind != KindRemediation || (seq != 0 && seq != h.remSeq) {
		return false
	}
	if err != nil {
		h.remDryRunOK = false
		h.remConfirmApply = false
		h.remDryRunMsg = err.Error()
		h.inputErr = err.Error()
		return true
	}
	h.inputErr = ""
	if dryRun {
		h.remDryRunOK = true
		h.remDryRunMsg = msg
	}
	return true
}

func (h *Host) OpenHelp() {
	h.kind = KindHelp
	h.title = "k666s Keyboard Shortcuts"
	h.inputErr = ""
}

func (h *Host) OpenSelect(kind Kind, title string, opts []string, current string) {
	h.kind = kind
	h.title = title
	h.options = opts
	h.filter = ""
	h.cursor = 0
	h.inputErr = ""
	for i, o := range opts {
		if o == current {
			h.cursor = i
			break
		}
	}
}

func (h *Host) OpenSelectContainer(kind k8s.ResourceKind, ns, name string, containers []string, forExec bool) {
	h.targetKind = kind
	h.targetNS = ns
	h.targetName = name
	h.forExec = forExec
	cur := ""
	if len(containers) > 0 {
		cur = containers[0]
	}
	h.OpenSelect(KindSelectContainer, "Select Container for Exec", containers, cur)
}

func (h *Host) OpenConfirm(title string, act appctx.ConfirmAction) {
	h.kind = KindConfirm
	h.title = title
	h.confirm = act
	h.inputErr = ""
}

func (h *Host) OpenScale(kind k8s.ResourceKind, ns, name, currentReplicas string) {
	h.kind = KindScale
	h.title = fmt.Sprintf("Scale %s/%s", ns, name)
	h.targetKind = kind
	h.targetNS = ns
	h.targetName = name
	h.input = currentReplicas
	h.inputErr = ""
}

func (h *Host) OpenCreateSA(defaultNS string) {
	h.kind = KindCreateSA
	h.title = "Create ServiceAccount"
	if defaultNS == "" || defaultNS == "all" {
		defaultNS = "default"
	}
	h.input = defaultNS + "/"
	h.inputErr = ""
}

func (h *Host) OpenBindSA(saNS, saName string) {
	h.kind = KindBindSA
	h.title = fmt.Sprintf("Bind Role to SA (%s/%s)", saNS, saName)
	h.targetNS = saNS
	h.targetName = saName
	h.input = fmt.Sprintf("ClusterRole/view %s", saNS)
	h.inputErr = ""
}

func (h *Host) OpenCanI(saNS, saName, defaultNS string) {
	h.kind = KindCanI
	h.targetNS = saNS
	h.targetName = saName
	if saName != "" {
		h.title = fmt.Sprintf("Can-I Permission Check (SA: %s/%s)", saNS, saName)
	} else {
		h.title = "Can-I Permission Check (Current User)"
	}
	nsHint := defaultNS
	if nsHint == "" || nsHint == "all" {
		nsHint = "default"
	}
	h.input = "get pods " + nsHint
	h.inputErr = ""
	h.canIResult = nil
	h.canILocalMatches = nil
}

func (h *Host) OpenWhoCan(defaultNS string) {
	h.kind = KindWhoCan
	h.title = "Who-Can Reverse RBAC Lookup (In-Memory)"
	nsHint := defaultNS
	if nsHint == "" || nsHint == "all" {
		nsHint = "all"
	}
	h.input = "get secrets " + nsHint
	h.inputErr = ""
	h.cursor = 0
	h.whoCanExpandGroups = true
	h.whoCanQueried = false
	h.whoCanMatches = nil
}

func (h *Host) OpenRemediation(cp *rbac.ChokePoint, plan *rbac.RemediationPlan, readOnly bool) {
	h.kind = KindRemediation
	h.remSeq++
	h.title = "Minimal-Change RBAC Remediation Preview"
	if plan != nil {
		tgt := plan.Name
		if plan.Namespace != "" {
			tgt = plan.Namespace + "/" + plan.Name
		}
		h.title = fmt.Sprintf("Remediation Preview (%s %s)", plan.TargetKind.DisplayName(), tgt)
	}
	h.remChoke = cp
	h.remPlan = plan
	h.remDryRunOK = false
	h.remDryRunMsg = ""
	h.remConfirmApply = false
	h.remReadOnly = readOnly
	h.inputErr = ""
}

func (h *Host) OpenPolicyPreview(title, summary, yamlText string) {
	h.kind = KindPolicyPreview
	h.policyTitle = title
	h.policySummary = summary
	h.policyYAML = yamlText
	h.inputErr = ""
}

func (h *Host) OpenTokenResult(res *k8s.SATokenResult) {
	h.kind = KindTokenResult
	h.title = fmt.Sprintf("Issued SA Token (%s/%s)", res.Namespace, res.Name)
	h.tokenResult = res
	h.inputErr = ""
}

func (h *Host) OpenIRHunt(defaultProbeImage string) {
	h.kind = KindIRHunt
	h.title = "IR Live Runtime & IOC Hunt"
	h.irHuntMode = 0
	h.irHuntFocus = 0
	h.irEphemeralFallback = false
	h.irNodeEBPF = false
	h.irEBPFDuration = "20s"
	if strings.TrimSpace(defaultProbeImage) == "" {
		defaultProbeImage = "busybox:1.36"
	}
	h.irProbeImage = strings.TrimSpace(defaultProbeImage)
	h.input = ""
	h.inputErr = ""
}

func (h *Host) OpenIRClusters(allCtxs []string, active []string) {
	h.kind = KindIRClusters
	h.title = "Select Target Clusters for IR Scan"
	h.options = allCtxs
	h.cursor = 0
	h.irSelectedCtxs = make(map[string]bool, len(active))
	for _, c := range active {
		h.irSelectedCtxs[c] = true
	}
	if len(h.irSelectedCtxs) == 0 && len(allCtxs) > 0 {
		h.irSelectedCtxs[allCtxs[0]] = true
	}
	h.inputErr = ""
}

func (h *Host) Close() {
	h.kind = KindNone
	h.filter = ""
	h.input = ""
	h.inputErr = ""
	h.canIResult = nil
	h.canILocalMatches = nil
	h.whoCanMatches = nil
	h.whoCanQueried = false
	h.remChoke = nil
	h.remPlan = nil
	h.remDryRunOK = false
	h.remDryRunMsg = ""
	h.remConfirmApply = false
	h.policyYAML = ""
	h.tokenResult = nil
	h.healthRefs = nil
	h.healthFinding = nil
	h.healthSnippet = ""
	h.healthExplainOut = ""
	h.healthExplainErr = ""
	h.healthExplaining = false
}

// Update routes keyboard events to the active modal handler.
func (h *Host) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	km, ok := msg.(tea.KeyMsg)
	if !ok || h.kind == KindNone {
		return h, nil
	}
	switch h.kind {
	case KindHelp:
		return h, h.handleHelpKey(km)
	case KindConfirm:
		return h, h.handleConfirmKey(km)
	case KindSelectContext, KindSelectNamespace, KindSelectContainer, KindSelectSkin:
		return h, h.handleSelectKey(km)
	case KindScale:
		return h, h.handleScaleKey(km)
	case KindCreateSA:
		return h, h.handleCreateSAKey(km)
	case KindBindSA:
		return h, h.handleBindSAKey(km)
	case KindCanI:
		return h, h.handleCanIKey(km)
	case KindWhoCan:
		return h, h.handleWhoCanKey(km)
	case KindRemediation:
		return h, h.handleRemediationKey(km)
	case KindPolicyPreview:
		return h, h.handlePolicyPreviewKey(km)
	case KindTokenResult:
		return h, h.handleTokenResultKey(km)
	case KindIRHunt:
		return h, h.handleIRHuntKey(km)
	case KindIRClusters:
		return h, h.handleIRClustersKey(km)
	case KindHealthExport:
		return h, h.handleHealthExportKey(km)
	case KindHealthJump:
		return h, h.handleHealthJumpKey(km)
	case KindHealthIgnore:
		return h, h.handleHealthIgnoreKey(km)
	case KindHealthExplain:
		return h, h.handleHealthExplainKey(km)
	}
	return h, nil
}

// View renders the active centered modal dialog.
func (h *Host) View() string {
	if h.kind == KindNone {
		return ""
	}
	termW, termH := h.width, h.height
	boxW := styles.MinInt(styles.MaxInt(termW-16, 48), 86)
	var content string

	switch h.kind {
	case KindHelp:
		boxW, content = h.renderHelp(termW, termH)
	case KindSelectContext, KindSelectNamespace, KindSelectContainer, KindSelectSkin:
		boxW, content = h.renderSelect(termW, termH)
	case KindConfirm:
		boxW, content = h.renderConfirm(termW)
	case KindScale:
		boxW, content = h.renderScale()
	case KindCreateSA:
		boxW, content = h.renderCreateSA()
	case KindBindSA:
		boxW, content = h.renderBindSA()
	case KindCanI:
		boxW, content = h.renderCanI(termW)
	case KindWhoCan:
		boxW, content = h.renderWhoCan(termW, termH)
	case KindRemediation:
		boxW, content = h.renderRemediation(termW)
	case KindPolicyPreview:
		boxW, content = h.renderPolicyPreview(termW, termH)
	case KindTokenResult:
		boxW, content = h.renderTokenResult()
	case KindIRHunt:
		boxW, content = h.renderIRHunt()
	case KindIRClusters:
		boxW, content = h.renderIRClusters(termW, termH)
	case KindHealthExport:
		boxW, content = h.renderHealthExport(termW)
	case KindHealthJump:
		boxW, content = h.renderHealthJump(termW)
	case KindHealthIgnore:
		boxW, content = h.renderHealthIgnore(termW)
	case KindHealthExplain:
		boxW, content = h.renderHealthExplain(termW)
	}

	box := styles.ModalBox.Width(boxW).Render(content)
	return lipgloss.Place(termW, termH, lipgloss.Center, lipgloss.Center, box,
		lipgloss.WithWhitespaceChars(" "),
		lipgloss.WithWhitespaceForeground(styles.ColorWhitespace))
}

func (h *Host) emit(msg tea.Msg) tea.Cmd {
	return appctx.EmitCmd(h.ctx, msg)
}

func (h *Host) closeModalCmd() tea.Cmd {
	return h.emit(appctx.CloseModalMsg{})
}
