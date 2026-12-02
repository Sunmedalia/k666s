package pages

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k666s/internal/config"
	"k666s/internal/k8s"
	"k666s/internal/k8s/render"
	"k666s/internal/tui/appctx"
	"k666s/internal/tui/keys"
	"k666s/internal/tui/styles"
)

// TablePage is the primary resource table router.Page sub-model.
type TablePage struct {
	ctx               *appctx.Context
	kind              k8s.ResourceKind
	titleOverride     string
	list              *k8s.ResourceList
	filtered          []k8s.ResourceItem
	cursor            int
	offset            int
	search            string
	searching         bool
	abnormalOnly      bool
	sortCol           int
	sortDesc          bool
	sortUserSet       bool
	sortSelecting     bool
	sortCursor        int
	pendingSelectNS   string
	pendingSelectName string

	width   int
	height  int
	focused bool
}

// NewTablePage constructs a TablePage for the given ResourceKind.
func NewTablePage(ctx *appctx.Context, kind k8s.ResourceKind) *TablePage {
	return &TablePage{
		ctx:     ctx,
		kind:    kind,
		focused: true,
		width:   96,
		height:  30,
	}
}

func (tp *TablePage) Init() tea.Cmd             { return nil }
func (tp *TablePage) ID() string                { return "table:" + string(tp.kind) }
func (tp *TablePage) Title() string {
	if tp.titleOverride != "" {
		return tp.titleOverride
	}
	return tp.kind.DisplayName()
}
func (tp *TablePage) Breadcrumb() string        { return tp.Title() }
func (tp *TablePage) SetSize(w, h int)          { tp.width = w; tp.height = h }
func (tp *TablePage) SetFocused(f bool)         { tp.focused = f }
func (tp *TablePage) Kind() k8s.ResourceKind    { return tp.kind }
func (tp *TablePage) SetKind(k k8s.ResourceKind) { tp.kind = k; tp.titleOverride = "" }
func (tp *TablePage) SetTitleOverride(t string) { tp.titleOverride = t }
func (tp *TablePage) CapturingInput() bool      { return tp.searching || tp.sortSelecting }
func (tp *TablePage) OnEnter(ctx *appctx.Context) tea.Cmd { tp.ctx = ctx; return nil }
func (tp *TablePage) OnLeave() tea.Cmd          { return nil }

// Accessors for inspection and testing.
func (tp *TablePage) List() *k8s.ResourceList    { return tp.list }
func (tp *TablePage) ClearList()                 { tp.list = nil; tp.filtered = nil }
func (tp *TablePage) Filtered() []k8s.ResourceItem { return tp.filtered }
func (tp *TablePage) Cursor() int                { return tp.cursor }
func (tp *TablePage) SortSelecting() bool        { return tp.sortSelecting }
func (tp *TablePage) SortCursor() int            { return tp.sortCursor }
func (tp *TablePage) SortCol() int               { return tp.sortCol }
func (tp *TablePage) SortDesc() bool             { return tp.sortDesc }
func (tp *TablePage) Searching() bool            { return tp.searching }

func (tp *TablePage) SetPendingSelect(ns, name string) {
	tp.pendingSelectNS = ns
	tp.pendingSelectName = name
}

func (tp *TablePage) ResetState() {
	tp.search = ""
	tp.searching = false
	tp.abnormalOnly = false
	tp.ResetSort()
	tp.cursor = 0
	tp.offset = 0
}

func (tp *TablePage) ResetSort() {
	tp.sortCol = 0
	tp.sortDesc = false
	tp.sortUserSet = false
	tp.sortSelecting = false
	tp.sortCursor = 0
}

func (tp *TablePage) EnterSortMode() {
	tp.sortSelecting = true
	tp.sortCursor = tp.sortCol
}

func (tp *TablePage) MoveSortCursor(delta int) {
	if tp.list == nil || len(tp.list.Columns) == 0 {
		return
	}
	n := len(tp.list.Columns)
	tp.sortCursor = (tp.sortCursor + delta + n) % n
}

func (tp *TablePage) ApplySortAtCursor() string {
	if tp.list == nil || len(tp.list.Columns) == 0 {
		return ""
	}
	if tp.sortCursor == tp.sortCol {
		tp.sortDesc = !tp.sortDesc
	} else {
		tp.sortCol = tp.sortCursor
		tp.sortDesc = false
	}
	tp.sortUserSet = true
	tp.ApplyFilter()
	return tp.SortLabel()
}

func (tp *TablePage) ToggleSortOrder() string {
	tp.sortDesc = !tp.sortDesc
	tp.sortUserSet = true
	tp.ApplyFilter()
	return tp.SortLabel()
}

func (tp *TablePage) SortLabel() string {
	if tp.list == nil || len(tp.list.Columns) == 0 {
		return ""
	}
	colIdx := tp.sortCol
	if colIdx < 0 || colIdx >= len(tp.list.Columns) {
		colIdx = 0
	}
	arrow := "ASC ▲"
	if tp.sortDesc {
		arrow = "DESC ▼"
	}
	return fmt.Sprintf("%s %s", tp.list.Columns[colIdx].Title, arrow)
}

func (tp *TablePage) SetData(list *k8s.ResourceList) {
	var targetNS, targetName string
	hasPending := tp.pendingSelectName != ""
	if hasPending {
		targetNS, targetName = tp.pendingSelectNS, tp.pendingSelectName
		tp.pendingSelectNS = ""
		tp.pendingSelectName = ""
	} else if sel := tp.Selected(); sel != nil {
		targetNS, targetName = sel.Namespace, sel.Name
	}
	if list != nil && tp.ctx != nil && tp.ctx.Config != nil {
		if vc, ok := tp.ctx.Config.ViewFor(viewKeyCandidates(tp.kind, list.GVR)...); ok {
			if len(vc.Columns) > 0 {
				list = render.ApplyColumnFilter(list, vc.Columns)
			}
			if vc.SortBy != "" && !tp.sortUserSet {
				want := strings.ToUpper(strings.TrimSpace(vc.SortBy))
				for i, col := range list.Columns {
					if strings.ToUpper(strings.TrimSpace(col.Title)) == want {
						tp.sortCol = i
						tp.sortDesc = vc.SortDesc
						break
					}
				}
			}
		}
	}
	tp.list = list
	if tp.list != nil && tp.sortCol >= len(tp.list.Columns) {
		tp.sortCol = 0
	}
	tp.ApplyFilter()
	if targetName != "" {
		for i, it := range tp.filtered {
			if it.Name == targetName && (targetNS == "" || it.Namespace == targetNS) {
				tp.cursor = i
				return
			}
		}
	}
	if tp.cursor >= len(tp.filtered) {
		tp.cursor = styles.MaxInt(0, len(tp.filtered)-1)
	}
}

func formatGVRString(gvr schema.GroupVersionResource) string {
	if gvr.Resource == "" {
		return ""
	}
	if gvr.Group != "" {
		return gvr.Group + "/" + gvr.Version + "/" + gvr.Resource
	}
	if gvr.Version != "" {
		return gvr.Version + "/" + gvr.Resource
	}
	return gvr.Resource
}

func viewKeyCandidates(kind k8s.ResourceKind, gvr schema.GroupVersionResource) []string {
	var keys []string
	if gvrStr := formatGVRString(gvr); gvrStr != "" {
		keys = append(keys, gvrStr)
	}
	if gvr.Group != "" && gvr.Resource != "" {
		keys = append(keys, gvr.Resource+"."+gvr.Group)
	}
	if gvr.Resource != "" {
		keys = append(keys, gvr.Resource)
	}
	if kind != "" {
		keys = append(keys, string(kind))
	}
	return keys
}

func (tp *TablePage) activeGVR() schema.GroupVersionResource {
	if tp.list != nil && tp.list.GVR.Resource != "" {
		return tp.list.GVR
	}
	if sel := tp.Selected(); sel != nil && sel.GVR.Resource != "" {
		return sel.GVR
	}
	if gvr, _, ok := k8s.ResourceKindToGVR(tp.kind); ok {
		return gvr
	}
	return schema.GroupVersionResource{}
}

func (tp *TablePage) ApplyFilter() {
	if tp.list == nil {
		tp.filtered = nil
		tp.cursor = 0
		tp.offset = 0
		return
	}
	q := strings.ToLower(strings.TrimSpace(tp.search))
	out := make([]k8s.ResourceItem, 0, len(tp.list.Items))
	for _, it := range tp.list.Items {
		if tp.abnormalOnly && (it.Health == k8s.HealthOK || it.Health == k8s.HealthMuted) {
			continue
		}
		if q != "" && !strings.Contains(it.SearchText, q) {
			continue
		}
		out = append(out, it)
	}

	tp.sortItems(out)

	tp.filtered = out
	if tp.cursor >= len(tp.filtered) {
		tp.cursor = styles.MaxInt(0, len(tp.filtered)-1)
	}
	if tp.offset > tp.cursor {
		tp.offset = tp.cursor
	}
}

func (tp *TablePage) sortItems(items []k8s.ResourceItem) {
	if tp.list == nil || len(tp.list.Columns) == 0 || len(items) <= 1 {
		return
	}
	colIdx := tp.sortCol
	if colIdx < 0 || colIdx >= len(tp.list.Columns) {
		colIdx = 0
	}
	colTitle := strings.ToUpper(tp.list.Columns[colIdx].Title)

	sort.SliceStable(items, func(i, j int) bool {
		cmp := compareItemsByCol(items[i], items[j], colIdx, colTitle)
		if cmp == 0 {
			cmp = strings.Compare(strings.ToLower(items[i].Name), strings.ToLower(items[j].Name))
		}
		if tp.sortDesc {
			return cmp > 0
		}
		return cmp < 0
	})
}

func compareItemsByCol(a, b k8s.ResourceItem, colIdx int, colTitle string) int {
	if colTitle == "CREATED" || colTitle == "LAST-SEEN" {
		if a.CreatedAt.Equal(b.CreatedAt) {
			return 0
		}
		if a.CreatedAt.Before(b.CreatedAt) {
			return -1
		}
		return 1
	}
	if colTitle == "AGE" {
		if a.CreatedAt.Equal(b.CreatedAt) {
			return 0
		}
		if a.CreatedAt.After(b.CreatedAt) {
			return -1
		}
		return 1
	}

	va, vb := "", ""
	if colIdx < len(a.Cells) {
		va = a.Cells[colIdx]
	}
	if colIdx < len(b.Cells) {
		vb = b.Cells[colIdx]
	}

	if na, okA := parseSortNum(va); okA {
		if nb, okB := parseSortNum(vb); okB {
			if na < nb {
				return -1
			}
			if na > nb {
				return 1
			}
			return 0
		}
	}

	la, lb := strings.ToLower(va), strings.ToLower(vb)
	if la < lb {
		return -1
	}
	if la > lb {
		return 1
	}
	return 0
}

func parseSortNum(s string) (float64, bool) {
	s = strings.TrimSpace(s)
	if s == "" || s == "-" {
		return 0, false
	}
	if idx := strings.IndexByte(s, ' '); idx > 0 {
		s = s[:idx]
	}
	if idx := strings.IndexByte(s, '/'); idx > 0 {
		s = s[:idx]
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func (tp *TablePage) Selected() *k8s.ResourceItem {
	if tp.cursor >= 0 && tp.cursor < len(tp.filtered) {
		it := tp.filtered[tp.cursor]
		return &it
	}
	return nil
}

func (tp *TablePage) Move(delta, visibleRows int) {
	n := len(tp.filtered)
	if n == 0 {
		tp.cursor = 0
		tp.offset = 0
		return
	}
	if delta == -1 && tp.cursor == 0 {
		tp.cursor = n - 1
	} else if delta == 1 && tp.cursor == n-1 {
		tp.cursor = 0
	} else {
		tp.cursor += delta
		if tp.cursor < 0 {
			tp.cursor = 0
		}
		if tp.cursor >= n {
			tp.cursor = n - 1
		}
	}
	tp.ensureVisible(visibleRows)
}

func (tp *TablePage) GotoTop() {
	tp.cursor = 0
	tp.offset = 0
}

func (tp *TablePage) GotoBottom(visibleRows int) {
	if len(tp.filtered) == 0 {
		return
	}
	tp.cursor = len(tp.filtered) - 1
	tp.ensureVisible(visibleRows)
}

func (tp *TablePage) ensureVisible(visibleRows int) {
	if visibleRows < 1 {
		visibleRows = 1
	}
	if tp.cursor < tp.offset {
		tp.offset = tp.cursor
	}
	if tp.cursor >= tp.offset+visibleRows {
		tp.offset = tp.cursor - visibleRows + 1
	}
	if tp.offset < 0 {
		tp.offset = 0
	}
}

func (tp *TablePage) HelpBindings(readOnly bool) []key.Binding {
	if tp.sortSelecting {
		return []key.Binding{
			keys.Hint("<-/->", "Pick Column"),
			keys.Hint("Space", "Sort / Flip ASC-DESC"),
			keys.Hint("Enter/Esc", "Done"),
		}
	}
	h := []key.Binding{
		keys.Hint("Space", "QuickInfo"),
		keys.Hint("Enter", "Details"),
	}
	if tp.kind.SupportsLogs() {
		h = append(h, keys.Hint("l", "Logs"))
	}
	h = append(h, keys.Hint("y", "YAML"), keys.Hint("S", "Sort"))
	if tp.kind == k8s.KindPods && !readOnly {
		h = append(h, keys.Hint("x", "Exec"))
	}
	if tp.kind.SupportsScale() && !readOnly {
		h = append(h, keys.Hint("s", "Scale"))
	}
	if tp.kind.SupportsRestart() && !readOnly {
		h = append(h, keys.Hint("R", "Restart"))
	}
	if tp.kind == k8s.KindNodes && !readOnly {
		h = append(h, keys.Hint("o", "Cordon"))
	}
	if tp.kind == k8s.KindServiceAccounts {
		if !readOnly {
			h = append(h, keys.Hint("a", "NewSA"), keys.Hint("B", "Bind"), keys.Hint("T", "Token"))
		}
		h = append(h, keys.Hint("I", "Can-I"))
	} else if tp.kind == k8s.KindRoles || tp.kind == k8s.KindClusterRoles || tp.kind == k8s.KindRoleBindings || tp.kind == k8s.KindClusterRoleBindings {
		h = append(h, keys.Hint("I", "Can-I"))
	}
	if !readOnly && tp.kind != k8s.KindEvents && tp.kind != k8s.KindEndpoints {
		h = append(h, keys.Hint("Ctrl+D", "Delete"))
	}
	h = append(h,
		keys.Hint("/", "Filter"),
		keys.Hint("!", "Abnormal"),
		keys.Hint(":", "Cmd"),
		keys.Hint("?", "Help"),
	)
	if tp.ctx != nil && tp.ctx.Plugins != nil {
		gvrStr := formatGVRString(tp.activeGVR())
		for _, p := range tp.ctx.Plugins.ForScope(string(tp.kind), gvrStr, readOnly) {
			lbl := strings.TrimSpace(p.Description)
			if lbl == "" {
				lbl = p.Name
			}
			if len(lbl) > 16 {
				lbl = lbl[:16]
			}
			h = append(h, keys.Hint(p.ShortCut, lbl))
		}
	}
	return h
}

// Update handles table navigation, inline search, sort mode, and resource action intents.
func (tp *TablePage) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	km, ok := msg.(tea.KeyMsg)
	if !ok {
		return tp, nil
	}
	if tp.searching {
		return tp, tp.handleSearchKey(km)
	}
	if tp.sortSelecting {
		return tp, tp.handleSortKey(km)
	}

	visRows := styles.MaxInt(tp.height-5, 4)
	k := km.String()

	switch k {
	case "left", "h":
		return tp, appctx.EmitCmd(tp.ctx, appctx.FocusSidebarMsg{})
	case "right":
		return tp, appctx.EmitCmd(tp.ctx, appctx.FocusMainMsg{})
	case "up", "k":
		tp.Move(-1, visRows)
		return tp, syncQuickCmd(tp.ctx)
	case "down", "j":
		tp.Move(1, visRows)
		return tp, syncQuickCmd(tp.ctx)
	case "pgup", "ctrl+u":
		tp.Move(-visRows/2, visRows)
		return tp, syncQuickCmd(tp.ctx)
	case "pgdown":
		tp.Move(visRows/2, visRows)
		return tp, syncQuickCmd(tp.ctx)
	case "g":
		tp.GotoTop()
		return tp, syncQuickCmd(tp.ctx)
	case "G":
		tp.GotoBottom(visRows)
		return tp, syncQuickCmd(tp.ctx)
	case "S":
		if tp.list != nil && len(tp.list.Columns) > 0 {
			tp.EnterSortMode()
		}
		return tp, nil
	case "O":
		if lbl := tp.ToggleSortOrder(); lbl != "" {
			return tp, toastCmd(tp.ctx, "Sort order: "+lbl, false)
		}
		return tp, nil
	case "/":
		tp.searching = true
		return tp, nil
	case "esc":
		if tp.search != "" || tp.abnormalOnly {
			tp.search = ""
			tp.abnormalOnly = false
			tp.ApplyFilter()
			return tp, nil
		}
		return tp, appctx.EmitCmd(tp.ctx, appctx.CloseQuickPaneMsg{})
	case "!":
		tp.abnormalOnly = !tp.abnormalOnly
		tp.ApplyFilter()
		return tp, nil
	case " ":
		return tp, appctx.EmitCmd(tp.ctx, appctx.ToggleQuickPaneMsg{})
	case "enter", "d":
		if sel := tp.Selected(); sel != nil {
			return tp, appctx.EmitCmd(tp.ctx, appctx.OpenDetailMsg{
				Kind:       sel.Kind,
				GVR:        sel.GVR,
				Namespaced: sel.Namespaced,
				IsCRD:      sel.IsCRD,
				Namespace:  sel.Namespace,
				Name:       sel.Name,
			})
		}
	case "y":
		if sel := tp.Selected(); sel != nil {
			return tp, appctx.EmitCmd(tp.ctx, appctx.OpenYAMLMsg{
				Kind:       sel.Kind,
				GVR:        sel.GVR,
				Namespaced: sel.Namespaced,
				IsCRD:      sel.IsCRD,
				Namespace:  sel.Namespace,
				Name:       sel.Name,
			})
		}
	case "l", "L":
		if sel := tp.Selected(); sel != nil {
			if !sel.Kind.SupportsLogs() {
				return tp, toastCmd(tp.ctx, "Logs are supported for Pods, Deployments, StatefulSets, DaemonSets, Jobs, CronJobs, and Services", true)
			}
			return tp, appctx.EmitCmd(tp.ctx, appctx.OpenLogsMsg{Kind: sel.Kind, Namespace: sel.Namespace, Name: sel.Name})
		}
	case "x":
		if sel := tp.Selected(); sel != nil && sel.Kind == k8s.KindPods {
			if tp.readOnlyBlocked() {
				return tp, toastCmd(tp.ctx, k8s.ErrReadOnly.Error(), true)
			}
			return tp, appctx.EmitCmd(tp.ctx, appctx.OpenExecMsg{Kind: sel.Kind, Namespace: sel.Namespace, Name: sel.Name})
		}
	case "s":
		if sel := tp.Selected(); sel != nil && sel.Kind.SupportsScale() {
			if tp.readOnlyBlocked() {
				return tp, toastCmd(tp.ctx, k8s.ErrReadOnly.Error(), true)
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
			return tp, appctx.EmitCmd(tp.ctx, appctx.OpenScaleModalMsg{Kind: sel.Kind, Namespace: sel.Namespace, Name: sel.Name, CurrentReplicas: cur})
		}
	case "R":
		if sel := tp.Selected(); sel != nil && sel.Kind.SupportsRestart() {
			if tp.readOnlyBlocked() {
				return tp, toastCmd(tp.ctx, k8s.ErrReadOnly.Error(), true)
			}
			return tp, appctx.EmitCmd(tp.ctx, appctx.OpenConfirmModalMsg{
				Title: "Confirm Rollout Restart",
				Action: appctx.ConfirmAction{
					ActionType: "restart",
					Kind:       sel.Kind,
					Namespace:  sel.Namespace,
					Name:       sel.Name,
					Message:    fmt.Sprintf("Trigger rollout restart for %s %s/%s?", sel.Kind, sel.Namespace, sel.Name),
				},
			})
		}
	case "o":
		if sel := tp.Selected(); sel != nil && sel.Kind == k8s.KindNodes {
			if tp.readOnlyBlocked() {
				return tp, toastCmd(tp.ctx, k8s.ErrReadOnly.Error(), true)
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
			return tp, appctx.EmitCmd(tp.ctx, appctx.OpenConfirmModalMsg{
				Title: title,
				Action: appctx.ConfirmAction{
					ActionType: act,
					Kind:       k8s.KindNodes,
					Name:       sel.Name,
					Message:    desc,
				},
			})
		}
	case "ctrl+d":
		return tp, tp.promptDeleteSelected()
	case "a":
		if tp.kind == k8s.KindServiceAccounts {
			if tp.readOnlyBlocked() {
				return tp, toastCmd(tp.ctx, k8s.ErrReadOnly.Error(), true)
			}
			ns := "default"
			if tp.ctx != nil {
				ns = tp.ctx.Namespace
			}
			return tp, appctx.EmitCmd(tp.ctx, appctx.OpenCreateSAModalMsg{DefaultNS: ns})
		}
	case "B":
		if sel := tp.Selected(); sel != nil && sel.Kind == k8s.KindServiceAccounts {
			if tp.readOnlyBlocked() {
				return tp, toastCmd(tp.ctx, k8s.ErrReadOnly.Error(), true)
			}
			return tp, appctx.EmitCmd(tp.ctx, appctx.OpenBindSAModalMsg{SANamespace: sel.Namespace, SAName: sel.Name})
		}
	case "T":
		if sel := tp.Selected(); sel != nil && sel.Kind == k8s.KindServiceAccounts {
			if tp.readOnlyBlocked() {
				return tp, toastCmd(tp.ctx, k8s.ErrReadOnly.Error(), true)
			}
			return tp, appctx.EmitCmd(tp.ctx, appctx.IssueSATokenMsg{Namespace: sel.Namespace, Name: sel.Name})
		}
	case "I":
		if sel := tp.Selected(); sel != nil && sel.Kind == k8s.KindServiceAccounts {
			return tp, appctx.EmitCmd(tp.ctx, appctx.OpenCanIModalMsg{SANamespace: sel.Namespace, SAName: sel.Name, DefaultNS: sel.Namespace})
		}
		ns := "default"
		if tp.ctx != nil {
			ns = tp.ctx.Namespace
		}
		return tp, appctx.EmitCmd(tp.ctx, appctx.OpenCanIModalMsg{DefaultNS: ns})
	case "W":
		if isRBACTableKind(tp.kind) {
			ns := "all"
			if tp.ctx != nil && tp.ctx.Namespace != "" {
				ns = tp.ctx.Namespace
			}
			return tp, appctx.EmitCmd(tp.ctx, appctx.OpenWhoCanModalMsg{DefaultNS: ns})
		}
		return tp, tp.tryTriggerPlugin(k)
	case "A":
		if isRBACTableKind(tp.kind) {
			return tp, appctx.EmitCmd(tp.ctx, appctx.NavigateKindMsg{Kind: k8s.KindRBACAudit})
		}
		return tp, tp.tryTriggerPlugin(k)
	default:
		return tp, tp.tryTriggerPlugin(k)
	}
	return tp, nil
}

func isRBACTableKind(kind k8s.ResourceKind) bool {
	return kind == k8s.KindServiceAccounts ||
		kind == k8s.KindRoles ||
		kind == k8s.KindClusterRoles ||
		kind == k8s.KindRoleBindings ||
		kind == k8s.KindClusterRoleBindings
}

func (tp *TablePage) tryTriggerPlugin(keyStr string) tea.Cmd {
	if tp.ctx == nil || tp.ctx.Plugins == nil {
		return nil
	}
	gvr := tp.activeGVR()
	gvrStr := formatGVRString(gvr)
	spec, err := tp.ctx.Plugins.MatchKey(keyStr, string(tp.kind), gvrStr, tp.readOnlyBlocked())
	if errors.Is(err, k8s.ErrReadOnly) {
		return toastCmd(tp.ctx, k8s.ErrReadOnly.Error(), true)
	}
	if err != nil || spec == nil {
		return nil
	}

	sel := tp.Selected()
	pctx := config.PluginContext{
		Context:   tp.ctx.CurrentContextName(),
		Namespace: tp.ctx.Namespace,
		Kind:      string(tp.kind),
		GVR:       gvrStr,
	}
	if sel != nil {
		if sel.Namespace != "" {
			pctx.Namespace = sel.Namespace
		}
		pctx.Name = sel.Name
		if sel.Kind != "" {
			pctx.Kind = string(sel.Kind)
		}
		if sGVR := formatGVRString(sel.GVR); sGVR != "" {
			pctx.GVR = sGVR
		}
	} else {
		for _, a := range spec.Args {
			if strings.Contains(a, "$NAME") || strings.Contains(a, "${NAME}") || strings.Contains(a, "$POD") || strings.Contains(a, "${POD}") {
				return toastCmd(tp.ctx, "Select a resource before running plugin "+spec.Name, true)
			}
		}
	}

	expanded, env := config.PreparePluginExec(*spec, pctx)
	if spec.ShouldConfirm() {
		specCopy := *spec
		return appctx.EmitCmd(tp.ctx, appctx.OpenConfirmModalMsg{
			Title: "Confirm Plugin: " + spec.Name,
			Action: appctx.ConfirmAction{
				ActionType: "plugin",
				Kind:       tp.kind,
				Namespace:  pctx.Namespace,
				Name:       pctx.Name,
				PluginSpec: &specCopy,
				PluginArgs: expanded,
				PluginEnv:  env,
				Message:    fmt.Sprintf("Execute external plugin %q?\n\nCommand:\n  %s", spec.Name, config.CommandPreview(spec.Command, expanded)),
			},
		})
	}
	return appctx.EmitCmd(tp.ctx, appctx.TriggerPluginMsg{
		Spec:         *spec,
		ExpandedArgs: expanded,
		PluginEnv:    env,
	})
}

func (tp *TablePage) promptDeleteSelected() tea.Cmd {
	sel := tp.Selected()
	if sel == nil {
		return nil
	}
	if sel.Kind == k8s.KindEvents || sel.Kind == k8s.KindEndpoints || sel.Kind == k8s.KindNodes {
		return toastCmd(tp.ctx, "Protected: cannot delete "+string(sel.Kind), true)
	}
	if tp.readOnlyBlocked() {
		return toastCmd(tp.ctx, k8s.ErrReadOnly.Error(), true)
	}
	target := sel.Name
	if sel.Namespace != "" {
		target = sel.Namespace + "/" + sel.Name
	}
	return appctx.EmitCmd(tp.ctx, appctx.OpenConfirmModalMsg{
		Title: "Confirm Resource Deletion",
		Action: appctx.ConfirmAction{
			ActionType: "delete",
			Kind:       sel.Kind,
			GVR:        sel.GVR,
			Namespaced: sel.Namespaced,
			IsCRD:      sel.IsCRD,
			Namespace:  sel.Namespace,
			Name:       sel.Name,
			Message:    fmt.Sprintf("Permanently delete %s [%s]? This action cannot be undone.", sel.Kind.DisplayName(), target),
		},
	})
}

func (tp *TablePage) handleSortKey(msg tea.KeyMsg) tea.Cmd {
	switch msg.String() {
	case "left", "h":
		tp.MoveSortCursor(-1)
	case "right", "l":
		tp.MoveSortCursor(1)
	case " ":
		if lbl := tp.ApplySortAtCursor(); lbl != "" {
			return toastCmd(tp.ctx, "Sorted by "+lbl, false)
		}
	case "enter", "esc", "S", "s":
		tp.sortSelecting = false
	}
	return nil
}

func (tp *TablePage) handleSearchKey(msg tea.KeyMsg) tea.Cmd {
	switch msg.Type {
	case tea.KeyEnter:
		tp.searching = false
	case tea.KeyEsc:
		tp.searching = false
		tp.search = ""
		tp.ApplyFilter()
	case tea.KeyBackspace:
		if len(tp.search) > 0 {
			rs := []rune(tp.search)
			tp.search = string(rs[:len(rs)-1])
			tp.ApplyFilter()
		}
	case tea.KeyRunes, tea.KeySpace:
		tp.search += msg.String()
		tp.ApplyFilter()
	}
	return nil
}

func (tp *TablePage) readOnlyBlocked() bool {
	return tp.ctx != nil && tp.ctx.IsReadOnly()
}

// View renders the wrapped resource table panel.
func (tp *TablePage) View() string {
	innerW := tp.width - 2
	innerH := tp.height - 2
	if innerW < 20 || innerH < 5 {
		return ""
	}

	nsLabel := "all"
	if tp.ctx != nil && tp.ctx.Namespace != "" && tp.ctx.Namespace != "all" {
		nsLabel = tp.ctx.Namespace
	}

	totalCount := 0
	if tp.list != nil {
		totalCount = len(tp.list.Items)
	}
	titleLeft := styles.Title.Render(fmt.Sprintf(" %s", tp.Title())) +
		styles.Muted.Render(fmt.Sprintf(" (%s | %d/%d)", nsLabel, len(tp.filtered), totalCount))

	var badges []string
	if tp.sortSelecting && tp.list != nil && tp.sortCursor >= 0 && tp.sortCursor < len(tp.list.Columns) {
		colName := tp.list.Columns[tp.sortCursor].Title
		badges = append(badges, styles.TabActive.Render("SORT PICK: "+colName+" (<-/-> Col | Space Sort/Flip | Enter Done)"))
	} else if lbl := tp.SortLabel(); lbl != "" {
		badges = append(badges, styles.PillOff.Render("SORT:"+lbl))
	}
	if tp.abnormalOnly {
		badges = append(badges, styles.PillWarn.Render("! ABNORMAL"))
	}
	if tp.searching {
		badges = append(badges, styles.TabActive.Render("/ "+tp.search+"_"))
	} else if tp.search != "" {
		badges = append(badges, styles.PillOn.Render("/ "+tp.search))
	}
	topBar := styles.JoinLeftRight(titleLeft, strings.Join(badges, " "), innerW)

	bodyH := innerH - 3
	if bodyH < 1 {
		bodyH = 1
	}

	var lines []string
	lines = append(lines, topBar)

	if tp.list == nil {
		lines = append(lines, styles.Muted.Render("  Loading resources..."))
	} else {
		colWidths := computeColWidths(tp.list.Columns, innerW-2)
		headerCells := make([]string, len(tp.list.Columns))
		for i, col := range tp.list.Columns {
			title := col.Title
			if i == tp.sortCol {
				if tp.sortDesc {
					title += " ▼"
				} else {
					title += " ▲"
				}
			}
			padded := styles.PadTrunc(title, colWidths[i])
			if tp.sortSelecting && i == tp.sortCursor {
				headerCells[i] = styles.TabActive.Padding(0, 0).Render(padded)
			} else {
				headerCells[i] = styles.TableHeader.Render(padded)
			}
		}
		lines = append(lines, " "+strings.Join(headerCells, " "))
		lines = append(lines, styles.Muted.Render(strings.Repeat("─", innerW)))

		if len(tp.filtered) == 0 {
			msg := "  No resources found in current scope"
			if tp.abnormalOnly {
				msg = "  All clear! No abnormal resources found (press '!' to show all)"
			} else if tp.search != "" {
				msg = fmt.Sprintf("  No matches for %q (press Esc to clear filter)", tp.search)
			}
			lines = append(lines, styles.Muted.Render(msg))
		} else {
			tp.ensureVisibleWrapped(colWidths, bodyH)
			usedLines := 0
			for i := tp.offset; i < len(tp.filtered) && usedLines < bodyH; i++ {
				it := tp.filtered[i]
				rowLines := renderWrappedTableRow(it, colWidths, i == tp.cursor && tp.focused)
				for _, rl := range rowLines {
					if usedLines >= bodyH {
						break
					}
					lines = append(lines, rl)
					usedLines++
				}
			}
		}
	}

	for len(lines) < innerH {
		lines = append(lines, "")
	}

	box := styles.Panel
	if tp.focused {
		box = styles.PanelFocus
	}
	return box.Width(innerW).Height(innerH).Render(strings.Join(lines[:innerH], "\n"))
}

func (tp *TablePage) ensureVisibleWrapped(colWidths []int, bodyH int) {
	if bodyH < 1 || len(tp.filtered) == 0 {
		return
	}
	if tp.cursor < 0 {
		tp.cursor = 0
	}
	if tp.cursor >= len(tp.filtered) {
		tp.cursor = len(tp.filtered) - 1
	}
	if tp.cursor < tp.offset {
		tp.offset = tp.cursor
	}
	needed := 0
	for i := tp.cursor; i >= tp.offset; i-- {
		h := wrappedRowHeight(tp.filtered[i], colWidths)
		if needed+h > bodyH && i < tp.cursor {
			tp.offset = i + 1
			break
		}
		needed += h
	}
	if tp.offset < 0 {
		tp.offset = 0
	}
}

func wrappedRowHeight(it k8s.ResourceItem, colWidths []int) int {
	maxH := 1
	for i, w := range colWidths {
		val := ""
		if i < len(it.Cells) {
			val = it.Cells[i]
		}
		if h := len(styles.WrapCellLines(val, w)); h > maxH {
			maxH = h
		}
	}
	return maxH
}

func renderWrappedTableRow(it k8s.ResourceItem, colWidths []int, selected bool) []string {
	perCol := make([][]string, len(colWidths))
	maxH := 1
	for i, w := range colWidths {
		val := ""
		if i < len(it.Cells) {
			val = it.Cells[i]
		}
		wrapped := styles.WrapCellLines(val, w)
		perCol[i] = wrapped
		if len(wrapped) > maxH {
			maxH = len(wrapped)
		}
	}

	out := make([]string, 0, maxH)
	for lineIdx := 0; lineIdx < maxH; lineIdx++ {
		cells := make([]string, len(colWidths))
		for colIdx, w := range colWidths {
			txt := ""
			if lineIdx < len(perCol[colIdx]) {
				txt = perCol[colIdx][lineIdx]
			}
			cells[colIdx] = styles.PadRightExact(txt, w)
		}
		raw := " " + strings.Join(cells, " ")
		if selected {
			out = append(out, styles.SelectedRow.Render(raw))
			continue
		}
		switch it.Health {
		case k8s.HealthError:
			out = append(out, lipgloss.NewStyle().Foreground(styles.ColorRed).Render(raw))
		case k8s.HealthWarn:
			out = append(out, lipgloss.NewStyle().Foreground(styles.ColorYellow).Render(raw))
		case k8s.HealthMuted:
			out = append(out, styles.Muted.Render(raw))
		default:
			out = append(out, styles.Text.Render(raw))
		}
	}
	return out
}

func computeColWidths(cols []k8s.TableColumn, totalWidth int) []int {
	n := len(cols)
	if n == 0 {
		return nil
	}
	avail := totalWidth - (n - 1)
	if avail < n*4 {
		avail = n * 4
	}
	totalWeight := 0
	for _, c := range cols {
		totalWeight += styles.MaxInt(c.Weight, 1)
	}
	widths := make([]int, n)
	used := 0
	for i, c := range cols {
		w := avail * styles.MaxInt(c.Weight, 1) / totalWeight
		if w < c.Min {
			w = c.Min
		}
		widths[i] = w
		used += w
	}
	for used > avail {
		widestIdx := 0
		for i := 1; i < n; i++ {
			if widths[i] > widths[widestIdx] {
				widestIdx = i
			}
		}
		if widths[widestIdx] <= 4 {
			break
		}
		widths[widestIdx]--
		used--
	}
	if used < avail {
		widestIdx := 0
		for i := 1; i < n; i++ {
			if cols[i].Weight > cols[widestIdx].Weight {
				widestIdx = i
			}
		}
		widths[widestIdx] += avail - used
	}
	return widths
}

func toastCmd(ctx *appctx.Context, text string, isErr bool) tea.Cmd {
	return appctx.EmitCmd(ctx, appctx.ToastMsg{Text: text, IsErr: isErr})
}

func syncQuickCmd(ctx *appctx.Context) tea.Cmd {
	return appctx.EmitCmd(ctx, appctx.SyncQuickPaneMsg{})
}
