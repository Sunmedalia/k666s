package components

import (
	"fmt"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"k666s/internal/k8s"
	"k666s/internal/k8s/discovery"
	"k666s/internal/tui/appctx"
	"k666s/internal/tui/styles"
)

// NavEntry defines a sidebar group header or resource navigation target.
type NavEntry struct {
	IsHeader bool
	Title    string
	Kind     k8s.ResourceKind
	Meta     *discovery.ResourceMeta
	Hotkey   string
}

// NavEntries lists the built-in sidebar navigation entries with 1-9/0 hotkeys and RBAC at bottom.
var NavEntries = []NavEntry{
	{IsHeader: true, Title: "OVERVIEW & DIAG"},
	{Title: "Overview", Kind: k8s.KindOverview, Hotkey: "1"},
	{Title: "Health", Kind: k8s.KindHealth, Hotkey: "2"},
	{Title: "IR Hunt", Kind: k8s.KindIR, Hotkey: "0"},

	{IsHeader: true, Title: "WORKLOADS"},
	{Title: "Pods", Kind: k8s.KindPods, Hotkey: "3"},
	{Title: "Deployments", Kind: k8s.KindDeployments, Hotkey: "4"},
	{Title: "StatefulSets", Kind: k8s.KindStatefulSets},
	{Title: "DaemonSets", Kind: k8s.KindDaemonSets},
	{Title: "Jobs", Kind: k8s.KindJobs},
	{Title: "CronJobs", Kind: k8s.KindCronJobs},

	{IsHeader: true, Title: "NETWORK"},
	{Title: "Services", Kind: k8s.KindServices, Hotkey: "5"},
	{Title: "Ingresses", Kind: k8s.KindIngresses},
	{Title: "Endpoints", Kind: k8s.KindEndpoints},
	{Title: "NetworkPolicies", Kind: k8s.KindNetworkPolicies},

	{IsHeader: true, Title: "CONFIG & STORAGE"},
	{Title: "ConfigMaps", Kind: k8s.KindConfigMaps, Hotkey: "6"},
	{Title: "Secrets", Kind: k8s.KindSecrets},
	{Title: "PVCs", Kind: k8s.KindPVCs},
	{Title: "PVs", Kind: k8s.KindPVs},
	{Title: "StorageClasses", Kind: k8s.KindStorageClasses},

	{IsHeader: true, Title: "CLUSTER & EVENTS"},
	{Title: "Nodes", Kind: k8s.KindNodes, Hotkey: "7"},
	{Title: "Namespaces", Kind: k8s.KindNamespaces},
	{Title: "Events", Kind: k8s.KindEvents, Hotkey: "8"},

	{IsHeader: true, Title: "RBAC & AUTH"},
	{Title: "RBAC Audit", Kind: k8s.KindRBACAudit},
	{Title: "ServiceAccounts", Kind: k8s.KindServiceAccounts, Hotkey: "9"},
	{Title: "Roles", Kind: k8s.KindRoles},
	{Title: "ClusterRoles", Kind: k8s.KindClusterRoles},
	{Title: "RoleBindings", Kind: k8s.KindRoleBindings},
	{Title: "ClusterRoleBinds", Kind: k8s.KindClusterRoleBindings},
}

// Sidebar is a self-contained tea.Model for left-rail resource navigation.
type Sidebar struct {
	ctx        *appctx.Context
	entries    []NavEntry
	cursor     int
	collapsed  bool
	width      int
	height     int
	focused    bool
	activeKind k8s.ResourceKind
	issueCount int
	irAlerts   int
	rbacCrit   int
}

// NewSidebar constructs a Sidebar starting on Pods.
func NewSidebar(ctx *appctx.Context) *Sidebar {
	entries := make([]NavEntry, len(NavEntries))
	copy(entries, NavEntries)
	sb := &Sidebar{
		ctx:        ctx,
		entries:    entries,
		activeKind: k8s.KindPods,
	}
	sb.SelectKind(k8s.KindPods)
	return sb
}

func (s *Sidebar) Init() tea.Cmd { return nil }

func (s *Sidebar) Collapsed() bool      { return s.collapsed }
func (s *Sidebar) SetCollapsed(c bool)  { s.collapsed = c }
func (s *Sidebar) ToggleCollapse() bool { s.collapsed = !s.collapsed; return s.collapsed }
func (s *Sidebar) SetFocused(f bool)    { s.focused = f }
func (s *Sidebar) SetSize(w, h int)     { s.width = w; s.height = h }
func (s *Sidebar) SetBadges(issues, irAlerts int) {
	s.issueCount = issues
	s.irAlerts = irAlerts
}

func (s *Sidebar) SetRBACCritBadge(rbacCrit int) {
	s.rbacCrit = rbacCrit
}

// SetDynamicEntries replaces optional dynamic entries appended after built-ins (e.g. CRDs in Phase 3).
func (s *Sidebar) SetDynamicEntries(header string, dyn []NavEntry) {
	base := make([]NavEntry, len(NavEntries))
	copy(base, NavEntries)
	if len(dyn) > 0 {
		base = append(base, NavEntry{IsHeader: true, Title: header})
		base = append(base, dyn...)
	}
	s.entries = base
	if s.cursor >= len(s.entries) {
		s.SelectKind(s.activeKind)
	}
}

func (s *Sidebar) indexOfKind(k k8s.ResourceKind) int {
	for i, e := range s.entries {
		if !e.IsHeader && e.Kind == k {
			return i
		}
	}
	return -1
}

// SelectKind highlights k in the sidebar and updates cursor if found.
func (s *Sidebar) SelectKind(k k8s.ResourceKind) {
	s.activeKind = k
	if idx := s.indexOfKind(k); idx >= 0 {
		s.cursor = idx
	}
}

// CurrentKind returns the kind under the sidebar cursor.
func (s *Sidebar) CurrentKind() k8s.ResourceKind {
	if s.cursor >= 0 && s.cursor < len(s.entries) && !s.entries[s.cursor].IsHeader {
		return s.entries[s.cursor].Kind
	}
	return k8s.KindPods
}

// Move advances cursor circularly skipping group headers.
func (s *Sidebar) Move(delta int) k8s.ResourceKind {
	idx := s.cursor
	for step := 0; step < len(s.entries); step++ {
		idx += delta
		if idx < 0 {
			idx = len(s.entries) - 1
		} else if idx >= len(s.entries) {
			idx = 0
		}
		if !s.entries[idx].IsHeader {
			s.cursor = idx
			return s.entries[idx].Kind
		}
	}
	return s.CurrentKind()
}

// SetCRDs appends a dynamic CUSTOM RESOURCES (CRDs) section at the bottom of the sidebar.
func (s *Sidebar) SetCRDs(crds []*discovery.ResourceMeta) {
	if len(crds) == 0 {
		s.SetDynamicEntries("", nil)
		return
	}
	dyn := make([]NavEntry, 0, len(crds))
	for _, m := range crds {
		title := m.Kind
		if title == "" {
			title = m.Plural
		}
		dyn = append(dyn, NavEntry{
			Title: title,
			Kind:  k8s.ResourceKind(m.Plural),
			Meta:  m,
		})
	}
	s.SetDynamicEntries("CUSTOM RESOURCES", dyn)
}

func (s *Sidebar) currentEntry() NavEntry {
	if s.cursor >= 0 && s.cursor < len(s.entries) && !s.entries[s.cursor].IsHeader {
		return s.entries[s.cursor]
	}
	return NavEntry{Kind: k8s.KindPods}
}

func (s *Sidebar) emitEntryNav(e NavEntry) tea.Cmd {
	if e.Meta != nil {
		return appctx.EmitCmd(s.ctx, appctx.NavigateResourceMsg{Meta: e.Meta})
	}
	return appctx.EmitCmd(s.ctx, appctx.NavigateKindMsg{Kind: e.Kind})
}

// Update handles keyboard navigation when Sidebar is focused.
func (s *Sidebar) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	km, ok := msg.(tea.KeyMsg)
	if !ok {
		return s, nil
	}
	switch km.String() {
	case "up", "k":
		s.Move(-1)
		return s, s.emitEntryNav(s.currentEntry())
	case "down", "j":
		s.Move(1)
		return s, s.emitEntryNav(s.currentEntry())
	case "enter", "right", "l":
		return s, tea.Batch(
			appctx.EmitCmd(s.ctx, appctx.FocusMainMsg{}),
			s.emitEntryNav(s.currentEntry()),
		)
	}
	return s, nil
}

// View renders the sidebar panel using its configured width, height, and state.
func (s *Sidebar) View() string {
	innerW := s.width - 2
	innerH := s.height - 2
	if innerW < 10 || innerH < 3 {
		return ""
	}

	start := 0
	if s.cursor >= innerH {
		start = s.cursor - innerH + 2
	}
	if start < 0 {
		start = 0
	}

	var lines []string
	for i := start; i < len(s.entries) && len(lines) < innerH; i++ {
		e := s.entries[i]
		if e.IsHeader {
			lines = append(lines, styles.SubTitle.Render(styles.PadTrunc(" "+e.Title, innerW)))
			continue
		}
		label := e.Title
		if e.Kind == k8s.KindHealth && s.issueCount > 0 {
			label = fmt.Sprintf("Health (%d)", s.issueCount)
		} else if e.Kind == k8s.KindIR && s.irAlerts > 0 {
			label = fmt.Sprintf("IR Hunt (%d)", s.irAlerts)
		} else if e.Kind == k8s.KindRBACAudit && s.rbacCrit > 0 {
			label = fmt.Sprintf("RBAC Audit (%d)", s.rbacCrit)
		}
		prefix := "  "
		if e.Kind == s.activeKind {
			prefix = "> "
		}
		hk := e.Hotkey
		avail := innerW - 2
		if hk != "" {
			avail -= 2
		}
		text := prefix + styles.PadTrunc(label, styles.MaxInt(avail, 4))
		if hk != "" {
			text += " " + hk
		}
		line := styles.PadTrunc(text, innerW)
		switch {
		case i == s.cursor && s.focused:
			lines = append(lines, styles.SelectedRow.Render(line))
		case e.Kind == s.activeKind:
			lines = append(lines, lipgloss.NewStyle().Foreground(styles.ColorPrimary).Bold(true).Render(line))
		case (e.Kind == k8s.KindHealth && s.issueCount > 0) || (e.Kind == k8s.KindIR && s.irAlerts > 0) || (e.Kind == k8s.KindRBACAudit && s.rbacCrit > 0):
			lines = append(lines, styles.Err.Render(line))
		default:
			lines = append(lines, styles.Text.Render(line))
		}
	}

	for len(lines) < innerH {
		lines = append(lines, "")
	}

	box := styles.Panel
	if s.focused {
		box = styles.PanelFocus
	}
	return box.Width(innerW).Height(innerH).Render(strings.Join(lines, "\n"))
}
