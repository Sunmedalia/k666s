package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"k666s/internal/k8s"
)

type navEntry struct {
	isHeader bool
	title    string
	kind     k8s.ResourceKind
	hotkey   string
}

var navEntries = []navEntry{
	{isHeader: true, title: "OVERVIEW & DIAG"},
	{title: "Overview", kind: k8s.KindOverview, hotkey: "1"},
	{title: "Health", kind: k8s.KindHealth, hotkey: "2"},
	{title: "IR Hunt", kind: k8s.KindIR, hotkey: "0"},

	{isHeader: true, title: "WORKLOADS"},
	{title: "Pods", kind: k8s.KindPods, hotkey: "3"},
	{title: "Deployments", kind: k8s.KindDeployments, hotkey: "4"},
	{title: "StatefulSets", kind: k8s.KindStatefulSets},
	{title: "DaemonSets", kind: k8s.KindDaemonSets},
	{title: "Jobs", kind: k8s.KindJobs},
	{title: "CronJobs", kind: k8s.KindCronJobs},

	{isHeader: true, title: "NETWORK"},
	{title: "Services", kind: k8s.KindServices, hotkey: "5"},
	{title: "Ingresses", kind: k8s.KindIngresses},
	{title: "Endpoints", kind: k8s.KindEndpoints},
	{title: "NetworkPolicies", kind: k8s.KindNetworkPolicies},

	{isHeader: true, title: "CONFIG & STORAGE"},
	{title: "ConfigMaps", kind: k8s.KindConfigMaps, hotkey: "6"},
	{title: "Secrets", kind: k8s.KindSecrets},
	{title: "PVCs", kind: k8s.KindPVCs},
	{title: "PVs", kind: k8s.KindPVs},
	{title: "StorageClasses", kind: k8s.KindStorageClasses},

	{isHeader: true, title: "CLUSTER & EVENTS"},
	{title: "Nodes", kind: k8s.KindNodes, hotkey: "7"},
	{title: "Namespaces", kind: k8s.KindNamespaces},
	{title: "Events", kind: k8s.KindEvents, hotkey: "8"},

	{isHeader: true, title: "RBAC & AUTH"},
	{title: "RBAC Audit", kind: k8s.KindRBACAudit},
	{title: "ServiceAccounts", kind: k8s.KindServiceAccounts, hotkey: "9"},
	{title: "Roles", kind: k8s.KindRoles},
	{title: "ClusterRoles", kind: k8s.KindClusterRoles},
	{title: "RoleBindings", kind: k8s.KindRoleBindings},
	{title: "ClusterRoleBinds", kind: k8s.KindClusterRoleBindings},
}

type sidebarModel struct {
	cursor    int
	collapsed bool
}

func newSidebarModel() sidebarModel {
	idx := indexOfKind(k8s.KindPods)
	if idx < 0 {
		idx = 1
	}
	return sidebarModel{cursor: idx}
}

func indexOfKind(k k8s.ResourceKind) int {
	for i, e := range navEntries {
		if !e.isHeader && e.kind == k {
			return i
		}
	}
	return -1
}

func (s *sidebarModel) selectKind(k k8s.ResourceKind) {
	if idx := indexOfKind(k); idx >= 0 {
		s.cursor = idx
	}
}

func (s *sidebarModel) currentKind() k8s.ResourceKind {
	if s.cursor >= 0 && s.cursor < len(navEntries) && !navEntries[s.cursor].isHeader {
		return navEntries[s.cursor].kind
	}
	return k8s.KindPods
}

func (s *sidebarModel) move(delta int) k8s.ResourceKind {
	idx := s.cursor
	for step := 0; step < len(navEntries); step++ {
		idx += delta
		if idx < 0 {
			idx = len(navEntries) - 1
		} else if idx >= len(navEntries) {
			idx = 0
		}
		if !navEntries[idx].isHeader {
			s.cursor = idx
			return navEntries[idx].kind
		}
	}
	return s.currentKind()
}

func (s *sidebarModel) render(width, height int, focused bool, activeKind k8s.ResourceKind, issueCount, irAlerts, rbacCrit int) string {
	innerW := width - 2
	innerH := height - 2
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
	for i := start; i < len(navEntries) && len(lines) < innerH; i++ {
		e := navEntries[i]
		if e.isHeader {
			lines = append(lines, styleSubTitle.Render(padTrunc(" "+e.title, innerW)))
			continue
		}
		label := e.title
		if e.kind == k8s.KindHealth && issueCount > 0 {
			label = fmt.Sprintf("Health (%d)", issueCount)
		} else if e.kind == k8s.KindIR && irAlerts > 0 {
			label = fmt.Sprintf("IR Hunt (%d)", irAlerts)
		} else if e.kind == k8s.KindRBACAudit && rbacCrit > 0 {
			label = fmt.Sprintf("RBAC Audit (%d)", rbacCrit)
		}
		prefix := "  "
		if e.kind == activeKind {
			prefix = "> "
		}
		hk := e.hotkey
		avail := innerW - 2
		if hk != "" {
			avail -= 2
		}
		text := prefix + padTrunc(label, maxInt(avail, 4))
		if hk != "" {
			text += " " + hk
		}
		line := padTrunc(text, innerW)
		switch {
		case i == s.cursor && focused:
			lines = append(lines, styleSelectedRow.Render(line))
		case e.kind == activeKind:
			lines = append(lines, lipgloss.NewStyle().Foreground(colorPrimary).Bold(true).Render(line))
		case (e.kind == k8s.KindHealth && issueCount > 0) || (e.kind == k8s.KindIR && irAlerts > 0) || (e.kind == k8s.KindRBACAudit && rbacCrit > 0):
			lines = append(lines, styleErr.Render(line))
		default:
			lines = append(lines, styleText.Render(line))
		}
	}

	for len(lines) < innerH {
		lines = append(lines, "")
	}

	box := stylePanel
	if focused {
		box = stylePanelFocus
	}
	return box.Width(innerW).Height(innerH).Render(strings.Join(lines, "\n"))
}
