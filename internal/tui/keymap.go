package tui

import (
	"strings"

	"k666s/internal/k8s"
)

type keyPair struct {
	key  string
	desc string
}

func renderKeyHints(pairs []keyPair, maxWidth int) string {
	var parts []string
	curLen := 0
	for _, p := range pairs {
		rawLen := len(p.key) + len(p.desc) + 4
		if curLen+rawLen > maxWidth && len(parts) > 0 {
			break
		}
		parts = append(parts, styleKeyHint.Render(p.key)+" "+styleKeyDesc.Render(p.desc))
		curLen += rawLen
	}
	return strings.Join(parts, "  ")
}

func hintsForContext(mode viewMode, kind k8s.ResourceKind, detailTab detailTabKind, readOnly bool) []keyPair {
	switch mode {
	case modeLogs:
		return []keyPair{
			{"<-/->", "Page"},
			{"g/G", "First/Last"},
			{"f", "Follow"},
			{"p", "Prev"},
			{"C", "Container"},
			{"J", "JSON"},
			{"w", "Wrap"},
			{"t", "Tail"},
			{"/", "Highlight"},
			{"n/N", "Match"},
			{"S", "Save"},
			{"Esc", "Back"},
		}
	case modeYAML:
		h := []keyPair{
			{"m", "Compact/Full"},
			{"/", "Search"},
		}
		if !readOnly {
			h = append(h, keyPair{"E", "Edit"})
		}
		h = append(h, keyPair{"Esc", "Back"})
		return h
	case modeDetail:
		h := []keyPair{
			{"Tab", "SwitchTab"},
			{"Up/Dn", "Scroll"},
		}
		if detailTab == tabConfig {
			h = append(h, keyPair{"b", "RevealSecret"}, keyPair{"j/k", "Keys"})
		}
		if detailTab == tabYAML {
			h = append(h, keyPair{"m", "Compact"}, keyPair{"/", "Search"})
			if !readOnly {
				h = append(h, keyPair{"E", "Edit"})
			}
		}
		if detailTab == tabRelations {
			h = append(h, keyPair{"Enter", "Jump"})
		}
		if kind.SupportsLogs() {
			h = append(h, keyPair{"l", "Logs"})
		}
		if kind == k8s.KindPods && !readOnly {
			h = append(h, keyPair{"x", "Exec"})
		}
		if kind == k8s.KindServiceAccounts {
			if !readOnly {
				h = append(h, keyPair{"B", "BindRole"}, keyPair{"T", "Token"})
			}
			h = append(h, keyPair{"I", "Can-I"})
		} else if kind == k8s.KindRoles || kind == k8s.KindClusterRoles || kind == k8s.KindRoleBindings || kind == k8s.KindClusterRoleBindings {
			h = append(h, keyPair{"I", "Can-I"})
		}
		h = append(h, keyPair{"Esc", "Back"})
		return h
	default:
		if kind == k8s.KindHealth {
			return []keyPair{
				{"Up/Dn", "Select"},
				{"Space", "QuickInfo"},
				{"Enter", "Details"},
				{"l", "Logs"},
				{"n", "Namespace"},
				{"c", "Context"},
				{"r", "Refresh"},
				{"?", "Help"},
			}
		}
		if kind == k8s.KindOverview {
			return []keyPair{
				{"Tab", "Sidebar"},
				{"2", "Health"},
				{"3", "Pods"},
				{"9", "SA/RBAC"},
				{"n", "Namespace"},
				{"c", "Context"},
				{"r", "Refresh"},
				{"?", "Help"},
			}
		}
		h := []keyPair{
			{"Space", "QuickInfo"},
			{"Enter", "Details"},
		}
		if kind.SupportsLogs() {
			h = append(h, keyPair{"l", "Logs"})
		}
		h = append(h, keyPair{"y", "YAML"}, keyPair{"S", "Sort"})
		if kind == k8s.KindPods && !readOnly {
			h = append(h, keyPair{"x", "Exec"})
		}
		if kind.SupportsScale() && !readOnly {
			h = append(h, keyPair{"s", "Scale"})
		}
		if kind.SupportsRestart() && !readOnly {
			h = append(h, keyPair{"R", "Restart"})
		}
		if kind == k8s.KindNodes && !readOnly {
			h = append(h, keyPair{"o", "Cordon"})
		}
		if kind == k8s.KindServiceAccounts {
			if !readOnly {
				h = append(h, keyPair{"a", "NewSA"}, keyPair{"B", "Bind"}, keyPair{"T", "Token"})
			}
			h = append(h, keyPair{"I", "Can-I"})
		} else if kind == k8s.KindRoles || kind == k8s.KindClusterRoles || kind == k8s.KindRoleBindings || kind == k8s.KindClusterRoleBindings {
			h = append(h, keyPair{"I", "Can-I"})
		}
		if !readOnly && kind != k8s.KindEvents && kind != k8s.KindEndpoints {
			h = append(h, keyPair{"Ctrl+D", "Delete"})
		}
		h = append(h,
			keyPair{"/", "Filter"},
			keyPair{"!", "Abnormal"},
			keyPair{"?", "Help"},
		)
		return h
	}
}

const fullHelpText = `GLOBAL NAVIGATION
  Tab / <- ->     Switch focus between sidebar and main panel
  [               Collapse / expand left sidebar
  Up/Down or j/k  Move cursor / scroll
  PgUp / PgDn     Fast scroll; g = top, G = bottom
  1 ~ 9           Quick jump in order:
                  1 Overview | 2 Health | 3 Pods | 4 Deploy | 5 Svc | 6 CM | 7 Nodes | 8 Events | 9 SA
  n / c / r       Switch Namespace / Switch Context / Refresh now
  ? / q / Ctrl+C  Help / Back or Quit

TABLE FILTERING & SORTING
  /               Live keyword filter (Enter confirm, Esc clear)
  !               Toggle abnormal-only resources
  S               Enter Sort Mode: <-/-> pick column, Space to sort/flip ASC-DESC, Enter done
  O               Quick toggle Ascending ▲ / Descending ▼
  Space           Toggle bottom split Quick Inspect (Left: Images&Command | Right: Relations -> Enter jump)
  Enter / d       Open structured detail inspector
  l / y           Jump straight to Logs / Highlighted YAML

LOG VIEWER (PAGINATION & HIGHLIGHT SEARCH)
  <- / ->         Previous page / Next page (also PgUp/PgDn, [/], b/Space)
  g / G           First page / Last page (resumes live tailing)
  Up/Down or j/k  Line scroll
  /               Search & highlight matches (full log context preserved)
  n / N           Jump to next / previous highlighted match
  f / p           Toggle live Follow / Previous crashed container logs
  C / t           Cycle container (incl. all/init) / Tail lines (200/500/2000/All)
  J / w / S       Toggle Pretty JSON / Wrap lines / Export log file

CONFIG, YAML & SECRET VIEWER
  m               Toggle Compact YAML (hide managedFields/status) vs Full YAML
  b               Toggle Secret Base64 plaintext vs Masked
  E               Edit YAML in $EDITOR (default vi) and apply to cluster

OPERATIONS & RBAC (ALL MUTATIONS REQUIRE CONFIRMATION; BLOCKED IN --readonly)
  x               Interactive SPDY container shell (bash/sh, exit to return)
  s / R           Scale Deployment/StatefulSet / Rollout Restart
  o / Ctrl+D      Node Cordon/Uncordon / Delete resource
  a / B / T / I   Create SA / Bind Role / Issue Token & export kubeconfig / Can-I check`
