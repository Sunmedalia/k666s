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
			{"h/l", "Page"},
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
			{"h/l", "SwitchTab"},
			{"j/k", "Scroll"},
		}
		if detailTab == tabConfig {
			h = append(h, keyPair{"b", "RevealSecret"})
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
			h = append(h, keyPair{"L", "Logs"})
		}
		if kind == k8s.KindPods && !readOnly {
			h = append(h, keyPair{"x", "Exec"})
		}
		if kind == k8s.KindServiceAccounts {
			if !readOnly {
				h = append(h, keyPair{"B", "BindRole"}, keyPair{"T", "Token"})
			}
			h = append(h, keyPair{"I", "Can-I"}, keyPair{"W", "Who-Can"}, keyPair{"G", "GenPolicy"})
		} else if kind == k8s.KindRoles || kind == k8s.KindClusterRoles || kind == k8s.KindRoleBindings || kind == k8s.KindClusterRoleBindings {
			h = append(h, keyPair{"I", "Can-I"}, keyPair{"W", "Who-Can"}, keyPair{"G", "GenPolicy"})
		}
		h = append(h, keyPair{"Esc", "Back"})
		return h
	default:
		if kind == k8s.KindRBACAudit {
			return []keyPair{
				{"h/l", "Tab"},
				{"j/k", "Select"},
				{"f/b", "Hop"},
				{"W", "Who-Can"},
				{"R", "Remediate"},
				{"E", "Export"},
				{"Enter", "Jump"},
				{"r", "Rescan"},
				{"?", "Help"},
			}
		}
		if kind == k8s.KindIR {
			h := []keyPair{
				{"h/l", "IR Tab"},
				{"j/k", "Select"},
				{"H", "LiveHunt"},
				{"M", "Clusters"},
				{"W", "Window"},
				{"Enter", "Jump"},
				{"B", "Evidence"},
				{"E", "Report"},
			}
			if !readOnly {
				h = append(h, keyPair{"Q", "Quarantine"})
			}
			h = append(h, keyPair{"r", "Rescan"}, keyPair{"?", "Help"})
			return h
		}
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
			h = append(h, keyPair{"I", "Can-I"}, keyPair{"W", "Who-Can"}, keyPair{"A", "Audit"})
		} else if kind == k8s.KindRoles || kind == k8s.KindClusterRoles || kind == k8s.KindRoleBindings || kind == k8s.KindClusterRoleBindings {
			h = append(h, keyPair{"I", "Can-I"}, keyPair{"W", "Who-Can"}, keyPair{"A", "Audit"})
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

const fullHelpText = `GLOBAL NAVIGATION (VIM hjkl = Left / Down / Up / Right)
  h / l or <- ->  Switch Tabs (Detail & IR), switch Split Panes (Quick Inspect), or Sidebar<->Main
  j / k or Up/Dn  Move cursor / scroll (circular wrap-around)
  Tab / [         Switch focus (Main/Quick/Sidebar) / Collapse sidebar
  PgUp / PgDn     Fast scroll; g = top, G = bottom
  1 ~ 9, 0        Quick jump:
                  1 Overview | 2 Health | 0 IR Hunt | 3 Pods | 4 Deploy | 5 Svc | 6 CM | 7 Nodes | 8 Events | 9 SA
  n / c / r       Switch Namespace / Switch Context / Refresh now
  ? / q / Ctrl+C  Help / Back or Quit

INCIDENT RESPONSE & INTRUSION HUNT (0 IR HUNT)
  h / l or <- ->  Switch IR tabs: Findings | Timeline | Live Hunt | Nodes & Contain
  H               Launch Live Runtime & IOC Hunt (Multi-Pod SPDY Exec / Deep Node Probe)
  M / W           Select Multi-Cluster scope / Cycle Timeline window (1h/6h/24h/7d/All)
  Enter / L       Jump to finding resource (auto-switches context) / View Pod Logs
  Q               Quarantine / Unquarantine Pod (deny-all NetworkPolicy; blocked in --readonly)
  B / E           Collect Pod Evidence Bundle (SHA256SUMS) / Export Markdown IR Report

TABLE FILTERING & SORTING
  /               Live keyword filter (Enter confirm, Esc clear)
  !               Toggle abnormal-only resources
  S / O           Sort Mode (<-/-> or h/l pick column, Space sort/flip) / Flip ASC-DESC
  Space           Toggle bottom split Quick Inspect (h/l switch Left/Right, Enter jump Relation)
  Enter / d       Open structured detail inspector (h/l switch tabs, L for Logs)
  l / L / y       Jump straight to Logs / Highlighted YAML

LOG VIEWER & OPERATIONS
  h / l or <- ->  Previous page / Next page (also PgUp/PgDn, [/], b/Space)
  / / n / N       Highlight search (full context kept) / Next or Prev match
  f / p / C / J   Follow / Previous container / Cycle container / Pretty JSON
  x / s / R / o   Pod Shell / Scale / Rollout Restart / Node Cordon
  a / B / T / I   Create SA / Bind Role / Issue Token & kubeconfig / Can-I check

RBAC GOVERNANCE & ATTACK PATHS (A IN RBAC VIEWS / SIDEBAR RBAC AUDIT)
  h / l or <- ->  Switch tabs: Attack Paths | Choke Points | Who-Can & Matrix | Risky Pods & SAs
  f / b / Enter   Step hops in attack chain / Jump to selected K8s resource
  W / I           Reverse Who-Can lookup (with implicit groups) / Can-I SAR + local rule trace
  R / G / E       Preview/Dry-Run Remediation Patch / Gen Least-Privilege YAML / Export Report`
