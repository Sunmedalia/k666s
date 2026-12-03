package keys

import (
	"strings"

	"github.com/charmbracelet/bubbles/key"
	"k666s/internal/tui/styles"
)

// Global defines top-level application bindings shared across pages.
type Global struct {
	Quit           key.Binding
	ForceQuit      key.Binding
	Help           key.Binding
	SwitchNS       key.Binding
	SwitchCtx      key.Binding
	Refresh        key.Binding
	ToggleSidebar  key.Binding
	FocusCycle     key.Binding
	FocusCyclePrev key.Binding
	CommandPalette key.Binding
	NavOverview    key.Binding
	NavHealth      key.Binding
	NavIR          key.Binding
	NavPods        key.Binding
	NavDeploy      key.Binding
	NavServices    key.Binding
	NavConfigMaps  key.Binding
	NavNodes       key.Binding
	NavEvents      key.Binding
	NavSA          key.Binding
}

// DefaultGlobal returns standard k666s global bindings (preserving 1-9/0 muscle memory).
func DefaultGlobal() Global {
	return Global{
		Quit:           key.NewBinding(key.WithKeys("q"), key.WithHelp("q", "Back/Quit")),
		ForceQuit:      key.NewBinding(key.WithKeys("ctrl+c"), key.WithHelp("Ctrl+C", "Quit")),
		Help:           key.NewBinding(key.WithKeys("?"), key.WithHelp("?", "Help")),
		SwitchNS:       key.NewBinding(key.WithKeys("n"), key.WithHelp("n", "Namespace")),
		SwitchCtx:      key.NewBinding(key.WithKeys("c"), key.WithHelp("c", "Context")),
		Refresh:        key.NewBinding(key.WithKeys("r"), key.WithHelp("r", "Refresh")),
		ToggleSidebar:  key.NewBinding(key.WithKeys("["), key.WithHelp("[", "Sidebar")),
		FocusCycle:     key.NewBinding(key.WithKeys("tab"), key.WithHelp("Tab", "Focus")),
		FocusCyclePrev: key.NewBinding(key.WithKeys("shift+tab"), key.WithHelp("Shift+Tab", "Prev Focus")),
		CommandPalette: key.NewBinding(key.WithKeys(":"), key.WithHelp(":", "Command")),
		NavOverview:    key.NewBinding(key.WithKeys("1"), key.WithHelp("1", "Overview")),
		NavHealth:      key.NewBinding(key.WithKeys("2"), key.WithHelp("2", "Health")),
		NavIR:          key.NewBinding(key.WithKeys("0"), key.WithHelp("0", "IR Hunt")),
		NavPods:        key.NewBinding(key.WithKeys("3"), key.WithHelp("3", "Pods")),
		NavDeploy:      key.NewBinding(key.WithKeys("4"), key.WithHelp("4", "Deploy")),
		NavServices:    key.NewBinding(key.WithKeys("5"), key.WithHelp("5", "Svc")),
		NavConfigMaps:  key.NewBinding(key.WithKeys("6"), key.WithHelp("6", "CM")),
		NavNodes:       key.NewBinding(key.WithKeys("7"), key.WithHelp("7", "Nodes")),
		NavEvents:      key.NewBinding(key.WithKeys("8"), key.WithHelp("8", "Events")),
		NavSA:          key.NewBinding(key.WithKeys("9"), key.WithHelp("9", "SA")),
	}
}

// Hint creates a lightweight key.Binding for contextual footer rendering.
func Hint(k, desc string) key.Binding {
	return key.NewBinding(key.WithKeys(k), key.WithHelp(k, desc))
}

// RenderBindings renders declarative key.Bindings into a width-bounded contextual footer bar.
func RenderBindings(bindings []key.Binding, maxWidth int) string {
	var parts []string
	curLen := 0
	for _, b := range bindings {
		if !b.Enabled() {
			continue
		}
		h := b.Help()
		if h.Key == "" && h.Desc == "" {
			continue
		}
		rawLen := len(h.Key) + len(h.Desc) + 4
		if curLen+rawLen > maxWidth && len(parts) > 0 {
			break
		}
		parts = append(parts, styles.KeyHint.Render(h.Key)+" "+styles.KeyDesc.Render(h.Desc))
		curLen += rawLen
	}
	return strings.Join(parts, "  ")
}

// FullHelpText returns the English-only keyboard shortcut reference for the '?' help modal.
const FullHelpText = `GLOBAL NAVIGATION (VIM hjkl = Left / Down / Up / Right)
  h / l or <- ->  Switch Tabs (Detail & IR), switch Split Panes (Quick Inspect), or Sidebar<->Main
  j / k or Up/Dn  Move cursor / scroll (circular wrap-around)
  Tab / Shift+Tab Cycle focus (Main / Quick Left / Quick Right / Sidebar); [ collapses sidebar
  PgUp / PgDn     Fast scroll; g = top, G = bottom
  1 ~ 9, 0        Quick jump:
                  1 Overview | 2 Health | 0 IR Hunt | 3 Pods | 4 Deploy | 5 Svc | 6 CM | 7 Nodes | 8 Events | 9 SA
  n / c / r       Switch Namespace / Switch Context / Refresh now
  :               Command Palette (fuzzy jump to Pods, CRDs, :ns, :ctx, :logs, :skin)
  ? / q / Ctrl+C  Help / Back or Quit

INCIDENT RESPONSE & INTRUSION HUNT (0 IR HUNT)
  h / l or <- ->  Switch IR tabs: Findings | Timeline | Live Hunt | Nodes & Contain
  F               Cycle Findings filter (All / CRIT+HIGH / MITRE / NSA / CIS)
  H               Launch Live Runtime & IOC Hunt (Pod Exec / Opt-In Ephemeral / Node Static or eBPF)
  M / W           Select Multi-Cluster scope / Cycle Timeline window (1h/6h/24h/7d/All)
  Enter / L       Jump to finding resource (auto-switches context) / View Pod Logs
  Q               CNI-aware Pod Quarantine / Unquarantine (d: Detach Labels, c: CNI Native Deny)
  B / E           Collect Chain-of-Custody Pod Evidence Bundle / Export Markdown IR Report

TABLE FILTERING & SORTING
  /               Live keyword filter (Enter confirm, Esc clear)
  !               Toggle abnormal-only resources
  S / O           Sort Mode (<-/-> or h/l pick column, Space sort/flip) / Flip ASC-DESC
  Space           Toggle bottom split Quick Inspect (Tab or h/l switch Left/Right, Enter jump)
  Enter / d       Open structured detail inspector (h/l switch tabs, L for Logs)
  l / L / y       Jump straight to Logs / Highlighted YAML

LOG VIEWER & OPERATIONS
  h / l or <- ->  Previous page / Next page (also PgUp/PgDn, [/], b/Space)
  / / n / N       Highlight search (full context kept) / Next or Prev match
  F / K / T       Include/Exclude regex filter / JSON field projection / --since window
  f / p / C / J   Follow / Previous container / Cycle container / JSON (Raw/Compact/Pretty)
  x / s / R / o   Pod Shell / Scale / Rollout Restart / Node Cordon
  a / B / T / I   Create SA / Bind Role / Issue Token & kubeconfig / Can-I check
  A / W / R / G   RBAC Audit (or :rbac) / Who-Can Lookup / Remediation Preview / Policy Gen
  P / f / p / J   Health Profile / Sev & Pillar Filter / Causal Chain Jump (i:Mute E:Export X:Explain)`
