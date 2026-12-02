package config

import (
	"fmt"
	"os"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
	"k666s/internal/k8s"
)

// PluginSpec defines an external command plugin loaded from plugins.yaml.
// Security invariants:
//   - ReadOnly defaults to false; in --readonly mode only plugins explicitly marked
//     readOnly: true are visible or executable.
//   - Confirm defaults to true when omitted so users always preview expanded args first.
type PluginSpec struct {
	Name        string   `yaml:"-"`
	ShortCut    string   `yaml:"shortCut"`
	Description string   `yaml:"description"`
	Scopes      []string `yaml:"scopes"`
	ReadOnly    bool     `yaml:"readOnly"`
	Confirm     *bool    `yaml:"confirm"`
	Background  bool     `yaml:"background"`
	Command     string   `yaml:"command"`
	Args        []string `yaml:"args"`
}

// ShouldConfirm returns true unless the plugin explicitly configured confirm: false.
func (p PluginSpec) ShouldConfirm() bool {
	if p.Confirm == nil {
		return true
	}
	return *p.Confirm
}

// NormalizedKey converts k9s-style shortcuts (e.g. "Shift-D", "Ctrl-K") to Bubble Tea tea.KeyMsg.String() form.
func (p PluginSpec) NormalizedKey() string {
	return NormalizeShortcut(p.ShortCut)
}

// NormalizeShortcut converts shortcuts like "Shift-D" -> "D", "Ctrl-K" -> "ctrl+k", "Alt-X" -> "alt+x".
func NormalizeShortcut(sc string) string {
	s := strings.TrimSpace(sc)
	if s == "" {
		return ""
	}
	low := strings.ToLower(s)
	if strings.HasPrefix(low, "shift-") && len(s) == len("shift-")+1 {
		return strings.ToUpper(s[len("shift-"):])
	}
	if strings.HasPrefix(low, "ctrl-") && len(s) > len("ctrl-") {
		return "ctrl+" + strings.ToLower(s[len("ctrl-"):])
	}
	if strings.HasPrefix(low, "alt-") && len(s) > len("alt-") {
		return "alt+" + strings.ToLower(s[len("alt-"):])
	}
	return s
}

// PluginContext supplies resource metadata expanded into plugin arguments.
type PluginContext struct {
	Context   string
	Namespace string
	Name      string
	Container string
	Kind      string
	GVR       string
}

// ExpandArgs substitutes $CONTEXT, $NAMESPACE, $NAME, $CONTAINER, $KIND, and $GVR
// into each argument element cleanly without shell interpolation.
func ExpandArgs(args []string, pctx PluginContext) []string {
	repl := strings.NewReplacer(
		"$CONTEXT", pctx.Context,
		"${CONTEXT}", pctx.Context,
		"$NAMESPACE", pctx.Namespace,
		"${NAMESPACE}", pctx.Namespace,
		"$NAME", pctx.Name,
		"${NAME}", pctx.Name,
		"$CONTAINER", pctx.Container,
		"${CONTAINER}", pctx.Container,
		"$KIND", pctx.Kind,
		"${KIND}", pctx.Kind,
		"$GVR", pctx.GVR,
		"${GVR}", pctx.GVR,
	)
	out := make([]string, len(args))
	for i, a := range args {
		out[i] = repl.Replace(a)
	}
	return out
}

// CommandPreview formats the expanded command line for confirmation modals.
func CommandPreview(command string, expandedArgs []string) string {
	parts := make([]string, 0, len(expandedArgs)+1)
	parts = append(parts, command)
	for _, a := range expandedArgs {
		if strings.ContainsAny(a, " \t\n") {
			parts = append(parts, fmt.Sprintf("%q", a))
		} else {
			parts = append(parts, a)
		}
	}
	return strings.Join(parts, " ")
}

type pluginsFile struct {
	Plugins map[string]PluginSpec `yaml:"plugins"`
}

// PluginRegistry indexes configured plugins by scope and shortcut, enforcing --readonly guards.
type PluginRegistry struct {
	plugins []PluginSpec
}

// NewPluginRegistry constructs a PluginRegistry from a list of PluginSpecs.
func NewPluginRegistry(specs []PluginSpec) *PluginRegistry {
	cp := make([]PluginSpec, 0, len(specs))
	for _, s := range specs {
		if strings.TrimSpace(s.Command) == "" || strings.TrimSpace(s.ShortCut) == "" {
			continue
		}
		cp = append(cp, s)
	}
	sort.Slice(cp, func(i, j int) bool { return cp[i].Name < cp[j].Name })
	return &PluginRegistry{plugins: cp}
}

// LoadPlugins reads plugins.yaml; missing file returns an empty registry cleanly.
func LoadPlugins(path string) (*PluginRegistry, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return NewPluginRegistry(nil), nil
		}
		return NewPluginRegistry(nil), err
	}
	var pf pluginsFile
	if err := yaml.Unmarshal(data, &pf); err != nil {
		return NewPluginRegistry(nil), err
	}
	specs := make([]PluginSpec, 0, len(pf.Plugins))
	for name, spec := range pf.Plugins {
		spec.Name = name
		specs = append(specs, spec)
	}
	return NewPluginRegistry(specs), nil
}

// ForScope returns plugins visible for the active resource scope.
// In readOnly mode, any plugin without explicit readOnly: true is excluded.
func (r *PluginRegistry) ForScope(kind, gvr string, readOnly bool) []PluginSpec {
	if r == nil || len(r.plugins) == 0 {
		return nil
	}
	var out []PluginSpec
	for _, p := range r.plugins {
		if !matchesScope(p.Scopes, kind, gvr) {
			continue
		}
		if readOnly && !p.ReadOnly {
			continue
		}
		out = append(out, p)
	}
	return out
}

// MatchKey checks whether keyStr triggers a plugin for the given scope.
// If a write plugin matches while readOnly is true, returns (nil, k8s.ErrReadOnly).
func (r *PluginRegistry) MatchKey(keyStr, kind, gvr string, readOnly bool) (*PluginSpec, error) {
	if r == nil || len(r.plugins) == 0 || keyStr == "" {
		return nil, nil
	}
	for i := range r.plugins {
		p := r.plugins[i]
		if p.NormalizedKey() != keyStr {
			continue
		}
		if !matchesScope(p.Scopes, kind, gvr) {
			continue
		}
		if readOnly && !p.ReadOnly {
			return nil, k8s.ErrReadOnly
		}
		return &p, nil
	}
	return nil, nil
}

// DetectConflicts returns warning messages for plugin shortcuts colliding with reserved keys or other plugins.
func (r *PluginRegistry) DetectConflicts(reservedKeys []string) []string {
	if r == nil || len(r.plugins) == 0 {
		return nil
	}
	reserved := make(map[string]bool, len(reservedKeys))
	for _, k := range reservedKeys {
		reserved[k] = true
	}
	var warnings []string
	seen := make(map[string]string)
	for _, p := range r.plugins {
		nk := p.NormalizedKey()
		if reserved[nk] {
			warnings = append(warnings, fmt.Sprintf("plugin %q shortcut %q conflicts with built-in key", p.Name, p.ShortCut))
		}
		if prev, ok := seen[nk]; ok {
			warnings = append(warnings, fmt.Sprintf("plugin %q shortcut %q conflicts with plugin %q", p.Name, p.ShortCut, prev))
		} else {
			seen[nk] = p.Name
		}
	}
	return warnings
}

func matchesScope(scopes []string, kind, gvr string) bool {
	if len(scopes) == 0 {
		return true
	}
	lk := strings.ToLower(strings.TrimSpace(kind))
	lg := strings.ToLower(strings.TrimSpace(gvr))
	for _, s := range scopes {
		ls := strings.ToLower(strings.TrimSpace(s))
		if ls == "all" || ls == "*" || (lk != "" && ls == lk) || (lg != "" && ls == lg) {
			return true
		}
	}
	return false
}
