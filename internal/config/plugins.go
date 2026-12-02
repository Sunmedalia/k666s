package config

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
	"k666s/internal/k8s"
)

var pluginANSIRe = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)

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

// ExpandArgs substitutes $CONTEXT, $NAMESPACE, $NAME, $POD, $CONTAINER, $KIND, and $GVR
// into each argument element cleanly for direct (non-shell) binary invocations.
func ExpandArgs(args []string, pctx PluginContext) []string {
	clean := func(s string) string {
		return strings.Map(func(r rune) rune {
			if r == 0 || r == '\r' || r == '\n' {
				return -1
			}
			return r
		}, s)
	}
	podVal := clean(pctx.Name)
	repl := strings.NewReplacer(
		"$CONTEXT", clean(pctx.Context),
		"${CONTEXT}", clean(pctx.Context),
		"$NAMESPACE", clean(pctx.Namespace),
		"${NAMESPACE}", clean(pctx.Namespace),
		"$NAME", clean(pctx.Name),
		"${NAME}", clean(pctx.Name),
		"$POD", podVal,
		"${POD}", podVal,
		"$CONTAINER", clean(pctx.Container),
		"${CONTAINER}", clean(pctx.Container),
		"$KIND", clean(pctx.Kind),
		"${KIND}", clean(pctx.Kind),
		"$GVR", clean(pctx.GVR),
		"${GVR}", clean(pctx.GVR),
	)
	out := make([]string, len(args))
	for i, a := range args {
		out[i] = repl.Replace(a)
	}
	return out
}

// PluginEnv builds process environment variables matching k9s plugin conventions so shell-based
// plugins (e.g. `sh -c 'kubectl ... "$NAME"'`) expand values safely via the environment without
// raw string interpolation into shell syntax.
func PluginEnv(pctx PluginContext) []string {
	clean := func(s string) string {
		return strings.ReplaceAll(s, "\x00", "")
	}
	return []string{
		"CONTEXT=" + clean(pctx.Context),
		"NAMESPACE=" + clean(pctx.Namespace),
		"NAME=" + clean(pctx.Name),
		"POD=" + clean(pctx.Name),
		"CONTAINER=" + clean(pctx.Container),
		"KIND=" + clean(pctx.Kind),
		"GVR=" + clean(pctx.GVR),
	}
}

func isShellInterpreter(command string) bool {
	base := strings.ToLower(filepath.Base(strings.TrimSpace(command)))
	switch base {
	case "sh", "bash", "zsh", "ash", "dash", "ksh", "fish", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe":
		return true
	default:
		return false
	}
}

// PreparePluginExec prepares safe argv and environment variables for a plugin execution.
// For shell interpreters (`sh -c`, `bash -c`, etc.), placeholder tokens inside `-c` scripts are
// NOT string-spliced into argv (preventing shell metacharacter injection); instead the shell
// reads CONTEXT/NAMESPACE/NAME/POD/CONTAINER/KIND/GVR safely from the process environment.
func PreparePluginExec(spec PluginSpec, pctx PluginContext) (args []string, env []string) {
	env = PluginEnv(pctx)
	if !isShellInterpreter(spec.Command) {
		return ExpandArgs(spec.Args, pctx), env
	}
	out := make([]string, len(spec.Args))
	skipNext := false
	for i, a := range spec.Args {
		if skipNext {
			out[i] = a
			skipNext = false
			continue
		}
		low := strings.ToLower(strings.TrimSpace(a))
		if low == "-c" || low == "/c" || low == "-command" {
			out[i] = a
			skipNext = true
			continue
		}
		out[i] = ExpandArgs([]string{a}, pctx)[0]
	}
	return out, env
}

// CommandPreview formats the expanded command line for confirmation modals,
// stripping ANSI escape codes and control characters to prevent terminal spoofing.
func CommandPreview(command string, expandedArgs []string) string {
	sanitize := func(s string) string {
		s = pluginANSIRe.ReplaceAllString(s, "")
		var b strings.Builder
		b.Grow(len(s))
		for _, r := range s {
			if r < 0x20 || r == 0x7f {
				if r == '\t' || r == '\n' || r == '\r' {
					b.WriteByte(' ')
				}
				continue
			}
			b.WriteRune(r)
		}
		return b.String()
	}
	parts := make([]string, 0, len(expandedArgs)+1)
	parts = append(parts, sanitize(command))
	for _, a := range expandedArgs {
		sa := sanitize(a)
		if strings.ContainsAny(sa, " \t\n\"'") {
			parts = append(parts, fmt.Sprintf("%q", sa))
		} else {
			parts = append(parts, sa)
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
// Refuses group- or world-writable plugin definitions on Unix to prevent tampering.
func LoadPlugins(path string) (*PluginRegistry, error) {
	info, statErr := os.Stat(path)
	if statErr != nil {
		if os.IsNotExist(statErr) {
			return NewPluginRegistry(nil), nil
		}
		return NewPluginRegistry(nil), statErr
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o022 != 0 {
		return NewPluginRegistry(nil), fmt.Errorf("refusing to load group/world-writable plugins file %q (mode %04o; run chmod 600)", path, info.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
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
// If only write plugins match while readOnly is true, returns (nil, k8s.ErrReadOnly).
func (r *PluginRegistry) MatchKey(keyStr, kind, gvr string, readOnly bool) (*PluginSpec, error) {
	if r == nil || len(r.plugins) == 0 || keyStr == "" {
		return nil, nil
	}
	blockedWrite := false
	for i := range r.plugins {
		p := r.plugins[i]
		if p.NormalizedKey() != keyStr {
			continue
		}
		if !matchesScope(p.Scopes, kind, gvr) {
			continue
		}
		if readOnly && !p.ReadOnly {
			blockedWrite = true
			continue
		}
		return &p, nil
	}
	if blockedWrite {
		return nil, k8s.ErrReadOnly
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
