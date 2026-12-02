package config

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"k666s/internal/k8s"
)

func TestZeroConfigDefaultsAndBuiltinSkins(t *testing.T) {
	emptyDir := t.TempDir()
	cfg, theme, plugins, err := Load(emptyDir, "")
	if err != nil {
		t.Fatalf("zero-config Load returned error: %v", err)
	}
	if cfg.Skin != "catppuccin-mocha" || cfg.Logs.MaxLines != 20000 || cfg.Logs.MaxStreams != 32 {
		t.Fatalf("unexpected default config: %+v", cfg)
	}
	if theme.Name != "catppuccin-mocha" || theme.Primary == "" {
		t.Fatalf("unexpected default theme: %+v", theme)
	}
	if len(plugins.ForScope("pods", "", false)) != 0 {
		t.Fatalf("expected empty plugin registry")
	}

	// All 4 built-in skins must load with valid non-empty tokens
	for _, name := range []string{"catppuccin-mocha", "dracula", "nord", "light-high-contrast"} {
		th, err := LoadTheme(emptyDir, name)
		if err != nil {
			t.Fatalf("LoadTheme(%s) failed: %v", name, err)
		}
		if th.Name != name || th.Primary == "" || th.Surface == "" || len(th.PodPalette) == 0 {
			t.Fatalf("incomplete built-in skin %s: %+v", name, th)
		}
	}

	// Unknown skin falls back gracefully to default without error
	fb, err := LoadTheme(emptyDir, "nonexistent-skin")
	if err != nil || fb.Name != "catppuccin-mocha" {
		t.Fatalf("expected graceful fallback to catppuccin-mocha, got name=%q err=%v", fb.Name, err)
	}
}

func TestCustomSkinViewsAndPluginsReadOnlyGuard(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "skins"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Write config.yaml, views.yaml, skins/my-skin.yaml, and plugins.yaml
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(`
skin: my-skin
logs:
  maxLines: 5000
  maxStreams: 16
  defaultJsonFields: [level, msg]
`), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(dir, "views.yaml"), []byte(`
views:
  pods:
    columns: [NAMESPACE, NAME, STATUS]
`), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(dir, "skins", "my-skin.yaml"), []byte(`
primary: "#123456"
green: "#00ff00"
`), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(dir, "plugins.yaml"), []byte(`
plugins:
  node-inspect:
    shortCut: Shift-Z
    description: Inspect node metadata
    scopes: [nodes]
    readOnly: true
    confirm: false
    command: echo
    args: ["$CONTEXT", "$NAME"]
  pod-danger:
    shortCut: Ctrl-K
    description: Mutate pod
    scopes: [pods]
    command: sh
    args: ["-c", "echo $NAMESPACE/$NAME"]
`), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg, theme, reg, err := Load(dir, "")
	if err != nil {
		t.Fatalf("Load custom config failed: %v", err)
	}
	if cfg.Logs.MaxLines != 5000 || cfg.Logs.MaxStreams != 16 || len(cfg.Logs.DefaultJSONFields) != 2 {
		t.Fatalf("unexpected custom log config: %+v", cfg.Logs)
	}
	if vc, ok := cfg.ViewFor("pods"); !ok || len(vc.Columns) != 3 {
		t.Fatalf("expected views.yaml pods override, got ok=%v vc=%+v", ok, vc)
	}
	if theme.Primary != "#123456" || theme.Green != "#00ff00" || theme.Red == "" {
		t.Fatalf("expected partial custom skin overlay merged cleanly, got %+v", theme)
	}

	// Verify readOnly plugin visible and allowed in --readonly mode, confirm=false respected
	roSpec, err := reg.MatchKey("Z", "nodes", "", true)
	if err != nil || roSpec == nil || roSpec.Name != "node-inspect" || roSpec.ShouldConfirm() {
		t.Fatalf("expected node-inspect allowed in readonly with confirm=false, got spec=%+v err=%v", roSpec, err)
	}

	// Verify write plugin (readOnly omitted -> false, confirm omitted -> true!):
	// 1) Hidden in ForScope when readOnly=true
	if list := reg.ForScope("pods", "", true); len(list) != 0 {
		t.Fatalf("write plugin must be hidden in --readonly mode, got %+v", list)
	}
	// 2) Blocked with ErrReadOnly when triggered in --readonly mode
	if spec, err := reg.MatchKey("ctrl+k", "pods", "", true); !errors.Is(err, k8s.ErrReadOnly) || spec != nil {
		t.Fatalf("expected ErrReadOnly for write plugin in --readonly mode, got spec=%+v err=%v", spec, err)
	}
	// 3) Allowed in normal mode AND defaults to confirm=true!
	rwSpec, err := reg.MatchKey("ctrl+k", "pods", "", false)
	if err != nil || rwSpec == nil || !rwSpec.ShouldConfirm() {
		t.Fatalf("expected pod-danger allowed in normal mode with default confirm=true, got spec=%+v err=%v", rwSpec, err)
	}

	// Verify template variable expansion
	expanded := ExpandArgs([]string{"$CONTEXT", "$NAMESPACE/$NAME", "$CONTAINER", "$GVR"}, PluginContext{
		Context:   "prod-eks",
		Namespace: "payments",
		Name:      "api-0",
		Container: "app",
		GVR:       "v1/pods",
	})
	want := []string{"prod-eks", "payments/api-0", "app", "v1/pods"}
	for i := range want {
		if expanded[i] != want[i] {
			t.Fatalf("arg[%d] mismatch: got %q, want %q", i, expanded[i], want[i])
		}
	}
}

func TestSecurityHardeningSkinTraversalAndShellPluginEnv(t *testing.T) {
	dir := t.TempDir()
	// Path traversal in skin name must fail
	if _, err := LoadTheme(dir, "../../etc/passwd"); err == nil {
		t.Fatalf("expected LoadTheme to reject path traversal skin name")
	}

	// Shell wrapper plugin must NOT splice untrusted $NAME/$CONTEXT into -c script; must pass via env
	spec := PluginSpec{
		Name:    "shell-plugin",
		Command: "sh",
		Args:    []string{"-c", `kubectl --context "$CONTEXT" -n "$NAMESPACE" logs "$NAME"`},
	}
	pctx := PluginContext{
		Context:   "evil; $(touch /tmp/pwn)",
		Namespace: "prod",
		Name:      "pod'$(id)",
	}
	args, env := PreparePluginExec(spec, pctx)
	if len(args) != 2 || !strings.Contains(args[1], `"$CONTEXT"`) || strings.Contains(args[1], "touch /tmp/pwn") {
		t.Fatalf("shell -c script must keep env vars intact and not splice raw context: %v", args)
	}
	foundCtx := false
	for _, kv := range env {
		if kv == "CONTEXT=evil; $(touch /tmp/pwn)" {
			foundCtx = true
		}
	}
	if !foundCtx {
		t.Fatalf("expected CONTEXT in plugin env, got %v", env)
	}

	// Group/world-writable plugins.yaml must be rejected on Unix
	if runtime.GOOS != "windows" {
		pPath := filepath.Join(dir, "plugins.yaml")
		if err := os.WriteFile(pPath, []byte("plugins: {}\n"), 0o666); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(pPath, 0o666); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadPlugins(pPath); err == nil {
			t.Fatalf("expected LoadPlugins to reject world-writable plugins.yaml")
		}
	}
}
