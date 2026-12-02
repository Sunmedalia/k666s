package ir

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadIRConfigAndOfflineImageResolution(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "ir.yaml")
	yamlBody := `
imageRegistryPrefix: "harbor.internal.corp/sec-tools"
probeImage: "busybox:1.36"
debugImage: "cdebug-busybox:1.36"
ebpfImage: "k666s-ebpf-probe:v0.2"
probeNamespace: "security-ops"
policyDir: "/opt/k666s/policies"
exceptions:
  - "/opt/k666s/exceptions/prod.yaml"
frameworks:
  - "nsa"
  - "cis"
iocFile: "/opt/k666s/ioc/threat-feed.yaml"
`
	if err := os.WriteFile(cfgPath, []byte(yamlBody), 0o600); err != nil {
		t.Fatal(err)
	}

	// Clear env overrides during file load test
	t.Setenv("K666S_IR_REGISTRY_PREFIX", "")
	t.Setenv("K666S_IR_PROBE_IMAGE", "")
	t.Setenv("K666S_IR_DEBUG_IMAGE", "")
	t.Setenv("K666S_IR_EBPF_IMAGE", "")

	cfg, err := LoadIRConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadIRConfig failed: %v", err)
	}
	if got := cfg.ResolveProbeImage("", false); got != "harbor.internal.corp/sec-tools/busybox:1.36" {
		t.Fatalf("unexpected resolved probeImage: %q", got)
	}
	if got := cfg.ResolveDebugImage("", false); got != "harbor.internal.corp/sec-tools/cdebug-busybox:1.36" {
		t.Fatalf("unexpected resolved debugImage: %q", got)
	}
	if got := cfg.ResolveEBPFImage("", false); got != "harbor.internal.corp/sec-tools/k666s-ebpf-probe:v0.2" {
		t.Fatalf("unexpected resolved ebpfImage: %q", got)
	}
	// Explicit CLI override bypasses prefix rewriting
	if got := cfg.ResolveProbeImage("custom.reg.io/my/box:1", true); got != "custom.reg.io/my/box:1" {
		t.Fatalf("CLI override should take precedence verbatim, got %q", got)
	}
	if cfg.ProbeNamespace != "security-ops" || len(cfg.Exceptions) != 1 || cfg.IOCFile != "/opt/k666s/ioc/threat-feed.yaml" {
		t.Fatalf("unexpected parsed IRConfig fields: %+v", cfg)
	}

	// Env override takes precedence over file
	t.Setenv("K666S_IR_PROBE_IMAGE", "mirror.local/custom-box:2")
	cfgEnv, err := LoadIRConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadIRConfig with env failed: %v", err)
	}
	if got := cfgEnv.ResolveProbeImage("", false); got != "mirror.local/custom-box:2" {
		t.Fatalf("expected env override with explicit registry host preserved, got %q", got)
	}

	// ExportReport SARIF format
	rep := &MultiIRReport{
		Findings: []IRFinding{
			{RuleID: "K6S-WKLD-001", Severity: SeverityCritical, Category: "Escape", Title: "Privileged", Name: "p1", Namespace: "default"},
		},
	}
	sarifPath, err := ExportReport(rep, "sarif", filepath.Join(tmp, "out.sarif.json"))
	if err != nil {
		t.Fatalf("ExportReport sarif failed: %v", err)
	}
	raw, err := os.ReadFile(sarifPath)
	if err != nil || !strings.Contains(string(raw), `"version": "2.1.0"`) || !strings.Contains(string(raw), `"K6S-WKLD-001"`) {
		t.Fatalf("unexpected sarif output: %s err=%v", string(raw), err)
	}
}
