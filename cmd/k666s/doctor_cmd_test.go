package main

import (
	"bytes"
	"strings"
	"testing"

	"k666s/internal/diag"
)

func TestDoctorListRulesAndInitConfigFlags(t *testing.T) {
	kc, ctxName, ns := "", "", "all"

	// 1. --list-rules runs offline and prints all built-in rules
	cmd := newDoctorCommand(&kc, &ctxName, &ns)
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"--list-rules"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("doctor --list-rules failed: %v", err)
	}
	got := out.String()
	for _, want := range []string{"K6D-AVAIL-001", "K6D-AVAIL-013", "K6D-REL-006", "K6D-EFF-001", "K6D-NET-004", "K6D-SEC-008"} {
		if !strings.Contains(got, want) {
			t.Errorf("--list-rules missing %s", want)
		}
	}

	// 2. --init-config outputs valid Spinach YAML
	cmd2 := newDoctorCommand(&kc, &ctxName, &ns)
	var cfgOut bytes.Buffer
	cmd2.SetOut(&cfgOut)
	cmd2.SetArgs([]string{"--init-config"})
	if err := cmd2.Execute(); err != nil {
		t.Fatalf("doctor --init-config failed: %v", err)
	}
	if _, err := diag.ParseConfigYAML(cfgOut.Bytes()); err != nil {
		t.Fatalf("--init-config produced invalid YAML: %v", err)
	}
}

func TestDoctorCIGateExitCodes(t *testing.T) {
	repCrit := &diag.MultiDiagReport{
		CriticalCount: 1,
		WarningCount:  2,
		Findings:      []diag.Finding{{Severity: diag.SeverityCritical}, {Severity: diag.SeverityWarning}},
		Scorecard:     diag.Scorecard{Overall: 74, Grade: "C"},
	}

	if code, _ := diag.EvaluateGate(repCrit, "critical", 0); code != 2 {
		t.Fatalf("expected exit code 2 for --fail-on=critical, got %d", code)
	}
	if code, _ := diag.EvaluateGate(repCrit, "none", 80); code != 3 {
		t.Fatalf("expected exit code 3 for --min-score=80 (actual 74), got %d", code)
	}
	if code, _ := diag.EvaluateGate(repCrit, "none", 70); code != 0 {
		t.Fatalf("expected exit code 0 for --fail-on=none --min-score=70, got %d", code)
	}

	repWarn := &diag.MultiDiagReport{
		WarningCount: 1,
		Findings:     []diag.Finding{{Severity: diag.SeverityWarning}},
		Scorecard:    diag.Scorecard{Overall: 88, Grade: "B"},
	}
	if code, _ := diag.EvaluateGate(repWarn, "critical", 0); code != 0 {
		t.Fatalf("expected exit code 0 when only warnings exist under --fail-on=critical, got %d", code)
	}
	if code, _ := diag.EvaluateGate(repWarn, "warning", 0); code != 2 {
		t.Fatalf("expected exit code 2 when warning exists under --fail-on=warning, got %d", code)
	}
}
