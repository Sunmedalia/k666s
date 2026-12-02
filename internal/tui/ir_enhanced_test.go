package tui

import (
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"k666s/internal/ir"
	"k666s/internal/ir/policy"
	"k666s/internal/k8s"
	"k666s/internal/tui/appctx"
	"k666s/internal/tui/modals"
)

func TestIRComplianceScoreBarAndFilterCycleEnglishOnly(t *testing.T) {
	app := NewApp(nil, "all", 4*time.Second)
	app.Update(tea.WindowSizeMsg{Width: 140, Height: 40})
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'0'}})

	app.Update(appctx.IRScanLoadedMsg{
		Report: &ir.MultiIRReport{
			GeneratedAt: time.Now(),
			Namespace:   "all",
			Clusters:    []ir.ClusterStatus{{Cluster: "prod-1", Nodes: 2, Pods: 10, Critical: 1, Low: 1}},
			Compliance: []policy.FrameworkScore{
				{FrameworkID: "mitre", FrameworkName: "MITRE ATT&CK", ScorePercent: 85.0, Passed: 14, Failed: 2, TotalControls: 16},
				{FrameworkID: "nsa", FrameworkName: "NSA-CISA", ScorePercent: 72.0, Passed: 11, Failed: 4, TotalControls: 15},
				{FrameworkID: "cis", FrameworkName: "CIS K8s", ScorePercent: 55.0, Passed: 9, Failed: 7, TotalControls: 16},
			},
			SuppressedCount: 2,
			Findings: []ir.IRFinding{
				{
					RuleID:      "K6S-WKLD-001",
					Cluster:     "prod-1",
					Severity:    ir.SeverityCritical,
					Category:    "Escape",
					MITRE:       "T1611 Escape to Host",
					Frameworks:  map[string][]string{"mitre": {"T1611"}, "nsa": {"C-0057"}, "cis": {"5.2.2"}},
					Kind:        k8s.KindPods,
					Namespace:   "app",
					Name:        "priv-pod",
					Title:       "Privileged container (c1)",
					Evidence:    "privileged=true",
					Remediation: "Disable privileged",
				},
				{
					RuleID:      "K6S-NET-002",
					Cluster:     "prod-1",
					Severity:    ir.SeverityLow,
					Category:    "Network",
					MITRE:       "T1190 Exploit Public-Facing App",
					Frameworks:  map[string][]string{"mitre": {"T1190"}, "nsa": {"C-0030"}},
					Kind:        k8s.KindServices,
					Namespace:   "app",
					Name:        "web-svc",
					Title:       "Externally exposed NodePort Service",
					Evidence:    "30080->80",
					Remediation: "Confirm exposure",
				},
			},
			CriticalCount: 1,
			LowCount:      1,
		},
	})

	v := app.View()
	assertNoCJK(t, v)
	for _, want := range []string{"Compliance:", "MITRE:85%", "NSA:72%", "CIS:55%", "Excepted:2", "K6S-WKLD-001", "B: Evidence | E: Report"} {
		if !strings.Contains(v, want) {
			t.Errorf("IR Findings view missing %q", want)
		}
	}

	// Cycle filter F -> CRIT+HIGH (only 1 finding visible)
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'F'}})
	if app.ir.FindingFilterLabel() != "CRIT+HIGH" || len(app.ir.FilteredFindings()) != 1 {
		t.Fatalf("expected CRIT+HIGH filter with 1 finding, got mode=%s len=%d", app.ir.FindingFilterLabel(), len(app.ir.FilteredFindings()))
	}
	assertNoCJK(t, app.View())

	// Cycle filter F -> MITRE -> NSA -> CIS (only 1 CIS finding!)
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'F'}}) // MITRE
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'F'}}) // NSA
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'F'}}) // CIS
	if app.ir.FindingFilterLabel() != "CIS" || len(app.ir.FilteredFindings()) != 1 {
		t.Fatalf("expected CIS filter with 1 finding, got mode=%s len=%d", app.ir.FindingFilterLabel(), len(app.ir.FilteredFindings()))
	}
	assertNoCJK(t, app.View())

	// Open Quarantine modal and toggle Detach Labels (d) & CNI Native Deny (c)
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'Q'}})
	if app.modal.Kind() != modals.KindConfirm || app.modal.Confirm().ActionType != "quarantine" {
		t.Fatalf("expected quarantine confirm modal, got %v", app.modal.Kind())
	}
	// Preview with wrong cluster MUST be ignored (cluster-scoped preview guard!)
	app.Update(appctx.QuarantinePreviewMsg{
		Cluster: "other-cluster", Namespace: "app", PodName: "priv-pod",
		Preview: &k8s.QuarantineResult{CNIType: "wrong", ConflictingPolicies: []string{"wrong-policy"}},
	})
	if app.modal.Confirm().QuarPreviewWarning != "" {
		t.Fatalf("expected mismatched cluster preview to be ignored, got %q", app.modal.Confirm().QuarPreviewWarning)
	}
	app.Update(appctx.QuarantinePreviewMsg{
		Cluster: "prod-1", Namespace: "app", PodName: "priv-pod",
		Preview: &k8s.QuarantineResult{CNIType: "calico", ConflictingPolicies: []string{"allow-egress"}},
	})
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'d'}})
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'c'}})
	if !app.modal.Confirm().QuarDetachLabels || !app.modal.Confirm().QuarCNINativeDeny {
		t.Fatalf("expected quarantine modal toggles d & c enabled")
	}
	qv := app.View()
	assertNoCJK(t, qv)
	if !strings.Contains(qv, "allow-egress") || !strings.Contains(qv, "Detach business labels") {
		t.Errorf("quarantine modal missing expected English conflict/toggle text")
	}
	app.Update(tea.KeyMsg{Type: tea.KeyEsc})

	// Open Live Hunt modal and toggle Ctrl+E distroless fallback, then Mode 2 + Ctrl+B eBPF mode
	app.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'H'}})
	app.Update(tea.KeyMsg{Type: tea.KeyCtrlE})
	if !app.modal.IREphemeralFallback() {
		t.Fatalf("expected Ctrl+E to toggle irEphemeralFallback in Live Hunt modal")
	}
	hv := app.View()
	assertNoCJK(t, hv)
	if !strings.Contains(hv, "Ephemeral Fallback") || !strings.Contains(hv, "Trusted Debug Image") {
		t.Errorf("Live Hunt modal missing ephemeral fallback UI elements")
	}
	app.Update(tea.KeyMsg{Type: tea.KeyDown}) // Mode 1
	app.Update(tea.KeyMsg{Type: tea.KeyDown}) // Mode 2 (Deep Node Probe)
	app.Update(tea.KeyMsg{Type: tea.KeyCtrlB})
	if !app.modal.IRNodeEBPF() {
		t.Fatalf("expected Ctrl+B to toggle irNodeEBPF in Mode 2")
	}
	ebpfView := app.View()
	assertNoCJK(t, ebpfView)
	if !strings.Contains(ebpfView, "CO-RE eBPF") {
		t.Errorf("Live Hunt Mode 2 modal missing CO-RE eBPF UI elements")
	}
	app.Update(tea.KeyMsg{Type: tea.KeyEsc})
}
