package format

import (
	"encoding/json"
	"encoding/xml"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"k666s/internal/diag"
	"k666s/internal/k8s"
)

func sampleMultiReport() *diag.MultiDiagReport {
	rep := &diag.Report{
		SchemaVersion:   diag.SchemaVersion,
		GeneratedAt:     time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC),
		Cluster:         "prod-east",
		ServerVersion:   "v1.31.2",
		Namespace:       "all",
		Profile:         diag.ProfileAudit,
		NodeCount:       3,
		ReadyNodeCount:  2,
		PodCount:        24,
		DeploymentCount: 6,
		ServiceCount:    5,
		CriticalCount:   1,
		WarningCount:    1,
		SuppressedCount: 1,
		ActiveRules:     diag.DefaultRegistry().AllRules(),
		Findings: []diag.Finding{
			{
				Severity:    diag.SeverityCritical,
				SeverityStr: "CRITICAL",
				RuleID:      "K6D-AVAIL-001",
				Pillar:      diag.PillarAvailability,
				Category:    "Node NotReady",
				Cluster:     "prod-east",
				Kind:        k8s.KindNodes,
				Name:        "worker-2",
				Title:       "Node NotReady",
				RootCause:   "Node worker-2 is not ready: kubelet stopped",
				Suggestion:  "Check kubelet and CNI plugin status",
				Weight:      10,
				Evidence:    []string{"Condition Ready=False"},
				Related: []k8s.ResourceRef{
					{Relation: "Affected Pod", Kind: k8s.KindPods, Namespace: "prod", Name: "api-0", Status: "Unknown"},
				},
				Explanation: &diag.AIExplanation{
					Summary:    "Kubelet heartbeat stopped on worker-2.",
					Steps:      []string{"SSH into worker-2 and inspect journalctl -u kubelet"},
					Provider:   "ollama",
					Model:      "qwen2.5:14b",
					Anonymized: true,
				},
			},
			{
				Severity:    diag.SeverityWarning,
				SeverityStr: "WARNING",
				RuleID:      "K6D-NET-001",
				Pillar:      diag.PillarNetwork,
				Category:    "Service NoEndpoints",
				Cluster:     "prod-east",
				Kind:        k8s.KindServices,
				Namespace:   "prod",
				Name:        "api-svc",
				Title:       "Empty Endpoints (NotReady: 1)",
				RootCause:   "Matched 1 backend Pod, but all are NotReady",
				Suggestion:  "Verify readinessProbe status",
				Weight:      7,
			},
		},
		SuppressedFindings: []diag.Finding{
			{
				Severity:    diag.SeverityWarning,
				SeverityStr: "WARNING",
				RuleID:      "K6D-EFF-001",
				Pillar:      diag.PillarEfficiency,
				Category:    "Missing Requests",
				Cluster:     "prod-east",
				Kind:        k8s.KindDeployments,
				Namespace:   "batch",
				Name:        "etl",
				Title:       "Missing cpu/memory request (etl)",
				Suppressed: &diag.SuppressionMatch{
					Source:   "config",
					RuleName: "ignore-etl",
					Reason:   "Legacy ETL job",
				},
			},
		},
		Warnings: []string{"hpas: skipped (RBAC forbidden)"},
	}
	rep.Scorecard = diag.ComputeScorecard(rep.Findings, rep.SuppressedFindings, []diag.CheckStat{
		{RuleID: "K6D-AVAIL-001", Pillar: diag.PillarAvailability, Kind: k8s.KindNodes, Evaluated: 3, Critical: 1, Weight: 10},
		{RuleID: "K6D-NET-001", Pillar: diag.PillarNetwork, Kind: k8s.KindServices, Evaluated: 5, Warning: 1, Weight: 7},
		{RuleID: "K6D-EFF-001", Pillar: diag.PillarEfficiency, Kind: k8s.KindDeployments, Evaluated: 6, Suppressed: 1, Weight: 5},
	}, nil)
	return diag.WrapSingleReport(rep)
}

func TestAllSixFormatters(t *testing.T) {
	rep := sampleMultiReport()
	opts := FormatOptions{ShowSuppressed: true, NoColor: true, ToolVersion: "v0.2.0"}

	// 1. Table
	tbl, err := Render("table", rep, opts)
	if err != nil {
		t.Fatalf("table render failed: %v", err)
	}
	for _, want := range []string{"k666s Cluster Health", "GRADE", "K6D-AVAIL-001", "worker-2", "Affected Pod", "AI Explain", "Suppressed Findings (1)"} {
		if !strings.Contains(tbl, want) {
			t.Errorf("table output missing %q", want)
		}
	}

	// 2. JSON
	js, err := Render("json", rep, opts)
	if err != nil {
		t.Fatalf("json render failed: %v", err)
	}
	var parsed diag.MultiDiagReport
	if err := json.Unmarshal([]byte(js), &parsed); err != nil {
		t.Fatalf("json output invalid: %v", err)
	}
	if len(parsed.Findings) != 2 || len(parsed.SuppressedFindings) != 1 || parsed.Scorecard.Grade == "" {
		t.Fatalf("unexpected unmarshaled json report: %+v", parsed)
	}

	// 3. Markdown
	md, err := Render("md", rep, opts)
	if err != nil {
		t.Fatalf("markdown render failed: %v", err)
	}
	for _, want := range []string{"# k666s Cluster Health", "## Pillar Scorecard", "<details open>", "K6D-AVAIL-001", "## Suppressed Findings (1)"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown output missing %q", want)
		}
	}

	// 4. SARIF v2.1.0
	sarifRaw, err := Render("sarif", rep, opts)
	if err != nil {
		t.Fatalf("sarif render failed: %v", err)
	}
	var sDoc sarifLog
	if err := json.Unmarshal([]byte(sarifRaw), &sDoc); err != nil {
		t.Fatalf("sarif invalid json: %v", err)
	}
	if sDoc.Version != "2.1.0" || !strings.Contains(sDoc.Schema, "sarif-2.1.0") {
		t.Fatalf("unexpected SARIF version/schema: %+v", sDoc)
	}
	if len(sDoc.Runs) != 1 || sDoc.Runs[0].Tool.Driver.Name != "k666s" || len(sDoc.Runs[0].Tool.Driver.Rules) < 48 {
		t.Fatalf("unexpected SARIF runs/driver rules: %d", len(sDoc.Runs[0].Tool.Driver.Rules))
	}
	if len(sDoc.Runs[0].Results) != 2 || sDoc.Runs[0].Results[0].Level != "error" {
		t.Fatalf("unexpected SARIF results: %+v", sDoc.Runs[0].Results)
	}

	// 5. JUnit XML
	juRaw, err := Render("junit", rep, opts)
	if err != nil {
		t.Fatalf("junit render failed: %v", err)
	}
	var jDoc junitTestSuites
	if err := xml.Unmarshal([]byte(juRaw), &jDoc); err != nil {
		t.Fatalf("junit invalid XML: %v", err)
	}
	if jDoc.Failures != 2 || jDoc.Skipped != 1 || len(jDoc.Suites) < 3 {
		t.Fatalf("unexpected JUnit counts: failures=%d skipped=%d suites=%d", jDoc.Failures, jDoc.Skipped, len(jDoc.Suites))
	}

	// 6. Self-contained zero-external-link HTML
	htmlRaw, err := Render("html", rep, opts)
	if err != nil {
		t.Fatalf("html render failed: %v", err)
	}
	if strings.Contains(htmlRaw, "http://") || strings.Contains(htmlRaw, "https://") {
		t.Fatalf("HTML report must have zero external http/https links")
	}
	for _, want := range []string{"<!DOCTYPE html>", "<svg", "K6D-AVAIL-001", "AI Explain", "Suppressed Findings"} {
		if !strings.Contains(htmlRaw, want) {
			t.Errorf("HTML output missing %q", want)
		}
	}

	// 7. ExportToFile
	outPath := filepath.Join(t.TempDir(), "reports", "health.html")
	saved, err := ExportToFile(rep, "html", outPath, opts)
	if err != nil || saved != outPath {
		t.Fatalf("ExportToFile failed: saved=%q err=%v", saved, err)
	}
	if b, err := os.ReadFile(saved); err != nil || len(b) < 500 {
		t.Fatalf("exported HTML file unreadable or empty: err=%v len=%d", err, len(b))
	}
}
