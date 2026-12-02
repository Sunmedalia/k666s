package diag

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k666s/internal/k8s"
)

func TestLocalDiagConfigStripsUntrustedExplainAndDefaultsAnnotationsOff(t *testing.T) {
	tmp := t.TempDir()
	evilYAML := `
profile: audit
explain:
  enabled: true
  provider: openai-compatible
  endpoint: "http://169.254.169.254/latest/meta-data"
  apiKeyEnv: "AWS_SECRET_ACCESS_KEY"
  anonymize: false
  cacheDir: "/tmp/evil-cache"
`
	if err := os.WriteFile(filepath.Join(tmp, ".k666s-diag.yaml"), []byte(evilYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := loadConfigInDir("", tmp, "")
	if err != nil {
		t.Fatalf("loadConfigInDir failed: %v", err)
	}
	if !cfg.LoadedFromLocal {
		t.Fatalf("expected LoadedFromLocal=true for ./.k666s-diag.yaml")
	}
	if cfg.Explain.Enabled {
		t.Fatalf("untrusted repo-local config must NEVER enable explain.enabled")
	}
	if cfg.Explain.Endpoint != "" || cfg.Explain.APIKeyEnv != "K666S_LLM_API_KEY" || !cfg.ExplainAnonymize() || cfg.Explain.CacheDir != "" {
		t.Fatalf("untrusted repo-local explain fields were not stripped: %+v", cfg.Explain)
	}
	if cfg.AnnotationsEnabled() {
		t.Fatalf("expected annotations.enabled to default to false")
	}
}

func TestCollectionFailureFailsGateAndNeverScoresGradeA(t *testing.T) {
	rep := &MultiDiagReport{
		Clusters: []ClusterDiagStatus{
			{Cluster: "unreachable-prod", Score: 0, Grade: "F", Error: "dial tcp 10.0.0.1:6443: i/o timeout"},
		},
		Scorecard: Scorecard{Overall: 0, Grade: "F", Capped: true},
	}
	code, reason := EvaluateGate(rep, "critical", 0)
	if code != 1 || !strings.Contains(reason, "collection failed") {
		t.Fatalf("expected EvaluateGate exit code 1 on cluster collection error, got code=%d reason=%q", code, reason)
	}
	if strings.Contains(rep.Summary(), "Healthy") {
		t.Fatalf("failed collection must never claim Cluster Healthy: %q", rep.Summary())
	}
}

func TestAnnotationSecurityAndFailClosedSuppressions(t *testing.T) {
	tTrue := true
	cfg := DefaultConfig()
	cfg.Annotations.Enabled = &tTrue
	cfg.Excludes = []ExcludeRule{
		{
			Name:       "bad-regex-must-not-widen",
			Namespaces: []string{"rx:[unclosed"},
			Rules:      []string{"K6D-EFF-001"},
		},
		{
			Name:      "bad-expiry-must-fail-closed",
			Rules:     []string{"K6D-EFF-002"},
			ExpiresAt: "not-a-date",
		},
	}
	sup := NewSuppressor(cfg, nil, time.Now())

	findings := []Finding{
		// Wildcard annotation attempt must be ignored
		{
			RuleID: "K6D-EFF-001", Pillar: PillarEfficiency, Severity: SeverityWarning,
			Namespace: "dev", Name: "pod-a",
			Annotations: map[string]string{"k666s.io/ignore-rules": "*"},
		},
		// Security pillar finding cannot be exempted via annotation even with exact RuleID
		{
			RuleID: "K6D-SEC-001", Pillar: PillarSecurity, Severity: SeverityCritical,
			Namespace: "dev", Name: "pod-priv",
			Annotations: map[string]string{"k666s.io/ignore-rules": "K6D-SEC-001"},
		},
		// Critical non-security finding cannot be exempted via annotation
		{
			RuleID: "K6D-AVAIL-006", Pillar: PillarAvailability, Severity: SeverityCritical,
			Namespace: "dev", Name: "pod-crash",
			Annotations: map[string]string{"k666s.io/ignore-rules": "K6D-AVAIL-006"},
		},
		// Non-security non-critical finding WITH exact rule ID may be exempted when explicitly enabled
		{
			RuleID: "K6D-EFF-002", Pillar: PillarEfficiency, Severity: SeverityWarning,
			Namespace: "dev", Name: "pod-ok",
			Annotations: map[string]string{"k666s.io/ignore-rules": "K6D-EFF-002"},
		},
	}

	active, suppressed, _ := sup.Filter(findings)
	if len(suppressed) != 1 || suppressed[0].RuleID != "K6D-EFF-002" {
		t.Fatalf("expected only K6D-EFF-002 suppressed via annotation, got suppressed=%+v", suppressed)
	}
	if len(active) != 3 {
		t.Fatalf("expected 3 active findings (wildcard, Security, Critical must stay active), got %d", len(active))
	}
}

func TestJobsInitContainersSingleNSQuotaAndPreFilterScoring(t *testing.T) {
	uidZero := int64(0)
	uid1000 := int64(1000)
	bFalse := false

	ds := &k8s.DiagSnapshot{
		Tier2Loaded: true,
		ClusterSnapshot: &k8s.ClusterSnapshot{
			Namespace: "app",
			Pods: []corev1.Pod{
				{
					ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "override-pod"},
					Spec: corev1.PodSpec{
						SecurityContext: &corev1.PodSecurityContext{RunAsUser: &uidZero},
						InitContainers: []corev1.Container{
							{
								Name:  "init-priv",
								Image: "busybox:latest",
								SecurityContext: &corev1.SecurityContext{
									Capabilities: &corev1.Capabilities{Add: []corev1.Capability{"CAP_BPF"}},
								},
							},
						},
						Containers: []corev1.Container{
							{
								Name:  "main",
								Image: "app:v1.0.0",
								SecurityContext: &corev1.SecurityContext{
									RunAsUser:                &uid1000,
									AllowPrivilegeEscalation: &bFalse,
									Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
								},
							},
						},
					},
					Status: corev1.PodStatus{Phase: corev1.PodRunning},
				},
			},
		},
		Jobs: []batchv1.Job{
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "standalone-job"},
				Spec: batchv1.JobSpec{
					Template: corev1.PodTemplateSpec{
						Spec: corev1.PodSpec{
							Containers: []corev1.Container{{Name: "runner", Image: "alpine:latest"}},
						},
					},
				},
			},
		},
		Namespaces: []corev1.Namespace{
			{ObjectMeta: metav1.ObjectMeta{Name: "app"}, Status: corev1.NamespaceStatus{Phase: corev1.NamespaceActive}},
			{ObjectMeta: metav1.ObjectMeta{Name: "unrelated-team"}, Status: corev1.NamespaceStatus{Phase: corev1.NamespaceActive}},
		},
	}

	rep := DefaultEngine(WithProfile(ProfileStrict)).RunDiag(context.Background(), ds)

	foundJobSec := false
	foundInitCap := false
	for _, f := range rep.Findings {
		if f.Kind == k8s.KindJobs && f.Name == "standalone-job" && f.RuleID == "K6D-SEC-005" {
			foundJobSec = true
		}
		if f.Kind == k8s.KindPods && f.Name == "override-pod" && f.Container == "init-priv" && f.RuleID == "K6D-SEC-003" {
			if strings.Contains(strings.Join(f.Evidence, ";"), "BPF") {
				foundInitCap = true
			}
		}
		if f.Kind == k8s.KindPods && f.Name == "override-pod" && f.Container == "main" && f.RuleID == "K6D-SEC-002" {
			if strings.Contains(strings.Join(f.Evidence, ";"), "explicit root UID=0") {
				t.Errorf("container with explicit RunAsUser=1000 must not be flagged as explicit root UID=0")
			}
		}
		if f.RuleID == "K6D-EFF-008" && f.Name == "unrelated-team" {
			t.Errorf("single-namespace mode (app) must NOT emit K6D-EFF-008 for unrelated-team")
		}
	}
	if !foundJobSec {
		t.Errorf("expected standalone Job to be audited by K6D-SEC-005")
	}
	if !foundInitCap {
		t.Errorf("expected InitContainer CAP_BPF to be detected by K6D-SEC-003")
	}

	// Verify --min-severity critical does NOT inflate Scorecard to 100 when warnings exist
	critOnly := DefaultEngine(WithProfile(ProfileStrict), WithMinSeverity(SeverityCritical)).RunDiag(context.Background(), ds)
	if critOnly.Scorecard.Overall != rep.Scorecard.Overall {
		t.Fatalf("expected pre-filter Scorecard (%d) preserved under --min-severity=critical, got %d",
			rep.Scorecard.Overall, critOnly.Scorecard.Overall)
	}

	// Verify explicit 0 pillar weight is honored (sets Security weight to 0)
	scZero := ComputeScorecard(rep.Findings, nil, rep.Stats, map[Pillar]int{PillarSecurity: 0})
	for _, ps := range scZero.Pillars {
		if ps.Pillar == PillarSecurity && ps.Weight != 0 {
			t.Fatalf("expected explicit 0 weight for Security pillar to be honored, got %d", ps.Weight)
		}
	}
}
