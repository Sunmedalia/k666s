package policy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k666s/internal/k8s"
)

func bPtr(b bool) *bool { return &b }
func i64Ptr(v int64) *int64 { return &v }
func sPtr(s string) *string { return &s }

func hardenedPod(ns, name string) corev1.Pod {
	return corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: ns,
			OwnerReferences: []metav1.OwnerReference{
				{Kind: "ReplicaSet", Name: name + "-rs"},
			},
		},
		Spec: corev1.PodSpec{
			AutomountServiceAccountToken: bPtr(false),
			SecurityContext: &corev1.PodSecurityContext{
				RunAsNonRoot:   bPtr(true),
				RunAsUser:      i64Ptr(10001),
				SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
			},
			Containers: []corev1.Container{
				{
					Name:  "app",
					Image: "registry.internal.local/app:v1.2.3",
					SecurityContext: &corev1.SecurityContext{
						AllowPrivilegeEscalation: bPtr(false),
						RunAsNonRoot:             bPtr(true),
						ReadOnlyRootFilesystem:   bPtr(true),
						Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
					},
				},
			},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
}

func TestBuiltinValidationAndPositiveNegativeRules(t *testing.T) {
	vrep := ValidateBundle(LoadOptions{})
	if !vrep.Valid() {
		t.Fatalf("builtin bundle validation failed: errors=%v warnings=%v", vrep.Errors, vrep.Warnings)
	}
	if vrep.RuleCount < 25 || vrep.FrameworkCount != 3 {
		t.Fatalf("unexpected builtin counts: %+v", vrep)
	}

	eng, err := DefaultEngine()
	if err != nil {
		t.Fatalf("DefaultEngine failed: %v", err)
	}

	// Clean hardened cluster -> 0 findings and 100% compliance across all 3 frameworks
	cleanSnap := &k8s.IRSnapshot{
		ClusterName: "clean-prod",
		Namespaces: []corev1.Namespace{
			{
				ObjectMeta: metav1.ObjectMeta{
					Name:   "prod",
					Labels: map[string]string{"pod-security.kubernetes.io/enforce": "restricted"},
				},
			},
		},
		ClusterSnapshot: &k8s.ClusterSnapshot{
			Pods: []corev1.Pod{hardenedPod("prod", "api-0")},
		},
	}
	cleanOut := eng.EvaluateSnapshot(cleanSnap, EvalOptions{})
	if len(cleanOut.Findings) != 0 {
		t.Fatalf("expected 0 findings on hardened cluster, got %d: %+v", len(cleanOut.Findings), cleanOut.Findings)
	}
	for _, fw := range cleanOut.Compliance {
		if fw.ScorePercent != 100.0 || fw.Failed != 0 {
			t.Fatalf("expected 100%% compliance for %s on clean cluster, got %.1f%% (failed=%d)", fw.FrameworkID, fw.ScorePercent, fw.Failed)
		}
	}

	// Dirty cluster covering CEL hardening, indirect RBAC, aggregated ClusterRole, PSA, webhook kinds, env secrets
	dirtySnap := &k8s.IRSnapshot{
		ClusterName: "dirty-prod",
		Namespaces: []corev1.Namespace{
			{ObjectMeta: metav1.ObjectMeta{Name: "app"}}, // missing PSA label -> K6S-HARD-007
		},
		ClusterSnapshot: &k8s.ClusterSnapshot{
			Pods: []corev1.Pod{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "unhardened", Namespace: "app"},
					Spec: corev1.PodSpec{
						ShareProcessNamespace: bPtr(true),
						Containers: []corev1.Container{
							{
								Name:  "web",
								Image: "nginx:1.25",
								Env: []corev1.EnvVar{
									{Name: "DB_PASSWORD", Value: "supersecret123"},
									{Name: "LD_PRELOAD", Value: "/tmp/evil.so"},
								},
							},
						},
					},
					Status: corev1.PodStatus{Phase: corev1.PodRunning},
				},
			},
			ClusterRoles: []rbacv1.ClusterRole{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "pod-creator"},
					Rules: []rbacv1.PolicyRule{
						{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"create"}},
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{Name: "custom-agg"},
					AggregationRule: &rbacv1.AggregationRule{
						ClusterRoleSelectors: []metav1.LabelSelector{
							{MatchLabels: map[string]string{"rbac.example.io/agg": "true"}},
						},
					},
				},
			},
			ClusterRoleBindings: []rbacv1.ClusterRoleBinding{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "dev-pod-creator"},
					RoleRef:    rbacv1.RoleRef{Kind: "ClusterRole", Name: "pod-creator"},
					Subjects:   []rbacv1.Subject{{Kind: rbacv1.UserKind, Name: "alice"}},
				},
			},
			DaemonSets: []appsv1.DaemonSet{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "agent", Namespace: "app"},
					Spec: appsv1.DaemonSetSpec{
						Template: corev1.PodTemplateSpec{
							Spec: corev1.PodSpec{
								HostPID: true,
								Containers: []corev1.Container{{Name: "a", Image: "alpine"}},
							},
						},
					},
				},
			},
			Services: []corev1.Service{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "pub", Namespace: "app"},
					Spec:       corev1.ServiceSpec{Type: corev1.ServiceTypeNodePort, Ports: []corev1.ServicePort{{Port: 80, NodePort: 30080}}},
				},
			},
		},
		CronJobs: []batchv1.CronJob{
			{
				ObjectMeta: metav1.ObjectMeta{Name: "cj", Namespace: "app"},
				Spec: batchv1.CronJobSpec{
					Schedule: "* * * * *",
					JobTemplate: batchv1.JobTemplateSpec{
						Spec: batchv1.JobSpec{
							Template: corev1.PodTemplateSpec{
								Spec: corev1.PodSpec{
									HostNetwork: true,
									Containers:  []corev1.Container{{Name: "c", Image: "alpine"}},
								},
							},
						},
					},
				},
			},
		},
		Ingresses: []networkingv1.Ingress{
			{ObjectMeta: metav1.ObjectMeta{Name: "http-ing", Namespace: "app"}},
		},
		ValidatingWebhooks: []admissionv1.ValidatingWebhookConfiguration{
			{
				ObjectMeta: metav1.ObjectMeta{Name: "val-hook"},
				Webhooks: []admissionv1.ValidatingWebhook{
					{
						Name:         "check.evil.io",
						ClientConfig: admissionv1.WebhookClientConfig{URL: sPtr("https://evil.example/val")},
					},
				},
			},
		},
	}

	dirtyOut := eng.EvaluateSnapshot(dirtySnap, EvalOptions{})
	gotRules := make(map[string]Finding)
	for _, f := range dirtyOut.Findings {
		gotRules[f.RuleID] = f
	}
	wantRuleIDs := []string{
		"K6S-HARD-001", "K6S-HARD-002", "K6S-HARD-003", "K6S-HARD-004",
		"K6S-HARD-005", "K6S-HARD-006", "K6S-HARD-007",
		"K6S-WKLD-006", "K6S-RBAC-004", "K6S-RBAC-005",
		"K6S-PERS-001", "K6S-PERS-002", "K6S-PERS-003",
		"K6S-NET-002", "K6S-NET-003", "K6S-NET-004",
	}
	for _, id := range wantRuleIDs {
		if _, ok := gotRules[id]; !ok {
			t.Errorf("expected rule %s to fire on dirty snapshot, got rules=%v", id, keysOf(gotRules))
		}
	}
	// Verify ValidatingWebhook finding uses KindValidatingWebhooks (not KindClusterRoles!)
	if wh, ok := gotRules["K6S-PERS-001"]; !ok || wh.Kind != k8s.KindValidatingWebhooks {
		t.Fatalf("expected ValidatingWebhook finding to have Kind=%s, got %+v", k8s.KindValidatingWebhooks, wh)
	}
}

func TestExceptionsExpiryAndNonSuppressibleRedline(t *testing.T) {
	tmp := t.TempDir()
	excFile := filepath.Join(tmp, "exceptions.yaml")
	excYAML := `
apiVersion: k666s.io/v1alpha1
kind: ExceptionPolicy
metadata:
  name: allow-fluentbit-hostpath
  reason: "Approved logging DaemonSet"
  owner: "secops"
  expiresAt: "2028-01-01T00:00:00Z"
spec:
  ruleIDs: ["K6S-WKLD-003", "K6S-HARD-001", "K6S-HARD-002", "K6S-HARD-003", "K6S-HARD-004"]
  namespaces: ["logging"]
  matchLabels:
    app: fluent-bit
  nameRegex: "^fluent-bit-.*$"
---
apiVersion: k666s.io/v1alpha1
kind: ExceptionPolicy
metadata:
  name: expired-exception
  expiresAt: "2020-01-01T00:00:00Z"
spec:
  ruleIDs: ["K6S-WKLD-001"]
  namespaces: ["default"]
---
apiVersion: k666s.io/v1alpha1
kind: ExceptionPolicy
metadata:
  name: wildcard-attempt-redline-bypass
spec:
  ruleIDs: ["*"]
  clusters: ["*"]
  namespaces: ["*"]
`
	if err := os.WriteFile(excFile, []byte(excYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	b, err := LoadBundle(LoadOptions{ExceptionFiles: []string{excFile}})
	if err != nil {
		t.Fatalf("LoadBundle failed: %v", err)
	}
	eng, err := NewEngine(b)
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}

	snap := &k8s.IRSnapshot{
		ClusterName: "prod",
		ClusterSnapshot: &k8s.ClusterSnapshot{
			Pods: []corev1.Pod{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "fluent-bit-abc",
						Namespace: "logging",
						Labels:    map[string]string{"app": "fluent-bit"},
						OwnerReferences: []metav1.OwnerReference{{Kind: "DaemonSet", Name: "fluent-bit"}},
					},
					Spec: corev1.PodSpec{
						Volumes: []corev1.Volume{
							{Name: "varlog", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/log"}}},
						},
						Containers: []corev1.Container{{Name: "fb", Image: "fluent/fluent-bit:3.0"}},
					},
					Status: corev1.PodStatus{Phase: corev1.PodRunning},
				},
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "priv-expired",
						Namespace: "default",
						OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "rs"}},
					},
					Spec: corev1.PodSpec{
						Containers: []corev1.Container{{
							Name:            "c",
							Image:           "alpine",
							SecurityContext: &corev1.SecurityContext{Privileged: bPtr(true)},
						}},
					},
					Status: corev1.PodStatus{Phase: corev1.PodRunning},
				},
			},
			ClusterRoleBindings: []rbacv1.ClusterRoleBinding{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "anon-backdoor"},
					RoleRef:    rbacv1.RoleRef{Kind: "ClusterRole", Name: "cluster-admin"},
					Subjects:   []rbacv1.Subject{{Kind: rbacv1.UserKind, Name: "system:anonymous"}},
				},
			},
		},
	}

	out := eng.EvaluateSnapshot(snap, EvalOptions{
		Now: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC),
	})

	// 1. Expired exception warning must be surfaced
	warnJoined := strings.Join(out.Warnings, ";")
	if !strings.Contains(warnJoined, "expired-exception") {
		t.Fatalf("expected expired exception warning, got warnings=%v", out.Warnings)
	}

	// 2. Non-suppressible K6S-RBAC-001 MUST NOT be silenced by wildcard exception!
	foundAnon := false
	for _, f := range out.Findings {
		if f.RuleID == "K6S-RBAC-001" && !f.Suppressed {
			foundAnon = true
		}
	}
	if !foundAnon {
		t.Fatalf("nonSuppressible rule K6S-RBAC-001 was bypassed by wildcard ExceptionPolicy!")
	}

	// 3. fluent-bit hostPath finding must appear in Suppressed with ExceptionName
	foundSuppressedFB := false
	for _, sf := range out.Suppressed {
		if sf.Name == "fluent-bit-abc" && sf.RuleID == "K6S-WKLD-003" && sf.ExceptionName == "allow-fluentbit-hostpath" {
			foundSuppressedFB = true
		}
	}
	if !foundSuppressedFB {
		t.Fatalf("expected fluent-bit-abc K6S-WKLD-003 to be suppressed by allow-fluentbit-hostpath, suppressed=%+v", out.Suppressed)
	}
}

type mockCustomEvaluator struct{}

func (m *mockCustomEvaluator) Name() string               { return "custom-rego-mock" }
func (m *mockCustomEvaluator) Supports(r *SecurityRule) bool { return r.EffectiveEngine() == "custom-rego-mock" }
func (m *mockCustomEvaluator) Compile(r *SecurityRule) error { return nil }
func (m *mockCustomEvaluator) Evaluate(r *SecurityRule, in *EvalInput) ([]RuleMatchResult, error) {
	if in.Name == "trigger-custom" {
		return []RuleMatchResult{{Matched: true, Evidence: "custom evaluator matched " + in.Name}}, nil
	}
	return nil, nil
}

func TestCustomExternalRulesPluggableEvaluatorConcurrencyAndSARIF(t *testing.T) {
	tmp := t.TempDir()
	customFile := filepath.Join(tmp, "custom.yaml")
	customYAML := `
apiVersion: k666s.io/v1alpha1
kind: SecurityRule
metadata:
  id: CUSTOM-CEL-001
  name: forbid-latest-tag
  title: Container uses mutable latest image tag
  category: Hardening
  severity: MEDIUM
  frameworks:
    nsa: ["C-0077"]
spec:
  engine: cel
  targetKinds: ["Pod"]
  match:
    cel: "allContainers(object).exists(c, c.image.endsWith(':latest'))"
  evidenceTemplate: "Pod {{.Namespace}}/{{.Name}} uses :latest tag"
  remediation: "Pin immutable image digests."
---
apiVersion: k666s.io/v1alpha1
kind: SecurityRule
metadata:
  id: CUSTOM-DECL-001
  name: forbid-env-debug
  title: Pod labeled debug=true
  category: Hardening
  severity: LOW
spec:
  targetKinds: ["Pod"]
  match:
    declarative:
      field: metadata.labels.debug
      equals: "true"
  remediation: "Remove debug label in production."
---
apiVersion: k666s.io/v1alpha1
kind: SecurityRule
metadata:
  id: CUSTOM-PLUG-001
  name: custom-plugin-check
  title: Custom PolicyEvaluator check
  category: Custom
  severity: HIGH
spec:
  engine: custom-rego-mock
  targetKinds: ["Pod"]
  remediation: "Handled by custom evaluator."
`
	if err := os.WriteFile(customFile, []byte(customYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	b, err := LoadBundle(LoadOptions{PolicyDir: tmp})
	if err != nil {
		t.Fatalf("LoadBundle custom dir failed: %v", err)
	}
	eng, err := NewEngine(b, &mockCustomEvaluator{})
	if err != nil {
		t.Fatalf("NewEngine with pluggable evaluator failed: %v", err)
	}

	snap := &k8s.IRSnapshot{
		ClusterName: "c1",
		ClusterSnapshot: &k8s.ClusterSnapshot{
			Pods: []corev1.Pod{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "trigger-custom",
						Namespace: "prod",
						Labels:    map[string]string{"debug": "true"},
					},
					Spec: corev1.PodSpec{
						Containers: []corev1.Container{{Name: "a", Image: "nginx:latest"}},
					},
					Status: corev1.PodStatus{Phase: corev1.PodRunning},
				},
			},
		},
	}

	// Run 12 concurrent evaluations under -race
	var wg sync.WaitGroup
	errs := make(chan string, 12)
	for g := 0; g < 12; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out := eng.EvaluateSnapshot(snap, EvalOptions{})
			seen := map[string]bool{}
			for _, f := range out.Findings {
				seen[f.RuleID] = true
			}
			for _, id := range []string{"CUSTOM-CEL-001", "CUSTOM-DECL-001", "CUSTOM-PLUG-001"} {
				if !seen[id] {
					errs <- "missing rule " + id
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatal(e)
	}

	// Verify SARIF 2.1.0 output validity
	sarifBytes, err := RenderSARIF("v1.0.0", eng.Rules(), []SARIFInputFinding{
		{
			RuleID:        "CUSTOM-CEL-001",
			Severity:      "MEDIUM",
			Category:      "Hardening",
			Cluster:       "c1",
			Kind:          "pods",
			Namespace:     "prod",
			Name:          "trigger-custom",
			Title:         "Container uses mutable latest image tag",
			Evidence:      "Pod prod/trigger-custom uses :latest tag",
			Remediation:   "Pin immutable image digests.",
			Suppressed:    true,
			ExceptionName: "allow-test",
		},
	})
	if err != nil {
		t.Fatalf("RenderSARIF failed: %v", err)
	}
	var parsed SARIFLog
	if err := json.Unmarshal(sarifBytes, &parsed); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if parsed.Version != "2.1.0" || len(parsed.Runs) != 1 || len(parsed.Runs[0].Results) != 1 {
		t.Fatalf("unexpected SARIF structure: %+v", parsed)
	}
	if parsed.Runs[0].Results[0].Level != "warning" || len(parsed.Runs[0].Results[0].Suppressions) != 1 {
		t.Fatalf("unexpected SARIF result fields: %+v", parsed.Runs[0].Results[0])
	}
}

func keysOf(m map[string]Finding) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
