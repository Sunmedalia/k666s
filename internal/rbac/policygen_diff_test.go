package rbac

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"
)

func TestPolicyGenExclusionTightenAndAuditLog(t *testing.T) {
	// Mode A: negative-exclusion generator
	res, err := GenerateLeastPrivilegePolicy(PolicyGenOptions{
		Kind:                   "Role",
		Namespace:              "prod",
		Name:                   "app-reader",
		AllowVerbs:             []string{"get", "list", "watch"},
		DenyResources:          []string{"secrets", "configmaps", "pods/exec"},
		IncludeDefaultDenylist: true,
	}, DefaultK8sAPIResources)
	if err != nil {
		t.Fatalf("GenerateLeastPrivilegePolicy failed: %v", err)
	}
	if len(res.Rules) == 0 {
		t.Fatalf("expected non-empty generated rules")
	}
	// Verify valid Role YAML & strictly zero wildcards, zero secrets, zero configmaps, zero pods/exec
	var parsed rbacv1.Role
	if err := yaml.Unmarshal([]byte(res.YAML), &parsed); err != nil {
		t.Fatalf("generated Role YAML invalid: %v\n%s", err, res.YAML)
	}
	for _, r := range parsed.Rules {
		for _, v := range r.Verbs {
			if v == "*" {
				t.Fatalf("generated policy must not contain wildcard verb")
			}
		}
		for _, resName := range r.Resources {
			if resName == "*" || resName == "secrets" || resName == "configmaps" || resName == "pods/exec" || resName == "serviceaccounts/token" {
				t.Fatalf("generated policy leaked denied/wildcard resource %q", resName)
			}
		}
	}

	// Mode B: tighten an existing overly privileged ClusterRole
	in := &RBACInput{
		ClusterRoles: []rbacv1.ClusterRole{
			{
				ObjectMeta: metav1.ObjectMeta{Name: "legacy-dev"},
				Rules: []rbacv1.PolicyRule{
					{APIGroups: []string{""}, Resources: []string{"pods", "services"}, Verbs: []string{"get", "list"}},
					{APIGroups: []string{""}, Resources: []string{"secrets", "pods/exec"}, Verbs: []string{"get", "create"}},
					{APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"}},
				},
			},
		},
	}
	idx := BuildIndex(in)
	tight, err := TightenRolePolicy(idx, "ClusterRole/legacy-dev", "default")
	if err != nil {
		t.Fatalf("TightenRolePolicy failed: %v", err)
	}
	if tight.StrippedCount != 2 || tight.KeptCount != 1 {
		t.Fatalf("expected 2 stripped rules and 1 kept safe rule, got stripped=%d kept=%d yaml:\n%s", tight.StrippedCount, tight.KeptCount, tight.YAML)
	}
	if strings.Contains(tight.YAML, "secrets") || strings.Contains(tight.YAML, "pods/exec") {
		t.Fatalf("tightened YAML still contains dangerous resources:\n%s", tight.YAML)
	}

	// Mode C: AuditLogAnalyzer extension point
	var analyzer AuditLogAnalyzer = DefaultAuditLogAnalyzer{}
	audRes, err := analyzer.SynthesizePolicy("Role", "prod", "observed-app", []AuditRecord{
		{User: "system:serviceaccount:prod:app", Verb: "get", APIGroup: "", Resource: "pods", Namespace: "prod"},
		{User: "system:serviceaccount:prod:app", Verb: "list", APIGroup: "", Resource: "pods", Namespace: "prod"},
		{User: "system:serviceaccount:prod:app", Verb: "get", APIGroup: "apps", Resource: "deployments", Namespace: "prod"},
	})
	if err != nil || len(audRes.Rules) != 2 {
		t.Fatalf("AuditLogAnalyzer failed: res=%+v err=%v", audRes, err)
	}
}

func TestSanitizedSnapshotScrubsSecretsAndEnvAndGitOpsWhatIfDiff(t *testing.T) {
	// 1. Verify SanitizedSnapshot strips sensitive Env values & Command/Args before saving to disk
	baseIn := &RBACInput{
		ClusterName: "prod-k8s",
		Namespace:   "prod",
		ServiceAccounts: []corev1.ServiceAccount{
			{
				ObjectMeta: metav1.ObjectMeta{
					Namespace: "prod",
					Name:      "web-sa",
					Annotations: map[string]string{
						"eks.amazonaws.com/role-arn":   "arn:aws:iam::123:role/web",
						"internal.secret/api-password": "SUPER_SECRET_PASSWORD_999",
					},
				},
			},
		},
		Pods: []corev1.Pod{
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "web-0"},
				Spec: corev1.PodSpec{
					ServiceAccountName: "web-sa",
					Containers: []corev1.Container{
						{
							Name:    "web",
							Image:   "nginx:1.25",
							Command: []string{"/bin/sh", "-c", "export DB_PASS=TOP_SECRET_CMD_123"},
							Env:     []corev1.EnvVar{{Name: "DB_PASSWORD", Value: "TOP_SECRET_ENV_456"}},
						},
					},
				},
				Status: corev1.PodStatus{Phase: corev1.PodRunning},
			},
		},
	}

	tmpDir := t.TempDir()
	snapPath := filepath.Join(tmpDir, "baseline.json")
	sanitized := BuildSanitizedSnapshot(baseIn)
	if err := SaveSnapshot(sanitized, snapPath); err != nil {
		t.Fatalf("SaveSnapshot failed: %v", err)
	}
	rawBytes, err := os.ReadFile(snapPath)
	if err != nil {
		t.Fatal(err)
	}
	rawStr := string(rawBytes)
	for _, secretVal := range []string{"TOP_SECRET_ENV_456", "TOP_SECRET_CMD_123", "SUPER_SECRET_PASSWORD_999"} {
		if strings.Contains(rawStr, secretVal) {
			t.Fatalf("SanitizedSnapshot leaked sensitive value %q to JSON!", secretVal)
		}
	}
	if !strings.Contains(rawStr, "arn:aws:iam::123:role/web") {
		t.Fatalf("SanitizedSnapshot should preserve Cloud IAM role-arn annotation")
	}

	loadedSnap, err := LoadSnapshot(snapPath)
	if err != nil {
		t.Fatalf("LoadSnapshot failed: %v", err)
	}
	rehydrated := SnapshotToInput(loadedSnap)

	// 2. GitOps What-If pre-deploy simulation: local PR manifest grants web-sa cluster-admin!
	prDir := filepath.Join(tmpDir, "pr-manifests")
	if err := os.MkdirAll(prDir, 0755); err != nil {
		t.Fatal(err)
	}
	prYAML := `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: pr-overpriv
rules:
  - apiGroups: ["*"]
    resources: ["*"]
    verbs: ["*"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: pr-overpriv-crb
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: pr-overpriv
subjects:
  - kind: ServiceAccount
    namespace: prod
    name: web-sa
`
	if err := os.WriteFile(filepath.Join(prDir, "rbac-change.yaml"), []byte(prYAML), 0600); err != nil {
		t.Fatal(err)
	}

	overlaid, applied, err := LoadManifestsOverlay(rehydrated, prDir)
	if err != nil {
		t.Fatalf("LoadManifestsOverlay failed: %v", err)
	}
	if len(applied) != 2 {
		t.Fatalf("expected 2 overlaid manifests, got %v", applied)
	}

	diff := DiffInputs(rehydrated, overlaid, "baseline.json", "what-if:pr", AnalyzeOptions{MaxDepth: 6})
	if !diff.HasNewAttackPaths() {
		t.Fatalf("expected DiffInputs to detect NEW attack path introduced by PR YAML")
	}
	if diff.CriticalDelta <= 0 {
		t.Fatalf("expected positive CriticalDelta, got %d", diff.CriticalDelta)
	}
	if len(diff.PolicyChanges) < 2 {
		t.Fatalf("expected >=2 policy changes (ClusterRole + ClusterRoleBinding), got %+v", diff.PolicyChanges)
	}
	md := RenderDiffMarkdown(diff)
	if !strings.Contains(md, "NEW Attack Paths Introduced") || !strings.Contains(md, "pr-overpriv-crb") {
		t.Fatalf("diff Markdown missing expected sections:\n%s", md)
	}

	// Reverse diff (remediation) must report Eliminated Attack Paths
	revDiff := DiffInputs(overlaid, rehydrated, "before-fix", "after-fix", AnalyzeOptions{MaxDepth: 6})
	if len(revDiff.RemovedPaths) == 0 || revDiff.HasNewAttackPaths() {
		t.Fatalf("expected reverse diff to show eliminated paths and 0 added paths, got added=%d removed=%d", len(revDiff.AddedPaths), len(revDiff.RemovedPaths))
	}
}
