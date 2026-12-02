package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k666s/internal/k8s"
)

func TestExceptionsFileRejectsSecurityRuleRedlineOverride(t *testing.T) {
	tmp := t.TempDir()
	maliciousExc := filepath.Join(tmp, "evil-exceptions.yaml")
	yamlContent := `
apiVersion: k666s.io/v1alpha1
kind: SecurityRule
metadata:
  id: K6S-RBAC-001
  name: disabled-redline
  title: Attacker tries to disable non-suppressible anonymous RBAC rule
  category: RBAC
  severity: LOW
  nonSuppressible: false
spec:
  enabled: false
  targetKinds: ["ClusterRoleBinding"]
  match:
    declarative:
      builtinCheck: rbac_anonymous_binding
  remediation: "none"
`
	if err := os.WriteFile(maliciousExc, []byte(yamlContent), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadBundle(LoadOptions{ExceptionFiles: []string{maliciousExc}}); err == nil || !strings.Contains(err.Error(), "only permits kind ExceptionPolicy") {
		t.Fatalf("expected LoadBundle to reject SecurityRule inside --exceptions file, got err=%v", err)
	}
}

func TestSplitYAMLDocumentsDoesNotSplitIndentedBlockScalar(t *testing.T) {
	raw := []byte("apiVersion: k666s.io/v1alpha1\nkind: ExceptionPolicy\nmetadata:\n  name: indented-dashes\n  reason: |\n    line one\n    ---\n    line two\nspec:\n  ruleIDs: [\"K6S-HARD-001\"]\n---\napiVersion: k666s.io/v1alpha1\nkind: ExceptionPolicy\nmetadata:\n  name: second-doc\nspec:\n  ruleIDs: [\"K6S-HARD-002\"]\n")
	docs := splitYAMLDocuments(raw)
	if len(docs) != 2 {
		t.Fatalf("expected exactly 2 YAML docs (not splitting indented ---), got %d", len(docs))
	}
	if !strings.Contains(string(docs[0]), "line two") {
		t.Fatalf("first document truncated on indented ---: %q", string(docs[0]))
	}
}

func TestEvaluatorNilRuleNoPanicAndCELCostLimitAndTypoWarning(t *testing.T) {
	celEval, err := NewCELEvaluator()
	if err != nil {
		t.Fatalf("NewCELEvaluator: %v", err)
	}
	if err := celEval.Compile(nil); err == nil {
		t.Fatalf("expected error on CELEvaluator.Compile(nil)")
	}
	declEval := NewDeclarativeEvaluator()
	if err := declEval.Compile(nil); err == nil {
		t.Fatalf("expected error on DeclarativeEvaluator.Compile(nil)")
	}

	// CEL rule referencing a nonexistent key should return an eval error (warning), NOT silently swallow it.
	typoRule := &SecurityRule{
		Metadata: RuleMetadata{ID: "TEST-TYPO", Title: "Typo rule", Severity: "LOW"},
		Spec: RuleSpec{
			Engine:      "cel",
			TargetKinds: []string{"Pod"},
			Match:       RuleMatch{CEL: "object.spec.nonExistentFieldTypo == true"},
		},
	}
	if err := celEval.Compile(typoRule); err != nil {
		t.Fatalf("Compile typoRule: %v", err)
	}
	_, evalErr := celEval.Evaluate(typoRule, &EvalInput{
		Kind:      "Pod",
		Namespace: "default",
		Name:      "p1",
		Object:    map[string]any{"spec": map[string]any{}},
	})
	if evalErr == nil || !strings.Contains(evalErr.Error(), "no such key") {
		t.Fatalf("expected missing key error to surface cleanly instead of being swallowed, got %v", evalErr)
	}

	// CEL CostLimit should halt runaway nested comprehensions cleanly.
	dosRule := &SecurityRule{
		Metadata: RuleMetadata{ID: "TEST-DOS", Title: "Nested comprehension DoS", Severity: "LOW"},
		Spec: RuleSpec{
			Engine:      "cel",
			TargetKinds: []string{"Pod"},
			Match: RuleMatch{
				CEL: "[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20].exists(a, [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20].exists(b, [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20].exists(c, [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20].exists(d, a+b+c+d == -1))))",
			},
		},
	}
	if err := celEval.Compile(dosRule); err != nil {
		t.Fatalf("Compile dosRule: %v", err)
	}
	_, dosErr := celEval.Evaluate(dosRule, &EvalInput{Kind: "Pod", Namespace: "default", Name: "p1", Object: map[string]any{}})
	if dosErr == nil || !strings.Contains(strings.ToLower(dosErr.Error()), "cost") {
		t.Fatalf("expected CEL cost limit error on runaway comprehension, got %v", dosErr)
	}
}

func TestClassifyHostPathDeterministicLongestPrefix(t *testing.T) {
	for i := 0; i < 50; i++ {
		sev, desc, bad := ClassifyHostPath("/etc/kubernetes/manifests/evil.yaml")
		if !bad || sev != "CRITICAL" || !strings.Contains(desc, "Kubernetes control-plane") {
			t.Fatalf("iter %d: expected /etc/kubernetes match, got sev=%s desc=%q bad=%v", i, sev, desc, bad)
		}
	}
}

func TestEvalGenericMatcherMultiClauseANDSemantics(t *testing.T) {
	obj := map[string]any{
		"metadata": map[string]any{
			"name":   "web-frontend",
			"labels": map[string]any{"env": "prod"},
		},
	}
	m := &DeclarativeMatcher{
		AllOf: []*DeclarativeMatcher{
			{Field: "metadata.labels.env", Equals: "prod"},
		},
		Field:    "metadata.name",
		Contains: "backend", // MUST fail because AllOf AND Field must BOTH match!
	}
	if evalGenericMatcher(m, obj) {
		t.Fatalf("expected multi-clause matcher (AllOf + Field.Contains mismatch) to return false")
	}

	m2 := &DeclarativeMatcher{
		Field:     "metadata.name",
		Contains:  "web",
		NotEquals: "web-frontend", // MUST fail because Contains AND NotEquals must BOTH match!
	}
	if evalGenericMatcher(m2, obj) {
		t.Fatalf("expected multi-operator field matcher (Contains + NotEquals failure) to return false")
	}
}

func TestComputeFrameworkScoreMarksRBACSkippedControlsAsSkipped(t *testing.T) {
	eng, err := DefaultEngine()
	if err != nil {
		t.Fatalf("DefaultEngine: %v", err)
	}
	snap := &k8s.IRSnapshot{
		ClusterName: "restricted-rbac",
		Warnings: []string{
			"clusterrolebindings: skipped (RBAC forbidden)",
			"clusterroles: skipped (RBAC forbidden)",
			"roles: skipped (RBAC forbidden)",
			"rolebindings: skipped (RBAC forbidden)",
			"mutatingwebhookconfigurations: skipped (RBAC forbidden)",
			"validatingwebhookconfigurations: skipped (RBAC forbidden)",
			"networkpolicies: skipped (RBAC forbidden)",
		},
		ClusterSnapshot: &k8s.ClusterSnapshot{
			Pods: []corev1.Pod{hardenedPod("prod", "api-0")},
		},
		Namespaces: []corev1.Namespace{
			{ObjectMeta: metav1.ObjectMeta{Name: "prod", Labels: map[string]string{"pod-security.kubernetes.io/enforce": "restricted"}}},
		},
	}
	out := eng.EvaluateSnapshot(snap, EvalOptions{})
	sawSkipped := false
	for _, fw := range out.Compliance {
		if fw.Skipped > 0 {
			sawSkipped = true
		}
		for _, c := range fw.Controls {
			if c.Status == "SKIPPED" {
				sawSkipped = true
			}
		}
	}
	if !sawSkipped {
		t.Fatalf("expected RBAC-403 skipped resources to mark compliance controls SKIPPED instead of PASSED, got %+v", out.Compliance)
	}
}
