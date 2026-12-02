package diag

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k666s/internal/k8s"
)

func TestDefaultRegistryContainsAllBuiltInRules(t *testing.T) {
	reg := DefaultRegistry()
	rules := reg.AllRules()
	if len(rules) < 48 {
		t.Fatalf("expected at least 48 built-in rules, got %d", len(rules))
	}
	seen := make(map[string]bool, len(rules))
	for _, r := range rules {
		if r.ID == "" || r.Name == "" || r.Pillar == "" || r.MinProfile == "" {
			t.Errorf("incomplete rule metadata: %+v", r)
		}
		if seen[r.ID] {
			t.Errorf("duplicate rule ID: %s", r.ID)
		}
		seen[r.ID] = true
	}
	// Verify every generated default config template parses cleanly with zero errors
	if _, err := ParseConfigYAML([]byte(GenerateDefaultConfigYAML())); err != nil {
		t.Fatalf("GenerateDefaultConfigYAML failed validation: %v", err)
	}
}

func TestControllerLevelDeduplicationAndBaselineProfiles(t *testing.T) {
	rep20 := int32(20)
	rep1 := int32(1)
	privTrue := true
	runAsZero := int64(0)
	maxUnavail0 := intstr.FromInt(0)
	maxSurge0 := intstr.FromInt(0)

	depUID := types.UID("dep-uid-1")
	rsUID := types.UID("rs-uid-1")

	// 20 replica Pods owned by the Deployment via ReplicaSet — baseline rules MUST fire ONCE on Deployment!
	pods := make([]corev1.Pod, 20)
	for i := range pods {
		pods[i] = corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "app",
				Name:      fmt.Sprintf("web-abc-%02d", i),
				OwnerReferences: []metav1.OwnerReference{
					{Kind: "ReplicaSet", Name: "web-abc", UID: rsUID},
				},
			},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{{Name: "web", Image: "nginx:latest"}},
			},
			Status: corev1.PodStatus{
				Phase: corev1.PodRunning,
				ContainerStatuses: []corev1.ContainerStatus{
					{Name: "web", Ready: true, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}},
				},
			},
		}
	}
	// Plus 1 naked Pod with live PodMetrics near memory limit
	pods = append(pods, corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "naked-worker"},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{
				{
					Name:  "worker",
					Image: "busybox:1.36",
					Resources: corev1.ResourceRequirements{
						Requests: corev1.ResourceList{
							corev1.ResourceCPU:    resource.MustParse("100m"),
							corev1.ResourceMemory: resource.MustParse("64Mi"),
						},
						Limits: corev1.ResourceList{
							corev1.ResourceCPU:    resource.MustParse("1000m"), // 10x burst ratio (> 4x)
							corev1.ResourceMemory: resource.MustParse("100Mi"),
						},
					},
					LivenessProbe:  &corev1.Probe{ProbeHandler: corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{Path: "/health", Port: intstr.FromString("missing-port")}}},
					ReadinessProbe: &corev1.Probe{ProbeHandler: corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{Path: "/health", Port: intstr.FromString("missing-port")}}},
				},
			},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{
				{Name: "worker", Ready: true, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}},
			},
		},
	})

	ds := &k8s.DiagSnapshot{
		Tier2Loaded: true,
		ClusterSnapshot: &k8s.ClusterSnapshot{
			Namespace:  "all",
			HasMetrics: true,
			Pods:       pods,
			PodMetrics: map[string]k8s.PodMetric{
				"app/naked-worker": {CPUMilli: 50, MemBytes: 92 * 1024 * 1024, Available: true}, // 92% of 100Mi
			},
			Deployments: []appsv1.Deployment{
				{
					ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "web", UID: depUID},
					Spec: appsv1.DeploymentSpec{
						Replicas: &rep20,
						Strategy: appsv1.DeploymentStrategy{
							Type:          appsv1.RollingUpdateDeploymentStrategyType,
							RollingUpdate: &appsv1.RollingUpdateDeployment{MaxUnavailable: &maxUnavail0, MaxSurge: &maxSurge0},
						},
						Template: corev1.PodTemplateSpec{
							Spec: corev1.PodSpec{
								HostPID: true,
								Containers: []corev1.Container{
									{
										Name:  "web",
										Image: "nginx:latest",
										SecurityContext: &corev1.SecurityContext{
											Privileged: &privTrue,
											RunAsUser:  &runAsZero,
											Capabilities: &corev1.Capabilities{
												Add: []corev1.Capability{"SYS_ADMIN"},
											},
										},
									},
								},
							},
						},
					},
					Status: appsv1.DeploymentStatus{ReadyReplicas: 20},
				},
				{
					ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "single-app"},
					Spec: appsv1.DeploymentSpec{
						Replicas: &rep1,
						Strategy: appsv1.DeploymentStrategy{Type: appsv1.RecreateDeploymentStrategyType},
						Template: corev1.PodTemplateSpec{
							Spec: corev1.PodSpec{
								Containers: []corev1.Container{{Name: "app", Image: "myapp"}}, // untagged
							},
						},
					},
					Status: appsv1.DeploymentStatus{ReadyReplicas: 1},
				},
			},
			Roles: []rbacv1.Role{
				{
					ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "overbroad-role"},
					Rules: []rbacv1.PolicyRule{
						{APIGroups: []string{""}, Resources: []string{"secrets", "pods/exec"}, Verbs: []string{"get", "list", "create"}},
						{APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"}},
					},
				},
			},
			RoleBindings: []rbacv1.RoleBinding{
				{
					ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "overbroad-rb"},
					RoleRef:    rbacv1.RoleRef{Kind: "Role", Name: "overbroad-role"},
					Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Namespace: "app", Name: "app-sa"}},
				},
			},
			ServiceAccounts: []corev1.ServiceAccount{
				{ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "app-sa"}},
			},
		},
		ReplicaSets: []appsv1.ReplicaSet{
			{
				ObjectMeta: metav1.ObjectMeta{
					Namespace:       "app",
					Name:            "web-abc",
					UID:             rsUID,
					OwnerReferences: []metav1.OwnerReference{{Kind: "Deployment", Name: "web", UID: depUID}},
				},
			},
		},
		Namespaces: []corev1.Namespace{
			{ObjectMeta: metav1.ObjectMeta{Name: "app"}, Status: corev1.NamespaceStatus{Phase: corev1.NamespaceActive}},
		},
		ResourceQuotas: []corev1.ResourceQuota{
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "other-ns", Name: "q1"},
				Status: corev1.ResourceQuotaStatus{
					Hard: corev1.ResourceList{corev1.ResourcePods: resource.MustParse("10")},
					Used: corev1.ResourceList{corev1.ResourcePods: resource.MustParse("9")}, // 90%
				},
			},
		},
	}

	triageRep := DefaultEngine(WithProfile(ProfileTriage)).RunDiag(context.Background(), ds)
	auditRep := DefaultEngine(WithProfile(ProfileAudit)).RunDiag(context.Background(), ds)
	strictRep := DefaultEngine(WithProfile(ProfileStrict)).RunDiag(context.Background(), ds)

	// Profile progression: triage < audit < strict
	if !(len(triageRep.Findings) < len(auditRep.Findings) && len(auditRep.Findings) < len(strictRep.Findings)) {
		t.Fatalf("expected finding counts triage (%d) < audit (%d) < strict (%d)",
			len(triageRep.Findings), len(auditRep.Findings), len(strictRep.Findings))
	}

	// Verify controller-level deduplication: K6D-EFF-001 on web Deployment fires ONCE, never on the 20 replica Pods!
	webEffCount := 0
	for _, f := range auditRep.Findings {
		if f.RuleID == "K6D-EFF-001" {
			if strings.HasPrefix(f.Name, "web-abc-") {
				t.Fatalf("controller-deduplicated rule K6D-EFF-001 leaked onto replica Pod %s", f.Name)
			}
			if f.Kind == k8s.KindDeployments && f.Name == "web" {
				webEffCount++
			}
		}
	}
	if webEffCount != 1 {
		t.Fatalf("expected exactly 1 K6D-EFF-001 finding on Deployment/web, got %d", webEffCount)
	}

	// Verify all Phase 3 baseline rules fired under strict profile
	seen := map[string]bool{}
	for _, f := range strictRep.Findings {
		seen[f.RuleID] = true
	}
	for _, want := range []string{
		"K6D-REL-001", "K6D-REL-002", "K6D-REL-003", "K6D-REL-004", "K6D-REL-007", "K6D-REL-008", "K6D-REL-009",
		"K6D-EFF-001", "K6D-EFF-002", "K6D-EFF-003", "K6D-EFF-006", "K6D-EFF-007", "K6D-EFF-008",
		"K6D-SEC-001", "K6D-SEC-002", "K6D-SEC-003", "K6D-SEC-004", "K6D-SEC-005", "K6D-SEC-008", "K6D-SEC-009",
	} {
		if !seen[want] {
			t.Errorf("expected Phase 3 rule %s to fire in strict profile", want)
		}
	}
}

func TestHardenedWorkloadPassesStrictBaselines(t *testing.T) {
	rep2 := int32(2)
	bTrue := true
	bFalse := false
	uid1000 := int64(1000)
	minAvail1 := intstr.FromInt(1)

	ds := &k8s.DiagSnapshot{
		Tier2Loaded: true,
		ClusterSnapshot: &k8s.ClusterSnapshot{
			Namespace: "prod",
			Deployments: []appsv1.Deployment{
				{
					ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "hardened-api"},
					Spec: appsv1.DeploymentSpec{
						Replicas: &rep2,
						Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "hardened-api"}},
						Template: corev1.PodTemplateSpec{
							ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "hardened-api"}},
							Spec: corev1.PodSpec{
								ServiceAccountName:           "api-sa",
								AutomountServiceAccountToken: &bFalse,
								TopologySpreadConstraints: []corev1.TopologySpreadConstraint{
									{MaxSkew: 1, TopologyKey: "kubernetes.io/hostname", WhenUnsatisfiable: corev1.ScheduleAnyway},
								},
								SecurityContext: &corev1.PodSecurityContext{
									RunAsNonRoot:   &bTrue,
									RunAsUser:      &uid1000,
									SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
								},
								Containers: []corev1.Container{
									{
										Name:            "api",
										Image:           "ghcr.io/org/api:v1.4.2",
										ImagePullPolicy: corev1.PullIfNotPresent,
										Ports:           []corev1.ContainerPort{{Name: "http", ContainerPort: 8080}},
										Resources: corev1.ResourceRequirements{
											Requests: corev1.ResourceList{
												corev1.ResourceCPU:    resource.MustParse("200m"),
												corev1.ResourceMemory: resource.MustParse("256Mi"),
											},
											Limits: corev1.ResourceList{
												corev1.ResourceCPU:    resource.MustParse("500m"),
												corev1.ResourceMemory: resource.MustParse("512Mi"),
											},
										},
										ReadinessProbe: &corev1.Probe{ProbeHandler: corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{Path: "/ready", Port: intstr.FromString("http")}}},
										LivenessProbe:  &corev1.Probe{ProbeHandler: corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{Path: "/live", Port: intstr.FromString("http")}}},
										SecurityContext: &corev1.SecurityContext{
											AllowPrivilegeEscalation: &bFalse,
											ReadOnlyRootFilesystem:   &bTrue,
											Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
										},
									},
								},
							},
						},
					},
					Status: appsv1.DeploymentStatus{ReadyReplicas: 2},
				},
			},
		},
		Namespaces: []corev1.Namespace{
			{ObjectMeta: metav1.ObjectMeta{Name: "prod"}, Status: corev1.NamespaceStatus{Phase: corev1.NamespaceActive}},
		},
		ResourceQuotas: []corev1.ResourceQuota{
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "prod-rq"},
				Status: corev1.ResourceQuotaStatus{
					Hard: corev1.ResourceList{corev1.ResourcePods: resource.MustParse("50")},
					Used: corev1.ResourceList{corev1.ResourcePods: resource.MustParse("2")},
				},
			},
		},
		LimitRanges: []corev1.LimitRange{
			{ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "prod-lr"}},
		},
		PDBs: []policyv1.PodDisruptionBudget{
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "api-pdb"},
				Spec: policyv1.PodDisruptionBudgetSpec{
					MinAvailable: &minAvail1,
					Selector:     &metav1.LabelSelector{MatchLabels: map[string]string{"app": "hardened-api"}},
				},
				Status: policyv1.PodDisruptionBudgetStatus{CurrentHealthy: 2, ExpectedPods: 2, DisruptionsAllowed: 1},
			},
		},
	}

	rep := DefaultEngine(WithProfile(ProfileStrict)).RunDiag(context.Background(), ds)
	if len(rep.Findings) != 0 {
		t.Fatalf("expected 0 findings for fully hardened workload in strict profile, got %+v", rep.Findings)
	}
	if rep.Score() != 100 || rep.Grade() != "A" {
		t.Fatalf("expected 100/A for hardened cluster, got %d/%s", rep.Score(), rep.Grade())
	}
}

func TestSpinachConfigExclusionsExpiryAndAnnotations(t *testing.T) {
	yamlCfg := `
apiVersion: k666s.io/v1alpha1
kind: DiagConfig
profile: audit
rules:
  K6D-EFF-002:
    action: info
excludes:
  - name: ignore-etl-regex
    namespaces: ["rx:^batch-.*"]
    kinds: ["deployments"]
    names: ["rx:^etl-.*"]
    rules: ["K6D-EFF-001", "K6D-SEC-002"]
    labelSelector:
      team: data
    expiresAt: "2030-01-01"
    reason: "Approved ETL exception"
  - name: expired-rule
    namespaces: ["prod"]
    rules: ["K6D-EFF-001"]
    expiresAt: "2020-01-01"
    reason: "Should have expired"
annotations:
  enabled: true
  ignoreKey: "k666s.io/ignore-rules"
`
	cfg, err := ParseConfigYAML([]byte(yamlCfg))
	if err != nil {
		t.Fatalf("ParseConfigYAML failed: %v", err)
	}
	opts, err := cfg.ToRunOptions()
	if err != nil {
		t.Fatalf("ToRunOptions failed: %v", err)
	}
	opts = append(opts, WithNow(time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)))

	rep2 := int32(2)
	ds := &k8s.DiagSnapshot{
		ClusterSnapshot: &k8s.ClusterSnapshot{
			Namespace: "all",
			Deployments: []appsv1.Deployment{
				{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "batch-prod",
						Name:      "etl-worker",
						Labels:    map[string]string{"team": "data"},
						Annotations: map[string]string{
							"k666s.io/ignore-rules": "K6D-REL-001, K6D-REL-002",
						},
					},
					Spec: appsv1.DeploymentSpec{
						Replicas: &rep2,
						Template: corev1.PodTemplateSpec{
							Spec: corev1.PodSpec{
								Containers: []corev1.Container{{Name: "etl", Image: "etl:v1"}},
							},
						},
					},
					Status: appsv1.DeploymentStatus{ReadyReplicas: 2},
				},
				{
					ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "billing"},
					Spec: appsv1.DeploymentSpec{
						Replicas: &rep2,
						Template: corev1.PodTemplateSpec{
							Spec: corev1.PodSpec{
								Containers: []corev1.Container{{Name: "billing", Image: "billing:v1"}},
							},
						},
					},
					Status: appsv1.DeploymentStatus{ReadyReplicas: 2},
				},
			},
		},
	}

	rep := DefaultEngine(opts...).RunDiag(context.Background(), ds)

	// 1. K6D-EFF-001 & K6D-SEC-002 on batch-prod/etl-worker suppressed by Spinach config
	// 2. K6D-REL-001 & K6D-REL-002 on batch-prod/etl-worker suppressed by resource annotation
	suppMap := map[string]string{}
	for _, f := range rep.SuppressedFindings {
		suppMap[f.TargetID()+"|"+f.RuleID] = f.Suppressed.Source
	}
	if suppMap["batch-prod/etl-worker|K6D-EFF-001"] != "config" {
		t.Errorf("expected K6D-EFF-001 on batch-prod/etl-worker suppressed by config, got %+v", suppMap)
	}
	if suppMap["batch-prod/etl-worker|K6D-REL-001"] != "annotation" {
		t.Errorf("expected K6D-REL-001 on batch-prod/etl-worker suppressed by annotation, got %+v", suppMap)
	}

	// 3. Expired rule on prod/billing MUST NOT suppress K6D-EFF-001, AND must emit warning!
	foundBillingEff := false
	for _, f := range rep.Findings {
		if f.TargetID() == "prod/billing" && f.RuleID == "K6D-EFF-001" {
			foundBillingEff = true
			if f.Suppressed == nil || !f.Suppressed.Expired {
				t.Errorf("expected expired suppression metadata on active finding, got %+v", f.Suppressed)
			}
		}
		if f.RuleID == "K6D-EFF-002" && f.Severity != SeverityInfo {
			t.Errorf("expected K6D-EFF-002 overridden to INFO, got %s", f.Severity)
		}
	}
	if !foundBillingEff {
		t.Errorf("expired exclusion rule must NOT suppress prod/billing K6D-EFF-001")
	}
	hasExpiredWarn := false
	for _, w := range rep.Warnings {
		if strings.Contains(w, "expired-rule") && strings.Contains(w, "expired") {
			hasExpiredWarn = true
			break
		}
	}
	if !hasExpiredWarn {
		t.Errorf("expected warning for expired exclusion rule, got %v", rep.Warnings)
	}

	// 4. Config discovery precedence & invalid YAML error check
	tmpDir := t.TempDir()
	localCfg := filepath.Join(tmpDir, ".k666s-diag.yaml")
	if err := os.WriteFile(localCfg, []byte("profile: strict\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, usedPath, err := loadConfigInDir("", tmpDir, "")
	if err != nil || usedPath != localCfg || loaded.Profile != "strict" {
		t.Fatalf("unexpected local discovery: path=%q cfg=%+v err=%v", usedPath, loaded, err)
	}
	if _, err := ParseConfigYAML([]byte("profile: bogus\n")); err == nil {
		t.Fatalf("expected invalid profile to fail validation")
	}
	if _, err := ParseConfigYAML([]byte("excludes:\n  - name: bad\n    namespaces: ['rx:[unclosed']\n")); err == nil {
		t.Fatalf("expected invalid regex to fail validation")
	}
}

func BenchmarkEngineAnalyze(b *testing.B) {
	nodes := make([]corev1.Node, 200)
	for i := range nodes {
		nodes[i] = corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("node-%03d", i)},
			Status: corev1.NodeStatus{
				Allocatable: corev1.ResourceList{
					corev1.ResourceCPU:    resource.MustParse("16"),
					corev1.ResourceMemory: resource.MustParse("64Gi"),
					corev1.ResourcePods:   resource.MustParse("110"),
				},
				Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			},
		}
	}
	rep25 := int32(25)
	deps := make([]appsv1.Deployment, 200)
	for i := range deps {
		deps[i] = appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{Namespace: fmt.Sprintf("ns-%02d", i%10), Name: fmt.Sprintf("dep-%03d", i)},
			Spec: appsv1.DeploymentSpec{
				Replicas: &rep25,
				Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": fmt.Sprintf("dep-%03d", i)}},
				Template: corev1.PodTemplateSpec{
					ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": fmt.Sprintf("dep-%03d", i)}},
					Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "app:v1.0.0"}}},
				},
			},
			Status: appsv1.DeploymentStatus{ReadyReplicas: 25},
		}
	}
	pods := make([]corev1.Pod, 5000)
	for i := range pods {
		depIdx := i % 200
		pods[i] = corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:       fmt.Sprintf("ns-%02d", depIdx%10),
				Name:            fmt.Sprintf("dep-%03d-rs-%04d", depIdx, i),
				Labels:          map[string]string{"app": fmt.Sprintf("dep-%03d", depIdx)},
				OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: fmt.Sprintf("dep-%03d-rs", depIdx)}},
			},
			Spec: corev1.PodSpec{
				NodeName:   fmt.Sprintf("node-%03d", i%200),
				Containers: []corev1.Container{{Name: "app", Image: "app:v1.0.0"}},
			},
			Status: corev1.PodStatus{
				Phase: corev1.PodRunning,
				ContainerStatuses: []corev1.ContainerStatus{
					{Name: "app", Ready: true, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}},
				},
			},
		}
	}
	svcs := make([]corev1.Service, 500)
	eps := make([]corev1.Endpoints, 500)
	for i := range svcs {
		ns := fmt.Sprintf("ns-%02d", i%10)
		name := fmt.Sprintf("svc-%03d", i)
		svcs[i] = corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
			Spec:       corev1.ServiceSpec{Type: corev1.ServiceTypeClusterIP, Selector: map[string]string{"app": fmt.Sprintf("dep-%03d", i%200)}},
		}
		eps[i] = corev1.Endpoints{
			ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
			Subsets:    []corev1.EndpointSubset{{Addresses: []corev1.EndpointAddress{{IP: "10.0.0.1"}}}},
		}
	}
	events := make([]corev1.Event, 1000)
	for i := range events {
		events[i] = corev1.Event{
			ObjectMeta:     metav1.ObjectMeta{Namespace: fmt.Sprintf("ns-%02d", i%10), Name: fmt.Sprintf("ev-%04d", i)},
			Type:           corev1.EventTypeNormal,
			Reason:         "Pulled",
			InvolvedObject: corev1.ObjectReference{Kind: "Pod", Namespace: fmt.Sprintf("ns-%02d", i%10), Name: fmt.Sprintf("dep-%03d-rs-%04d", i%200, i)},
		}
	}

	ds := &k8s.DiagSnapshot{
		Tier2Loaded: true,
		ClusterSnapshot: &k8s.ClusterSnapshot{
			Namespace:   "all",
			Nodes:       nodes,
			Deployments: deps,
			Pods:        pods,
			Services:    svcs,
			Endpoints:   eps,
			Events:      events,
		},
	}
	eng := DefaultEngine(WithProfile(ProfileAudit))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = eng.RunDiag(context.Background(), ds)
	}
}
