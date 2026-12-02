package diag

import (
	"context"
	"testing"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	policyv1 "k8s.io/api/policy/v1"
	storagev1 "k8s.io/api/storage/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k666s/internal/k8s"
)

func TestPhase2CrossResourceCorrelations(t *testing.T) {
	failPolicy := admissionv1.Fail
	badSC := "missing-sc"
	minAvail2 := intstr.FromInt(2)
	replicas2 := int32(2)
	readyFalse := false
	ingClass := "nginx"
	pathType := networkingv1.PathTypePrefix

	ds := &k8s.DiagSnapshot{
		ClusterName: "prod-east",
		Tier2Loaded: true,
		ClusterSnapshot: &k8s.ClusterSnapshot{
			Namespace:  "all",
			HasMetrics: true,
			Nodes: []corev1.Node{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "worker-1"},
					Status: corev1.NodeStatus{
						NodeInfo: corev1.NodeSystemInfo{KubeletVersion: "v1.29.3"},
						Capacity: corev1.ResourceList{
							corev1.ResourceCPU:    resource.MustParse("4"),
							corev1.ResourceMemory: resource.MustParse("8Gi"),
							corev1.ResourcePods:   resource.MustParse("10"),
						},
						Allocatable: corev1.ResourceList{
							corev1.ResourceCPU:    resource.MustParse("4"),
							corev1.ResourceMemory: resource.MustParse("8Gi"),
							corev1.ResourcePods:   resource.MustParse("10"),
						},
						Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{Name: "worker-2"},
					Status: corev1.NodeStatus{
						NodeInfo: corev1.NodeSystemInfo{KubeletVersion: "v1.31.2"},
						Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionFalse, Message: "kubelet stopped"}},
					},
				},
			},
			NodeMetrics: map[string]k8s.NodeMetric{
				"worker-1": {
					CPUMilli:    3700, // 92.5% -> Critical
					CPUCapMilli: 4000,
					MemBytes:    7 * 1024 * 1024 * 1024, // 87.5% -> Warning
					MemCapBytes: 8 * 1024 * 1024 * 1024,
					Available:   true,
				},
			},
			Pods: []corev1.Pod{
				// Pending pod blocked by Unbound PVC + Exhausted Quota
				{
					ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "db-0"},
					Spec: corev1.PodSpec{
						Volumes: []corev1.Volume{
							{Name: "data", VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "db-pvc"}}},
						},
					},
					Status: corev1.PodStatus{
						Phase: corev1.PodPending,
						Conditions: []corev1.PodCondition{
							{Type: corev1.PodScheduled, Status: corev1.ConditionFalse, Message: "pod has unbound immediate PersistentVolumeClaims"},
						},
					},
				},
				// Pod on NotReady worker-2 -> should correlate into node-notready:worker-2
				{
					ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "api-on-bad-node", Labels: map[string]string{"app": "api"}},
					Spec: corev1.PodSpec{
						NodeName: "worker-2",
						Containers: []corev1.Container{
							{
								Name:  "api",
								Ports: []corev1.ContainerPort{{Name: "http", ContainerPort: 8080, Protocol: corev1.ProtocolTCP}},
							},
						},
					},
					Status: corev1.PodStatus{
						Phase: corev1.PodRunning,
						ContainerStatuses: []corev1.ContainerStatus{
							{Name: "api", Ready: false, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}},
						},
					},
				},
				// Pod with CreateContainerConfigError referencing missing ConfigMap
				{
					ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "cfg-broken"},
					Spec: corev1.PodSpec{
						Containers: []corev1.Container{
							{
								Name: "app",
								EnvFrom: []corev1.EnvFromSource{
									{ConfigMapRef: &corev1.ConfigMapEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: "missing-cm"}}},
								},
							},
						},
					},
					Status: corev1.PodStatus{
						Phase: corev1.PodPending,
						ContainerStatuses: []corev1.ContainerStatus{
							{Name: "app", State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CreateContainerConfigError", Message: "configmap not found"}}},
						},
					},
				},
			},
			Deployments: []appsv1.Deployment{
				{
					ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "api"},
					Spec: appsv1.DeploymentSpec{
						Replicas: &replicas2,
						Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}},
						Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "api"}}},
					},
					Status: appsv1.DeploymentStatus{ReadyReplicas: 1},
				},
			},
			Services: []corev1.Service{
				{
					ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "api-svc"},
					Spec: corev1.ServiceSpec{
						Type:     corev1.ServiceTypeClusterIP,
						Selector: map[string]string{"app": "api"},
						Ports:    []corev1.ServicePort{{Name: "http", Port: 80, TargetPort: intstr.FromInt(9090)}},
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "gatekeeper-wh-svc"},
					Spec:       corev1.ServiceSpec{Type: corev1.ServiceTypeClusterIP, Selector: map[string]string{"app": "gatekeeper"}},
				},
				{
					ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "public-lb"},
					Spec:       corev1.ServiceSpec{Type: corev1.ServiceTypeLoadBalancer},
				},
			},
			Events: []corev1.Event{
				{
					ObjectMeta:     metav1.ObjectMeta{Namespace: "prod", Name: "ev-cj"},
					Type:           corev1.EventTypeWarning,
					Reason:         "MissedSchedule",
					Message:        "Missed scheduled time to start a job",
					InvolvedObject: corev1.ObjectReference{Kind: "CronJob", Namespace: "prod", Name: "nightly-sync"},
				},
			},
		},
		EndpointSlices: []discoveryv1.EndpointSlice{
			{
				ObjectMeta: metav1.ObjectMeta{
					Namespace: "prod",
					Name:      "api-svc-abc",
					Labels:    map[string]string{discoveryv1.LabelServiceName: "api-svc"},
				},
				Endpoints: []discoveryv1.Endpoint{
					{Addresses: []string{"10.0.0.5"}, Conditions: discoveryv1.EndpointConditions{Ready: &readyFalse}},
				},
			},
		},
		Ingresses: []networkingv1.Ingress{
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "web-ing"},
				Spec: networkingv1.IngressSpec{
					IngressClassName: &ingClass,
					TLS: []networkingv1.IngressTLS{
						{Hosts: []string{"api.example.com"}, SecretName: "expired-tls"},
					},
					Rules: []networkingv1.IngressRule{
						{
							Host: "api.example.com",
							IngressRuleValue: networkingv1.IngressRuleValue{
								HTTP: &networkingv1.HTTPIngressRuleValue{
									Paths: []networkingv1.HTTPIngressPath{
										{
											Path:     "/",
											PathType: &pathType,
											Backend: networkingv1.IngressBackend{
												Service: &networkingv1.IngressServiceBackend{
													Name: "api-svc",
													Port: networkingv1.ServiceBackendPort{Number: 80},
												},
											},
										},
									},
								},
							},
						},
					},
				},
			},
		},
		IngressClasses: []networkingv1.IngressClass{
			{ObjectMeta: metav1.ObjectMeta{Name: "traefik"}}, // nginx is missing!
		},
		Secrets: []k8s.SecretSummary{
			{
				Namespace:       "prod",
				Name:            "expired-tls",
				Type:            corev1.SecretTypeTLS,
				HasTLSCert:      true,
				TLSCertNotAfter: time.Now().Add(-48 * time.Hour),
				TLSCertSubject:  "api.example.com",
			},
		},
		NetworkPolicies: []networkingv1.NetworkPolicy{
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "strict-egress"},
				Spec: networkingv1.NetworkPolicySpec{
					PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}},
					PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress},
					Egress: []networkingv1.NetworkPolicyEgressRule{
						{Ports: []networkingv1.NetworkPolicyPort{{Port: &intstr.IntOrString{Type: intstr.Int, IntVal: 443}}}},
					},
				},
			},
			// Intentional k666s quarantine policy MUST NOT trigger K6D-NET-006
			{
				ObjectMeta: metav1.ObjectMeta{
					Namespace: "prod",
					Name:      "k666s-quarantine-evil",
					Labels:    map[string]string{k8s.LabelIRQuarantined: "true"},
				},
				Spec: networkingv1.NetworkPolicySpec{
					PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"k666s.io/quarantined": "true"}},
					PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress, networkingv1.PolicyTypeEgress},
				},
			},
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "orphan-np"},
				Spec: networkingv1.NetworkPolicySpec{
					PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "nonexistent"}},
					PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
				},
			},
		},
		PVCs: []corev1.PersistentVolumeClaim{
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "db-pvc"},
				Spec:       corev1.PersistentVolumeClaimSpec{StorageClassName: &badSC},
				Status:     corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimPending},
			},
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "unused-pvc"},
				Status: corev1.PersistentVolumeClaimStatus{
					Phase:    corev1.ClaimBound,
					Capacity: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("20Gi")},
				},
			},
		},
		StorageClasses: []storagev1.StorageClass{
			{ObjectMeta: metav1.ObjectMeta{Name: "standard"}},
		},
		ResourceQuotas: []corev1.ResourceQuota{
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "prod-quota"},
				Status: corev1.ResourceQuotaStatus{
					Hard: corev1.ResourceList{corev1.ResourcePods: resource.MustParse("3")},
					Used: corev1.ResourceList{corev1.ResourcePods: resource.MustParse("3")},
				},
			},
		},
		HPAs: []autoscalingv2.HorizontalPodAutoscaler{
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "ghost-hpa"},
				Spec: autoscalingv2.HorizontalPodAutoscalerSpec{
					ScaleTargetRef: autoscalingv2.CrossVersionObjectReference{Kind: "Deployment", Name: "does-not-exist"},
					MaxReplicas:    5,
				},
			},
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "api-hpa"},
				Spec: autoscalingv2.HorizontalPodAutoscalerSpec{
					ScaleTargetRef: autoscalingv2.CrossVersionObjectReference{Kind: "Deployment", Name: "api"},
					MaxReplicas:    5,
				},
				Status: autoscalingv2.HorizontalPodAutoscalerStatus{
					CurrentReplicas: 5,
					Conditions: []autoscalingv2.HorizontalPodAutoscalerCondition{
						{Type: autoscalingv2.ScalingLimited, Status: corev1.ConditionTrue, Message: "the desired replica count is more than the maximum replica count"},
					},
				},
			},
		},
		PDBs: []policyv1.PodDisruptionBudget{
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "blocking-pdb"},
				Spec: policyv1.PodDisruptionBudgetSpec{
					MinAvailable: &minAvail2,
					Selector:     &metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}},
				},
				Status: policyv1.PodDisruptionBudgetStatus{
					CurrentHealthy:     2,
					ExpectedPods:       2,
					DisruptionsAllowed: 0,
				},
			},
		},
		ValidatingWebhooks: []admissionv1.ValidatingWebhookConfiguration{
			{
				ObjectMeta: metav1.ObjectMeta{Name: "gatekeeper-validating"},
				Webhooks: []admissionv1.ValidatingWebhook{
					{
						Name:          "validation.gatekeeper.sh",
						FailurePolicy: &failPolicy,
						ClientConfig: admissionv1.WebhookClientConfig{
							Service: &admissionv1.ServiceReference{Namespace: "kube-system", Name: "gatekeeper-wh-svc"},
						},
					},
				},
			},
		},
		Jobs: []batchv1.Job{
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "migrate-db"},
				Status: batchv1.JobStatus{
					Failed: 4,
					Conditions: []batchv1.JobCondition{
						{Type: batchv1.JobFailed, Status: corev1.ConditionTrue, Reason: "BackoffLimitExceeded", Message: "Job has reached the specified backoff limit"},
					},
				},
			},
		},
		CronJobs: []batchv1.CronJob{
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "nightly-sync"},
				Spec:       batchv1.CronJobSpec{Schedule: "0 2 * * *"},
			},
		},
	}

	rep := DefaultEngine(WithProfile(ProfileAudit)).RunDiag(context.Background(), ds)

	byRule := map[string][]Finding{}
	for _, f := range rep.Findings {
		byRule[f.RuleID] = append(byRule[f.RuleID], f)
	}

	wantRules := []string{
		"K6D-AVAIL-001", // worker-2 NotReady
		"K6D-AVAIL-003", // db-0 Pending correlated to PVC + Quota
		"K6D-AVAIL-007", // cfg-broken missing ConfigMap
		"K6D-AVAIL-009", // api Deployment degraded
		"K6D-AVAIL-010", // Job failed + CronJob MissedSchedule
		"K6D-AVAIL-011", // db-pvc Pending missing StorageClass
		"K6D-AVAIL-013", // gatekeeper fail-closed webhook down
		"K6D-AVAIL-014", // ghost-hpa missing target
		"K6D-AVAIL-015", // api-hpa maxed out
		"K6D-REL-006",   // blocking-pdb eviction deadlock
		"K6D-REL-010",   // kubelet version skew v1.29 vs v1.31
		"K6D-EFF-004",   // worker-1 live metrics saturation
		"K6D-EFF-009",   // unused-pvc orphaned
		"K6D-NET-001",   // api-svc 0 ready endpoints via EndpointSlice
		"K6D-NET-002",   // api-svc targetPort 9090 != containerPort 8080
		"K6D-NET-003",   // web-ing broken backend + missing IngressClass
		"K6D-NET-004",   // web-ing expired TLS cert
		"K6D-NET-005",   // orphan-np matches 0 pods
		"K6D-NET-006",   // strict-egress blocks DNS 53 (and quarantine policy NOT flagged)
		"K6D-NET-007",   // public-lb pending IP
	}
	for _, rid := range wantRules {
		if len(byRule[rid]) == 0 {
			t.Errorf("expected rule %s to fire, got none (all fired: %v)", rid, ruleKeys(byRule))
		}
	}

	// Verify k666s quarantine policy was NOT flagged by K6D-NET-006
	for _, f := range byRule["K6D-NET-006"] {
		if f.Name == "k666s-quarantine-evil" {
			t.Errorf("k666s quarantine NetworkPolicy must not trigger K6D-NET-006")
		}
	}

	// Verify Pending Pod cross-resource Related contains BOTH PVC and ResourceQuota
	pendingF := byRule["K6D-AVAIL-003"][0]
	hasPVC, hasQuota := false, false
	for _, r := range pendingF.Related {
		if r.Kind == k8s.KindPVCs && r.Name == "db-pvc" {
			hasPVC = true
		}
		if r.Kind == k8s.KindResourceQuotas && r.Name == "prod-quota" {
			hasQuota = true
		}
	}
	if !hasPVC || !hasQuota {
		t.Errorf("expected Pending Pod Related to include both db-pvc and prod-quota, got %+v", pendingF.Related)
	}

	// Verify CorrelationGroups merged node-notready:worker-2 (Node + Pod) and pvc-unbound:prod/db-pvc (PVC + Pod)
	groupCounts := map[string]int{}
	for _, g := range rep.Correlations {
		groupCounts[g.GroupKey] = g.Count
	}
	if groupCounts["node-notready:worker-2"] < 2 {
		t.Errorf("expected node-notready:worker-2 correlation group to have >=2 findings, got %d (%+v)", groupCounts["node-notready:worker-2"], rep.Correlations)
	}
	if groupCounts["pvc-unbound:prod/db-pvc"] < 2 {
		t.Errorf("expected pvc-unbound:prod/db-pvc correlation group to have >=2 findings, got %d (%+v)", groupCounts["pvc-unbound:prod/db-pvc"], rep.Correlations)
	}
}

func TestForbiddenResourcesProduceNoFalsePositives(t *testing.T) {
	ds := &k8s.DiagSnapshot{
		Tier2Loaded: true,
		ClusterSnapshot: &k8s.ClusterSnapshot{
			Namespace: "all",
			Pods: []corev1.Pod{
				{
					ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "app-1"},
					Spec: corev1.PodSpec{
						Containers: []corev1.Container{
							{
								Name: "app",
								EnvFrom: []corev1.EnvFromSource{
									{SecretRef: &corev1.SecretEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: "db-pass"}}},
								},
							},
						},
					},
					Status: corev1.PodStatus{
						Phase: corev1.PodRunning,
						ContainerStatuses: []corev1.ContainerStatus{
							{Name: "app", Ready: true, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}},
						},
					},
				},
			},
		},
		// Secrets were 403 Forbidden -> must NOT trigger K6D-REL-011 "Secret/db-pass not found"!
		CollectedResources: map[string]k8s.CollectionState{
			"pods":       k8s.CollectionCollected,
			"secrets":    k8s.CollectionForbidden,
			"configmaps": k8s.CollectionForbidden,
			"hpas":       k8s.CollectionForbidden,
			"pdbs":       k8s.CollectionForbidden,
		},
	}

	rep := DefaultEngine(WithProfile(ProfileAudit)).RunDiag(context.Background(), ds)
	for _, f := range rep.Findings {
		if f.RuleID == "K6D-REL-011" {
			t.Fatalf("forbidden Secrets/ConfigMaps must not trigger false positive K6D-REL-011: %+v", f)
		}
	}
}

func ruleKeys(m map[string][]Finding) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
