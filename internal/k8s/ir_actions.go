package k8s

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
)

const (
	// LabelIRQuarantined marks a Pod isolated by k666s incident response.
	LabelIRQuarantined = "k666s.io/quarantined"
	// LabelIRQuarantinePod targets the specific pod name in quarantine NetworkPolicies.
	LabelIRQuarantinePod = "k666s.io/quarantine-pod"
	// LabelIRProbe identifies ephemeral host-probe pods launched by k666s IR.
	LabelIRProbe = "k666s.io/ir-probe"
	// AnnotationQuarantineOrigLabels stores JSON-serialized original business labels backed up during --detach-from-services.
	AnnotationQuarantineOrigLabels = "k666s.io/quarantine-orig-labels"
)

var (
	calicoNetPolGVR = schema.GroupVersionResource{
		Group:    "crd.projectcalico.org",
		Version:  "v1",
		Resource: "networkpolicies",
	}
	ciliumNetPolGVR = schema.GroupVersionResource{
		Group:    "cilium.io",
		Version:  "v2",
		Resource: "ciliumnetworkpolicies",
	}
)

// FetchIRSnapshot collects a comprehensive security-oriented snapshot for Incident Response.
// All resource lists (including base snapshot) execute concurrently and RBAC/API errors are
// surfaced in Warnings rather than silently hidden.
func (c *Client) FetchIRSnapshot(ctx context.Context, namespace string) (*IRSnapshot, error) {
	cs := c.Clientset()
	ns := NormalizeNamespace(namespace)
	irSnap := &IRSnapshot{
		ClusterName: c.CurrentContext(),
	}

	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		baseErr error
	)
	addWarn := func(res string, err error) {
		if err == nil {
			return
		}
		mu.Lock()
		if apierrors.IsForbidden(err) {
			irSnap.Warnings = append(irSnap.Warnings, fmt.Sprintf("%s: skipped (RBAC forbidden)", res))
		} else {
			irSnap.Warnings = append(irSnap.Warnings, fmt.Sprintf("%s: %v", res, err))
		}
		mu.Unlock()
	}

	wg.Add(9)
	go func() {
		defer wg.Done()
		baseSnap, err := c.FetchSnapshot(ctx, namespace)
		mu.Lock()
		if err != nil {
			baseErr = err
		} else {
			irSnap.ClusterSnapshot = baseSnap
			irSnap.Warnings = append(irSnap.Warnings, baseSnap.Warnings...)
		}
		mu.Unlock()
	}()
	go func() {
		defer wg.Done()
		if ns == metav1.NamespaceAll {
			if list, err := cs.CoreV1().Namespaces().List(ctx, metav1.ListOptions{}); err == nil {
				mu.Lock()
				irSnap.Namespaces = list.Items
				mu.Unlock()
			} else {
				addWarn("namespaces", err)
			}
		} else {
			if nsObj, err := cs.CoreV1().Namespaces().Get(ctx, ns, metav1.GetOptions{}); err == nil && nsObj != nil {
				mu.Lock()
				irSnap.Namespaces = []corev1.Namespace{*nsObj}
				mu.Unlock()
			} else if err != nil && !apierrors.IsNotFound(err) {
				addWarn("namespaces", err)
			}
		}
	}()
	go func() {
		defer wg.Done()
		if list, err := cs.BatchV1().CronJobs(ns).List(ctx, metav1.ListOptions{}); err == nil {
			mu.Lock()
			irSnap.CronJobs = list.Items
			mu.Unlock()
		} else {
			addWarn("cronjobs", err)
		}
	}()
	go func() {
		defer wg.Done()
		if list, err := cs.BatchV1().Jobs(ns).List(ctx, metav1.ListOptions{}); err == nil {
			mu.Lock()
			irSnap.Jobs = list.Items
			mu.Unlock()
		} else {
			addWarn("jobs", err)
		}
	}()
	go func() {
		defer wg.Done()
		if list, err := cs.NetworkingV1().Ingresses(ns).List(ctx, metav1.ListOptions{}); err == nil {
			mu.Lock()
			irSnap.Ingresses = list.Items
			mu.Unlock()
		} else {
			addWarn("ingresses", err)
		}
	}()
	go func() {
		defer wg.Done()
		if list, err := cs.NetworkingV1().NetworkPolicies(ns).List(ctx, metav1.ListOptions{}); err == nil {
			mu.Lock()
			irSnap.NetworkPolicies = list.Items
			mu.Unlock()
		} else {
			addWarn("networkpolicies", err)
		}
	}()
	go func() {
		defer wg.Done()
		if list, err := cs.AdmissionregistrationV1().MutatingWebhookConfigurations().List(ctx, metav1.ListOptions{}); err == nil {
			mu.Lock()
			irSnap.MutatingWebhooks = list.Items
			mu.Unlock()
		} else {
			addWarn("mutatingwebhookconfigurations", err)
		}
	}()
	go func() {
		defer wg.Done()
		if list, err := cs.AdmissionregistrationV1().ValidatingWebhookConfigurations().List(ctx, metav1.ListOptions{}); err == nil {
			mu.Lock()
			irSnap.ValidatingWebhooks = list.Items
			mu.Unlock()
		} else {
			addWarn("validatingwebhookconfigurations", err)
		}
	}()
	go func() {
		defer wg.Done()
		if list, err := cs.AdmissionregistrationV1().ValidatingAdmissionPolicies().List(ctx, metav1.ListOptions{}); err == nil {
			mu.Lock()
			irSnap.ValidatingAdmissionPolicies = list.Items
			mu.Unlock()
		} else if !apierrors.IsNotFound(err) {
			// Older clusters (< 1.30) return 404 for ValidatingAdmissionPolicies; ignore silently.
			addWarn("validatingadmissionpolicies", err)
		}
	}()

	wg.Wait()
	if baseErr != nil {
		return nil, baseErr
	}
	sort.Strings(irSnap.Warnings)
	return irSnap, nil
}

// QuarantinePod isolates a Pod without deleting it by applying a quarantine label and
// creating a deny-all Ingress+Egress NetworkPolicy selecting that Pod.
func (c *Client) QuarantinePod(ctx context.Context, namespace, podName string) (*QuarantineResult, error) {
	return c.QuarantinePodWithOptions(ctx, namespace, podName, QuarantineOptions{})
}

// PreviewQuarantineImpact runs a strictly read-only preflight check for quarantining a Pod,
// returning CNI capabilities, Additive NetworkPolicy conflicts, hostNetwork, and OwnerReferences warnings.
func (c *Client) PreviewQuarantineImpact(ctx context.Context, namespace, podName string) (*QuarantineResult, error) {
	cs := c.Clientset()
	pod, err := cs.CoreV1().Pods(namespace).Get(ctx, podName, metav1.GetOptions{})
	if err != nil {
		return nil, fmt.Errorf("failed to get pod %s/%s: %w", namespace, podName, err)
	}
	cni := c.DetectCNICapabilities(ctx)
	conflicts, conflictErr := c.findConflictingNetworkPoliciesChecked(ctx, namespace, pod.Labels)

	var warnings []string
	if pod.Spec.HostNetwork {
		warnings = append(warnings, "Pod uses hostNetwork=true; NetworkPolicy cannot isolate host-network traffic (cordon node or collect & delete pod)")
	}
	if cni.Warning != "" {
		warnings = append(warnings, cni.Warning)
	}
	if conflictErr != nil {
		warnings = append(warnings, fmt.Sprintf("Unable to list NetworkPolicies in namespace %s to verify additive allow conflicts: %v", namespace, conflictErr))
	} else if len(conflicts) > 0 {
		warnings = append(warnings, fmt.Sprintf("Additive NetworkPolicy conflict: %s also select this Pod and allow traffic; use --detach-from-services or --cni-native-deny for strict isolation", strings.Join(conflicts, ", ")))
	}
	ownerWarn := buildOwnerDetachWarning(pod)
	return &QuarantineResult{
		Namespace:             namespace,
		PodName:               podName,
		PolicyName:            quarantinePolicyName(podName),
		CNIType:               cni.PrimaryCNI,
		EnforcesNetworkPolicy: cni.EnforcesNetworkPolicy,
		ConflictingPolicies:   conflicts,
		OwnerWarning:          ownerWarn,
		ConntrackWarning:      "Note: pre-existing established TCP/conntrack connections may remain open until flushed or process exits",
		CNIWarning:            strings.Join(warnings, "; "),
		Verified:              cni.EnforcesNetworkPolicy && !pod.Spec.HostNetwork && conflictErr == nil && len(conflicts) == 0,
	}, nil
}

// QuarantinePodWithOptions isolates a Pod with CNI capability awareness, Additive NetworkPolicy
// conflict detection, optional reversible label detachment (--detach-from-services), and
// optional CNI-native explicit Deny policies (--cni-native-deny for Calico/Cilium).
func (c *Client) QuarantinePodWithOptions(ctx context.Context, namespace, podName string, opts QuarantineOptions) (*QuarantineResult, error) {
	if c.readOnly {
		return nil, ErrReadOnly
	}
	cs := c.Clientset()
	now := time.Now().UTC()

	pod, err := cs.CoreV1().Pods(namespace).Get(ctx, podName, metav1.GetOptions{})
	if err != nil {
		return nil, fmt.Errorf("failed to get pod %s/%s: %w", namespace, podName, err)
	}

	var hostNetWarn string
	if pod.Spec.HostNetwork {
		hostNetWarn = "Pod uses hostNetwork=true; NetworkPolicy cannot isolate host-network traffic (cordon node or collect & delete pod)"
	}

	podLabelVal := uniqueLabelValue(podName)
	var detachedLabels map[string]string
	var ownerWarn string
	labelPatch := map[string]any{
		LabelIRQuarantined:   "true",
		LabelIRQuarantinePod: podLabelVal,
	}
	annPatch := map[string]any{
		"k666s.io/quarantined-at": now.Format(time.RFC3339),
	}
	alreadyBackedUp := pod.Annotations[AnnotationQuarantineOrigLabels] != ""
	if opts.DetachFromServices {
		ownerWarn = buildOwnerDetachWarning(pod)
		origLabels := make(map[string]string)
		for k, v := range pod.Labels {
			if k == LabelIRQuarantined || k == LabelIRQuarantinePod {
				continue
			}
			origLabels[k] = v
			labelPatch[k] = nil
		}
		if len(origLabels) > 0 {
			detachedLabels = origLabels
			// Preserve existing original-label backup on repeat quarantine rather than overwriting it.
			if !alreadyBackedUp {
				if rawOrig, merr := json.Marshal(origLabels); merr == nil {
					annPatch[AnnotationQuarantineOrigLabels] = string(rawOrig)
				}
			}
		}
	}

	// Compute the Pod's effective labels AFTER our quarantine/detach patch so conflict detection
	// accurately catches namespace-wide podSelector: {} allow policies that still match detached Pods.
	postLabels := map[string]string{
		LabelIRQuarantined:   "true",
		LabelIRQuarantinePod: podLabelVal,
	}
	if !opts.DetachFromServices {
		for k, v := range pod.Labels {
			if k == LabelIRQuarantined || k == LabelIRQuarantinePod {
				continue
			}
			postLabels[k] = v
		}
	}
	conflicts, conflictErr := c.findConflictingNetworkPoliciesChecked(ctx, namespace, postLabels)

	patchObj := map[string]any{
		"metadata": map[string]any{
			"labels":      labelPatch,
			"annotations": annPatch,
		},
	}
	patchBytes, err := json.Marshal(patchObj)
	if err != nil {
		return nil, err
	}
	if _, err := cs.CoreV1().Pods(namespace).Patch(ctx, podName, types.MergePatchType, patchBytes, metav1.PatchOptions{}); err != nil {
		return nil, fmt.Errorf("failed to label pod %s/%s: %w", namespace, podName, err)
	}

	rollbackLabels := func() {
		rbLabels := map[string]any{
			LabelIRQuarantined:   nil,
			LabelIRQuarantinePod: nil,
		}
		for k, v := range detachedLabels {
			rbLabels[k] = v
		}
		rbAnns := map[string]any{
			"k666s.io/quarantined-at": nil,
		}
		if len(detachedLabels) > 0 && !alreadyBackedUp {
			rbAnns[AnnotationQuarantineOrigLabels] = nil
		}
		rbPatch, merr := json.Marshal(map[string]any{
			"metadata": map[string]any{
				"labels":      rbLabels,
				"annotations": rbAnns,
			},
		})
		if merr == nil {
			rbCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, _ = cs.CoreV1().Pods(namespace).Patch(rbCtx, podName, types.MergePatchType, rbPatch, metav1.PatchOptions{})
		}
	}

	polName := quarantinePolicyName(podName)
	np := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:      polName,
			Namespace: namespace,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": "k666s-ir",
				LabelIRQuarantined:             "true",
			},
		},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{
				MatchLabels: map[string]string{
					LabelIRQuarantined:   "true",
					LabelIRQuarantinePod: podLabelVal,
				},
			},
			PolicyTypes: []networkingv1.PolicyType{
				networkingv1.PolicyTypeIngress,
				networkingv1.PolicyTypeEgress,
			},
			// Empty Ingress and Egress slices enforce full deny-all traffic isolation.
			Ingress: []networkingv1.NetworkPolicyIngressRule{},
			Egress:  []networkingv1.NetworkPolicyEgressRule{},
		},
	}

	if existing, err := cs.NetworkingV1().NetworkPolicies(namespace).Get(ctx, polName, metav1.GetOptions{}); err == nil {
		np.ResourceVersion = existing.ResourceVersion
		if _, err := cs.NetworkingV1().NetworkPolicies(namespace).Update(ctx, np, metav1.UpdateOptions{}); err != nil {
			rollbackLabels()
			return nil, fmt.Errorf("failed to update quarantine NetworkPolicy: %w", err)
		}
	} else if apierrors.IsNotFound(err) {
		if _, err := cs.NetworkingV1().NetworkPolicies(namespace).Create(ctx, np, metav1.CreateOptions{}); err != nil {
			rollbackLabels()
			return nil, fmt.Errorf("failed to create quarantine NetworkPolicy: %w", err)
		}
	} else {
		rollbackLabels()
		return nil, fmt.Errorf("failed to check quarantine NetworkPolicy: %w", err)
	}

	cni := c.DetectCNICapabilities(ctx)
	var warnings []string
	if hostNetWarn != "" {
		warnings = append(warnings, hostNetWarn)
	}
	if cni.Warning != "" {
		warnings = append(warnings, cni.Warning)
	}

	var cniNativePol string
	if opts.CNINativeDeny {
		nativeName, nerr := c.applyCNINativeDeny(ctx, namespace, polName, podLabelVal, cni)
		if nerr != nil {
			warnings = append(warnings, "CNI native deny skipped: "+nerr.Error())
		} else if nativeName != "" {
			cniNativePol = nativeName
			if strings.HasPrefix(nativeName, "CalicoNetworkPolicy/") {
				warnings = append(warnings, "Calico explicit deny policy applied in tier 'default' at order 0; verify no higher-priority Calico tier or negative-order policy overrides it")
			}
		}
	}

	if conflictErr != nil {
		warnings = append(warnings, fmt.Sprintf("Unable to list NetworkPolicies in namespace %s to verify additive allow conflicts: %v", namespace, conflictErr))
	} else if len(conflicts) > 0 && cniNativePol == "" {
		if opts.DetachFromServices {
			warnings = append(warnings, fmt.Sprintf(
				"Additive NetworkPolicy trap: existing policy %q STILL selects this Pod after label detachment (e.g. podSelector: {}) and permits traffic; native NetworkPolicy cannot override allow rules — re-run with --cni-native-deny, narrow the allow policy, or cordon/delete Pod",
				strings.Join(conflicts, ", "),
			))
		} else {
			warnings = append(warnings, fmt.Sprintf(
				"Additive NetworkPolicy trap: existing policy %q also selects this Pod and permits traffic; native NetworkPolicy cannot override allow rules — re-run with --detach-from-services or --cni-native-deny",
				strings.Join(conflicts, ", "),
			))
		}
	}

	verified := cni.EnforcesNetworkPolicy && !pod.Spec.HostNetwork && conflictErr == nil &&
		(len(conflicts) == 0 || cniNativePol != "")

	res := &QuarantineResult{
		Namespace:             namespace,
		PodName:               podName,
		PolicyName:            polName,
		CNIType:               cni.PrimaryCNI,
		EnforcesNetworkPolicy: cni.EnforcesNetworkPolicy,
		ConflictingPolicies:   conflicts,
		DetachedLabels:        detachedLabels,
		OwnerWarning:          ownerWarn,
		CNINativePolicy:       cniNativePol,
		ConntrackWarning:      "Pre-existing established TCP/conntrack connections may persist until CNI conntrack flush or workload restart",
		CNIWarning:            strings.Join(warnings, "; "),
		Verified:              verified,
		QuarantinedAt:         now,
	}
	return res, nil
}

// UnquarantinePod removes the quarantine label, restores any original business labels backed up by
// --detach-from-services, and deletes both standard and CNI-native quarantine policies.
func (c *Client) UnquarantinePod(ctx context.Context, namespace, podName string) error {
	if c.readOnly {
		return ErrReadOnly
	}
	cs := c.Clientset()

	labelPatch := map[string]any{
		LabelIRQuarantined:   nil,
		LabelIRQuarantinePod: nil,
	}
	annPatch := map[string]any{
		"k666s.io/quarantined-at":      nil,
		AnnotationQuarantineOrigLabels: nil,
	}

	// Check if original labels were backed up during --detach-from-services and restore them.
	if pod, gerr := cs.CoreV1().Pods(namespace).Get(ctx, podName, metav1.GetOptions{}); gerr == nil && pod != nil {
		if rawOrig := pod.Annotations[AnnotationQuarantineOrigLabels]; rawOrig != "" {
			var orig map[string]string
			if uerr := json.Unmarshal([]byte(rawOrig), &orig); uerr == nil {
				for k, v := range orig {
					labelPatch[k] = v
				}
			}
		}
	}

	patchObj := map[string]any{
		"metadata": map[string]any{
			"labels":      labelPatch,
			"annotations": annPatch,
		},
	}
	patchBytes, err := json.Marshal(patchObj)
	if err != nil {
		return err
	}
	if _, err := cs.CoreV1().Pods(namespace).Patch(ctx, podName, types.MergePatchType, patchBytes, metav1.PatchOptions{}); err != nil && !apierrors.IsNotFound(err) {
		return fmt.Errorf("failed to remove quarantine label from %s/%s: %w", namespace, podName, err)
	}

	polName := quarantinePolicyName(podName)
	if err := cs.NetworkingV1().NetworkPolicies(namespace).Delete(ctx, polName, metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
		return fmt.Errorf("failed to delete quarantine NetworkPolicy %s: %w", polName, err)
	}

	// Best-effort cleanup of any CNI-native explicit deny policies created with --cni-native-deny.
	if dyn := c.DynamicClient(); dyn != nil {
		_ = dyn.Resource(calicoNetPolGVR).Namespace(namespace).Delete(ctx, calicoTieredPolicyName(polName), metav1.DeleteOptions{})
		_ = dyn.Resource(calicoNetPolGVR).Namespace(namespace).Delete(ctx, polName, metav1.DeleteOptions{})
		_ = dyn.Resource(ciliumNetPolGVR).Namespace(namespace).Delete(ctx, polName, metav1.DeleteOptions{})
	}
	return nil
}

func calicoTieredPolicyName(polName string) string {
	const prefix = "default."
	if strings.HasPrefix(polName, prefix) {
		return polName
	}
	return prefix + polName
}

// FindConflictingNetworkPolicies identifies existing same-namespace NetworkPolicies whose PodSelector
// matches pod.Labels and that contain non-empty Ingress or Egress allow rules (the Kubernetes Additive NetworkPolicy trap).
func (c *Client) FindConflictingNetworkPolicies(ctx context.Context, pod *corev1.Pod) []string {
	if pod == nil {
		return nil
	}
	conflicts, _ := c.findConflictingNetworkPoliciesChecked(ctx, pod.Namespace, pod.Labels)
	return conflicts
}

func (c *Client) findConflictingNetworkPoliciesChecked(ctx context.Context, namespace string, podLabelMap map[string]string) ([]string, error) {
	if c.Clientset() == nil {
		return nil, fmt.Errorf("kubernetes clientset unavailable")
	}
	list, err := c.Clientset().NetworkingV1().NetworkPolicies(namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	if list == nil {
		return nil, nil
	}
	podLabels := labels.Set(podLabelMap)
	var conflicts []string
	for _, np := range list.Items {
		if strings.HasPrefix(np.Name, "k666s-quarantine-") || np.Labels[LabelIRQuarantined] == "true" {
			continue
		}
		sel, serr := metav1.LabelSelectorAsSelector(&np.Spec.PodSelector)
		if serr != nil || !sel.Matches(podLabels) {
			continue
		}
		if len(np.Spec.Ingress) > 0 || len(np.Spec.Egress) > 0 {
			conflicts = append(conflicts, np.Name)
		}
	}
	sort.Strings(conflicts)
	return conflicts, nil
}

func buildOwnerDetachWarning(pod *corev1.Pod) string {
	if pod == nil || len(pod.OwnerReferences) == 0 {
		return ""
	}
	var owners []string
	for _, ref := range pod.OwnerReferences {
		owners = append(owners, ref.Kind+"/"+ref.Name)
	}
	return fmt.Sprintf("Pod is managed by %s; detaching business labels isolates this Pod for forensics while the controller will spin up a replacement Pod", strings.Join(owners, ", "))
}

func (c *Client) applyCNINativeDeny(ctx context.Context, namespace, polName, podLabelVal string, cni CNICapabilities) (string, error) {
	dyn := c.DynamicClient()
	if dyn == nil {
		return "", fmt.Errorf("dynamic client unavailable")
	}
	if cni.HasCalicoCRD || cni.PrimaryCNI == "calico" {
		calicoName := calicoTieredPolicyName(polName)
		obj := &unstructured.Unstructured{
			Object: map[string]any{
				"apiVersion": "crd.projectcalico.org/v1",
				"kind":       "NetworkPolicy",
				"metadata": map[string]any{
					"name":      calicoName,
					"namespace": namespace,
					"labels": map[string]any{
						"app.kubernetes.io/managed-by": "k666s-ir",
						"projectcalico.org/tier":       "default",
						LabelIRQuarantined:             "true",
					},
				},
				"spec": map[string]any{
					"tier":     "default",
					"order":    float64(0),
					"selector": fmt.Sprintf("%s == 'true' && %s == '%s'", LabelIRQuarantined, LabelIRQuarantinePod, podLabelVal),
					"types":    []any{"Ingress", "Egress"},
					"ingress":  []any{map[string]any{"action": "Deny"}},
					"egress":   []any{map[string]any{"action": "Deny"}},
				},
			},
		}
		if existing, err := dyn.Resource(calicoNetPolGVR).Namespace(namespace).Get(ctx, calicoName, metav1.GetOptions{}); err == nil && existing != nil {
			obj.SetResourceVersion(existing.GetResourceVersion())
			if _, err := dyn.Resource(calicoNetPolGVR).Namespace(namespace).Update(ctx, obj, metav1.UpdateOptions{}); err != nil {
				return "", err
			}
		} else {
			if _, err := dyn.Resource(calicoNetPolGVR).Namespace(namespace).Create(ctx, obj, metav1.CreateOptions{}); err != nil {
				return "", err
			}
		}
		return "CalicoNetworkPolicy/" + calicoName, nil
	}
	if cni.HasCiliumCRD || cni.PrimaryCNI == "cilium" {
		obj := &unstructured.Unstructured{
			Object: map[string]any{
				"apiVersion": "cilium.io/v2",
				"kind":       "CiliumNetworkPolicy",
				"metadata": map[string]any{
					"name":      polName,
					"namespace": namespace,
					"labels": map[string]any{
						"app.kubernetes.io/managed-by": "k666s-ir",
						LabelIRQuarantined:             "true",
					},
				},
				"spec": map[string]any{
					"endpointSelector": map[string]any{
						"matchLabels": map[string]any{
							LabelIRQuarantined:   "true",
							LabelIRQuarantinePod: podLabelVal,
						},
					},
					"ingressDeny": []any{map[string]any{"fromEntities": []any{"all"}}},
					"egressDeny":  []any{map[string]any{"toEntities": []any{"all"}}},
				},
			},
		}
		if existing, err := dyn.Resource(ciliumNetPolGVR).Namespace(namespace).Get(ctx, polName, metav1.GetOptions{}); err == nil && existing != nil {
			obj.SetResourceVersion(existing.GetResourceVersion())
			if _, err := dyn.Resource(ciliumNetPolGVR).Namespace(namespace).Update(ctx, obj, metav1.UpdateOptions{}); err != nil {
				return "", err
			}
		} else {
			if _, err := dyn.Resource(ciliumNetPolGVR).Namespace(namespace).Create(ctx, obj, metav1.CreateOptions{}); err != nil {
				return "", err
			}
		}
		return "CiliumNetworkPolicy/" + polName, nil
	}
	return "", fmt.Errorf("no Calico or Cilium CRD detected (primary CNI=%q); use --detach-from-services instead", cni.PrimaryCNI)
}

// SuspendCronJob patches spec.suspend on a CronJob to halt attacker persistence without deleting forensic data.
func (c *Client) SuspendCronJob(ctx context.Context, namespace, name string, suspend bool) error {
	if c.readOnly {
		return ErrReadOnly
	}
	patchBytes, err := json.Marshal(map[string]any{
		"spec": map[string]any{
			"suspend": suspend,
		},
	})
	if err != nil {
		return err
	}
	_, err = c.Clientset().BatchV1().CronJobs(namespace).Patch(ctx, name, types.MergePatchType, patchBytes, metav1.PatchOptions{})
	return err
}

// RunNodeProbePod launches an ephemeral privileged read-only host-mount Pod pinned to nodeName,
// captures its stdout output, and unconditionally cleans up the Pod before returning.
func (c *Client) RunNodeProbePod(ctx context.Context, nodeName, probeNamespace, probeImage string, script []string) (string, error) {
	return c.RunNodeProbePodWithOptions(ctx, NodeProbePodOptions{
		NodeName:       nodeName,
		ProbeNamespace: probeNamespace,
		ProbeImage:     probeImage,
		Mode:           "static",
		Command:        script,
	})
}

// BuildNodeProbePodSpec constructs the Pod manifest for either a static read-only /host probe
// or a minimal-capability CO-RE eBPF collector probe (AutomountServiceAccountToken=false in both modes).
func BuildNodeProbePodSpec(podName string, opts NodeProbePodOptions) *corev1.Pod {
	probeNS := opts.ProbeNamespace
	if probeNS == "" {
		probeNS = "kube-system"
	}
	probeImage := opts.ProbeImage
	if probeImage == "" {
		if strings.EqualFold(opts.Mode, "ebpf") {
			probeImage = "k666s-ebpf-probe:latest"
		} else {
			probeImage = "busybox:1.36"
		}
	}
	mode := strings.ToLower(strings.TrimSpace(opts.Mode))
	if mode == "" {
		mode = "static"
	}

	autoMountSA := false
	zero := int64(0)

	var (
		sc      *corev1.SecurityContext
		mounts  []corev1.VolumeMount
		volumes []corev1.Volume
	)

	if mode == "ebpf" {
		// Least-privilege CO-RE eBPF capability set — avoids blind privileged:true!
		// Note: Kubernetes RuntimeDefault seccomp blocks the bpf() syscall, so Unconfined seccomp is
		// paired with Privileged=false, AllowPrivilegeEscalation=false, ReadOnlyRootFilesystem=true,
		// Drop ALL + minimal 4 capabilities, and read-only host mounts.
		privFalse := false
		roFS := true
		dirOrCreate := corev1.HostPathDirectoryOrCreate
		sc = &corev1.SecurityContext{
			Privileged:               &privFalse,
			AllowPrivilegeEscalation: &privFalse,
			ReadOnlyRootFilesystem:   &roFS,
			SeccompProfile: &corev1.SeccompProfile{
				Type: corev1.SeccompProfileTypeUnconfined,
			},
			Capabilities: &corev1.Capabilities{
				Drop: []corev1.Capability{"ALL"},
				Add: []corev1.Capability{
					"BPF",
					"PERFMON",
					"SYS_RESOURCE",
					"DAC_READ_SEARCH",
				},
			},
		}
		mounts = []corev1.VolumeMount{
			{Name: "btf", MountPath: "/sys/kernel/btf", ReadOnly: true},
			{Name: "bpffs", MountPath: "/sys/fs/bpf", ReadOnly: true},
			{Name: "tracefs", MountPath: "/sys/kernel/tracing", ReadOnly: true},
			{Name: "debugfs", MountPath: "/sys/kernel/debug", ReadOnly: true},
			{Name: "cgroup", MountPath: "/sys/fs/cgroup", ReadOnly: true},
		}
		volumes = []corev1.Volume{
			{Name: "btf", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/sys/kernel/btf", Type: &dirOrCreate}}},
			{Name: "bpffs", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/sys/fs/bpf", Type: &dirOrCreate}}},
			{Name: "tracefs", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/sys/kernel/tracing", Type: &dirOrCreate}}},
			{Name: "debugfs", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/sys/kernel/debug", Type: &dirOrCreate}}},
			{Name: "cgroup", VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/sys/fs/cgroup", Type: &dirOrCreate}}},
		}
	} else {
		priv := true
		hostPathDir := corev1.HostPathDirectory
		sc = &corev1.SecurityContext{
			Privileged: &priv,
		}
		mounts = []corev1.VolumeMount{
			{Name: "host-root", MountPath: "/host", ReadOnly: true},
		}
		volumes = []corev1.Volume{
			{
				Name: "host-root",
				VolumeSource: corev1.VolumeSource{
					HostPath: &corev1.HostPathVolumeSource{
						Path: "/",
						Type: &hostPathDir,
					},
				},
			},
		}
	}

	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      podName,
			Namespace: probeNS,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": "k666s-ir",
				LabelIRProbe:                   "true",
				"k666s.io/ir-probe-mode":       mode,
			},
		},
		Spec: corev1.PodSpec{
			NodeName:                      opts.NodeName,
			AutomountServiceAccountToken:  &autoMountSA,
			HostPID:                       true,
			HostNetwork:                   true,
			RestartPolicy:                 corev1.RestartPolicyNever,
			TerminationGracePeriodSeconds: &zero,
			Tolerations: []corev1.Toleration{
				{Operator: corev1.TolerationOpExists},
			},
			Containers: []corev1.Container{
				{
					Name:            "probe",
					Image:           probeImage,
					ImagePullPolicy: corev1.PullIfNotPresent,
					Command:         opts.Command,
					Args:            opts.Args,
					SecurityContext: sc,
					VolumeMounts:    mounts,
				},
			},
			Volumes: volumes,
		},
	}
}

// RunNodeProbePodWithOptions schedules a short-lived Node probe Pod (static or CO-RE eBPF),
// waits for exit, streams bounded stdout logs, and unconditionally deletes the Pod on exit.
// Strictly blocked in --readonly mode.
func (c *Client) RunNodeProbePodWithOptions(ctx context.Context, opts NodeProbePodOptions) (string, error) {
	if c.readOnly {
		return "", ErrReadOnly
	}
	if opts.ProbeNamespace == "" {
		opts.ProbeNamespace = "kube-system"
	}
	if opts.ProbeImage == "" {
		if strings.EqualFold(opts.Mode, "ebpf") {
			opts.ProbeImage = "k666s-ebpf-probe:latest"
		} else {
			opts.ProbeImage = "busybox:1.36"
		}
	}
	maxLogBytes := opts.MaxLogBytes
	if maxLogBytes <= 0 {
		if strings.EqualFold(opts.Mode, "ebpf") {
			maxLogBytes = 2 * 1024 * 1024
		} else {
			maxLogBytes = 512 * 1024
		}
	}
	pollInterval := opts.PollInterval
	if pollInterval <= 0 {
		pollInterval = 600 * time.Millisecond
	}

	cs := c.Clientset()
	podName := probePodName(opts.NodeName, time.Now().UnixNano())
	pod := BuildNodeProbePodSpec(podName, opts)
	zero := int64(0)

	created, err := cs.CoreV1().Pods(opts.ProbeNamespace).Create(ctx, pod, metav1.CreateOptions{})
	if err != nil {
		return "", fmt.Errorf("failed to create probe pod on node %s: %w", opts.NodeName, err)
	}

	// Always remove the probe pod using an independent cleanup context.
	defer func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = cs.CoreV1().Pods(opts.ProbeNamespace).Delete(cleanCtx, created.Name, metav1.DeleteOptions{
			GracePeriodSeconds: &zero,
		})
	}()

	// Poll until Succeeded/Failed or context deadline.
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return "", fmt.Errorf("probe pod %s on node %s timed out: %w", created.Name, opts.NodeName, ctx.Err())
		case <-ticker.C:
			p, gerr := cs.CoreV1().Pods(opts.ProbeNamespace).Get(ctx, created.Name, metav1.GetOptions{})
			if gerr != nil {
				return "", fmt.Errorf("failed to poll probe pod %s: %w", created.Name, gerr)
			}
			for _, st := range p.Status.ContainerStatuses {
				if st.State.Waiting != nil {
					switch st.State.Waiting.Reason {
					case "ErrImagePull", "ImagePullBackOff", "InvalidImageName":
						flagHint := "--probe-image"
						if strings.EqualFold(opts.Mode, "ebpf") {
							flagHint = "--ebpf-image"
						}
						return "", fmt.Errorf("probe image pull failed (%s): %s; pass %s with a node-cached image", opts.ProbeImage, st.State.Waiting.Message, flagHint)
					case "CreateContainerConfigError", "CreateContainerError", "RunContainerError":
						return "", fmt.Errorf("probe container start failed (%s): %s", st.State.Waiting.Reason, st.State.Waiting.Message)
					}
				}
			}
			if p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
				stream, lerr := cs.CoreV1().Pods(opts.ProbeNamespace).GetLogs(created.Name, &corev1.PodLogOptions{Container: "probe"}).Stream(ctx)
				if lerr != nil {
					return "", fmt.Errorf("failed to read probe logs: %w", lerr)
				}
				data, rerr := io.ReadAll(io.LimitReader(stream, int64(maxLogBytes)))
				_ = stream.Close()
				if rerr != nil {
					return "", fmt.Errorf("failed to stream probe logs: %w", rerr)
				}
				if p.Status.Phase == corev1.PodFailed && len(data) == 0 {
					return "", fmt.Errorf("probe pod failed without output on node %s", opts.NodeName)
				}
				return string(data), nil
			}
		}
	}
}

// CleanupProbePods removes any lingering ephemeral IR probe pods.
func (c *Client) CleanupProbePods(ctx context.Context, probeNamespace string) (int, error) {
	if c.readOnly {
		return 0, ErrReadOnly
	}
	cs := c.Clientset()
	ns := NormalizeNamespace(probeNamespace)
	list, err := cs.CoreV1().Pods(ns).List(ctx, metav1.ListOptions{
		LabelSelector: LabelIRProbe + "=true",
	})
	if err != nil {
		return 0, err
	}
	zero := int64(0)
	deleted := 0
	for _, p := range list.Items {
		if err := cs.CoreV1().Pods(p.Namespace).Delete(ctx, p.Name, metav1.DeleteOptions{GracePeriodSeconds: &zero}); err == nil {
			deleted++
		}
	}
	return deleted, nil
}

func shortHash8(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:4])
}

func sanitizeDNSLabel(v string) string {
	v = strings.ToLower(v)
	var b strings.Builder
	for _, r := range v {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), "-")
}

// probePodName builds an RFC-1123 compliant Pod name (<=63 chars) that always preserves
// a unique suffix even for long cloud node names.
func probePodName(nodeName string, nonce int64) string {
	const prefix = "k666s-ir-probe-"
	suffix := fmt.Sprintf("-%05d", nonce%100000)
	base := sanitizeDNSLabel(nodeName)
	if base == "" {
		base = "node"
	}
	maxBase := 63 - len(prefix) - len(suffix)
	if len(base) > maxBase {
		h := shortHash8(nodeName)
		cut := maxBase - len(h) - 1
		if cut < 1 {
			base = h
		} else {
			base = strings.TrimRight(base[:cut], "-") + "-" + h
		}
	}
	return prefix + base + suffix
}

func quarantinePolicyName(podName string) string {
	const prefix = "k666s-quarantine-"
	clean := sanitizeDNSLabel(podName)
	if clean == "" {
		clean = "pod"
	}
	full := prefix + clean
	if len(full) <= 63 {
		return full
	}
	h := shortHash8(podName)
	maxBase := 63 - len(prefix) - len(h) - 1
	return prefix + strings.TrimRight(clean[:maxBase], "-") + "-" + h
}

func uniqueLabelValue(v string) string {
	s := sanitizeLabelValue(v)
	if len(v) <= 63 && s == v {
		return s
	}
	h := shortHash8(v)
	maxBase := 63 - len(h) - 1
	if len(s) > maxBase {
		s = strings.TrimRight(s[:maxBase], "-_.")
	}
	if s == "" {
		return "pod-" + h
	}
	return s + "-" + h
}

func sanitizeLabelValue(v string) string {
	var b strings.Builder
	for _, r := range v {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	s := strings.Trim(b.String(), "-_.")
	if len(s) > 63 {
		s = strings.Trim(s[:63], "-_.")
	}
	if s == "" {
		return "pod"
	}
	return s
}

// DetectCNICapabilities inspects CNI pods and CRDs to determine NetworkPolicy enforcement
// and whether Calico/Cilium native explicit-deny policies are supported.
// Fail-closed: unknown or unreadable CNI state sets EnforcesNetworkPolicy=false with a warning.
func (c *Client) DetectCNICapabilities(ctx context.Context) CNICapabilities {
	caps := CNICapabilities{
		PrimaryCNI:            "unknown",
		EnforcesNetworkPolicy: false,
	}
	if c.Clientset() == nil {
		caps.Warning = "Kubernetes clientset unavailable; CNI NetworkPolicy enforcement cannot be verified"
		return caps
	}

	cniNamespaces := []string{"kube-system", "kube-flannel", "calico-system", "tigera-operator", "cilium-system", "antrea-system"}
	found := make(map[string]bool)
	hasAWSNetPolAgent := false
	hasAzureNPM := false
	listSuccesses := 0
	var listErrs []string

	for _, ns := range cniNamespaces {
		pods, err := c.Clientset().CoreV1().Pods(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			listErrs = append(listErrs, ns+": "+err.Error())
			continue
		}
		if pods == nil {
			continue
		}
		listSuccesses++
		for _, p := range pods.Items {
			lower := strings.ToLower(p.Name)
			switch {
			case strings.Contains(lower, "cilium"):
				found["cilium"] = true
			case strings.Contains(lower, "calico"):
				found["calico"] = true
			case strings.Contains(lower, "antrea"):
				found["antrea"] = true
			case strings.Contains(lower, "weave"):
				found["weave"] = true
			case strings.Contains(lower, "kube-router"):
				found["kube-router"] = true
			case strings.Contains(lower, "anetd"):
				found["gke-dataplane-v2"] = true
			case strings.Contains(lower, "kindnet"):
				found["kindnet"] = true
			case strings.Contains(lower, "flannel"):
				found["flannel"] = true
			case strings.Contains(lower, "aws-node"):
				found["aws-vpc-cni"] = true
				for _, cont := range p.Spec.Containers {
					if strings.Contains(strings.ToLower(cont.Name), "network-policy") || strings.Contains(strings.ToLower(cont.Image), "network-policy") {
						hasAWSNetPolAgent = true
					}
					for _, env := range cont.Env {
						if env.Name == "ENABLE_NETWORK_POLICY" && strings.EqualFold(env.Value, "true") {
							hasAWSNetPolAgent = true
						}
					}
				}
			case strings.Contains(lower, "azure-npm"):
				hasAzureNPM = true
				found["azure-npm"] = true
			case strings.Contains(lower, "azure-cni") || strings.Contains(lower, "azure-ip-masq"):
				found["azure-cni"] = true
			}
		}
	}

	// Best-effort CRD discovery for Calico/Cilium native explicit-deny support.
	if disc := c.Clientset().Discovery(); disc != nil {
		if resList, err := disc.ServerResourcesForGroupVersion("cilium.io/v2"); err == nil && resList != nil {
			for _, r := range resList.APIResources {
				if r.Kind == "CiliumNetworkPolicy" || r.Name == "ciliumnetworkpolicies" {
					caps.HasCiliumCRD = true
					found["cilium"] = true
					break
				}
			}
		}
		if resList, err := disc.ServerResourcesForGroupVersion("crd.projectcalico.org/v1"); err == nil && resList != nil {
			for _, r := range resList.APIResources {
				if r.Kind == "NetworkPolicy" || r.Name == "networkpolicies" {
					caps.HasCalicoCRD = true
					found["calico"] = true
					break
				}
			}
		}
	}

	for k := range found {
		caps.DetectedCNIs = append(caps.DetectedCNIs, k)
	}
	sort.Strings(caps.DetectedCNIs)

	hasPolicyCNI := found["cilium"] || found["calico"] || found["antrea"] || found["weave"] || found["kube-router"] || found["gke-dataplane-v2"] || hasAWSNetPolAgent || hasAzureNPM

	switch {
	case found["cilium"]:
		caps.PrimaryCNI = "cilium"
		caps.EnforcesNetworkPolicy = true
	case found["calico"]:
		caps.PrimaryCNI = "calico"
		caps.EnforcesNetworkPolicy = true
	case found["antrea"]:
		caps.PrimaryCNI = "antrea"
		caps.EnforcesNetworkPolicy = true
	case found["gke-dataplane-v2"]:
		caps.PrimaryCNI = "gke-dataplane-v2"
		caps.EnforcesNetworkPolicy = true
	case found["weave"]:
		caps.PrimaryCNI = "weave"
		caps.EnforcesNetworkPolicy = true
	case found["kube-router"]:
		caps.PrimaryCNI = "kube-router"
		caps.EnforcesNetworkPolicy = true
	case found["kindnet"] && !hasPolicyCNI:
		caps.PrimaryCNI = "kindnet"
		caps.EnforcesNetworkPolicy = false
		caps.Warning = "Cluster uses Kindnet which does NOT enforce Kubernetes NetworkPolicy; use --detach-from-services, cordon node, or delete Pod after evidence collection"
	case found["flannel"] && !hasPolicyCNI:
		caps.PrimaryCNI = "flannel"
		caps.EnforcesNetworkPolicy = false
		caps.Warning = "Cluster appears to use Flannel without a NetworkPolicy controller (Calico/Cilium); verify CNI enforces NetworkPolicy or cordon/scale workload"
	case found["aws-vpc-cni"] && !hasPolicyCNI:
		caps.PrimaryCNI = "aws-vpc-cni"
		caps.EnforcesNetworkPolicy = false
		caps.Warning = "Cluster uses AWS VPC CNI without aws-network-policy-agent or Calico detected; NetworkPolicy may NOT be enforced (verify EKS network policy controller or use --detach-from-services)"
	case found["azure-cni"] && !hasPolicyCNI:
		caps.PrimaryCNI = "azure-cni"
		caps.EnforcesNetworkPolicy = false
		caps.Warning = "Cluster uses Azure CNI without Azure NPM/Calico/Cilium detected; verify NetworkPolicy enforcement"
	case found["aws-vpc-cni"]:
		caps.PrimaryCNI = "aws-vpc-cni"
		caps.EnforcesNetworkPolicy = true
	case found["azure-npm"]:
		caps.PrimaryCNI = "azure-npm"
		caps.EnforcesNetworkPolicy = true
	default:
		caps.PrimaryCNI = "unknown"
		caps.EnforcesNetworkPolicy = false
		if listSuccesses == 0 && len(listErrs) > 0 {
			caps.Warning = "Unable to inspect CNI pods in system namespaces (RBAC/API error); NetworkPolicy enforcement cannot be verified — verify CNI manually or use --detach-from-services"
		} else {
			caps.Warning = "Unable to identify a NetworkPolicy-enforcing CNI in system namespaces; isolation is unverified — verify CNI manually or use --detach-from-services"
		}
	}
	return caps
}

func (c *Client) detectNetworkPolicyCNIWarning(ctx context.Context) string {
	return c.DetectCNICapabilities(ctx).Warning
}
