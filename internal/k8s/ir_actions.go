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
	"k8s.io/apimachinery/pkg/types"
)

const (
	// LabelIRQuarantined marks a Pod isolated by k666s incident response.
	LabelIRQuarantined = "k666s.io/quarantined"
	// LabelIRQuarantinePod targets the specific pod name in quarantine NetworkPolicies.
	LabelIRQuarantinePod = "k666s.io/quarantine-pod"
	// LabelIRProbe identifies ephemeral host-probe pods launched by k666s IR.
	LabelIRProbe = "k666s.io/ir-probe"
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
	if c.readOnly {
		return nil, ErrReadOnly
	}
	cs := c.Clientset()
	now := time.Now().UTC()

	// Check Pod first to surface HostNetwork isolation caveat.
	var hostNetWarn string
	if pod, err := cs.CoreV1().Pods(namespace).Get(ctx, podName, metav1.GetOptions{}); err != nil {
		return nil, fmt.Errorf("failed to get pod %s/%s: %w", namespace, podName, err)
	} else if pod.Spec.HostNetwork {
		hostNetWarn = "Pod uses hostNetwork=true; NetworkPolicy cannot isolate host-network traffic (cordon node or collect & delete pod)"
	}

	podLabelVal := uniqueLabelValue(podName)
	patchObj := map[string]any{
		"metadata": map[string]any{
			"labels": map[string]string{
				LabelIRQuarantined:   "true",
				LabelIRQuarantinePod: podLabelVal,
			},
			"annotations": map[string]string{
				"k666s.io/quarantined-at": now.Format(time.RFC3339),
			},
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
		rbPatch, merr := json.Marshal(map[string]any{
			"metadata": map[string]any{
				"labels": map[string]any{
					LabelIRQuarantined:   nil,
					LabelIRQuarantinePod: nil,
				},
				"annotations": map[string]any{
					"k666s.io/quarantined-at": nil,
				},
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

	var warnings []string
	if hostNetWarn != "" {
		warnings = append(warnings, hostNetWarn)
	}
	if cniWarn := c.detectNetworkPolicyCNIWarning(ctx); cniWarn != "" {
		warnings = append(warnings, cniWarn)
	}

	res := &QuarantineResult{
		Namespace:     namespace,
		PodName:       podName,
		PolicyName:    polName,
		CNIWarning:    strings.Join(warnings, "; "),
		QuarantinedAt: now,
	}
	return res, nil
}

// UnquarantinePod removes the quarantine label and deletes the quarantine NetworkPolicy.
func (c *Client) UnquarantinePod(ctx context.Context, namespace, podName string) error {
	if c.readOnly {
		return ErrReadOnly
	}
	cs := c.Clientset()

	patchObj := map[string]any{
		"metadata": map[string]any{
			"labels": map[string]any{
				LabelIRQuarantined:   nil,
				LabelIRQuarantinePod: nil,
			},
			"annotations": map[string]any{
				"k666s.io/quarantined-at": nil,
			},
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
	return nil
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
	if c.readOnly {
		return "", ErrReadOnly
	}
	if probeNamespace == "" {
		probeNamespace = "kube-system"
	}
	if probeImage == "" {
		probeImage = "busybox:1.36"
	}
	cs := c.Clientset()

	podName := probePodName(nodeName, time.Now().UnixNano())

	priv := true
	autoMountSA := false
	hostPathDir := corev1.HostPathDirectory
	zero := int64(0)
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      podName,
			Namespace: probeNamespace,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": "k666s-ir",
				LabelIRProbe:                   "true",
			},
		},
		Spec: corev1.PodSpec{
			NodeName:                      nodeName,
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
					Command:         script,
					SecurityContext: &corev1.SecurityContext{
						Privileged: &priv,
					},
					VolumeMounts: []corev1.VolumeMount{
						{
							Name:      "host-root",
							MountPath: "/host",
							ReadOnly:  true,
						},
					},
				},
			},
			Volumes: []corev1.Volume{
				{
					Name: "host-root",
					VolumeSource: corev1.VolumeSource{
						HostPath: &corev1.HostPathVolumeSource{
							Path: "/",
							Type: &hostPathDir,
						},
					},
				},
			},
		},
	}

	created, err := cs.CoreV1().Pods(probeNamespace).Create(ctx, pod, metav1.CreateOptions{})
	if err != nil {
		return "", fmt.Errorf("failed to create probe pod on node %s: %w", nodeName, err)
	}

	// Always remove the probe pod using an independent cleanup context.
	defer func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = cs.CoreV1().Pods(probeNamespace).Delete(cleanCtx, created.Name, metav1.DeleteOptions{
			GracePeriodSeconds: &zero,
		})
	}()

	// Poll until Succeeded/Failed or context deadline.
	ticker := time.NewTicker(600 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return "", fmt.Errorf("probe pod %s on node %s timed out: %w", created.Name, nodeName, ctx.Err())
		case <-ticker.C:
			p, gerr := cs.CoreV1().Pods(probeNamespace).Get(ctx, created.Name, metav1.GetOptions{})
			if gerr != nil {
				return "", fmt.Errorf("failed to poll probe pod %s: %w", created.Name, gerr)
			}
			for _, st := range p.Status.ContainerStatuses {
				if st.State.Waiting != nil && (st.State.Waiting.Reason == "ErrImagePull" || st.State.Waiting.Reason == "ImagePullBackOff") {
					return "", fmt.Errorf("probe image pull failed (%s): %s; pass --probe-image with a node-cached image", probeImage, st.State.Waiting.Message)
				}
			}
			if p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
				stream, lerr := cs.CoreV1().Pods(probeNamespace).GetLogs(created.Name, &corev1.PodLogOptions{Container: "probe"}).Stream(ctx)
				if lerr != nil {
					return "", fmt.Errorf("failed to read probe logs: %w", lerr)
				}
				data, rerr := io.ReadAll(io.LimitReader(stream, 512*1024))
				_ = stream.Close()
				if rerr != nil {
					return "", fmt.Errorf("failed to stream probe logs: %w", rerr)
				}
				if p.Status.Phase == corev1.PodFailed && len(data) == 0 {
					return "", fmt.Errorf("probe pod failed without output on node %s", nodeName)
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

func (c *Client) detectNetworkPolicyCNIWarning(ctx context.Context) string {
	cniNamespaces := []string{"kube-system", "kube-flannel", "calico-system", "tigera-operator", "cilium-system"}
	hasFlannel := false
	hasPolicyCNI := false
	for _, ns := range cniNamespaces {
		pods, err := c.Clientset().CoreV1().Pods(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			continue
		}
		for _, p := range pods.Items {
			lower := strings.ToLower(p.Name)
			if strings.Contains(lower, "flannel") {
				hasFlannel = true
			}
			if strings.Contains(lower, "calico") || strings.Contains(lower, "cilium") || strings.Contains(lower, "weave") || strings.Contains(lower, "antrea") || strings.Contains(lower, "kube-router") {
				hasPolicyCNI = true
			}
		}
	}
	if hasFlannel && !hasPolicyCNI {
		return "Cluster appears to use Flannel without a NetworkPolicy controller (Calico/Cilium); verify CNI enforces NetworkPolicy or cordon/scale workload."
	}
	return ""
}
