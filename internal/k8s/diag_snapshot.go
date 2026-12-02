package k8s

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// NewDiagSnapshotFromBase wraps a Tier 1 ClusterSnapshot as a DiagSnapshot with Tier 2 marked skipped.
func NewDiagSnapshotFromBase(base *ClusterSnapshot, clusterName string) *DiagSnapshot {
	ds := &DiagSnapshot{
		ClusterSnapshot:    base,
		ClusterName:        clusterName,
		Tier2Loaded:        false,
		CollectedResources: make(map[string]CollectionState),
	}
	populateTier1States(ds, base)
	for _, key := range tier2ResourceKeys() {
		ds.CollectedResources[key] = CollectionSkipped
	}
	return ds
}

func tier1ResourceKeys() []string {
	return []string{
		"nodes", "pods", "deployments", "statefulsets", "daemonsets",
		"services", "endpoints", "events",
		"serviceaccounts", "roles", "clusterroles", "rolebindings", "clusterrolebindings",
	}
}

func tier2ResourceKeys() []string {
	return []string{
		"namespaces", "replicasets", "jobs", "cronjobs",
		"ingresses", "ingressclasses", "networkpolicies", "endpointslices",
		"pvcs", "pvs", "storageclasses",
		"hpas", "pdbs", "resourcequotas", "limitranges",
		"mutatingwebhooks", "validatingwebhooks",
		"configmaps", "secrets",
	}
}

func populateTier1States(ds *DiagSnapshot, base *ClusterSnapshot) {
	if ds.CollectedResources == nil {
		ds.CollectedResources = make(map[string]CollectionState)
	}
	if base == nil {
		return
	}
	for _, k := range tier1ResourceKeys() {
		ds.CollectedResources[k] = CollectionCollected
	}
	if base.HasMetrics || len(base.NodeMetrics) > 0 || len(base.PodMetrics) > 0 {
		ds.CollectedResources["metrics"] = CollectionCollected
	} else {
		ds.CollectedResources["metrics"] = CollectionNotSupported
	}
	for _, w := range base.Warnings {
		lw := strings.ToLower(w)
		if !strings.Contains(lw, "skipped (rbac forbidden)") {
			continue
		}
		if idx := strings.Index(lw, ":"); idx > 0 {
			res := strings.TrimSpace(lw[:idx])
			ds.CollectedResources[res] = CollectionForbidden
		}
	}
}

// FetchDiagSnapshot concurrently collects Tier 2 diagnostic resources (and Tier 1 if base == nil).
// Individual RBAC 403 or API 404/NotSupported responses downgrade cleanly into CollectedResources
// and DiagWarnings so analyzers skip unavailable checks with zero false positives.
func (c *Client) FetchDiagSnapshot(ctx context.Context, namespace string, base *ClusterSnapshot) (*DiagSnapshot, error) {
	cs := c.Clientset()
	ns := NormalizeNamespace(namespace)
	ds := &DiagSnapshot{
		ClusterSnapshot:    base,
		ClusterName:        c.CurrentContext(),
		Tier2Loaded:        true,
		Tier2FetchedAt:     time.Now(),
		CollectedResources: make(map[string]CollectionState),
	}

	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		baseErr error
	)

	recordResult := func(key string, err error) {
		mu.Lock()
		defer mu.Unlock()
		if err == nil {
			ds.CollectedResources[key] = CollectionCollected
			return
		}
		switch {
		case apierrors.IsForbidden(err):
			ds.CollectedResources[key] = CollectionForbidden
			ds.DiagWarnings = append(ds.DiagWarnings, fmt.Sprintf("%s: skipped (RBAC forbidden)", key))
		case apierrors.IsNotFound(err) || apierrors.IsMethodNotSupported(err):
			ds.CollectedResources[key] = CollectionNotSupported
			ds.DiagWarnings = append(ds.DiagWarnings, fmt.Sprintf("%s: skipped (API not supported)", key))
		default:
			ds.CollectedResources[key] = CollectionError
			ds.DiagWarnings = append(ds.DiagWarnings, fmt.Sprintf("%s: %v", key, err))
		}
	}

	if base == nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			b, err := c.FetchSnapshot(ctx, namespace)
			mu.Lock()
			if err != nil {
				baseErr = err
			} else {
				ds.ClusterSnapshot = b
			}
			mu.Unlock()
		}()
	}

	// Tier 2 bounded concurrent collection (19 resource types, max 8 in-flight, watch-cache ResourceVersion="0").
	listOpts := metav1.ListOptions{ResourceVersion: "0"}
	sem := make(chan struct{}, 8)
	runTask := func(fn func()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			fn()
		}()
	}

	runTask(func() {
		list, err := cs.CoreV1().Namespaces().List(ctx, listOpts)
		if err == nil {
			mu.Lock()
			ds.Namespaces = list.Items
			mu.Unlock()
		}
		recordResult("namespaces", err)
	})
	runTask(func() {
		list, err := cs.AppsV1().ReplicaSets(ns).List(ctx, listOpts)
		if err == nil {
			mu.Lock()
			ds.ReplicaSets = list.Items
			mu.Unlock()
		}
		recordResult("replicasets", err)
	})
	runTask(func() {
		list, err := cs.BatchV1().Jobs(ns).List(ctx, listOpts)
		if err == nil {
			mu.Lock()
			ds.Jobs = list.Items
			mu.Unlock()
		}
		recordResult("jobs", err)
	})
	runTask(func() {
		list, err := cs.BatchV1().CronJobs(ns).List(ctx, listOpts)
		if err == nil {
			mu.Lock()
			ds.CronJobs = list.Items
			mu.Unlock()
		}
		recordResult("cronjobs", err)
	})
	runTask(func() {
		list, err := cs.NetworkingV1().Ingresses(ns).List(ctx, listOpts)
		if err == nil {
			mu.Lock()
			ds.Ingresses = list.Items
			mu.Unlock()
		}
		recordResult("ingresses", err)
	})
	runTask(func() {
		list, err := cs.NetworkingV1().IngressClasses().List(ctx, listOpts)
		if err == nil {
			mu.Lock()
			ds.IngressClasses = list.Items
			mu.Unlock()
		}
		recordResult("ingressclasses", err)
	})
	runTask(func() {
		list, err := cs.NetworkingV1().NetworkPolicies(ns).List(ctx, listOpts)
		if err == nil {
			mu.Lock()
			ds.NetworkPolicies = list.Items
			mu.Unlock()
		}
		recordResult("networkpolicies", err)
	})
	runTask(func() {
		list, err := cs.DiscoveryV1().EndpointSlices(ns).List(ctx, listOpts)
		if err == nil {
			mu.Lock()
			ds.EndpointSlices = list.Items
			mu.Unlock()
		}
		recordResult("endpointslices", err)
	})
	runTask(func() {
		list, err := cs.CoreV1().PersistentVolumeClaims(ns).List(ctx, listOpts)
		if err == nil {
			mu.Lock()
			ds.PVCs = list.Items
			mu.Unlock()
		}
		recordResult("pvcs", err)
	})
	runTask(func() {
		list, err := cs.CoreV1().PersistentVolumes().List(ctx, listOpts)
		if err == nil {
			mu.Lock()
			ds.PVs = list.Items
			mu.Unlock()
		}
		recordResult("pvs", err)
	})
	runTask(func() {
		list, err := cs.StorageV1().StorageClasses().List(ctx, listOpts)
		if err == nil {
			mu.Lock()
			ds.StorageClasses = list.Items
			mu.Unlock()
		}
		recordResult("storageclasses", err)
	})
	runTask(func() {
		list, err := cs.AutoscalingV2().HorizontalPodAutoscalers(ns).List(ctx, listOpts)
		if err == nil {
			mu.Lock()
			ds.HPAs = list.Items
			mu.Unlock()
		}
		recordResult("hpas", err)
	})
	runTask(func() {
		list, err := cs.PolicyV1().PodDisruptionBudgets(ns).List(ctx, listOpts)
		if err == nil {
			mu.Lock()
			ds.PDBs = list.Items
			mu.Unlock()
		}
		recordResult("pdbs", err)
	})
	runTask(func() {
		list, err := cs.CoreV1().ResourceQuotas(ns).List(ctx, listOpts)
		if err == nil {
			mu.Lock()
			ds.ResourceQuotas = list.Items
			mu.Unlock()
		}
		recordResult("resourcequotas", err)
	})
	runTask(func() {
		list, err := cs.CoreV1().LimitRanges(ns).List(ctx, listOpts)
		if err == nil {
			mu.Lock()
			ds.LimitRanges = list.Items
			mu.Unlock()
		}
		recordResult("limitranges", err)
	})
	runTask(func() {
		list, err := cs.AdmissionregistrationV1().MutatingWebhookConfigurations().List(ctx, listOpts)
		if err == nil {
			mu.Lock()
			ds.MutatingWebhooks = list.Items
			mu.Unlock()
		}
		recordResult("mutatingwebhooks", err)
	})
	runTask(func() {
		list, err := cs.AdmissionregistrationV1().ValidatingWebhookConfigurations().List(ctx, listOpts)
		if err == nil {
			mu.Lock()
			ds.ValidatingWebhooks = list.Items
			mu.Unlock()
		}
		recordResult("validatingwebhooks", err)
	})
	runTask(func() {
		list, err := cs.CoreV1().ConfigMaps(ns).List(ctx, listOpts)
		if err == nil {
			summaries := make([]ConfigMapSummary, 0, len(list.Items))
			for i := range list.Items {
				summaries = append(summaries, SummarizeConfigMap(&list.Items[i]))
			}
			mu.Lock()
			ds.ConfigMaps = summaries
			mu.Unlock()
		}
		recordResult("configmaps", err)
	})
	runTask(func() {
		// Security: NEVER list full cluster Opaque/Docker/SA-token Secret payloads.
		// 1) Fetch only kubernetes.io/tls secrets to inspect X.509 certificate expiration.
		// 2) Fetch PartialObjectMetadataList (metadata-only, zero Secret.Data) for existence checks.
		tlsOpts := metav1.ListOptions{
			FieldSelector:   "type=kubernetes.io/tls",
			ResourceVersion: "0",
		}
		tlsList, tlsErr := cs.CoreV1().Secrets(ns).List(ctx, tlsOpts)
		seen := make(map[string]bool)
		var summaries []SecretSummary
		if tlsErr == nil {
			for i := range tlsList.Items {
				s := &tlsList.Items[i]
				key := s.Namespace + "/" + s.Name
				seen[key] = true
				summaries = append(summaries, SummarizeSecret(s))
			}
		}

		req := cs.CoreV1().RESTClient().Get().
			Resource("secrets").
			Param("resourceVersion", "0").
			SetHeader("Accept", "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1")
		if ns != metav1.NamespaceAll && ns != "" {
			req = req.Namespace(ns)
		}
		rawMeta, metaErr := req.DoRaw(ctx)
		if metaErr == nil && len(rawMeta) > 0 {
			var pom metav1.PartialObjectMetadataList
			if json.Unmarshal(rawMeta, &pom) == nil {
				for i := range pom.Items {
					it := &pom.Items[i]
					key := it.Namespace + "/" + it.Name
					if seen[key] {
						continue
					}
					seen[key] = true
					summaries = append(summaries, SecretSummary{
						Namespace:   it.Namespace,
						Name:        it.Name,
						Labels:      it.Labels,
						Annotations: sanitizeDiagAnnotations(it.Annotations),
					})
				}
			}
		}

		finalErr := tlsErr
		if tlsErr == nil || metaErr == nil {
			finalErr = nil
			mu.Lock()
			ds.Secrets = summaries
			mu.Unlock()
		}
		recordResult("secrets", finalErr)
	})

	wg.Wait()
	if baseErr != nil {
		return nil, baseErr
	}

	populateTier1States(ds, ds.ClusterSnapshot)
	if ds.ClusterSnapshot != nil && len(ds.ClusterSnapshot.Warnings) > 0 {
		ds.DiagWarnings = append(ds.DiagWarnings, ds.ClusterSnapshot.Warnings...)
	}
	ds.DiagWarnings = dedupeSortedStrings(ds.DiagWarnings)
	return ds, nil
}

// sanitizeDiagAnnotations clones annotations while stripping sensitive/bloated keys
// such as kubectl.kubernetes.io/last-applied-configuration (which can embed plaintext Secret payloads).
func sanitizeDiagAnnotations(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		if k == corev1.LastAppliedConfigAnnotation {
			continue
		}
		out[k] = v
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// SummarizeConfigMap strips payload bytes and retains only metadata + key names.
func SummarizeConfigMap(cm *corev1.ConfigMap) ConfigMapSummary {
	keys := make(map[string]bool, len(cm.Data)+len(cm.BinaryData))
	for k := range cm.Data {
		keys[k] = true
	}
	for k := range cm.BinaryData {
		keys[k] = true
	}
	return ConfigMapSummary{
		Namespace:   cm.Namespace,
		Name:        cm.Name,
		Labels:      cm.Labels,
		Annotations: sanitizeDiagAnnotations(cm.Annotations),
		Keys:        keys,
	}
}

// SummarizeSecret strips all plaintext Secret bytes while keeping key names and parsed X.509 TLS certificate dates.
func SummarizeSecret(sec *corev1.Secret) SecretSummary {
	keys := make(map[string]bool, len(sec.Data))
	for k := range sec.Data {
		keys[k] = true
	}
	sum := SecretSummary{
		Namespace:   sec.Namespace,
		Name:        sec.Name,
		Type:        sec.Type,
		Labels:      sec.Labels,
		Annotations: sanitizeDiagAnnotations(sec.Annotations),
		Keys:        keys,
	}
	if certPEM, ok := sec.Data["tls.crt"]; ok && len(certPEM) > 0 {
		sum.HasTLSCert = true
		block, _ := pem.Decode(certPEM)
		if block == nil {
			sum.TLSCertParseErr = "invalid PEM block in tls.crt"
		} else if cert, err := x509.ParseCertificate(block.Bytes); err != nil {
			sum.TLSCertParseErr = err.Error()
		} else {
			sum.TLSCertNotBefore = cert.NotBefore
			sum.TLSCertNotAfter = cert.NotAfter
			sum.TLSCertSubject = cert.Subject.CommonName
		}
	}
	return sum
}

func dedupeSortedStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	sort.Strings(in)
	out := in[:0]
	for _, s := range in {
		if len(out) == 0 || out[len(out)-1] != s {
			out = append(out, s)
		}
	}
	return out
}

// === List & Detail builders for Tier 2 diagnostic resources (HPA, PDB, ResourceQuota, LimitRange, Webhooks) ===

func buildHPAList(items []autoscalingv2.HorizontalPodAutoscaler, allNS bool) *ResourceList {
	cols := nsCols(allNS,
		TableColumn{Title: "NAME", Weight: 24, Min: 14},
		TableColumn{Title: "TARGET", Weight: 26, Min: 16},
		TableColumn{Title: "MIN/MAX", Weight: 10, Min: 8},
		TableColumn{Title: "REPLICAS", Weight: 10, Min: 8},
		TableColumn{Title: "CREATED", Weight: 19, Min: 19},
	)
	out := make([]ResourceItem, 0, len(items))
	for _, h := range items {
		minR := int32(1)
		if h.Spec.MinReplicas != nil {
			minR = *h.Spec.MinReplicas
		}
		target := h.Spec.ScaleTargetRef.Kind + "/" + h.Spec.ScaleTargetRef.Name
		status := "Active"
		health := HealthOK
		for _, cond := range h.Status.Conditions {
			if (cond.Type == autoscalingv2.ScalingActive || cond.Type == autoscalingv2.AbleToScale) && cond.Status == corev1.ConditionFalse {
				status = cond.Reason
				health = HealthWarn
			}
		}
		if h.Status.CurrentReplicas >= h.Spec.MaxReplicas && h.Spec.MaxReplicas > 0 {
			status = "MaxedOut"
			health = HealthWarn
		}
		cells := withNS(allNS, h.Namespace, h.Name, target, fmt.Sprintf("%d/%d", minR, h.Spec.MaxReplicas), fmt.Sprintf("%d", h.Status.CurrentReplicas), FormatCreationTime(h.CreationTimestamp.Time))
		out = append(out, ResourceItem{
			Kind:       KindHPAs,
			Namespace:  h.Namespace,
			Name:       h.Name,
			Status:     status,
			Health:     health,
			Cells:      cells,
			SearchText: strings.ToLower(h.Namespace + " " + h.Name + " " + target + " " + status),
			CreatedAt:  h.CreationTimestamp.Time,
		})
	}
	sortResourceItems(out)
	return &ResourceList{Kind: KindHPAs, Columns: cols, Items: out}
}

func buildPDBList(items []policyv1.PodDisruptionBudget, allNS bool) *ResourceList {
	cols := nsCols(allNS,
		TableColumn{Title: "NAME", Weight: 26, Min: 14},
		TableColumn{Title: "ALLOWED", Weight: 9, Min: 7},
		TableColumn{Title: "HEALTHY", Weight: 10, Min: 8},
		TableColumn{Title: "SELECTOR", Weight: 24, Min: 14},
		TableColumn{Title: "CREATED", Weight: 19, Min: 19},
	)
	out := make([]ResourceItem, 0, len(items))
	for _, p := range items {
		health := HealthOK
		status := "Healthy"
		if p.Status.ExpectedPods == 0 {
			status = "NoPods"
			health = HealthWarn
		} else if p.Status.DisruptionsAllowed == 0 {
			status = "Blocking"
			health = HealthError
		}
		sel := metav1.FormatLabelSelector(p.Spec.Selector)
		cells := withNS(allNS, p.Namespace, p.Name, fmt.Sprintf("%d", p.Status.DisruptionsAllowed), fmt.Sprintf("%d/%d", p.Status.CurrentHealthy, p.Status.ExpectedPods), sel, FormatCreationTime(p.CreationTimestamp.Time))
		out = append(out, ResourceItem{
			Kind:       KindPDBs,
			Namespace:  p.Namespace,
			Name:       p.Name,
			Status:     status,
			Health:     health,
			Cells:      cells,
			SearchText: strings.ToLower(p.Namespace + " " + p.Name + " " + status + " " + sel),
			CreatedAt:  p.CreationTimestamp.Time,
		})
	}
	sortResourceItems(out)
	return &ResourceList{Kind: KindPDBs, Columns: cols, Items: out}
}

func buildResourceQuotaList(items []corev1.ResourceQuota, allNS bool) *ResourceList {
	cols := nsCols(allNS,
		TableColumn{Title: "NAME", Weight: 26, Min: 14},
		TableColumn{Title: "RESOURCES", Weight: 40, Min: 20},
		TableColumn{Title: "CREATED", Weight: 19, Min: 19},
	)
	out := make([]ResourceItem, 0, len(items))
	for _, rq := range items {
		var parts []string
		health := HealthOK
		status := "Active"
		for k, hard := range rq.Status.Hard {
			used := rq.Status.Used[k]
			parts = append(parts, fmt.Sprintf("%s:%s/%s", k, used.String(), hard.String()))
			if hard.Value() > 0 {
				pct := float64(used.MilliValue()) * 100 / float64(hard.MilliValue())
				if pct >= 100 {
					health = HealthError
					status = "Exhausted"
				} else if pct >= 85 && health == HealthOK {
					health = HealthWarn
					status = "NearLimit"
				}
			}
		}
		sort.Strings(parts)
		summary := emptyDash(strings.Join(parts, ", "))
		cells := withNS(allNS, rq.Namespace, rq.Name, summary, FormatCreationTime(rq.CreationTimestamp.Time))
		out = append(out, ResourceItem{
			Kind:       KindResourceQuotas,
			Namespace:  rq.Namespace,
			Name:       rq.Name,
			Status:     status,
			Health:     health,
			Cells:      cells,
			SearchText: strings.ToLower(rq.Namespace + " " + rq.Name + " " + summary),
			CreatedAt:  rq.CreationTimestamp.Time,
		})
	}
	sortResourceItems(out)
	return &ResourceList{Kind: KindResourceQuotas, Columns: cols, Items: out}
}

func buildLimitRangeList(items []corev1.LimitRange, allNS bool) *ResourceList {
	cols := nsCols(allNS,
		TableColumn{Title: "NAME", Weight: 30, Min: 16},
		TableColumn{Title: "LIMITS", Weight: 12, Min: 8},
		TableColumn{Title: "CREATED", Weight: 19, Min: 19},
	)
	out := make([]ResourceItem, 0, len(items))
	for _, lr := range items {
		cells := withNS(allNS, lr.Namespace, lr.Name, fmt.Sprintf("%d item(s)", len(lr.Spec.Limits)), FormatCreationTime(lr.CreationTimestamp.Time))
		out = append(out, ResourceItem{
			Kind:       KindLimitRanges,
			Namespace:  lr.Namespace,
			Name:       lr.Name,
			Status:     "Active",
			Health:     HealthOK,
			Cells:      cells,
			SearchText: strings.ToLower(lr.Namespace + " " + lr.Name),
			CreatedAt:  lr.CreationTimestamp.Time,
		})
	}
	sortResourceItems(out)
	return &ResourceList{Kind: KindLimitRanges, Columns: cols, Items: out}
}

func buildMutatingWebhookList(items []admissionv1.MutatingWebhookConfiguration) *ResourceList {
	cols := []TableColumn{
		{Title: "NAME", Weight: 36, Min: 18},
		{Title: "WEBHOOKS", Weight: 10, Min: 8},
		{Title: "CREATED", Weight: 19, Min: 19},
	}
	out := make([]ResourceItem, 0, len(items))
	for _, wh := range items {
		out = append(out, ResourceItem{
			Kind:       KindMutatingWebhooks,
			Name:       wh.Name,
			Status:     fmt.Sprintf("%d webhook(s)", len(wh.Webhooks)),
			Health:     HealthOK,
			Cells:      []string{wh.Name, fmt.Sprintf("%d", len(wh.Webhooks)), FormatCreationTime(wh.CreationTimestamp.Time)},
			SearchText: strings.ToLower(wh.Name),
			CreatedAt:  wh.CreationTimestamp.Time,
		})
	}
	sortResourceItems(out)
	return &ResourceList{Kind: KindMutatingWebhooks, Columns: cols, Items: out}
}

func buildValidatingWebhookList(items []admissionv1.ValidatingWebhookConfiguration) *ResourceList {
	cols := []TableColumn{
		{Title: "NAME", Weight: 36, Min: 18},
		{Title: "WEBHOOKS", Weight: 10, Min: 8},
		{Title: "CREATED", Weight: 19, Min: 19},
	}
	out := make([]ResourceItem, 0, len(items))
	for _, wh := range items {
		out = append(out, ResourceItem{
			Kind:       KindValidatingWebhooks,
			Name:       wh.Name,
			Status:     fmt.Sprintf("%d webhook(s)", len(wh.Webhooks)),
			Health:     HealthOK,
			Cells:      []string{wh.Name, fmt.Sprintf("%d", len(wh.Webhooks)), FormatCreationTime(wh.CreationTimestamp.Time)},
			SearchText: strings.ToLower(wh.Name),
			CreatedAt:  wh.CreationTimestamp.Time,
		})
	}
	sortResourceItems(out)
	return &ResourceList{Kind: KindValidatingWebhooks, Columns: cols, Items: out}
}

func (c *Client) getHPADetail(ctx context.Context, namespace, name string) (*ResourceDetail, error) {
	hpa, err := c.Clientset().AutoscalingV2().HorizontalPodAutoscalers(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	minR := int32(1)
	if hpa.Spec.MinReplicas != nil {
		minR = *hpa.Spec.MinReplicas
	}
	status := fmt.Sprintf("%d/%d replicas", hpa.Status.CurrentReplicas, hpa.Spec.MaxReplicas)
	health := HealthOK
	var condKVs []KeyValue
	for _, cond := range hpa.Status.Conditions {
		lvl := HealthOK
		if (cond.Type == autoscalingv2.ScalingActive || cond.Type == autoscalingv2.AbleToScale) && cond.Status == corev1.ConditionFalse {
			lvl = HealthWarn
			health = HealthWarn
		}
		if cond.Type == autoscalingv2.ScalingLimited && cond.Status == corev1.ConditionTrue {
			lvl = HealthWarn
		}
		condKVs = append(condKVs, KeyValue{
			Key:   string(cond.Type),
			Value: fmt.Sprintf("%s (%s) %s", cond.Status, cond.Reason, cond.Message),
			Level: lvl,
		})
	}
	detail := &ResourceDetail{
		Kind:      KindHPAs,
		Namespace: hpa.Namespace,
		Name:      hpa.Name,
		Status:    status,
		Health:    health,
		RawObject: hpa,
		Sections: []DetailSection{
			{
				Title: "HPA Overview",
				Items: []KeyValue{
					{Key: "Name", Value: hpa.Name},
					{Key: "Namespace", Value: hpa.Namespace},
					{Key: "Target", Value: hpa.Spec.ScaleTargetRef.Kind + "/" + hpa.Spec.ScaleTargetRef.Name},
					{Key: "Min / Max", Value: fmt.Sprintf("%d / %d", minR, hpa.Spec.MaxReplicas)},
					{Key: "Current / Desired", Value: fmt.Sprintf("%d / %d", hpa.Status.CurrentReplicas, hpa.Status.DesiredReplicas), Level: health},
					{Key: "Metrics Specs", Value: fmt.Sprintf("%d", len(hpa.Spec.Metrics))},
					{Key: "Created", Value: formatTimestamp(hpa.CreationTimestamp.Time)},
				},
			},
			buildConditionsSection("Conditions", condKVs),
			buildMapSection("Labels", hpa.Labels),
		},
		Events: c.fetchObjectEvents(ctx, namespace, "HorizontalPodAutoscaler", name),
	}
	if tk, ok := InvolvedKindToResourceKind(hpa.Spec.ScaleTargetRef.Kind); ok {
		detail.Relations = append(detail.Relations, ResourceRef{
			Relation:  "Scale Target",
			Kind:      tk,
			Namespace: hpa.Namespace,
			Name:      hpa.Spec.ScaleTargetRef.Name,
			Status:    status,
			Health:    health,
		})
	}
	return detail, nil
}

func (c *Client) getPDBDetail(ctx context.Context, namespace, name string) (*ResourceDetail, error) {
	pdb, err := c.Clientset().PolicyV1().PodDisruptionBudgets(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	minAvail, maxUnavail := "-", "-"
	if pdb.Spec.MinAvailable != nil {
		minAvail = pdb.Spec.MinAvailable.String()
	}
	if pdb.Spec.MaxUnavailable != nil {
		maxUnavail = pdb.Spec.MaxUnavailable.String()
	}
	health := HealthOK
	status := fmt.Sprintf("Allowed %d", pdb.Status.DisruptionsAllowed)
	if pdb.Status.ExpectedPods == 0 {
		health = HealthWarn
		status = "NoPodsMatched"
	} else if pdb.Status.DisruptionsAllowed == 0 {
		health = HealthError
		status = "BlockingDrain (Allowed=0)"
	}
	detail := &ResourceDetail{
		Kind:      KindPDBs,
		Namespace: pdb.Namespace,
		Name:      pdb.Name,
		Status:    status,
		Health:    health,
		RawObject: pdb,
		Sections: []DetailSection{
			{
				Title: "PDB Overview",
				Items: []KeyValue{
					{Key: "Name", Value: pdb.Name},
					{Key: "Namespace", Value: pdb.Namespace},
					{Key: "MinAvailable", Value: minAvail},
					{Key: "MaxUnavailable", Value: maxUnavail},
					{Key: "DisruptionsAllowed", Value: fmt.Sprintf("%d", pdb.Status.DisruptionsAllowed), Level: health},
					{Key: "Healthy / Expected", Value: fmt.Sprintf("%d / %d (Desired %d)", pdb.Status.CurrentHealthy, pdb.Status.ExpectedPods, pdb.Status.DesiredHealthy)},
					{Key: "Selector", Value: metav1.FormatLabelSelector(pdb.Spec.Selector)},
					{Key: "Created", Value: formatTimestamp(pdb.CreationTimestamp.Time)},
				},
			},
			buildMapSection("Labels", pdb.Labels),
		},
		Events:    c.fetchObjectEvents(ctx, namespace, "PodDisruptionBudget", name),
		Relations: c.findSelectorPodRelations(ctx, namespace, pdb.Spec.Selector),
	}
	return detail, nil
}

func (c *Client) getResourceQuotaDetail(ctx context.Context, namespace, name string) (*ResourceDetail, error) {
	rq, err := c.Clientset().CoreV1().ResourceQuotas(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	health := HealthOK
	status := "Active"
	var resKVs []KeyValue
	var keys []string
	for k := range rq.Status.Hard {
		keys = append(keys, string(k))
	}
	sort.Strings(keys)
	for _, k := range keys {
		rn := corev1.ResourceName(k)
		hard := rq.Status.Hard[rn]
		used := rq.Status.Used[rn]
		lvl := HealthOK
		pctStr := ""
		if hard.MilliValue() > 0 {
			pct := float64(used.MilliValue()) * 100 / float64(hard.MilliValue())
			pctStr = fmt.Sprintf(" (%.0f%%)", pct)
			if pct >= 100 {
				lvl = HealthError
				health = HealthError
				status = "Exhausted"
			} else if pct >= 85 {
				lvl = HealthWarn
				if health == HealthOK {
					health = HealthWarn
					status = "NearLimit"
				}
			}
		}
		resKVs = append(resKVs, KeyValue{
			Key:   k,
			Value: fmt.Sprintf("%s / %s%s", used.String(), hard.String(), pctStr),
			Level: lvl,
		})
	}
	return &ResourceDetail{
		Kind:      KindResourceQuotas,
		Namespace: rq.Namespace,
		Name:      rq.Name,
		Status:    status,
		Health:    health,
		RawObject: rq,
		Sections: []DetailSection{
			{
				Title: "ResourceQuota Info",
				Items: []KeyValue{
					{Key: "Name", Value: rq.Name},
					{Key: "Namespace", Value: rq.Namespace},
					{Key: "Status", Value: status, Level: health},
					{Key: "Created", Value: formatTimestamp(rq.CreationTimestamp.Time)},
				},
			},
			{Title: "Usage vs Hard Limits", Items: resKVs},
		},
		Events: c.fetchObjectEvents(ctx, namespace, "ResourceQuota", name),
	}, nil
}

func (c *Client) getLimitRangeDetail(ctx context.Context, namespace, name string) (*ResourceDetail, error) {
	lr, err := c.Clientset().CoreV1().LimitRanges(namespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	var items []KeyValue
	for i, lim := range lr.Spec.Limits {
		items = append(items, KeyValue{
			Key:   fmt.Sprintf("#%d %s", i+1, lim.Type),
			Value: fmt.Sprintf("Default:%s  DefaultReq:%s  Min:%s  Max:%s", formatResourceList(lim.Default), formatResourceList(lim.DefaultRequest), formatResourceList(lim.Min), formatResourceList(lim.Max)),
		})
	}
	return &ResourceDetail{
		Kind:      KindLimitRanges,
		Namespace: lr.Namespace,
		Name:      lr.Name,
		Status:    "Active",
		Health:    HealthOK,
		RawObject: lr,
		Sections: []DetailSection{
			{
				Title: "LimitRange Info",
				Items: []KeyValue{
					{Key: "Name", Value: lr.Name},
					{Key: "Namespace", Value: lr.Namespace},
					{Key: "Entries", Value: fmt.Sprintf("%d", len(lr.Spec.Limits))},
					{Key: "Created", Value: formatTimestamp(lr.CreationTimestamp.Time)},
				},
			},
			{Title: "Limit Entries", Items: items},
		},
		Events: c.fetchObjectEvents(ctx, namespace, "LimitRange", name),
	}, nil
}

func (c *Client) getMutatingWebhookDetail(ctx context.Context, name string) (*ResourceDetail, error) {
	wh, err := c.Clientset().AdmissionregistrationV1().MutatingWebhookConfigurations().Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	var whItems []KeyValue
	var rels []ResourceRef
	for _, w := range wh.Webhooks {
		fp := "Fail"
		if w.FailurePolicy != nil {
			fp = string(*w.FailurePolicy)
		}
		target := "-"
		if w.ClientConfig.Service != nil {
			s := w.ClientConfig.Service
			target = fmt.Sprintf("svc:%s/%s", s.Namespace, s.Name)
			rels = append(rels, ResourceRef{
				Relation:  "Webhook Service",
				Kind:      KindServices,
				Namespace: s.Namespace,
				Name:      s.Name,
				Status:    "failurePolicy=" + fp,
			})
		} else if w.ClientConfig.URL != nil {
			target = *w.ClientConfig.URL
		}
		whItems = append(whItems, KeyValue{
			Key:   w.Name,
			Value: fmt.Sprintf("failurePolicy=%s  target=%s", fp, target),
		})
	}
	return &ResourceDetail{
		Kind:      KindMutatingWebhooks,
		Name:      wh.Name,
		Status:    fmt.Sprintf("%d webhook(s)", len(wh.Webhooks)),
		Health:    HealthOK,
		RawObject: wh,
		Sections: []DetailSection{
			{
				Title: "MutatingWebhookConfiguration",
				Items: []KeyValue{
					{Key: "Name", Value: wh.Name},
					{Key: "Webhooks", Value: fmt.Sprintf("%d", len(wh.Webhooks))},
					{Key: "Created", Value: formatTimestamp(wh.CreationTimestamp.Time)},
				},
			},
			{Title: "Webhooks", Items: whItems},
		},
		Relations: rels,
	}, nil
}

func (c *Client) getValidatingWebhookDetail(ctx context.Context, name string) (*ResourceDetail, error) {
	wh, err := c.Clientset().AdmissionregistrationV1().ValidatingWebhookConfigurations().Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	var whItems []KeyValue
	var rels []ResourceRef
	for _, w := range wh.Webhooks {
		fp := "Fail"
		if w.FailurePolicy != nil {
			fp = string(*w.FailurePolicy)
		}
		target := "-"
		if w.ClientConfig.Service != nil {
			s := w.ClientConfig.Service
			target = fmt.Sprintf("svc:%s/%s", s.Namespace, s.Name)
			rels = append(rels, ResourceRef{
				Relation:  "Webhook Service",
				Kind:      KindServices,
				Namespace: s.Namespace,
				Name:      s.Name,
				Status:    "failurePolicy=" + fp,
			})
		} else if w.ClientConfig.URL != nil {
			target = *w.ClientConfig.URL
		}
		whItems = append(whItems, KeyValue{
			Key:   w.Name,
			Value: fmt.Sprintf("failurePolicy=%s  target=%s", fp, target),
		})
	}
	return &ResourceDetail{
		Kind:      KindValidatingWebhooks,
		Name:      wh.Name,
		Status:    fmt.Sprintf("%d webhook(s)", len(wh.Webhooks)),
		Health:    HealthOK,
		RawObject: wh,
		Sections: []DetailSection{
			{
				Title: "ValidatingWebhookConfiguration",
				Items: []KeyValue{
					{Key: "Name", Value: wh.Name},
					{Key: "Webhooks", Value: fmt.Sprintf("%d", len(wh.Webhooks))},
					{Key: "Created", Value: formatTimestamp(wh.CreationTimestamp.Time)},
				},
			},
			{Title: "Webhooks", Items: whItems},
		},
		Relations: rels,
	}, nil
}

func formatResourceList(rl corev1.ResourceList) string {
	if len(rl) == 0 {
		return "-"
	}
	var parts []string
	for k, v := range rl {
		parts = append(parts, fmt.Sprintf("%s=%s", k, v.String()))
	}
	sort.Strings(parts)
	return strings.Join(parts, ",")
}
