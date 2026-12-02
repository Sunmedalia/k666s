package k8s

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// NormalizeNamespace translates "all" or "" into metav1.NamespaceAll ("").
func NormalizeNamespace(ns string) string {
	if ns == "" || ns == "all" || ns == "*" {
		return metav1.NamespaceAll
	}
	return ns
}

// FetchSnapshot concurrently fetches key cluster objects for Overview and Diagnostics.
// Individual 403 Forbidden errors are downgraded to snap.Warnings so namespace-scoped users
// can still inspect resources they are authorized to read.
func (c *Client) FetchSnapshot(ctx context.Context, namespace string) (*ClusterSnapshot, error) {
	cs := c.Clientset()
	mc := c.MetricsClient()
	ns := NormalizeNamespace(namespace)

	snap := &ClusterSnapshot{
		FetchedAt:     time.Now(),
		ServerVersion: c.ServerVersion(),
		Namespace:     namespace,
		NodeMetrics:   make(map[string]NodeMetric),
		PodMetrics:    make(map[string]PodMetric),
	}

	var (
		wg             sync.WaitGroup
		mu             sync.Mutex
		fatalErr       error
		firstForbidErr error
		coreSucceeded  int
	)
	recordCoreErr := func(resource string, err error) {
		if err == nil {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if apierrors.IsForbidden(err) {
			snap.Warnings = append(snap.Warnings, fmt.Sprintf("%s: skipped (RBAC forbidden)", resource))
			if firstForbidErr == nil {
				firstForbidErr = err
			}
			return
		}
		if fatalErr == nil {
			fatalErr = err
		}
	}
	recordOptionalErr := func(resource string, err error) {
		if err == nil {
			return
		}
		if apierrors.IsForbidden(err) {
			mu.Lock()
			snap.Warnings = append(snap.Warnings, fmt.Sprintf("%s: skipped (RBAC forbidden)", resource))
			mu.Unlock()
		}
	}

	wg.Add(13)
	go func() {
		defer wg.Done()
		list, err := cs.CoreV1().ServiceAccounts(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			recordOptionalErr("serviceaccounts", err)
			return
		}
		mu.Lock()
		snap.ServiceAccounts = list.Items
		mu.Unlock()
	}()
	go func() {
		defer wg.Done()
		list, err := cs.RbacV1().Roles(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			recordOptionalErr("roles", err)
			return
		}
		mu.Lock()
		snap.Roles = list.Items
		mu.Unlock()
	}()
	go func() {
		defer wg.Done()
		list, err := cs.RbacV1().ClusterRoles().List(ctx, metav1.ListOptions{})
		if err != nil {
			recordOptionalErr("clusterroles", err)
			return
		}
		mu.Lock()
		snap.ClusterRoles = list.Items
		mu.Unlock()
	}()
	go func() {
		defer wg.Done()
		list, err := cs.RbacV1().RoleBindings(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			recordOptionalErr("rolebindings", err)
			return
		}
		mu.Lock()
		snap.RoleBindings = list.Items
		mu.Unlock()
	}()
	go func() {
		defer wg.Done()
		list, err := cs.RbacV1().ClusterRoleBindings().List(ctx, metav1.ListOptions{})
		if err != nil {
			recordOptionalErr("clusterrolebindings", err)
			return
		}
		mu.Lock()
		snap.ClusterRoleBindings = list.Items
		mu.Unlock()
	}()
	go func() {
		defer wg.Done()
		list, err := cs.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
		if err != nil {
			recordCoreErr("nodes", err)
			return
		}
		mu.Lock()
		snap.Nodes = list.Items
		coreSucceeded++
		mu.Unlock()
	}()
	go func() {
		defer wg.Done()
		list, err := cs.CoreV1().Pods(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			recordCoreErr("pods", err)
			return
		}
		mu.Lock()
		snap.Pods = list.Items
		coreSucceeded++
		mu.Unlock()
	}()
	go func() {
		defer wg.Done()
		list, err := cs.AppsV1().Deployments(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			recordCoreErr("deployments", err)
			return
		}
		mu.Lock()
		snap.Deployments = list.Items
		coreSucceeded++
		mu.Unlock()
	}()
	go func() {
		defer wg.Done()
		list, err := cs.AppsV1().StatefulSets(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			recordCoreErr("statefulsets", err)
			return
		}
		mu.Lock()
		snap.StatefulSets = list.Items
		coreSucceeded++
		mu.Unlock()
	}()
	go func() {
		defer wg.Done()
		list, err := cs.AppsV1().DaemonSets(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			recordCoreErr("daemonsets", err)
			return
		}
		mu.Lock()
		snap.DaemonSets = list.Items
		coreSucceeded++
		mu.Unlock()
	}()
	go func() {
		defer wg.Done()
		list, err := cs.CoreV1().Services(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			recordCoreErr("services", err)
			return
		}
		mu.Lock()
		snap.Services = list.Items
		coreSucceeded++
		mu.Unlock()
	}()
	go func() {
		defer wg.Done()
		list, err := cs.CoreV1().Endpoints(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			recordCoreErr("endpoints", err)
			return
		}
		mu.Lock()
		snap.Endpoints = list.Items
		coreSucceeded++
		mu.Unlock()
	}()
	go func() {
		defer wg.Done()
		list, err := cs.CoreV1().Events(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			recordCoreErr("events", err)
			return
		}
		sortEventsDesc(list.Items)
		mu.Lock()
		snap.Events = list.Items
		coreSucceeded++
		mu.Unlock()
	}()

	// Optional metrics (non-fatal if metrics-server is not installed; cached on failure)
	if mc != nil && !c.ShouldSkipMetrics() {
		wg.Add(2)
		go func() {
			defer wg.Done()
			mctx, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			nml, err := mc.MetricsV1beta1().NodeMetricses().List(mctx, metav1.ListOptions{})
			if err != nil {
				if !apierrors.IsForbidden(err) {
					c.MarkMetricsUnavailable(60 * time.Second)
				}
				return
			}
			c.MarkMetricsAvailable()
			mu.Lock()
			snap.HasMetrics = true
			for _, nm := range nml.Items {
				snap.NodeMetrics[nm.Name] = NodeMetric{
					CPUMilli:  nm.Usage.Cpu().MilliValue(),
					MemBytes:  nm.Usage.Memory().Value(),
					Available: true,
				}
			}
			mu.Unlock()
		}()
		go func() {
			defer wg.Done()
			mctx, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			pml, err := mc.MetricsV1beta1().PodMetricses(ns).List(mctx, metav1.ListOptions{})
			if err != nil {
				if !apierrors.IsForbidden(err) {
					c.MarkMetricsUnavailable(60 * time.Second)
				}
				return
			}
			c.MarkMetricsAvailable()
			mu.Lock()
			for _, pm := range pml.Items {
				var cpuM, memB int64
				for _, cont := range pm.Containers {
					cpuM += cont.Usage.Cpu().MilliValue()
					memB += cont.Usage.Memory().Value()
				}
				snap.PodMetrics[pm.Namespace+"/"+pm.Name] = PodMetric{
					CPUMilli:  cpuM,
					MemBytes:  memB,
					Available: true,
				}
			}
			mu.Unlock()
		}()
	}

	wg.Wait()
	sort.Strings(snap.Warnings)
	if fatalErr != nil {
		return nil, fatalErr
	}
	if coreSucceeded == 0 && firstForbidErr != nil {
		return nil, firstForbidErr
	}

	// Populate node capacities onto NodeMetrics
	for _, n := range snap.Nodes {
		nm := snap.NodeMetrics[n.Name]
		nm.CPUCapMilli = n.Status.Capacity.Cpu().MilliValue()
		nm.MemCapBytes = n.Status.Capacity.Memory().Value()
		snap.NodeMetrics[n.Name] = nm
	}
	return snap, nil
}

// BuildListFromSnapshot derives a ResourceList directly from an already-fetched ClusterSnapshot
// for resource kinds included in the snapshot, avoiding duplicate API List calls on refresh ticks.
func BuildListFromSnapshot(snap *ClusterSnapshot, kind ResourceKind, namespace string) (*ResourceList, bool) {
	if snap == nil {
		return nil, false
	}
	ns := NormalizeNamespace(namespace)
	allNS := ns == metav1.NamespaceAll
	// Ensure snapshot namespace scope matches requested scope
	if NormalizeNamespace(snap.Namespace) != ns && kind.IsNamespaced() {
		return nil, false
	}

	switch kind {
	case KindPods:
		return buildPodList(snap.Pods, snap.PodMetrics, allNS), true
	case KindDeployments:
		return buildDeploymentList(snap.Deployments, allNS), true
	case KindStatefulSets:
		return buildStatefulSetList(snap.StatefulSets, allNS), true
	case KindDaemonSets:
		return buildDaemonSetList(snap.DaemonSets, allNS), true
	case KindServices:
		return buildServiceList(snap.Services, snap.Endpoints, allNS), true
	case KindEndpoints:
		return buildEndpointsList(snap.Endpoints, allNS), true
	case KindNodes:
		return buildNodeList(snap.Nodes, snap.NodeMetrics), true
	case KindEvents:
		return buildEventList(snap.Events, allNS), true
	case KindServiceAccounts:
		return buildServiceAccountList(snap.ServiceAccounts, snap.RoleBindings, snap.ClusterRoleBindings, allNS), true
	case KindRoles:
		return buildRoleList(snap.Roles, allNS), true
	case KindClusterRoles:
		return buildClusterRoleList(snap.ClusterRoles), true
	case KindRoleBindings:
		return buildRoleBindingList(snap.RoleBindings, allNS), true
	case KindClusterRoleBindings:
		return buildClusterRoleBindingList(snap.ClusterRoleBindings), true
	default:
		return nil, false
	}
}

// ListResource lists normalized rows for any supported Kubernetes resource kind.
func (c *Client) ListResource(ctx context.Context, kind ResourceKind, namespace string) (*ResourceList, error) {
	cs := c.Clientset()
	ns := NormalizeNamespace(namespace)
	allNS := ns == metav1.NamespaceAll

	switch kind {
	case KindPods:
		return c.listPods(ctx, ns, allNS)
	case KindDeployments:
		list, err := cs.AppsV1().Deployments(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, err
		}
		return buildDeploymentList(list.Items, allNS), nil
	case KindStatefulSets:
		list, err := cs.AppsV1().StatefulSets(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, err
		}
		return buildStatefulSetList(list.Items, allNS), nil
	case KindDaemonSets:
		list, err := cs.AppsV1().DaemonSets(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, err
		}
		return buildDaemonSetList(list.Items, allNS), nil
	case KindJobs:
		list, err := cs.BatchV1().Jobs(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, err
		}
		return buildJobList(list.Items, allNS), nil
	case KindCronJobs:
		list, err := cs.BatchV1().CronJobs(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, err
		}
		return buildCronJobList(list.Items, allNS), nil
	case KindServices:
		svcs, err := cs.CoreV1().Services(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, err
		}
		eps, _ := cs.CoreV1().Endpoints(ns).List(ctx, metav1.ListOptions{})
		var epItems []corev1.Endpoints
		if eps != nil {
			epItems = eps.Items
		}
		return buildServiceList(svcs.Items, epItems, allNS), nil
	case KindIngresses:
		list, err := cs.NetworkingV1().Ingresses(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, err
		}
		return buildIngressList(list.Items, allNS), nil
	case KindEndpoints:
		list, err := cs.CoreV1().Endpoints(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, err
		}
		return buildEndpointsList(list.Items, allNS), nil
	case KindNetworkPolicies:
		list, err := cs.NetworkingV1().NetworkPolicies(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, err
		}
		return buildNetPolList(list.Items, allNS), nil
	case KindConfigMaps:
		list, err := cs.CoreV1().ConfigMaps(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, err
		}
		return buildConfigMapList(list.Items, allNS), nil
	case KindSecrets:
		list, err := cs.CoreV1().Secrets(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, err
		}
		return buildSecretList(list.Items, allNS), nil
	case KindPVCs:
		list, err := cs.CoreV1().PersistentVolumeClaims(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, err
		}
		return buildPVCList(list.Items, allNS), nil
	case KindPVs:
		list, err := cs.CoreV1().PersistentVolumes().List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, err
		}
		return buildPVList(list.Items), nil
	case KindStorageClasses:
		list, err := cs.StorageV1().StorageClasses().List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, err
		}
		return buildStorageClassList(list.Items), nil
	case KindNodes:
		return c.listNodes(ctx)
	case KindNamespaces:
		list, err := cs.CoreV1().Namespaces().List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, err
		}
		return buildNamespaceList(list.Items), nil
	case KindEvents:
		list, err := cs.CoreV1().Events(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, err
		}
		return buildEventList(list.Items, allNS), nil
	case KindServiceAccounts:
		return c.listServiceAccounts(ctx, ns, allNS)
	case KindRoles:
		list, err := cs.RbacV1().Roles(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, err
		}
		return buildRoleList(list.Items, allNS), nil
	case KindClusterRoles:
		list, err := cs.RbacV1().ClusterRoles().List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, err
		}
		return buildClusterRoleList(list.Items), nil
	case KindRoleBindings:
		list, err := cs.RbacV1().RoleBindings(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, err
		}
		return buildRoleBindingList(list.Items, allNS), nil
	case KindClusterRoleBindings:
		list, err := cs.RbacV1().ClusterRoleBindings().List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, err
		}
		return buildClusterRoleBindingList(list.Items), nil
	case KindHPAs:
		list, err := cs.AutoscalingV2().HorizontalPodAutoscalers(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, err
		}
		return buildHPAList(list.Items, allNS), nil
	case KindPDBs:
		list, err := cs.PolicyV1().PodDisruptionBudgets(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, err
		}
		return buildPDBList(list.Items, allNS), nil
	case KindResourceQuotas:
		list, err := cs.CoreV1().ResourceQuotas(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, err
		}
		return buildResourceQuotaList(list.Items, allNS), nil
	case KindLimitRanges:
		list, err := cs.CoreV1().LimitRanges(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, err
		}
		return buildLimitRangeList(list.Items, allNS), nil
	case KindMutatingWebhooks:
		list, err := cs.AdmissionregistrationV1().MutatingWebhookConfigurations().List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, err
		}
		return buildMutatingWebhookList(list.Items), nil
	case KindValidatingWebhooks:
		list, err := cs.AdmissionregistrationV1().ValidatingWebhookConfigurations().List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, err
		}
		return buildValidatingWebhookList(list.Items), nil
	default:
		return nil, fmt.Errorf("unsupported resource kind: %s", kind)
	}
}

// PodStatusSummary computes kubectl-equivalent ready count, restarts, status text, and health level.
func PodStatusSummary(p *corev1.Pod) (ready int, total int, restarts int32, status string, health HealthLevel) {
	total = len(p.Spec.Containers)
	status = string(p.Status.Phase)
	if p.Status.Reason != "" {
		status = p.Status.Reason
	}

	// Init containers check
	for i, ic := range p.Status.InitContainerStatuses {
		restarts += ic.RestartCount
		switch {
		case ic.State.Terminated != nil && ic.State.Terminated.ExitCode == 0:
			continue
		case ic.State.Terminated != nil:
			if ic.State.Terminated.Reason != "" {
				status = "Init:" + ic.State.Terminated.Reason
			} else {
				status = fmt.Sprintf("Init:ExitCode:%d", ic.State.Terminated.ExitCode)
			}
			health = HealthError
			return
		case ic.State.Waiting != nil && ic.State.Waiting.Reason != "" && ic.State.Waiting.Reason != "PodInitializing":
			status = "Init:" + ic.State.Waiting.Reason
			health = HealthError
			return
		default:
			status = fmt.Sprintf("Init:%d/%d", i, len(p.Spec.InitContainers))
			health = HealthWarn
			return
		}
	}

	hasRunning := false
	for _, cs := range p.Status.ContainerStatuses {
		restarts += cs.RestartCount
		if cs.Ready {
			ready++
		}
		if cs.State.Waiting != nil && cs.State.Waiting.Reason != "" {
			status = cs.State.Waiting.Reason
		} else if cs.State.Terminated != nil && cs.State.Terminated.Reason != "" {
			status = cs.State.Terminated.Reason
		} else if cs.State.Terminated != nil && cs.State.Terminated.ExitCode != 0 {
			status = fmt.Sprintf("ExitCode:%d", cs.State.Terminated.ExitCode)
		} else if cs.Ready && cs.State.Running != nil {
			hasRunning = true
		}
	}

	if p.DeletionTimestamp != nil {
		status = "Terminating"
		health = HealthWarn
		return
	}

	switch status {
	case "Running":
		if ready == total && total > 0 {
			health = HealthOK
		} else {
			health = HealthWarn
		}
	case "Succeeded", "Completed":
		health = HealthMuted
	case "Pending", "ContainerCreating", "PodInitializing":
		health = HealthWarn
	default:
		if hasRunning && ready == total {
			health = HealthOK
		} else {
			health = HealthError
		}
	}
	return
}

// NodeStatusSummary returns concise node status and health level.
func NodeStatusSummary(n *corev1.Node) (string, HealthLevel) {
	status := "Unknown"
	health := HealthWarn
	for _, cond := range n.Status.Conditions {
		if cond.Type == corev1.NodeReady {
			if cond.Status == corev1.ConditionTrue {
				status = "Ready"
				health = HealthOK
			} else {
				status = "NotReady"
				health = HealthError
			}
			break
		}
	}
	if n.Spec.Unschedulable {
		status += ",SchedulingDisabled"
		if health == HealthOK {
			health = HealthWarn
		}
	}
	// Check pressure conditions
	for _, cond := range n.Status.Conditions {
		if cond.Type != corev1.NodeReady && cond.Status == corev1.ConditionTrue {
			if health == HealthOK {
				health = HealthWarn
			}
		}
	}
	return status, health
}

// NodeRoles returns comma-separated roles extracted from node labels.
func NodeRoles(n *corev1.Node) string {
	var roles []string
	for k := range n.Labels {
		if strings.HasPrefix(k, "node-role.kubernetes.io/") {
			r := strings.TrimPrefix(k, "node-role.kubernetes.io/")
			if r != "" {
				roles = append(roles, r)
			}
		}
	}
	sort.Strings(roles)
	if len(roles) == 0 {
		return "<none>"
	}
	return strings.Join(roles, ",")
}

// NodeInternalIP returns the node's InternalIP address.
func NodeInternalIP(n *corev1.Node) string {
	for _, a := range n.Status.Addresses {
		if a.Type == corev1.NodeInternalIP {
			return a.Address
		}
	}
	return "-"
}

// EventTime extracts the most accurate recent timestamp for a Kubernetes Event.
func EventTime(ev *corev1.Event) time.Time {
	if !ev.LastTimestamp.IsZero() {
		return ev.LastTimestamp.Time
	}
	if !ev.EventTime.IsZero() {
		return ev.EventTime.Time
	}
	return ev.CreationTimestamp.Time
}

func sortEventsDesc(events []corev1.Event) {
	sort.Slice(events, func(i, j int) bool {
		return EventTime(&events[i]).After(EventTime(&events[j]))
	})
}

func sortResourceItems(items []ResourceItem) {
	sort.Slice(items, func(i, j int) bool {
		if items[i].Namespace != items[j].Namespace {
			return items[i].Namespace < items[j].Namespace
		}
		return items[i].Name < items[j].Name
	})
}

func qtyOrDash(rl corev1.ResourceList, name corev1.ResourceName) string {
	if rl == nil {
		return "-"
	}
	if q, ok := rl[name]; ok {
		return q.String()
	}
	return "-"
}

func emptyDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func formatTimestamp(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return fmt.Sprintf("%s (%s ago)", t.Local().Format("2006-01-02 15:04:05"), ShortAge(t))
}

func isSevereReason(reason string) bool {
	r := strings.ToLower(reason)
	return strings.Contains(r, "fail") || strings.Contains(r, "backoff") || strings.Contains(r, "oom") || strings.Contains(r, "kill") || strings.Contains(r, "unhealthy") || strings.Contains(r, "err")
}

func maxInt32(a, b int32) int32 {
	if a > b {
		return a
	}
	return b
}

// FormatCreationTime formats creationTimestamp cleanly as YYYY-MM-DD HH:MM:SS for tables.
func FormatCreationTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Local().Format("2006-01-02 15:04:05")
}

// ShortAge formats elapsed time since t concisely.
func ShortAge(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return ShortDuration(time.Since(t))
}

// ShortDuration formats a duration concisely (e.g. 12s, 5m, 3h, 4d).
func ShortDuration(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd", int(d.Hours()/24))
	}
}

// FormatCPU formats millicores cleanly.
func FormatCPU(milli int64) string {
	if milli >= 1000 && milli%1000 == 0 {
		return fmt.Sprintf("%d", milli/1000)
	}
	if milli >= 1000 {
		return fmt.Sprintf("%.1f", float64(milli)/1000.0)
	}
	return fmt.Sprintf("%dm", milli)
}

// FormatMem formats bytes cleanly in Mi/Gi.
func FormatMem(bytes int64) string {
	const (
		ki = 1024
		mi = 1024 * ki
		gi = 1024 * mi
	)
	switch {
	case bytes >= gi:
		return fmt.Sprintf("%.1fGi", float64(bytes)/float64(gi))
	case bytes >= mi:
		return fmt.Sprintf("%dMi", bytes/mi)
	case bytes >= ki:
		return fmt.Sprintf("%dKi", bytes/ki)
	default:
		return fmt.Sprintf("%dB", bytes)
	}
}
