package k8s

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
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

func (c *Client) listPods(ctx context.Context, ns string, allNS bool) (*ResourceList, error) {
	list, err := c.Clientset().CoreV1().Pods(ns).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	podMetrics := map[string]PodMetric{}
	if mc := c.MetricsClient(); mc != nil && !c.ShouldSkipMetrics() {
		mctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		defer cancel()
		if pml, merr := mc.MetricsV1beta1().PodMetricses(ns).List(mctx, metav1.ListOptions{}); merr == nil {
			c.MarkMetricsAvailable()
			for _, pm := range pml.Items {
				var cpuM, memB int64
				for _, cont := range pm.Containers {
					cpuM += cont.Usage.Cpu().MilliValue()
					memB += cont.Usage.Memory().Value()
				}
				podMetrics[pm.Namespace+"/"+pm.Name] = PodMetric{CPUMilli: cpuM, MemBytes: memB, Available: true}
			}
		} else if !apierrors.IsForbidden(merr) {
			c.MarkMetricsUnavailable(60 * time.Second)
		}
	}
	return buildPodList(list.Items, podMetrics, allNS), nil
}

func buildPodList(pods []corev1.Pod, podMetrics map[string]PodMetric, allNS bool) *ResourceList {
	cols := []TableColumn{}
	if allNS {
		cols = append(cols, TableColumn{Title: "NAMESPACE", Weight: 14, Min: 10})
	}
	cols = append(cols,
		TableColumn{Title: "NAME", Weight: 30, Min: 18},
		TableColumn{Title: "READY", Weight: 7, Min: 6},
		TableColumn{Title: "STATUS", Weight: 16, Min: 10},
		TableColumn{Title: "RESTARTS", Weight: 9, Min: 8},
		TableColumn{Title: "IP", Weight: 14, Min: 11},
		TableColumn{Title: "NODE", Weight: 14, Min: 10},
		TableColumn{Title: "CREATED", Weight: 19, Min: 19},
	)
	if len(podMetrics) > 0 {
		cols = append(cols, TableColumn{Title: "CPU/MEM", Weight: 14, Min: 12})
	}

	items := make([]ResourceItem, 0, len(pods))
	for _, p := range pods {
		readyCnt, totalCnt, restarts, status, health := PodStatusSummary(&p)
		cells := []string{}
		if allNS {
			cells = append(cells, p.Namespace)
		}
		cells = append(cells,
			p.Name,
			fmt.Sprintf("%d/%d", readyCnt, totalCnt),
			status,
			fmt.Sprintf("%d", restarts),
			emptyDash(p.Status.PodIP),
			emptyDash(p.Spec.NodeName),
			FormatCreationTime(p.CreationTimestamp.Time),
		)
		if len(podMetrics) > 0 {
			if pm, ok := podMetrics[p.Namespace+"/"+p.Name]; ok && pm.Available {
				cells = append(cells, fmt.Sprintf("%s/%s", FormatCPU(pm.CPUMilli), FormatMem(pm.MemBytes)))
			} else {
				cells = append(cells, "-")
			}
		}
		items = append(items, ResourceItem{
			Kind:       KindPods,
			Namespace:  p.Namespace,
			Name:       p.Name,
			Status:     status,
			Health:     health,
			Cells:      cells,
			SearchText: strings.ToLower(p.Namespace + " " + p.Name + " " + status + " " + p.Spec.NodeName + " " + p.Status.PodIP),
			CreatedAt:  p.CreationTimestamp.Time,
		})
	}
	sortResourceItems(items)
	return &ResourceList{Kind: KindPods, Columns: cols, Items: items}
}

func (c *Client) listNodes(ctx context.Context) (*ResourceList, error) {
	list, err := c.Clientset().CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	nodeMetrics := map[string]NodeMetric{}
	if mc := c.MetricsClient(); mc != nil && !c.ShouldSkipMetrics() {
		mctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		defer cancel()
		if nml, merr := mc.MetricsV1beta1().NodeMetricses().List(mctx, metav1.ListOptions{}); merr == nil {
			c.MarkMetricsAvailable()
			for _, nm := range nml.Items {
				nodeMetrics[nm.Name] = NodeMetric{
					CPUMilli:  nm.Usage.Cpu().MilliValue(),
					MemBytes:  nm.Usage.Memory().Value(),
					Available: true,
				}
			}
		} else if !apierrors.IsForbidden(merr) {
			c.MarkMetricsUnavailable(60 * time.Second)
		}
	}
	return buildNodeList(list.Items, nodeMetrics), nil
}

func buildNodeList(nodes []corev1.Node, nodeMetrics map[string]NodeMetric) *ResourceList {
	cols := []TableColumn{
		{Title: "NAME", Weight: 18, Min: 12},
		{Title: "STATUS", Weight: 16, Min: 10},
		{Title: "ROLES", Weight: 16, Min: 10},
		{Title: "VERSION", Weight: 11, Min: 9},
		{Title: "INTERNAL-IP", Weight: 15, Min: 12},
		{Title: "CPU/MEM", Weight: 18, Min: 14},
		{Title: "CREATED", Weight: 19, Min: 19},
	}

	items := make([]ResourceItem, 0, len(nodes))
	for _, n := range nodes {
		status, health := NodeStatusSummary(&n)
		roles := NodeRoles(&n)
		ip := NodeInternalIP(&n)
		capCPU := n.Status.Capacity.Cpu().MilliValue()
		capMem := n.Status.Capacity.Memory().Value()
		resStr := fmt.Sprintf("%s / %s", FormatCPU(capCPU), FormatMem(capMem))
		if nm, ok := nodeMetrics[n.Name]; ok && nm.Available {
			resStr = fmt.Sprintf("%s/%s %s/%s", FormatCPU(nm.CPUMilli), FormatCPU(capCPU), FormatMem(nm.MemBytes), FormatMem(capMem))
		}
		items = append(items, ResourceItem{
			Kind:       KindNodes,
			Name:       n.Name,
			Status:     status,
			Health:     health,
			Cells:      []string{n.Name, status, roles, n.Status.NodeInfo.KubeletVersion, ip, resStr, FormatCreationTime(n.CreationTimestamp.Time)},
			SearchText: strings.ToLower(n.Name + " " + status + " " + roles + " " + ip),
			CreatedAt:  n.CreationTimestamp.Time,
		})
	}
	sortResourceItems(items)
	return &ResourceList{Kind: KindNodes, Columns: cols, Items: items}
}

func buildDeploymentList(deps []appsv1.Deployment, allNS bool) *ResourceList {
	cols := nsCols(allNS,
		TableColumn{Title: "NAME", Weight: 28, Min: 16},
		TableColumn{Title: "READY", Weight: 9, Min: 7},
		TableColumn{Title: "UP-TO-DATE", Weight: 11, Min: 8},
		TableColumn{Title: "AVAILABLE", Weight: 10, Min: 8},
		TableColumn{Title: "IMAGES", Weight: 24, Min: 14},
		TableColumn{Title: "CREATED", Weight: 19, Min: 19},
	)
	items := make([]ResourceItem, 0, len(deps))
	for _, d := range deps {
		desired := int32(1)
		if d.Spec.Replicas != nil {
			desired = *d.Spec.Replicas
		}
		health := HealthOK
		status := "Ready"
		if d.Status.ReadyReplicas < desired {
			health = HealthWarn
			status = fmt.Sprintf("Degraded(%d/%d)", d.Status.ReadyReplicas, desired)
			if d.Status.ReadyReplicas == 0 && desired > 0 {
				health = HealthError
			}
		} else if desired == 0 {
			health = HealthMuted
			status = "ScaledTo0"
		}
		imgs := firstImages(d.Spec.Template.Spec.Containers)
		cells := withNS(allNS, d.Namespace, d.Name,
			fmt.Sprintf("%d/%d", d.Status.ReadyReplicas, desired),
			fmt.Sprintf("%d", d.Status.UpdatedReplicas),
			fmt.Sprintf("%d", d.Status.AvailableReplicas),
			imgs,
			FormatCreationTime(d.CreationTimestamp.Time),
		)
		items = append(items, ResourceItem{
			Kind:       KindDeployments,
			Namespace:  d.Namespace,
			Name:       d.Name,
			Status:     status,
			Health:     health,
			Cells:      cells,
			SearchText: strings.ToLower(d.Namespace + " " + d.Name + " " + imgs + " " + status),
			CreatedAt:  d.CreationTimestamp.Time,
		})
	}
	sortResourceItems(items)
	return &ResourceList{Kind: KindDeployments, Columns: cols, Items: items}
}

func buildStatefulSetList(sets []appsv1.StatefulSet, allNS bool) *ResourceList {
	cols := nsCols(allNS,
		TableColumn{Title: "NAME", Weight: 28, Min: 16},
		TableColumn{Title: "READY", Weight: 9, Min: 7},
		TableColumn{Title: "SERVICE", Weight: 18, Min: 10},
		TableColumn{Title: "IMAGES", Weight: 24, Min: 14},
		TableColumn{Title: "CREATED", Weight: 19, Min: 19},
	)
	items := make([]ResourceItem, 0, len(sets))
	for _, s := range sets {
		desired := int32(1)
		if s.Spec.Replicas != nil {
			desired = *s.Spec.Replicas
		}
		health := HealthOK
		status := "Ready"
		if s.Status.ReadyReplicas < desired {
			health = HealthWarn
			status = fmt.Sprintf("Degraded(%d/%d)", s.Status.ReadyReplicas, desired)
			if s.Status.ReadyReplicas == 0 && desired > 0 {
				health = HealthError
			}
		}
		imgs := firstImages(s.Spec.Template.Spec.Containers)
		cells := withNS(allNS, s.Namespace, s.Name,
			fmt.Sprintf("%d/%d", s.Status.ReadyReplicas, desired),
			emptyDash(s.Spec.ServiceName),
			imgs,
			FormatCreationTime(s.CreationTimestamp.Time),
		)
		items = append(items, ResourceItem{
			Kind:       KindStatefulSets,
			Namespace:  s.Namespace,
			Name:       s.Name,
			Status:     status,
			Health:     health,
			Cells:      cells,
			SearchText: strings.ToLower(s.Namespace + " " + s.Name + " " + imgs),
			CreatedAt:  s.CreationTimestamp.Time,
		})
	}
	sortResourceItems(items)
	return &ResourceList{Kind: KindStatefulSets, Columns: cols, Items: items}
}

func buildDaemonSetList(sets []appsv1.DaemonSet, allNS bool) *ResourceList {
	cols := nsCols(allNS,
		TableColumn{Title: "NAME", Weight: 26, Min: 16},
		TableColumn{Title: "DESIRED", Weight: 8, Min: 7},
		TableColumn{Title: "READY", Weight: 8, Min: 6},
		TableColumn{Title: "AVAILABLE", Weight: 10, Min: 8},
		TableColumn{Title: "IMAGES", Weight: 26, Min: 14},
		TableColumn{Title: "CREATED", Weight: 19, Min: 19},
	)
	items := make([]ResourceItem, 0, len(sets))
	for _, d := range sets {
		health := HealthOK
		status := "Ready"
		if d.Status.NumberReady < d.Status.DesiredNumberScheduled {
			health = HealthWarn
			status = fmt.Sprintf("Degraded(%d/%d)", d.Status.NumberReady, d.Status.DesiredNumberScheduled)
			if d.Status.NumberReady == 0 && d.Status.DesiredNumberScheduled > 0 {
				health = HealthError
			}
		}
		imgs := firstImages(d.Spec.Template.Spec.Containers)
		cells := withNS(allNS, d.Namespace, d.Name,
			fmt.Sprintf("%d", d.Status.DesiredNumberScheduled),
			fmt.Sprintf("%d", d.Status.NumberReady),
			fmt.Sprintf("%d", d.Status.NumberAvailable),
			imgs,
			FormatCreationTime(d.CreationTimestamp.Time),
		)
		items = append(items, ResourceItem{
			Kind:       KindDaemonSets,
			Namespace:  d.Namespace,
			Name:       d.Name,
			Status:     status,
			Health:     health,
			Cells:      cells,
			SearchText: strings.ToLower(d.Namespace + " " + d.Name + " " + imgs),
			CreatedAt:  d.CreationTimestamp.Time,
		})
	}
	sortResourceItems(items)
	return &ResourceList{Kind: KindDaemonSets, Columns: cols, Items: items}
}

func buildJobList(jobs []batchv1.Job, allNS bool) *ResourceList {
	cols := nsCols(allNS,
		TableColumn{Title: "NAME", Weight: 30, Min: 16},
		TableColumn{Title: "COMPLETIONS", Weight: 12, Min: 10},
		TableColumn{Title: "STATUS", Weight: 12, Min: 9},
		TableColumn{Title: "DURATION", Weight: 10, Min: 8},
		TableColumn{Title: "CREATED", Weight: 19, Min: 19},
	)
	items := make([]ResourceItem, 0, len(jobs))
	for _, j := range jobs {
		comp := int32(1)
		if j.Spec.Completions != nil {
			comp = *j.Spec.Completions
		}
		status := "Running"
		health := HealthWarn
		if j.Status.Succeeded >= comp {
			status = "Complete"
			health = HealthOK
		} else if j.Status.Failed > 0 {
			status = fmt.Sprintf("Failed(%d)", j.Status.Failed)
			health = HealthError
		}
		dur := "-"
		if j.Status.StartTime != nil {
			end := time.Now()
			if j.Status.CompletionTime != nil {
				end = j.Status.CompletionTime.Time
			}
			dur = ShortDuration(end.Sub(j.Status.StartTime.Time))
		}
		cells := withNS(allNS, j.Namespace, j.Name,
			fmt.Sprintf("%d/%d", j.Status.Succeeded, comp),
			status,
			dur,
			FormatCreationTime(j.CreationTimestamp.Time),
		)
		items = append(items, ResourceItem{
			Kind:       KindJobs,
			Namespace:  j.Namespace,
			Name:       j.Name,
			Status:     status,
			Health:     health,
			Cells:      cells,
			SearchText: strings.ToLower(j.Namespace + " " + j.Name + " " + status),
			CreatedAt:  j.CreationTimestamp.Time,
		})
	}
	sortResourceItems(items)
	return &ResourceList{Kind: KindJobs, Columns: cols, Items: items}
}

func buildCronJobList(cjs []batchv1.CronJob, allNS bool) *ResourceList {
	cols := nsCols(allNS,
		TableColumn{Title: "NAME", Weight: 26, Min: 16},
		TableColumn{Title: "SCHEDULE", Weight: 16, Min: 12},
		TableColumn{Title: "SUSPEND", Weight: 9, Min: 7},
		TableColumn{Title: "ACTIVE", Weight: 8, Min: 6},
		TableColumn{Title: "LAST-RUN", Weight: 10, Min: 8},
		TableColumn{Title: "CREATED", Weight: 19, Min: 19},
	)
	items := make([]ResourceItem, 0, len(cjs))
	for _, cj := range cjs {
		susp := cj.Spec.Suspend != nil && *cj.Spec.Suspend
		status := "Active"
		health := HealthOK
		if susp {
			status = "Suspended"
			health = HealthMuted
		}
		lastRun := "-"
		if cj.Status.LastScheduleTime != nil {
			lastRun = ShortAge(cj.Status.LastScheduleTime.Time)
		}
		cells := withNS(allNS, cj.Namespace, cj.Name,
			cj.Spec.Schedule,
			fmt.Sprintf("%v", susp),
			fmt.Sprintf("%d", len(cj.Status.Active)),
			lastRun,
			FormatCreationTime(cj.CreationTimestamp.Time),
		)
		items = append(items, ResourceItem{
			Kind:       KindCronJobs,
			Namespace:  cj.Namespace,
			Name:       cj.Name,
			Status:     status,
			Health:     health,
			Cells:      cells,
			SearchText: strings.ToLower(cj.Namespace + " " + cj.Name + " " + cj.Spec.Schedule),
			CreatedAt:  cj.CreationTimestamp.Time,
		})
	}
	sortResourceItems(items)
	return &ResourceList{Kind: KindCronJobs, Columns: cols, Items: items}
}

func buildServiceList(svcs []corev1.Service, eps []corev1.Endpoints, allNS bool) *ResourceList {
	epCount := map[string]int{}
	for _, ep := range eps {
		cnt := 0
		for _, sub := range ep.Subsets {
			cnt += len(sub.Addresses)
		}
		epCount[ep.Namespace+"/"+ep.Name] = cnt
	}

	cols := nsCols(allNS,
		TableColumn{Title: "NAME", Weight: 24, Min: 14},
		TableColumn{Title: "TYPE", Weight: 12, Min: 10},
		TableColumn{Title: "CLUSTER-IP", Weight: 15, Min: 12},
		TableColumn{Title: "PORTS", Weight: 20, Min: 12},
		TableColumn{Title: "ENDPOINTS", Weight: 10, Min: 9},
		TableColumn{Title: "CREATED", Weight: 19, Min: 19},
	)
	items := make([]ResourceItem, 0, len(svcs))
	for _, s := range svcs {
		ports := formatServicePorts(s.Spec.Ports)
		cnt := epCount[s.Namespace+"/"+s.Name]
		epStr := fmt.Sprintf("%d", cnt)
		health := HealthOK
		status := "Ready"
		if s.Spec.Type != corev1.ServiceTypeExternalName && len(s.Spec.Selector) > 0 && cnt == 0 {
			health = HealthWarn
			status = "NoEndpoints"
			epStr = "0 (!)"
		}
		cells := withNS(allNS, s.Namespace, s.Name,
			string(s.Spec.Type),
			emptyDash(s.Spec.ClusterIP),
			ports,
			epStr,
			FormatCreationTime(s.CreationTimestamp.Time),
		)
		items = append(items, ResourceItem{
			Kind:       KindServices,
			Namespace:  s.Namespace,
			Name:       s.Name,
			Status:     status,
			Health:     health,
			Cells:      cells,
			SearchText: strings.ToLower(s.Namespace + " " + s.Name + " " + s.Spec.ClusterIP + " " + ports),
			CreatedAt:  s.CreationTimestamp.Time,
		})
	}
	sortResourceItems(items)
	return &ResourceList{Kind: KindServices, Columns: cols, Items: items}
}

func buildIngressList(ings []networkingv1.Ingress, allNS bool) *ResourceList {
	cols := nsCols(allNS,
		TableColumn{Title: "NAME", Weight: 24, Min: 14},
		TableColumn{Title: "CLASS", Weight: 12, Min: 8},
		TableColumn{Title: "HOSTS", Weight: 26, Min: 14},
		TableColumn{Title: "ADDRESS", Weight: 16, Min: 10},
		TableColumn{Title: "CREATED", Weight: 19, Min: 19},
	)
	items := make([]ResourceItem, 0, len(ings))
	for _, ing := range ings {
		cls := "-"
		if ing.Spec.IngressClassName != nil {
			cls = *ing.Spec.IngressClassName
		}
		var hosts []string
		for _, r := range ing.Spec.Rules {
			if r.Host != "" {
				hosts = append(hosts, r.Host)
			} else {
				hosts = append(hosts, "*")
			}
		}
		var addrs []string
		for _, lb := range ing.Status.LoadBalancer.Ingress {
			if lb.IP != "" {
				addrs = append(addrs, lb.IP)
			} else if lb.Hostname != "" {
				addrs = append(addrs, lb.Hostname)
			}
		}
		hostStr := emptyDash(strings.Join(hosts, ","))
		addrStr := emptyDash(strings.Join(addrs, ","))
		cells := withNS(allNS, ing.Namespace, ing.Name, cls, hostStr, addrStr, FormatCreationTime(ing.CreationTimestamp.Time))
		items = append(items, ResourceItem{
			Kind:       KindIngresses,
			Namespace:  ing.Namespace,
			Name:       ing.Name,
			Status:     "Active",
			Health:     HealthOK,
			Cells:      cells,
			SearchText: strings.ToLower(ing.Namespace + " " + ing.Name + " " + hostStr + " " + addrStr),
			CreatedAt:  ing.CreationTimestamp.Time,
		})
	}
	sortResourceItems(items)
	return &ResourceList{Kind: KindIngresses, Columns: cols, Items: items}
}

func buildEndpointsList(eps []corev1.Endpoints, allNS bool) *ResourceList {
	cols := nsCols(allNS,
		TableColumn{Title: "NAME", Weight: 26, Min: 14},
		TableColumn{Title: "READY", Weight: 8, Min: 6},
		TableColumn{Title: "NOT-READY", Weight: 10, Min: 9},
		TableColumn{Title: "ADDRESSES", Weight: 32, Min: 16},
		TableColumn{Title: "CREATED", Weight: 19, Min: 19},
	)
	items := make([]ResourceItem, 0, len(eps))
	for _, ep := range eps {
		ready, notReady, addrs := summarizeEndpoints(&ep)
		health := HealthOK
		status := "Ready"
		if ready == 0 {
			health = HealthWarn
			status = "Empty"
		}
		addrStr := emptyDash(strings.Join(addrs, ", "))
		cells := withNS(allNS, ep.Namespace, ep.Name, fmt.Sprintf("%d", ready), fmt.Sprintf("%d", notReady), addrStr, FormatCreationTime(ep.CreationTimestamp.Time))
		items = append(items, ResourceItem{
			Kind:       KindEndpoints,
			Namespace:  ep.Namespace,
			Name:       ep.Name,
			Status:     status,
			Health:     health,
			Cells:      cells,
			SearchText: strings.ToLower(ep.Namespace + " " + ep.Name + " " + addrStr),
			CreatedAt:  ep.CreationTimestamp.Time,
		})
	}
	sortResourceItems(items)
	return &ResourceList{Kind: KindEndpoints, Columns: cols, Items: items}
}

func buildNetPolList(nps []networkingv1.NetworkPolicy, allNS bool) *ResourceList {
	cols := nsCols(allNS,
		TableColumn{Title: "NAME", Weight: 26, Min: 16},
		TableColumn{Title: "POD-SELECTOR", Weight: 28, Min: 14},
		TableColumn{Title: "POLICY-TYPES", Weight: 18, Min: 12},
		TableColumn{Title: "CREATED", Weight: 19, Min: 19},
	)
	items := make([]ResourceItem, 0, len(nps))
	for _, np := range nps {
		sel := metav1.FormatLabelSelector(&np.Spec.PodSelector)
		var pts []string
		for _, pt := range np.Spec.PolicyTypes {
			pts = append(pts, string(pt))
		}
		cells := withNS(allNS, np.Namespace, np.Name, sel, emptyDash(strings.Join(pts, ",")), FormatCreationTime(np.CreationTimestamp.Time))
		items = append(items, ResourceItem{
			Kind:       KindNetworkPolicies,
			Namespace:  np.Namespace,
			Name:       np.Name,
			Status:     "Active",
			Health:     HealthOK,
			Cells:      cells,
			SearchText: strings.ToLower(np.Namespace + " " + np.Name + " " + sel),
			CreatedAt:  np.CreationTimestamp.Time,
		})
	}
	sortResourceItems(items)
	return &ResourceList{Kind: KindNetworkPolicies, Columns: cols, Items: items}
}

func buildConfigMapList(cms []corev1.ConfigMap, allNS bool) *ResourceList {
	cols := nsCols(allNS,
		TableColumn{Title: "NAME", Weight: 34, Min: 18},
		TableColumn{Title: "KEYS", Weight: 8, Min: 6},
		TableColumn{Title: "KEY-PREVIEW", Weight: 32, Min: 16},
		TableColumn{Title: "CREATED", Weight: 19, Min: 19},
	)
	items := make([]ResourceItem, 0, len(cms))
	for _, cm := range cms {
		keys := make([]string, 0, len(cm.Data)+len(cm.BinaryData))
		for k := range cm.Data {
			keys = append(keys, k)
		}
		for k := range cm.BinaryData {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		preview := emptyDash(strings.Join(keys, ", "))
		cells := withNS(allNS, cm.Namespace, cm.Name, fmt.Sprintf("%d", len(keys)), preview, FormatCreationTime(cm.CreationTimestamp.Time))
		items = append(items, ResourceItem{
			Kind:       KindConfigMaps,
			Namespace:  cm.Namespace,
			Name:       cm.Name,
			Status:     "Ready",
			Health:     HealthOK,
			Cells:      cells,
			SearchText: strings.ToLower(cm.Namespace + " " + cm.Name + " " + preview),
			CreatedAt:  cm.CreationTimestamp.Time,
		})
	}
	sortResourceItems(items)
	return &ResourceList{Kind: KindConfigMaps, Columns: cols, Items: items}
}

func buildSecretList(secs []corev1.Secret, allNS bool) *ResourceList {
	cols := nsCols(allNS,
		TableColumn{Title: "NAME", Weight: 32, Min: 18},
		TableColumn{Title: "TYPE", Weight: 28, Min: 16},
		TableColumn{Title: "KEYS", Weight: 8, Min: 6},
		TableColumn{Title: "CREATED", Weight: 19, Min: 19},
	)
	items := make([]ResourceItem, 0, len(secs))
	for _, s := range secs {
		cells := withNS(allNS, s.Namespace, s.Name, string(s.Type), fmt.Sprintf("%d", len(s.Data)), FormatCreationTime(s.CreationTimestamp.Time))
		items = append(items, ResourceItem{
			Kind:       KindSecrets,
			Namespace:  s.Namespace,
			Name:       s.Name,
			Status:     "Ready",
			Health:     HealthOK,
			Cells:      cells,
			SearchText: strings.ToLower(s.Namespace + " " + s.Name + " " + string(s.Type)),
			CreatedAt:  s.CreationTimestamp.Time,
		})
	}
	sortResourceItems(items)
	return &ResourceList{Kind: KindSecrets, Columns: cols, Items: items}
}

func buildPVCList(pvcs []corev1.PersistentVolumeClaim, allNS bool) *ResourceList {
	cols := nsCols(allNS,
		TableColumn{Title: "NAME", Weight: 24, Min: 14},
		TableColumn{Title: "STATUS", Weight: 10, Min: 8},
		TableColumn{Title: "VOLUME", Weight: 22, Min: 12},
		TableColumn{Title: "CAPACITY", Weight: 10, Min: 8},
		TableColumn{Title: "STORAGECLASS", Weight: 14, Min: 10},
		TableColumn{Title: "CREATED", Weight: 19, Min: 19},
	)
	items := make([]ResourceItem, 0, len(pvcs))
	for _, pvc := range pvcs {
		status := string(pvc.Status.Phase)
		health := HealthOK
		if pvc.Status.Phase == corev1.ClaimPending {
			health = HealthWarn
		} else if pvc.Status.Phase == corev1.ClaimLost {
			health = HealthError
		}
		capStr := "-"
		if q, ok := pvc.Status.Capacity[corev1.ResourceStorage]; ok {
			capStr = q.String()
		}
		sc := "-"
		if pvc.Spec.StorageClassName != nil {
			sc = *pvc.Spec.StorageClassName
		}
		cells := withNS(allNS, pvc.Namespace, pvc.Name, status, emptyDash(pvc.Spec.VolumeName), capStr, sc, FormatCreationTime(pvc.CreationTimestamp.Time))
		items = append(items, ResourceItem{
			Kind:       KindPVCs,
			Namespace:  pvc.Namespace,
			Name:       pvc.Name,
			Status:     status,
			Health:     health,
			Cells:      cells,
			SearchText: strings.ToLower(pvc.Namespace + " " + pvc.Name + " " + status + " " + sc),
			CreatedAt:  pvc.CreationTimestamp.Time,
		})
	}
	sortResourceItems(items)
	return &ResourceList{Kind: KindPVCs, Columns: cols, Items: items}
}

func buildPVList(pvs []corev1.PersistentVolume) *ResourceList {
	cols := []TableColumn{
		{Title: "NAME", Weight: 24, Min: 14},
		{Title: "CAPACITY", Weight: 10, Min: 8},
		{Title: "STATUS", Weight: 10, Min: 8},
		{Title: "CLAIM", Weight: 24, Min: 14},
		{Title: "STORAGECLASS", Weight: 14, Min: 10},
		{Title: "CREATED", Weight: 19, Min: 19},
	}
	items := make([]ResourceItem, 0, len(pvs))
	for _, pv := range pvs {
		status := string(pv.Status.Phase)
		health := HealthOK
		if pv.Status.Phase == corev1.VolumeFailed {
			health = HealthError
		} else if pv.Status.Phase == corev1.VolumeReleased {
			health = HealthWarn
		}
		capStr := "-"
		if q, ok := pv.Spec.Capacity[corev1.ResourceStorage]; ok {
			capStr = q.String()
		}
		claim := "-"
		if pv.Spec.ClaimRef != nil {
			claim = pv.Spec.ClaimRef.Namespace + "/" + pv.Spec.ClaimRef.Name
		}
		items = append(items, ResourceItem{
			Kind:       KindPVs,
			Name:       pv.Name,
			Status:     status,
			Health:     health,
			Cells:      []string{pv.Name, capStr, status, claim, emptyDash(pv.Spec.StorageClassName), FormatCreationTime(pv.CreationTimestamp.Time)},
			SearchText: strings.ToLower(pv.Name + " " + status + " " + claim),
			CreatedAt:  pv.CreationTimestamp.Time,
		})
	}
	sortResourceItems(items)
	return &ResourceList{Kind: KindPVs, Columns: cols, Items: items}
}

func buildStorageClassList(scs []storagev1.StorageClass) *ResourceList {
	cols := []TableColumn{
		{Title: "NAME", Weight: 24, Min: 14},
		{Title: "PROVISIONER", Weight: 30, Min: 18},
		{Title: "RECLAIM", Weight: 12, Min: 8},
		{Title: "BINDING-MODE", Weight: 18, Min: 12},
		{Title: "CREATED", Weight: 19, Min: 19},
	}
	items := make([]ResourceItem, 0, len(scs))
	for _, sc := range scs {
		reclaim := "-"
		if sc.ReclaimPolicy != nil {
			reclaim = string(*sc.ReclaimPolicy)
		}
		mode := "-"
		if sc.VolumeBindingMode != nil {
			mode = string(*sc.VolumeBindingMode)
		}
		items = append(items, ResourceItem{
			Kind:       KindStorageClasses,
			Name:       sc.Name,
			Status:     "Ready",
			Health:     HealthOK,
			Cells:      []string{sc.Name, sc.Provisioner, reclaim, mode, FormatCreationTime(sc.CreationTimestamp.Time)},
			SearchText: strings.ToLower(sc.Name + " " + sc.Provisioner),
			CreatedAt:  sc.CreationTimestamp.Time,
		})
	}
	sortResourceItems(items)
	return &ResourceList{Kind: KindStorageClasses, Columns: cols, Items: items}
}

func buildNamespaceList(nss []corev1.Namespace) *ResourceList {
	cols := []TableColumn{
		{Title: "NAME", Weight: 34, Min: 18},
		{Title: "STATUS", Weight: 14, Min: 10},
		{Title: "CREATED", Weight: 19, Min: 19},
	}
	items := make([]ResourceItem, 0, len(nss))
	for _, ns := range nss {
		status := string(ns.Status.Phase)
		health := HealthOK
		if ns.Status.Phase != corev1.NamespaceActive {
			health = HealthWarn
		}
		items = append(items, ResourceItem{
			Kind:       KindNamespaces,
			Name:       ns.Name,
			Status:     status,
			Health:     health,
			Cells:      []string{ns.Name, status, FormatCreationTime(ns.CreationTimestamp.Time)},
			SearchText: strings.ToLower(ns.Name + " " + status),
			CreatedAt:  ns.CreationTimestamp.Time,
		})
	}
	sortResourceItems(items)
	return &ResourceList{Kind: KindNamespaces, Columns: cols, Items: items}
}

func buildEventList(events []corev1.Event, allNS bool) *ResourceList {
	sortEventsDesc(events)
	cols := nsCols(allNS,
		TableColumn{Title: "LAST-SEEN", Weight: 19, Min: 19},
		TableColumn{Title: "TYPE", Weight: 8, Min: 7},
		TableColumn{Title: "REASON", Weight: 18, Min: 12},
		TableColumn{Title: "OBJECT", Weight: 24, Min: 14},
		TableColumn{Title: "COUNT", Weight: 6, Min: 5},
		TableColumn{Title: "MESSAGE", Weight: 36, Min: 20},
	)
	items := make([]ResourceItem, 0, len(events))
	for _, ev := range events {
		t := EventTime(&ev)
		health := HealthOK
		if ev.Type == corev1.EventTypeWarning {
			health = HealthWarn
			if isSevereReason(ev.Reason) {
				health = HealthError
			}
		}
		obj := ev.InvolvedObject.Kind + "/" + ev.InvolvedObject.Name
		cnt := ev.Count
		if cnt == 0 {
			cnt = 1
		}
		cells := withNS(allNS, ev.Namespace, FormatCreationTime(t), ev.Type, ev.Reason, obj, fmt.Sprintf("%d", cnt), strings.ReplaceAll(ev.Message, "\n", " "))
		items = append(items, ResourceItem{
			Kind:       KindEvents,
			Namespace:  ev.Namespace,
			Name:       ev.Name,
			Status:     ev.Type,
			Health:     health,
			Cells:      cells,
			SearchText: strings.ToLower(ev.Namespace + " " + ev.Type + " " + ev.Reason + " " + obj + " " + ev.Message),
			CreatedAt:  t,
			Extra: map[string]string{
				"involvedKind": ev.InvolvedObject.Kind,
				"involvedName": ev.InvolvedObject.Name,
			},
		})
	}
	return &ResourceList{Kind: KindEvents, Columns: cols, Items: items}
}

// GetDetail fetches comprehensive structured details, events, relations, and raw object for inspection.
func (c *Client) GetDetail(ctx context.Context, kind ResourceKind, namespace, name string) (*ResourceDetail, error) {
	cs := c.Clientset()
	detail := &ResourceDetail{
		Kind:      kind,
		Namespace: namespace,
		Name:      name,
		Status:    "Active",
		Health:    HealthOK,
	}

	switch kind {
	case KindPods:
		pod, err := cs.CoreV1().Pods(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return nil, err
		}
		ready, total, restarts, status, health := PodStatusSummary(pod)
		detail.Status = status
		detail.Health = health
		detail.RawObject = pod
		detail.Containers = extractPodContainers(pod)
		for _, ci := range detail.Containers {
			detail.DefaultPorts = append(detail.DefaultPorts, ci.Ports...)
		}
		detail.Sections = []DetailSection{
			{
				Title: "General Info",
				Items: []KeyValue{
					{Key: "Name", Value: pod.Name},
					{Key: "Namespace", Value: pod.Namespace},
					{Key: "Status", Value: fmt.Sprintf("%s (Ready %d/%d, Restarts %d)", status, ready, total, restarts), Level: health},
					{Key: "Node", Value: emptyDash(pod.Spec.NodeName)},
					{Key: "Pod IP", Value: emptyDash(pod.Status.PodIP)},
					{Key: "Host IP", Value: emptyDash(pod.Status.HostIP)},
					{Key: "QoS Class", Value: string(pod.Status.QOSClass)},
					{Key: "ServiceAccount", Value: emptyDash(pod.Spec.ServiceAccountName)},
					{Key: "Created", Value: formatTimestamp(pod.CreationTimestamp.Time)},
				},
			},
			buildConditionsSection("Conditions", podConditionsToKV(pod.Status.Conditions)),
			buildMapSection("Labels", pod.Labels),
		}
		detail.Events = c.fetchObjectEvents(ctx, namespace, "Pod", name)
		detail.Relations = c.findPodRelations(ctx, pod)

	case KindDeployments:
		dep, err := cs.AppsV1().Deployments(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return nil, err
		}
		desired := int32(1)
		if dep.Spec.Replicas != nil {
			desired = *dep.Spec.Replicas
		}
		detail.Status = fmt.Sprintf("%d/%d Ready", dep.Status.ReadyReplicas, desired)
		if dep.Status.ReadyReplicas < desired {
			detail.Health = HealthWarn
			if dep.Status.ReadyReplicas == 0 && desired > 0 {
				detail.Health = HealthError
			}
		}
		detail.RawObject = dep
		detail.Containers = extractTemplateContainers(dep.Spec.Template.Spec)
		detail.Sections = []DetailSection{
			{
				Title: "General Info",
				Items: []KeyValue{
					{Key: "Name", Value: dep.Name},
					{Key: "Namespace", Value: dep.Namespace},
					{Key: "Replicas", Value: fmt.Sprintf("Desired %d | Ready %d | Updated %d | Available %d", desired, dep.Status.ReadyReplicas, dep.Status.UpdatedReplicas, dep.Status.AvailableReplicas), Level: detail.Health},
					{Key: "Strategy", Value: string(dep.Spec.Strategy.Type)},
					{Key: "Selector", Value: metav1.FormatLabelSelector(dep.Spec.Selector)},
					{Key: "Images", Value: firstImages(dep.Spec.Template.Spec.Containers)},
					{Key: "Created", Value: formatTimestamp(dep.CreationTimestamp.Time)},
				},
			},
			buildConditionsSection("Conditions", deployConditionsToKV(dep.Status.Conditions)),
			buildMapSection("Labels", dep.Labels),
		}
		detail.Events = c.fetchObjectEvents(ctx, namespace, "Deployment", name)
		detail.Relations = c.findSelectorPodRelations(ctx, namespace, dep.Spec.Selector)

	case KindStatefulSets:
		sts, err := cs.AppsV1().StatefulSets(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return nil, err
		}
		desired := int32(1)
		if sts.Spec.Replicas != nil {
			desired = *sts.Spec.Replicas
		}
		detail.Status = fmt.Sprintf("%d/%d Ready", sts.Status.ReadyReplicas, desired)
		if sts.Status.ReadyReplicas < desired {
			detail.Health = HealthWarn
		}
		detail.RawObject = sts
		detail.Containers = extractTemplateContainers(sts.Spec.Template.Spec)
		detail.Sections = []DetailSection{
			{
				Title: "General Info",
				Items: []KeyValue{
					{Key: "Name", Value: sts.Name},
					{Key: "Namespace", Value: sts.Namespace},
					{Key: "Replicas", Value: fmt.Sprintf("Desired %d | Ready %d | Current %d", desired, sts.Status.ReadyReplicas, sts.Status.CurrentReplicas), Level: detail.Health},
					{Key: "ServiceName", Value: emptyDash(sts.Spec.ServiceName)},
					{Key: "UpdateStrategy", Value: string(sts.Spec.UpdateStrategy.Type)},
					{Key: "Selector", Value: metav1.FormatLabelSelector(sts.Spec.Selector)},
					{Key: "Created", Value: formatTimestamp(sts.CreationTimestamp.Time)},
				},
			},
			buildMapSection("Labels", sts.Labels),
		}
		detail.Events = c.fetchObjectEvents(ctx, namespace, "StatefulSet", name)
		detail.Relations = c.findSelectorPodRelations(ctx, namespace, sts.Spec.Selector)

	case KindDaemonSets:
		ds, err := cs.AppsV1().DaemonSets(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return nil, err
		}
		detail.Status = fmt.Sprintf("%d/%d Ready", ds.Status.NumberReady, ds.Status.DesiredNumberScheduled)
		if ds.Status.NumberReady < ds.Status.DesiredNumberScheduled {
			detail.Health = HealthWarn
		}
		detail.RawObject = ds
		detail.Containers = extractTemplateContainers(ds.Spec.Template.Spec)
		detail.Sections = []DetailSection{
			{
				Title: "General Info",
				Items: []KeyValue{
					{Key: "Name", Value: ds.Name},
					{Key: "Namespace", Value: ds.Namespace},
					{Key: "Nodes", Value: fmt.Sprintf("Desired %d | Current %d | Ready %d | Available %d", ds.Status.DesiredNumberScheduled, ds.Status.CurrentNumberScheduled, ds.Status.NumberReady, ds.Status.NumberAvailable), Level: detail.Health},
					{Key: "UpdateStrategy", Value: string(ds.Spec.UpdateStrategy.Type)},
					{Key: "Selector", Value: metav1.FormatLabelSelector(ds.Spec.Selector)},
					{Key: "Images", Value: firstImages(ds.Spec.Template.Spec.Containers)},
					{Key: "Created", Value: formatTimestamp(ds.CreationTimestamp.Time)},
				},
			},
			buildMapSection("Labels", ds.Labels),
		}
		detail.Events = c.fetchObjectEvents(ctx, namespace, "DaemonSet", name)
		detail.Relations = c.findSelectorPodRelations(ctx, namespace, ds.Spec.Selector)

	case KindJobs:
		job, err := cs.BatchV1().Jobs(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return nil, err
		}
		detail.RawObject = job
		detail.Containers = extractTemplateContainers(job.Spec.Template.Spec)
		detail.Sections = []DetailSection{
			{
				Title: "General Info",
				Items: []KeyValue{
					{Key: "Name", Value: job.Name},
					{Key: "Namespace", Value: job.Namespace},
					{Key: "Status", Value: fmt.Sprintf("Active %d | Succeeded %d | Failed %d", job.Status.Active, job.Status.Succeeded, job.Status.Failed)},
					{Key: "Created", Value: formatTimestamp(job.CreationTimestamp.Time)},
				},
			},
			buildMapSection("Labels", job.Labels),
		}
		detail.Events = c.fetchObjectEvents(ctx, namespace, "Job", name)
		detail.Relations = c.findSelectorPodRelations(ctx, namespace, job.Spec.Selector)

	case KindCronJobs:
		cj, err := cs.BatchV1().CronJobs(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return nil, err
		}
		detail.RawObject = cj
		detail.Containers = extractTemplateContainers(cj.Spec.JobTemplate.Spec.Template.Spec)
		detail.Sections = []DetailSection{
			{
				Title: "General Info",
				Items: []KeyValue{
					{Key: "Name", Value: cj.Name},
					{Key: "Namespace", Value: cj.Namespace},
					{Key: "Schedule", Value: cj.Spec.Schedule},
					{Key: "Active Jobs", Value: fmt.Sprintf("%d", len(cj.Status.Active))},
					{Key: "Created", Value: formatTimestamp(cj.CreationTimestamp.Time)},
				},
			},
			buildMapSection("Labels", cj.Labels),
		}
		detail.Events = c.fetchObjectEvents(ctx, namespace, "CronJob", name)

	case KindServices:
		svc, err := cs.CoreV1().Services(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return nil, err
		}
		detail.RawObject = svc
		for _, p := range svc.Spec.Ports {
			detail.DefaultPorts = append(detail.DefaultPorts, p.Port)
		}
		ep, _ := cs.CoreV1().Endpoints(namespace).Get(ctx, name, metav1.GetOptions{})
		epReady, epNotReady := 0, 0
		var epAddrs []string
		if ep != nil {
			epReady, epNotReady, epAddrs = summarizeEndpoints(ep)
		}
		if svc.Spec.Type != corev1.ServiceTypeExternalName && len(svc.Spec.Selector) > 0 && epReady == 0 {
			detail.Health = HealthWarn
			detail.Status = "NoEndpoints"
		}
		detail.Sections = []DetailSection{
			{
				Title: "General Info",
				Items: []KeyValue{
					{Key: "Name", Value: svc.Name},
					{Key: "Namespace", Value: svc.Namespace},
					{Key: "Type", Value: string(svc.Spec.Type)},
					{Key: "ClusterIP", Value: emptyDash(svc.Spec.ClusterIP)},
					{Key: "Ports", Value: formatServicePorts(svc.Spec.Ports)},
					{Key: "Selector", Value: formatKVMap(svc.Spec.Selector)},
					{Key: "Endpoints", Value: fmt.Sprintf("Ready %d | NotReady %d (%s)", epReady, epNotReady, emptyDash(strings.Join(epAddrs, ", "))), Level: detail.Health},
					{Key: "Created", Value: formatTimestamp(svc.CreationTimestamp.Time)},
				},
			},
			buildMapSection("Labels", svc.Labels),
		}
		detail.Events = c.fetchObjectEvents(ctx, namespace, "Service", name)
		if ep != nil {
			detail.Relations = append(detail.Relations, ResourceRef{
				Relation:  "Endpoints",
				Kind:      KindEndpoints,
				Namespace: ep.Namespace,
				Name:      ep.Name,
				Status:    fmt.Sprintf("%d ready", epReady),
				Health:    detail.Health,
			})
		}
		if len(svc.Spec.Selector) > 0 {
			sel := &metav1.LabelSelector{MatchLabels: svc.Spec.Selector}
			detail.Relations = append(detail.Relations, c.findSelectorPodRelations(ctx, namespace, sel)...)
		}

	case KindIngresses:
		ing, err := cs.NetworkingV1().Ingresses(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return nil, err
		}
		detail.RawObject = ing

		ingClass := "-"
		if ing.Spec.IngressClassName != nil && *ing.Spec.IngressClassName != "" {
			ingClass = *ing.Spec.IngressClassName
		} else if cls, ok := ing.Annotations["kubernetes.io/ingress.class"]; ok && cls != "" {
			ingClass = cls + " (annotation)"
		}

		var lbAddrs []string
		for _, lb := range ing.Status.LoadBalancer.Ingress {
			if lb.IP != "" {
				lbAddrs = append(lbAddrs, lb.IP)
			} else if lb.Hostname != "" {
				lbAddrs = append(lbAddrs, lb.Hostname)
			}
		}

		defBackend := "-"
		seenSvc := map[string]bool{}
		if ing.Spec.DefaultBackend != nil && ing.Spec.DefaultBackend.Service != nil {
			svc := ing.Spec.DefaultBackend.Service
			defBackend = formatIngressBackend(svc)
			seenSvc[svc.Name] = true
			detail.Relations = append(detail.Relations, ResourceRef{
				Relation:  "Default Backend",
				Kind:      KindServices,
				Namespace: ing.Namespace,
				Name:      svc.Name,
				Status:    defBackend,
			})
		}

		var ruleItems []KeyValue
		for _, r := range ing.Spec.Rules {
			host := r.Host
			if host == "" {
				host = "*"
			}
			if r.HTTP != nil {
				for _, p := range r.HTTP.Paths {
					backend := "-"
					if p.Backend.Service != nil {
						backend = formatIngressBackend(p.Backend.Service)
						if !seenSvc[p.Backend.Service.Name] {
							seenSvc[p.Backend.Service.Name] = true
							detail.Relations = append(detail.Relations, ResourceRef{
								Relation:  "Backend Service",
								Kind:      KindServices,
								Namespace: ing.Namespace,
								Name:      p.Backend.Service.Name,
								Status:    backend,
							})
						}
					}
					pt := ""
					if p.PathType != nil {
						pt = fmt.Sprintf(" [%s]", *p.PathType)
					}
					pathStr := p.Path
					if pathStr == "" {
						pathStr = "/"
					}
					ruleItems = append(ruleItems, KeyValue{Key: host + pathStr, Value: "-> " + backend + pt})
				}
			}
		}

		var tlsItems []KeyValue
		seenTLS := map[string]bool{}
		for _, t := range ing.Spec.TLS {
			secName := emptyDash(t.SecretName)
			hosts := emptyDash(strings.Join(t.Hosts, ", "))
			tlsItems = append(tlsItems, KeyValue{Key: secName, Value: hosts})
			if t.SecretName != "" && !seenTLS[t.SecretName] {
				seenTLS[t.SecretName] = true
				detail.Relations = append(detail.Relations, ResourceRef{
					Relation:  "TLS Secret",
					Kind:      KindSecrets,
					Namespace: ing.Namespace,
					Name:      t.SecretName,
					Status:    hosts,
				})
			}
		}

		// Clean Ingress annotations (critical for nginx/traefik/alb config troubleshooting)
		cleanAnns := map[string]string{}
		for k, v := range ing.Annotations {
			if k == "kubectl.kubernetes.io/last-applied-configuration" {
				continue
			}
			cleanAnns[k] = v
		}

		detail.Sections = []DetailSection{
			{
				Title: "Ingress Config",
				Items: []KeyValue{
					{Key: "IngressClass", Value: ingClass},
					{Key: "Address", Value: emptyDash(strings.Join(lbAddrs, ", "))},
					{Key: "DefaultBackend", Value: defBackend},
					{Key: "Created", Value: formatTimestamp(ing.CreationTimestamp.Time)},
				},
			},
		}
		if len(ruleItems) > 0 {
			detail.Sections = append(detail.Sections, DetailSection{Title: "Routing Rules", Items: ruleItems})
		} else {
			detail.Sections = append(detail.Sections, DetailSection{Title: "Routing Rules", Items: []KeyValue{{Key: "-", Value: "No HTTP rules configured"}}})
		}
		if len(tlsItems) > 0 {
			detail.Sections = append(detail.Sections, DetailSection{Title: "TLS", Items: tlsItems})
		}
		if len(cleanAnns) > 0 {
			detail.Sections = append(detail.Sections, buildMapSection("Annotations", cleanAnns))
		}
		detail.Events = c.fetchObjectEvents(ctx, namespace, "Ingress", name)

	case KindEndpoints:
		ep, err := cs.CoreV1().Endpoints(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return nil, err
		}
		detail.RawObject = ep
		ready, notReady, addrs := summarizeEndpoints(ep)
		detail.Sections = []DetailSection{
			{
				Title: "Endpoints Info",
				Items: []KeyValue{
					{Key: "Name", Value: ep.Name},
					{Key: "Namespace", Value: ep.Namespace},
					{Key: "Ready", Value: fmt.Sprintf("%d", ready)},
					{Key: "NotReady", Value: fmt.Sprintf("%d", notReady)},
					{Key: "Addresses", Value: emptyDash(strings.Join(addrs, ", "))},
					{Key: "Created", Value: formatTimestamp(ep.CreationTimestamp.Time)},
				},
			},
		}
		for _, sub := range ep.Subsets {
			for _, a := range sub.Addresses {
				if a.TargetRef != nil && a.TargetRef.Kind == "Pod" {
					detail.Relations = append(detail.Relations, ResourceRef{
						Relation:  "Ready Pod",
						Kind:      KindPods,
						Namespace: a.TargetRef.Namespace,
						Name:      a.TargetRef.Name,
						Status:    a.IP,
						Health:    HealthOK,
					})
				}
			}
		}

	case KindNetworkPolicies:
		np, err := cs.NetworkingV1().NetworkPolicies(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return nil, err
		}
		detail.RawObject = np
		detail.Sections = []DetailSection{
			{
				Title: "NetworkPolicy Info",
				Items: []KeyValue{
					{Key: "Name", Value: np.Name},
					{Key: "Namespace", Value: np.Namespace},
					{Key: "PodSelector", Value: metav1.FormatLabelSelector(&np.Spec.PodSelector)},
					{Key: "Ingress Rules", Value: fmt.Sprintf("%d", len(np.Spec.Ingress))},
					{Key: "Egress Rules", Value: fmt.Sprintf("%d", len(np.Spec.Egress))},
					{Key: "Created", Value: formatTimestamp(np.CreationTimestamp.Time)},
				},
			},
		}

	case KindConfigMaps:
		cm, err := cs.CoreV1().ConfigMaps(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return nil, err
		}
		detail.RawObject = cm
		detail.ConfigEntries = extractConfigMapEntries(cm)
		detail.Sections = []DetailSection{
			{
				Title: "ConfigMap Overview",
				Items: []KeyValue{
					{Key: "Name", Value: cm.Name},
					{Key: "Namespace", Value: cm.Namespace},
					{Key: "Keys", Value: fmt.Sprintf("%d keys (open Config/YAML tab to inspect)", len(detail.ConfigEntries))},
					{Key: "Created", Value: formatTimestamp(cm.CreationTimestamp.Time)},
				},
			},
			buildMapSection("Labels", cm.Labels),
		}

	case KindSecrets:
		sec, err := cs.CoreV1().Secrets(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return nil, err
		}
		detail.RawObject = sec
		detail.ConfigEntries = extractSecretEntries(sec)
		detail.Sections = []DetailSection{
			{
				Title: "Secret Overview",
				Items: []KeyValue{
					{Key: "Name", Value: sec.Name},
					{Key: "Namespace", Value: sec.Namespace},
					{Key: "Type", Value: string(sec.Type)},
					{Key: "Keys", Value: fmt.Sprintf("%d keys (press 'b' in Config tab to toggle base64 decode)", len(detail.ConfigEntries))},
					{Key: "Created", Value: formatTimestamp(sec.CreationTimestamp.Time)},
				},
			},
			buildMapSection("Labels", sec.Labels),
		}

	case KindPVCs:
		pvc, err := cs.CoreV1().PersistentVolumeClaims(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return nil, err
		}
		detail.RawObject = pvc
		detail.Status = string(pvc.Status.Phase)
		if pvc.Status.Phase != corev1.ClaimBound {
			detail.Health = HealthWarn
		}
		detail.Sections = []DetailSection{
			{
				Title: "PVC Info",
				Items: []KeyValue{
					{Key: "Name", Value: pvc.Name},
					{Key: "Namespace", Value: pvc.Namespace},
					{Key: "Status", Value: string(pvc.Status.Phase), Level: detail.Health},
					{Key: "Volume", Value: emptyDash(pvc.Spec.VolumeName)},
					{Key: "Created", Value: formatTimestamp(pvc.CreationTimestamp.Time)},
				},
			},
		}
		if pvc.Spec.VolumeName != "" {
			detail.Relations = append(detail.Relations, ResourceRef{
				Relation: "Bound PV",
				Kind:     KindPVs,
				Name:     pvc.Spec.VolumeName,
				Status:   string(pvc.Status.Phase),
			})
		}
		detail.Events = c.fetchObjectEvents(ctx, namespace, "PersistentVolumeClaim", name)

	case KindPVs:
		pv, err := cs.CoreV1().PersistentVolumes().Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return nil, err
		}
		detail.RawObject = pv
		detail.Status = string(pv.Status.Phase)
		detail.Sections = []DetailSection{
			{
				Title: "PV Info",
				Items: []KeyValue{
					{Key: "Name", Value: pv.Name},
					{Key: "Status", Value: string(pv.Status.Phase)},
					{Key: "StorageClass", Value: emptyDash(pv.Spec.StorageClassName)},
					{Key: "ReclaimPolicy", Value: string(pv.Spec.PersistentVolumeReclaimPolicy)},
					{Key: "Created", Value: formatTimestamp(pv.CreationTimestamp.Time)},
				},
			},
		}

	case KindStorageClasses:
		sc, err := cs.StorageV1().StorageClasses().Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return nil, err
		}
		detail.RawObject = sc
		detail.Sections = []DetailSection{
			{
				Title: "StorageClass Info",
				Items: []KeyValue{
					{Key: "Name", Value: sc.Name},
					{Key: "Provisioner", Value: sc.Provisioner},
					{Key: "Created", Value: formatTimestamp(sc.CreationTimestamp.Time)},
				},
			},
		}

	case KindNodes:
		node, err := cs.CoreV1().Nodes().Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return nil, err
		}
		status, health := NodeStatusSummary(node)
		detail.Status = status
		detail.Health = health
		detail.RawObject = node
		var taints []string
		for _, t := range node.Spec.Taints {
			taints = append(taints, fmt.Sprintf("%s=%s:%s", t.Key, t.Value, t.Effect))
		}
		detail.Sections = []DetailSection{
			{
				Title: "Node Overview",
				Items: []KeyValue{
					{Key: "Name", Value: node.Name},
					{Key: "Status", Value: status, Level: health},
					{Key: "Roles", Value: NodeRoles(node)},
					{Key: "Internal IP", Value: NodeInternalIP(node)},
					{Key: "Kubelet", Value: node.Status.NodeInfo.KubeletVersion},
					{Key: "OS / Kernel", Value: fmt.Sprintf("%s (%s)", node.Status.NodeInfo.OSImage, node.Status.NodeInfo.KernelVersion)},
					{Key: "Runtime", Value: node.Status.NodeInfo.ContainerRuntimeVersion},
					{Key: "Capacity", Value: fmt.Sprintf("CPU %s | Mem %s | Pods %s", FormatCPU(node.Status.Capacity.Cpu().MilliValue()), FormatMem(node.Status.Capacity.Memory().Value()), node.Status.Capacity.Pods().String())},
					{Key: "Taints", Value: emptyDash(strings.Join(taints, ", "))},
					{Key: "Created", Value: formatTimestamp(node.CreationTimestamp.Time)},
				},
			},
			buildConditionsSection("Node Conditions", nodeConditionsToKV(node.Status.Conditions)),
			buildMapSection("Labels", node.Labels),
		}
		detail.Events = c.fetchObjectEvents(ctx, "", "Node", name)
		podsOnNode, _ := cs.CoreV1().Pods(metav1.NamespaceAll).List(ctx, metav1.ListOptions{FieldSelector: "spec.nodeName=" + name})
		if podsOnNode != nil {
			for _, p := range podsOnNode.Items {
				_, _, _, st, hl := PodStatusSummary(&p)
				detail.Relations = append(detail.Relations, ResourceRef{
					Relation:  "Running Pod",
					Kind:      KindPods,
					Namespace: p.Namespace,
					Name:      p.Name,
					Status:    st,
					Health:    hl,
				})
			}
		}

	case KindNamespaces:
		nsObj, err := cs.CoreV1().Namespaces().Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return nil, err
		}
		detail.RawObject = nsObj
		detail.Status = string(nsObj.Status.Phase)
		detail.Sections = []DetailSection{
			{
				Title: "Namespace Info",
				Items: []KeyValue{
					{Key: "Name", Value: nsObj.Name},
					{Key: "Status", Value: string(nsObj.Status.Phase)},
					{Key: "Created", Value: formatTimestamp(nsObj.CreationTimestamp.Time)},
				},
			},
			buildMapSection("Labels", nsObj.Labels),
		}

	case KindEvents:
		ev, err := cs.CoreV1().Events(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return nil, err
		}
		detail.RawObject = ev
		detail.Status = ev.Type
		if ev.Type == corev1.EventTypeWarning {
			detail.Health = HealthWarn
		}
		detail.Sections = []DetailSection{
			{
				Title: "Event Details",
				Items: []KeyValue{
					{Key: "Type", Value: ev.Type, Level: detail.Health},
					{Key: "Reason", Value: ev.Reason},
					{Key: "Object", Value: ev.InvolvedObject.Kind + "/" + ev.InvolvedObject.Name},
					{Key: "Namespace", Value: ev.Namespace},
					{Key: "Count", Value: fmt.Sprintf("%d", maxInt32(ev.Count, 1))},
					{Key: "Source", Value: ev.Source.Component + " " + ev.Source.Host},
					{Key: "Last Seen", Value: formatTimestamp(EventTime(ev))},
					{Key: "Message", Value: ev.Message, Level: detail.Health},
				},
			},
		}
		if rk, ok := InvolvedKindToResourceKind(ev.InvolvedObject.Kind); ok {
			detail.Relations = append(detail.Relations, ResourceRef{
				Relation:  "Involved Object",
				Kind:      rk,
				Namespace: ev.InvolvedObject.Namespace,
				Name:      ev.InvolvedObject.Name,
				Status:    ev.Reason,
				Health:    detail.Health,
			})
		}

	case KindServiceAccounts:
		return c.getServiceAccountDetail(ctx, namespace, name)
	case KindRoles:
		return c.getRoleDetail(ctx, namespace, name)
	case KindClusterRoles:
		return c.getClusterRoleDetail(ctx, name)
	case KindRoleBindings:
		return c.getRoleBindingDetail(ctx, namespace, name)
	case KindClusterRoleBindings:
		return c.getClusterRoleBindingDetail(ctx, name)
	case KindMutatingWebhooks:
		mwc, err := cs.AdmissionregistrationV1().MutatingWebhookConfigurations().Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return nil, err
		}
		detail.RawObject = mwc
		detail.Status = fmt.Sprintf("%d webhook(s)", len(mwc.Webhooks))
		detail.Sections = buildWebhookDetailSections("MutatingWebhookConfiguration", mwc.Name, mwc.CreationTimestamp.Time, mwc.Labels, mwc.Webhooks, nil)
	case KindValidatingWebhooks:
		vwc, err := cs.AdmissionregistrationV1().ValidatingWebhookConfigurations().Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return nil, err
		}
		detail.RawObject = vwc
		detail.Status = fmt.Sprintf("%d webhook(s)", len(vwc.Webhooks))
		detail.Sections = buildWebhookDetailSections("ValidatingWebhookConfiguration", vwc.Name, vwc.CreationTimestamp.Time, vwc.Labels, nil, vwc.Webhooks)
	default:
		return nil, fmt.Errorf("detail view not supported for %s", kind)
	}

	return detail, nil
}

// InvolvedKindToResourceKind maps a Kubernetes Event InvolvedObject.Kind to our ResourceKind.
func InvolvedKindToResourceKind(kind string) (ResourceKind, bool) {
	switch kind {
	case "Pod":
		return KindPods, true
	case "Deployment":
		return KindDeployments, true
	case "StatefulSet":
		return KindStatefulSets, true
	case "DaemonSet":
		return KindDaemonSets, true
	case "Job":
		return KindJobs, true
	case "CronJob":
		return KindCronJobs, true
	case "Service":
		return KindServices, true
	case "Ingress":
		return KindIngresses, true
	case "Endpoints":
		return KindEndpoints, true
	case "ConfigMap":
		return KindConfigMaps, true
	case "Secret":
		return KindSecrets, true
	case "PersistentVolumeClaim":
		return KindPVCs, true
	case "PersistentVolume":
		return KindPVs, true
	case "Node":
		return KindNodes, true
	case "Namespace":
		return KindNamespaces, true
	case "ServiceAccount":
		return KindServiceAccounts, true
	case "Role":
		return KindRoles, true
	case "ClusterRole":
		return KindClusterRoles, true
	case "RoleBinding":
		return KindRoleBindings, true
	case "ClusterRoleBinding":
		return KindClusterRoleBindings, true
	case "MutatingWebhookConfiguration":
		return KindMutatingWebhooks, true
	case "ValidatingWebhookConfiguration":
		return KindValidatingWebhooks, true
	default:
		return "", false
	}
}

func buildMutatingWebhookList(items []admissionv1.MutatingWebhookConfiguration) *ResourceList {
	cols := []TableColumn{
		{Title: "NAME", Weight: 36, Min: 18},
		{Title: "WEBHOOKS", Weight: 10, Min: 8},
		{Title: "ENDPOINTS", Weight: 36, Min: 16},
		{Title: "CREATED", Weight: 19, Min: 19},
	}
	rows := make([]ResourceItem, 0, len(items))
	for _, m := range items {
		var eps []string
		health := HealthOK
		for _, wh := range m.Webhooks {
			if wh.ClientConfig.URL != nil && *wh.ClientConfig.URL != "" {
				eps = append(eps, *wh.ClientConfig.URL)
				health = HealthWarn
			} else if wh.ClientConfig.Service != nil {
				eps = append(eps, wh.ClientConfig.Service.Namespace+"/"+wh.ClientConfig.Service.Name)
			}
		}
		epStr := strings.Join(eps, ", ")
		if epStr == "" {
			epStr = "-"
		}
		rows = append(rows, ResourceItem{
			Kind:       KindMutatingWebhooks,
			Name:       m.Name,
			Status:     fmt.Sprintf("%d", len(m.Webhooks)),
			Health:     health,
			Cells:      []string{m.Name, fmt.Sprintf("%d", len(m.Webhooks)), epStr, formatTimestamp(m.CreationTimestamp.Time)},
			SearchText: strings.ToLower(m.Name + " " + epStr),
			CreatedAt:  m.CreationTimestamp.Time,
		})
	}
	sortResourceItems(rows)
	return &ResourceList{Kind: KindMutatingWebhooks, Columns: cols, Items: rows}
}

func buildValidatingWebhookList(items []admissionv1.ValidatingWebhookConfiguration) *ResourceList {
	cols := []TableColumn{
		{Title: "NAME", Weight: 36, Min: 18},
		{Title: "WEBHOOKS", Weight: 10, Min: 8},
		{Title: "ENDPOINTS", Weight: 36, Min: 16},
		{Title: "CREATED", Weight: 19, Min: 19},
	}
	rows := make([]ResourceItem, 0, len(items))
	for _, v := range items {
		var eps []string
		health := HealthOK
		for _, wh := range v.Webhooks {
			if wh.ClientConfig.URL != nil && *wh.ClientConfig.URL != "" {
				eps = append(eps, *wh.ClientConfig.URL)
				health = HealthWarn
			} else if wh.ClientConfig.Service != nil {
				eps = append(eps, wh.ClientConfig.Service.Namespace+"/"+wh.ClientConfig.Service.Name)
			}
		}
		epStr := strings.Join(eps, ", ")
		if epStr == "" {
			epStr = "-"
		}
		rows = append(rows, ResourceItem{
			Kind:       KindValidatingWebhooks,
			Name:       v.Name,
			Status:     fmt.Sprintf("%d", len(v.Webhooks)),
			Health:     health,
			Cells:      []string{v.Name, fmt.Sprintf("%d", len(v.Webhooks)), epStr, formatTimestamp(v.CreationTimestamp.Time)},
			SearchText: strings.ToLower(v.Name + " " + epStr),
			CreatedAt:  v.CreationTimestamp.Time,
		})
	}
	sortResourceItems(rows)
	return &ResourceList{Kind: KindValidatingWebhooks, Columns: cols, Items: rows}
}

func buildWebhookDetailSections(kindLabel, name string, created time.Time, lbls map[string]string, mut []admissionv1.MutatingWebhook, val []admissionv1.ValidatingWebhook) []DetailSection {
	var whItems []KeyValue
	for _, w := range mut {
		ep := "-"
		lvl := HealthOK
		if w.ClientConfig.URL != nil && *w.ClientConfig.URL != "" {
			ep = *w.ClientConfig.URL
			lvl = HealthWarn
		} else if w.ClientConfig.Service != nil {
			ep = fmt.Sprintf("svc:%s/%s", w.ClientConfig.Service.Namespace, w.ClientConfig.Service.Name)
		}
		whItems = append(whItems, KeyValue{Key: w.Name, Value: ep, Level: lvl})
	}
	for _, w := range val {
		ep := "-"
		lvl := HealthOK
		if w.ClientConfig.URL != nil && *w.ClientConfig.URL != "" {
			ep = *w.ClientConfig.URL
			lvl = HealthWarn
		} else if w.ClientConfig.Service != nil {
			ep = fmt.Sprintf("svc:%s/%s", w.ClientConfig.Service.Namespace, w.ClientConfig.Service.Name)
		}
		whItems = append(whItems, KeyValue{Key: w.Name, Value: ep, Level: lvl})
	}
	return []DetailSection{
		{
			Title: "General Info",
			Items: []KeyValue{
				{Key: "Kind", Value: kindLabel},
				{Key: "Name", Value: name},
				{Key: "Webhooks", Value: fmt.Sprintf("%d", len(whItems))},
				{Key: "Created", Value: formatTimestamp(created)},
			},
		},
		{Title: "Webhook Endpoints", Items: whItems},
		buildMapSection("Labels", lbls),
	}
}

func (c *Client) fetchObjectEvents(ctx context.Context, namespace, objKind, objName string) []corev1.Event {
	ns := NormalizeNamespace(namespace)
	sel := fmt.Sprintf("involvedObject.kind=%s,involvedObject.name=%s", objKind, objName)
	list, err := c.Clientset().CoreV1().Events(ns).List(ctx, metav1.ListOptions{FieldSelector: sel})
	if err != nil || list == nil {
		return nil
	}
	sortEventsDesc(list.Items)
	return list.Items
}

func (c *Client) findPodRelations(ctx context.Context, pod *corev1.Pod) []ResourceRef {
	var refs []ResourceRef
	if pod.Spec.NodeName != "" {
		refs = append(refs, ResourceRef{
			Relation: "Node",
			Kind:     KindNodes,
			Name:     pod.Spec.NodeName,
			Status:   pod.Status.HostIP,
		})
	}
	saName := pod.Spec.ServiceAccountName
	if saName == "" {
		saName = "default"
	}
	refs = append(refs, ResourceRef{
		Relation:  "ServiceAccount",
		Kind:      KindServiceAccounts,
		Namespace: pod.Namespace,
		Name:      saName,
		Status:    "RBAC Identity",
	})
	for _, owner := range pod.OwnerReferences {
		if rk, ok := InvolvedKindToResourceKind(owner.Kind); ok {
			refs = append(refs, ResourceRef{
				Relation:  "Owner " + owner.Kind,
				Kind:      rk,
				Namespace: pod.Namespace,
				Name:      owner.Name,
			})
		} else if owner.Kind == "ReplicaSet" {
			// Resolve ReplicaSet -> Deployment
			if rs, err := c.Clientset().AppsV1().ReplicaSets(pod.Namespace).Get(ctx, owner.Name, metav1.GetOptions{}); err == nil {
				for _, rsOwner := range rs.OwnerReferences {
					if rsOwner.Kind == "Deployment" {
						refs = append(refs, ResourceRef{
							Relation:  "Owner Deployment",
							Kind:      KindDeployments,
							Namespace: pod.Namespace,
							Name:      rsOwner.Name,
						})
					}
				}
			}
		}
	}
	// Matching services
	if svcs, err := c.Clientset().CoreV1().Services(pod.Namespace).List(ctx, metav1.ListOptions{}); err == nil {
		podLabels := labels.Set(pod.Labels)
		for _, svc := range svcs.Items {
			if len(svc.Spec.Selector) == 0 {
				continue
			}
			if labels.SelectorFromSet(svc.Spec.Selector).Matches(podLabels) {
				refs = append(refs, ResourceRef{
					Relation:  "Matched Service",
					Kind:      KindServices,
					Namespace: svc.Namespace,
					Name:      svc.Name,
					Status:    svc.Spec.ClusterIP,
				})
			}
		}
	}
	// Referenced ConfigMaps / Secrets
	seenCM := map[string]bool{}
	seenSec := map[string]bool{}
	for _, v := range pod.Spec.Volumes {
		if v.ConfigMap != nil && !seenCM[v.ConfigMap.Name] {
			seenCM[v.ConfigMap.Name] = true
			refs = append(refs, ResourceRef{Relation: "ConfigMap Volume", Kind: KindConfigMaps, Namespace: pod.Namespace, Name: v.ConfigMap.Name})
		}
		if v.Secret != nil && !seenSec[v.Secret.SecretName] {
			seenSec[v.Secret.SecretName] = true
			refs = append(refs, ResourceRef{Relation: "Secret Volume", Kind: KindSecrets, Namespace: pod.Namespace, Name: v.Secret.SecretName})
		}
	}
	for _, cont := range pod.Spec.Containers {
		for _, ef := range cont.EnvFrom {
			if ef.ConfigMapRef != nil && !seenCM[ef.ConfigMapRef.Name] {
				seenCM[ef.ConfigMapRef.Name] = true
				refs = append(refs, ResourceRef{Relation: "ConfigMap Env", Kind: KindConfigMaps, Namespace: pod.Namespace, Name: ef.ConfigMapRef.Name})
			}
			if ef.SecretRef != nil && !seenSec[ef.SecretRef.Name] {
				seenSec[ef.SecretRef.Name] = true
				refs = append(refs, ResourceRef{Relation: "Secret Env", Kind: KindSecrets, Namespace: pod.Namespace, Name: ef.SecretRef.Name})
			}
		}
	}
	return refs
}

func (c *Client) findSelectorPodRelations(ctx context.Context, namespace string, sel *metav1.LabelSelector) []ResourceRef {
	if sel == nil {
		return nil
	}
	s, err := metav1.LabelSelectorAsSelector(sel)
	if err != nil {
		return nil
	}
	pods, err := c.Clientset().CoreV1().Pods(namespace).List(ctx, metav1.ListOptions{LabelSelector: s.String()})
	if err != nil {
		return nil
	}
	refs := make([]ResourceRef, 0, len(pods.Items))
	for _, p := range pods.Items {
		_, _, _, st, hl := PodStatusSummary(&p)
		refs = append(refs, ResourceRef{
			Relation:  "Pod",
			Kind:      KindPods,
			Namespace: p.Namespace,
			Name:      p.Name,
			Status:    fmt.Sprintf("%s (%s)", st, emptyDash(p.Spec.NodeName)),
			Health:    hl,
		})
	}
	return refs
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

func extractPodContainers(pod *corev1.Pod) []ContainerInfo {
	var out []ContainerInfo
	statusMap := map[string]corev1.ContainerStatus{}
	for _, cs := range pod.Status.InitContainerStatuses {
		statusMap["init:"+cs.Name] = cs
	}
	for _, cs := range pod.Status.ContainerStatuses {
		statusMap[cs.Name] = cs
	}
	add := func(spec corev1.Container, isInit bool) {
		key := spec.Name
		if isInit {
			key = "init:" + spec.Name
		}
		cs := statusMap[key]
		ci := ContainerInfo{
			Name:       spec.Name,
			Image:      spec.Image,
			Command:    append([]string(nil), spec.Command...),
			Args:       append([]string(nil), spec.Args...),
			IsInit:     isInit,
			Ready:      cs.Ready,
			Restarts:   cs.RestartCount,
			CPURequest: qtyOrDash(spec.Resources.Requests, corev1.ResourceCPU),
			CPULimit:   qtyOrDash(spec.Resources.Limits, corev1.ResourceCPU),
			MemRequest: qtyOrDash(spec.Resources.Requests, corev1.ResourceMemory),
			MemLimit:   qtyOrDash(spec.Resources.Limits, corev1.ResourceMemory),
			State:      "Pending",
			Health:     HealthWarn,
		}
		for _, p := range spec.Ports {
			ci.Ports = append(ci.Ports, p.ContainerPort)
		}
		switch {
		case cs.State.Running != nil:
			ci.State = "Running"
			if cs.Ready {
				ci.Health = HealthOK
			}
		case cs.State.Waiting != nil:
			ci.State = "Waiting"
			ci.StateReason = cs.State.Waiting.Reason
			ci.StateMessage = cs.State.Waiting.Message
			if ci.StateReason != "" && ci.StateReason != "ContainerCreating" && ci.StateReason != "PodInitializing" {
				ci.Health = HealthError
			}
		case cs.State.Terminated != nil:
			ci.State = "Terminated"
			ci.StateReason = cs.State.Terminated.Reason
			ci.StateMessage = cs.State.Terminated.Message
			if cs.State.Terminated.ExitCode == 0 {
				ci.Health = HealthMuted
			} else {
				ci.Health = HealthError
			}
		}
		if cs.LastTerminationState.Terminated != nil {
			ci.LastReason = cs.LastTerminationState.Terminated.Reason
			ci.LastExitCode = cs.LastTerminationState.Terminated.ExitCode
		}
		out = append(out, ci)
	}
	for _, c := range pod.Spec.InitContainers {
		add(c, true)
	}
	for _, c := range pod.Spec.Containers {
		add(c, false)
	}
	return out
}

func extractTemplateContainers(spec corev1.PodSpec) []ContainerInfo {
	var out []ContainerInfo
	add := func(c corev1.Container, isInit bool) {
		ci := ContainerInfo{
			Name:       c.Name,
			Image:      c.Image,
			Command:    append([]string(nil), c.Command...),
			Args:       append([]string(nil), c.Args...),
			IsInit:     isInit,
			State:      "Template",
			CPURequest: qtyOrDash(c.Resources.Requests, corev1.ResourceCPU),
			CPULimit:   qtyOrDash(c.Resources.Limits, corev1.ResourceCPU),
			MemRequest: qtyOrDash(c.Resources.Requests, corev1.ResourceMemory),
			MemLimit:   qtyOrDash(c.Resources.Limits, corev1.ResourceMemory),
			Health:     HealthOK,
		}
		for _, p := range c.Ports {
			ci.Ports = append(ci.Ports, p.ContainerPort)
		}
		out = append(out, ci)
	}
	for _, c := range spec.InitContainers {
		add(c, true)
	}
	for _, c := range spec.Containers {
		add(c, false)
	}
	return out
}

func extractConfigMapEntries(cm *corev1.ConfigMap) []ConfigEntry {
	var keys []string
	for k := range cm.Data {
		keys = append(keys, k)
	}
	for k := range cm.BinaryData {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]ConfigEntry, 0, len(keys))
	for _, k := range keys {
		if v, ok := cm.Data[k]; ok {
			out = append(out, ConfigEntry{Key: k, RawBytes: []byte(v), IsSecret: false, IsBinary: false})
		} else if b, ok := cm.BinaryData[k]; ok {
			out = append(out, ConfigEntry{Key: k, RawBytes: b, IsSecret: false, IsBinary: true})
		}
	}
	return out
}

func extractSecretEntries(sec *corev1.Secret) []ConfigEntry {
	keys := make([]string, 0, len(sec.Data))
	for k := range sec.Data {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]ConfigEntry, 0, len(keys))
	for _, k := range keys {
		b := sec.Data[k]
		out = append(out, ConfigEntry{
			Key:      k,
			RawBytes: b,
			IsSecret: true,
			IsBinary: !utf8.Valid(b),
		})
	}
	return out
}

func nsCols(allNS bool, cols ...TableColumn) []TableColumn {
	if !allNS {
		return cols
	}
	out := make([]TableColumn, 0, len(cols)+1)
	out = append(out, TableColumn{Title: "NAMESPACE", Weight: 14, Min: 10})
	out = append(out, cols...)
	return out
}

func withNS(allNS bool, ns string, cells ...string) []string {
	if !allNS {
		return cells
	}
	out := make([]string, 0, len(cells)+1)
	out = append(out, ns)
	out = append(out, cells...)
	return out
}

func firstImages(containers []corev1.Container) string {
	var imgs []string
	for _, c := range containers {
		imgs = append(imgs, c.Image)
	}
	return emptyDash(strings.Join(imgs, ", "))
}

func formatIngressBackend(svc *networkingv1.IngressServiceBackend) string {
	if svc == nil {
		return "-"
	}
	if svc.Port.Name != "" {
		return fmt.Sprintf("%s:%s", svc.Name, svc.Port.Name)
	}
	return fmt.Sprintf("%s:%d", svc.Name, svc.Port.Number)
}

func formatServicePorts(ports []corev1.ServicePort) string {
	if len(ports) == 0 {
		return "-"
	}
	var out []string
	for _, p := range ports {
		s := fmt.Sprintf("%d", p.Port)
		if p.NodePort > 0 {
			s += fmt.Sprintf(":%d", p.NodePort)
		}
		s += "/" + string(p.Protocol)
		out = append(out, s)
	}
	return strings.Join(out, ",")
}

func summarizeEndpoints(ep *corev1.Endpoints) (int, int, []string) {
	ready, notReady := 0, 0
	var addrs []string
	for _, sub := range ep.Subsets {
		ready += len(sub.Addresses)
		notReady += len(sub.NotReadyAddresses)
		for _, a := range sub.Addresses {
			if len(addrs) < 4 {
				addrs = append(addrs, a.IP)
			}
		}
	}
	if ready > len(addrs) {
		addrs = append(addrs, fmt.Sprintf("+%d more", ready-len(addrs)))
	}
	return ready, notReady, addrs
}

func podConditionsToKV(conds []corev1.PodCondition) []KeyValue {
	out := make([]KeyValue, 0, len(conds))
	for _, c := range conds {
		lv := HealthOK
		if c.Status != corev1.ConditionTrue {
			lv = HealthWarn
		}
		val := string(c.Status)
		if c.Reason != "" {
			val += " (" + c.Reason + ")"
		}
		if c.Message != "" {
			val += " - " + c.Message
		}
		out = append(out, KeyValue{Key: string(c.Type), Value: val, Level: lv})
	}
	return out
}

func deployConditionsToKV(conds []appsv1.DeploymentCondition) []KeyValue {
	out := make([]KeyValue, 0, len(conds))
	for _, c := range conds {
		lv := HealthOK
		if c.Status != corev1.ConditionTrue {
			lv = HealthWarn
		}
		val := fmt.Sprintf("%s (%s) %s", c.Status, c.Reason, c.Message)
		out = append(out, KeyValue{Key: string(c.Type), Value: strings.TrimSpace(val), Level: lv})
	}
	return out
}

func nodeConditionsToKV(conds []corev1.NodeCondition) []KeyValue {
	out := make([]KeyValue, 0, len(conds))
	for _, c := range conds {
		lv := HealthOK
		if c.Type == corev1.NodeReady {
			if c.Status != corev1.ConditionTrue {
				lv = HealthError
			}
		} else if c.Status == corev1.ConditionTrue {
			lv = HealthError
		}
		out = append(out, KeyValue{Key: string(c.Type), Value: fmt.Sprintf("%s - %s", c.Status, c.Message), Level: lv})
	}
	return out
}

func buildConditionsSection(title string, items []KeyValue) DetailSection {
	if len(items) == 0 {
		items = []KeyValue{{Key: "-", Value: "None"}}
	}
	return DetailSection{Title: title, Items: items}
}

func buildMapSection(title string, m map[string]string) DetailSection {
	if len(m) == 0 {
		return DetailSection{Title: title, Items: []KeyValue{{Key: "-", Value: "None"}}}
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	items := make([]KeyValue, 0, len(keys))
	for _, k := range keys {
		items = append(items, KeyValue{Key: k, Value: m[k]})
	}
	return DetailSection{Title: title, Items: items}
}

func formatKVMap(m map[string]string) string {
	if len(m) == 0 {
		return "-"
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+m[k])
	}
	return strings.Join(parts, ", ")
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
