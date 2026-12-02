package k8s

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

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
