package k8s

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
)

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
	case KindHPAs:
		return c.getHPADetail(ctx, namespace, name)
	case KindPDBs:
		return c.getPDBDetail(ctx, namespace, name)
	case KindResourceQuotas:
		return c.getResourceQuotaDetail(ctx, namespace, name)
	case KindLimitRanges:
		return c.getLimitRangeDetail(ctx, namespace, name)
	case KindMutatingWebhooks:
		return c.getMutatingWebhookDetail(ctx, name)
	case KindValidatingWebhooks:
		return c.getValidatingWebhookDetail(ctx, name)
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
	case "HorizontalPodAutoscaler":
		return KindHPAs, true
	case "PodDisruptionBudget":
		return KindPDBs, true
	case "ResourceQuota":
		return KindResourceQuotas, true
	case "LimitRange":
		return KindLimitRanges, true
	case "MutatingWebhookConfiguration":
		return KindMutatingWebhooks, true
	case "ValidatingWebhookConfiguration":
		return KindValidatingWebhooks, true
	case "NetworkPolicy":
		return KindNetworkPolicies, true
	case "StorageClass":
		return KindStorageClasses, true
	default:
		return "", false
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
