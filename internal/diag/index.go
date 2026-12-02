package diag

import (
	"fmt"
	"sort"

	appsv1 "k8s.io/api/apps/v1"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	policyv1 "k8s.io/api/policy/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	storagev1 "k8s.io/api/storage/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k666s/internal/k8s"
)

// SnapshotIndex provides O(1) in-memory cross-resource lookup tables built once per Engine run.
type SnapshotIndex struct {
	Diag *k8s.DiagSnapshot
	Snap *k8s.ClusterSnapshot

	EventsByObj          map[string][]corev1.Event
	NodesByName          map[string]*corev1.Node
	NamespacesByName     map[string]*corev1.Namespace
	PodsByKey            map[string]*corev1.Pod
	PodsByNode           map[string][]*corev1.Pod
	PodsByNamespace      map[string][]*corev1.Pod
	PodsByOwnerUID       map[string][]*corev1.Pod
	DeploymentsByKey     map[string]*appsv1.Deployment
	StatefulSetsByKey    map[string]*appsv1.StatefulSet
	DaemonSetsByKey      map[string]*appsv1.DaemonSet
	RSByKey              map[string]*appsv1.ReplicaSet
	RSByOwnerUID         map[string][]*appsv1.ReplicaSet
	JobsByKey            map[string]*batchv1.Job
	JobsByOwnerUID       map[string][]*batchv1.Job
	ServicesByKey        map[string]*corev1.Service
	EndpointsByKey       map[string]*corev1.Endpoints
	EpSlicesBySvcKey     map[string][]*discoveryv1.EndpointSlice
	IngressesBySvcKey    map[string][]*networkingv1.Ingress
	IngressClassesByName map[string]*networkingv1.IngressClass
	PVCsByKey            map[string]*corev1.PersistentVolumeClaim
	PVCsMountedByPods    map[string][]*corev1.Pod
	PVsByName            map[string]*corev1.PersistentVolume
	SCByName             map[string]*storagev1.StorageClass
	DefaultSCName        string
	ConfigMapsByKey      map[string]*k8s.ConfigMapSummary
	SecretsByKey         map[string]*k8s.SecretSummary
	SAByKey              map[string]*corev1.ServiceAccount
	RolesByKey           map[string]*rbacv1.Role
	ClusterRolesByName   map[string]*rbacv1.ClusterRole
	NetPolByNS           map[string][]*networkingv1.NetworkPolicy
	PDBByNS              map[string][]*policyv1.PodDisruptionBudget
	QuotasByNS           map[string][]*corev1.ResourceQuota
	LimitRangesByNS      map[string][]*corev1.LimitRange
	HPAByTargetKey       map[string][]*autoscalingv2.HorizontalPodAutoscaler

	// Aggregated non-terminated Pod requests per node.
	NodeRequestedCPU map[string]int64 // milli-cores
	NodeRequestedMem map[string]int64 // bytes
}

// BuildSnapshotIndex constructs a SnapshotIndex from a Tier 1 ClusterSnapshot.
func BuildSnapshotIndex(snap *k8s.ClusterSnapshot) *SnapshotIndex {
	return BuildDiagSnapshotIndex(k8s.NewDiagSnapshotFromBase(snap, ""))
}

// BuildDiagSnapshotIndex constructs the full cross-resource graph index from a DiagSnapshot.
func BuildDiagSnapshotIndex(ds *k8s.DiagSnapshot) *SnapshotIndex {
	var snap *k8s.ClusterSnapshot
	if ds != nil {
		snap = ds.ClusterSnapshot
	}
	idx := &SnapshotIndex{
		Diag:                 ds,
		Snap:                 snap,
		EventsByObj:          make(map[string][]corev1.Event),
		NodesByName:          make(map[string]*corev1.Node),
		NamespacesByName:     make(map[string]*corev1.Namespace),
		PodsByKey:            make(map[string]*corev1.Pod),
		PodsByNode:           make(map[string][]*corev1.Pod),
		PodsByNamespace:      make(map[string][]*corev1.Pod),
		PodsByOwnerUID:       make(map[string][]*corev1.Pod),
		DeploymentsByKey:     make(map[string]*appsv1.Deployment),
		StatefulSetsByKey:    make(map[string]*appsv1.StatefulSet),
		DaemonSetsByKey:      make(map[string]*appsv1.DaemonSet),
		RSByKey:              make(map[string]*appsv1.ReplicaSet),
		RSByOwnerUID:         make(map[string][]*appsv1.ReplicaSet),
		JobsByKey:            make(map[string]*batchv1.Job),
		JobsByOwnerUID:       make(map[string][]*batchv1.Job),
		ServicesByKey:        make(map[string]*corev1.Service),
		EndpointsByKey:       make(map[string]*corev1.Endpoints),
		EpSlicesBySvcKey:     make(map[string][]*discoveryv1.EndpointSlice),
		IngressesBySvcKey:    make(map[string][]*networkingv1.Ingress),
		IngressClassesByName: make(map[string]*networkingv1.IngressClass),
		PVCsByKey:            make(map[string]*corev1.PersistentVolumeClaim),
		PVCsMountedByPods:    make(map[string][]*corev1.Pod),
		PVsByName:            make(map[string]*corev1.PersistentVolume),
		SCByName:             make(map[string]*storagev1.StorageClass),
		ConfigMapsByKey:      make(map[string]*k8s.ConfigMapSummary),
		SecretsByKey:         make(map[string]*k8s.SecretSummary),
		SAByKey:              make(map[string]*corev1.ServiceAccount),
		RolesByKey:           make(map[string]*rbacv1.Role),
		ClusterRolesByName:   make(map[string]*rbacv1.ClusterRole),
		NetPolByNS:           make(map[string][]*networkingv1.NetworkPolicy),
		PDBByNS:              make(map[string][]*policyv1.PodDisruptionBudget),
		QuotasByNS:           make(map[string][]*corev1.ResourceQuota),
		LimitRangesByNS:      make(map[string][]*corev1.LimitRange),
		HPAByTargetKey:       make(map[string][]*autoscalingv2.HorizontalPodAutoscaler),
		NodeRequestedCPU:     make(map[string]int64),
		NodeRequestedMem:     make(map[string]int64),
	}

	if snap != nil {
		for _, ev := range snap.Events {
			key := ev.InvolvedObject.Kind + "/" + ev.InvolvedObject.Namespace + "/" + ev.InvolvedObject.Name
			idx.EventsByObj[key] = append(idx.EventsByObj[key], ev)
		}
		for k := range idx.EventsByObj {
			evs := idx.EventsByObj[k]
			if len(evs) > 1 {
				sort.SliceStable(evs, func(i, j int) bool {
					return k8s.EventTime(&evs[i]).After(k8s.EventTime(&evs[j]))
				})
				idx.EventsByObj[k] = evs
			}
		}

		for i := range snap.Nodes {
			n := &snap.Nodes[i]
			idx.NodesByName[n.Name] = n
		}

		for i := range snap.Pods {
			p := &snap.Pods[i]
			idx.PodsByKey[p.Namespace+"/"+p.Name] = p
			idx.PodsByNamespace[p.Namespace] = append(idx.PodsByNamespace[p.Namespace], p)
			if p.Spec.NodeName != "" {
				idx.PodsByNode[p.Spec.NodeName] = append(idx.PodsByNode[p.Spec.NodeName], p)
				if p.Status.Phase != corev1.PodSucceeded && p.Status.Phase != corev1.PodFailed {
					cpuReq, memReq := podResourceRequests(p)
					idx.NodeRequestedCPU[p.Spec.NodeName] += cpuReq
					idx.NodeRequestedMem[p.Spec.NodeName] += memReq
				}
			}
			for _, ow := range p.OwnerReferences {
				if ow.UID != "" {
					idx.PodsByOwnerUID[string(ow.UID)] = append(idx.PodsByOwnerUID[string(ow.UID)], p)
				}
			}
			for _, vol := range p.Spec.Volumes {
				if vol.PersistentVolumeClaim != nil && vol.PersistentVolumeClaim.ClaimName != "" {
					k := p.Namespace + "/" + vol.PersistentVolumeClaim.ClaimName
					idx.PVCsMountedByPods[k] = append(idx.PVCsMountedByPods[k], p)
				}
			}
		}

		for i := range snap.Deployments {
			d := &snap.Deployments[i]
			idx.DeploymentsByKey[d.Namespace+"/"+d.Name] = d
		}
		for i := range snap.StatefulSets {
			s := &snap.StatefulSets[i]
			idx.StatefulSetsByKey[s.Namespace+"/"+s.Name] = s
		}
		for i := range snap.DaemonSets {
			d := &snap.DaemonSets[i]
			idx.DaemonSetsByKey[d.Namespace+"/"+d.Name] = d
		}
		for i := range snap.Services {
			s := &snap.Services[i]
			idx.ServicesByKey[s.Namespace+"/"+s.Name] = s
		}
		for i := range snap.Endpoints {
			ep := &snap.Endpoints[i]
			idx.EndpointsByKey[ep.Namespace+"/"+ep.Name] = ep
		}
		for i := range snap.ServiceAccounts {
			sa := &snap.ServiceAccounts[i]
			idx.SAByKey[sa.Namespace+"/"+sa.Name] = sa
		}
		for i := range snap.Roles {
			r := &snap.Roles[i]
			idx.RolesByKey[r.Namespace+"/"+r.Name] = r
		}
		for i := range snap.ClusterRoles {
			cr := &snap.ClusterRoles[i]
			idx.ClusterRolesByName[cr.Name] = cr
		}
	}

	if ds == nil {
		return idx
	}

	for i := range ds.Namespaces {
		ns := &ds.Namespaces[i]
		idx.NamespacesByName[ns.Name] = ns
	}
	for i := range ds.ReplicaSets {
		rs := &ds.ReplicaSets[i]
		idx.RSByKey[rs.Namespace+"/"+rs.Name] = rs
		for _, ow := range rs.OwnerReferences {
			if ow.UID != "" {
				idx.RSByOwnerUID[string(ow.UID)] = append(idx.RSByOwnerUID[string(ow.UID)], rs)
			}
		}
	}
	for i := range ds.Jobs {
		j := &ds.Jobs[i]
		idx.JobsByKey[j.Namespace+"/"+j.Name] = j
		for _, ow := range j.OwnerReferences {
			if ow.UID != "" {
				idx.JobsByOwnerUID[string(ow.UID)] = append(idx.JobsByOwnerUID[string(ow.UID)], j)
			}
		}
	}
	for i := range ds.EndpointSlices {
		es := &ds.EndpointSlices[i]
		if svcName := es.Labels[discoveryv1.LabelServiceName]; svcName != "" {
			k := es.Namespace + "/" + svcName
			idx.EpSlicesBySvcKey[k] = append(idx.EpSlicesBySvcKey[k], es)
		}
	}
	for i := range ds.IngressClasses {
		ic := &ds.IngressClasses[i]
		idx.IngressClassesByName[ic.Name] = ic
	}
	for i := range ds.Ingresses {
		ing := &ds.Ingresses[i]
		seen := make(map[string]bool)
		addSvc := func(name string) {
			if name == "" {
				return
			}
			k := ing.Namespace + "/" + name
			if !seen[k] {
				seen[k] = true
				idx.IngressesBySvcKey[k] = append(idx.IngressesBySvcKey[k], ing)
			}
		}
		if ing.Spec.DefaultBackend != nil && ing.Spec.DefaultBackend.Service != nil {
			addSvc(ing.Spec.DefaultBackend.Service.Name)
		}
		for _, r := range ing.Spec.Rules {
			if r.HTTP == nil {
				continue
			}
			for _, p := range r.HTTP.Paths {
				if p.Backend.Service != nil {
					addSvc(p.Backend.Service.Name)
				}
			}
		}
	}
	for i := range ds.PVCs {
		pvc := &ds.PVCs[i]
		idx.PVCsByKey[pvc.Namespace+"/"+pvc.Name] = pvc
	}
	for i := range ds.PVs {
		pv := &ds.PVs[i]
		idx.PVsByName[pv.Name] = pv
	}
	for i := range ds.StorageClasses {
		sc := &ds.StorageClasses[i]
		idx.SCByName[sc.Name] = sc
		if sc.Annotations["storageclass.kubernetes.io/is-default-class"] == "true" ||
			sc.Annotations["storageclass.beta.kubernetes.io/is-default-class"] == "true" {
			if idx.DefaultSCName == "" {
				idx.DefaultSCName = sc.Name
			}
		}
	}
	for i := range ds.ConfigMaps {
		cm := &ds.ConfigMaps[i]
		idx.ConfigMapsByKey[cm.Namespace+"/"+cm.Name] = cm
	}
	for i := range ds.Secrets {
		sec := &ds.Secrets[i]
		idx.SecretsByKey[sec.Namespace+"/"+sec.Name] = sec
	}
	for i := range ds.NetworkPolicies {
		np := &ds.NetworkPolicies[i]
		idx.NetPolByNS[np.Namespace] = append(idx.NetPolByNS[np.Namespace], np)
	}
	for i := range ds.PDBs {
		pdb := &ds.PDBs[i]
		idx.PDBByNS[pdb.Namespace] = append(idx.PDBByNS[pdb.Namespace], pdb)
	}
	for i := range ds.ResourceQuotas {
		rq := &ds.ResourceQuotas[i]
		idx.QuotasByNS[rq.Namespace] = append(idx.QuotasByNS[rq.Namespace], rq)
	}
	for i := range ds.LimitRanges {
		lr := &ds.LimitRanges[i]
		idx.LimitRangesByNS[lr.Namespace] = append(idx.LimitRangesByNS[lr.Namespace], lr)
	}
	for i := range ds.HPAs {
		hpa := &ds.HPAs[i]
		tkey := hpa.Namespace + "/" + hpa.Spec.ScaleTargetRef.Kind + "/" + hpa.Spec.ScaleTargetRef.Name
		idx.HPAByTargetKey[tkey] = append(idx.HPAByTargetKey[tkey], hpa)
	}

	return idx
}

// EventsFor returns events associated with an involved Kubernetes object (sorted newest first).
func (idx *SnapshotIndex) EventsFor(kind, ns, name string) []corev1.Event {
	if idx == nil {
		return nil
	}
	return idx.EventsByObj[kind+"/"+ns+"/"+name]
}

// LatestWarningEvent returns the newest Warning event matching keyword (or any Warning event if keyword doesn't match).
func (idx *SnapshotIndex) LatestWarningEvent(kind, ns, name, keyword string) string {
	return latestWarningMessage(idx.EventsFor(kind, ns, name), keyword)
}

// ServiceEndpointCounts returns ready and not-ready backend endpoint counts,
// preferring EndpointSlices when present and falling back to Endpoints.
func (idx *SnapshotIndex) ServiceEndpointCounts(ns, name string) (ready, notReady int, usedSlice bool) {
	if idx == nil {
		return 0, 0, false
	}
	key := ns + "/" + name
	if slices := idx.EpSlicesBySvcKey[key]; len(slices) > 0 {
		for _, es := range slices {
			for _, ep := range es.Endpoints {
				if ep.Conditions.Ready != nil && *ep.Conditions.Ready {
					ready += len(ep.Addresses)
				} else {
					notReady += len(ep.Addresses)
				}
			}
		}
		return ready, notReady, true
	}
	if ep := idx.EndpointsByKey[key]; ep != nil {
		for _, sub := range ep.Subsets {
			ready += len(sub.Addresses)
			notReady += len(sub.NotReadyAddresses)
		}
	}
	return ready, notReady, false
}

// PodsMatchingSelector returns all pods in ns matching the given LabelSelector.
func (idx *SnapshotIndex) PodsMatchingSelector(ns string, sel *metav1.LabelSelector) []*corev1.Pod {
	if idx == nil || sel == nil {
		return nil
	}
	parsed, err := metav1.LabelSelectorAsSelector(sel)
	if err != nil {
		return nil
	}
	var out []*corev1.Pod
	for _, p := range idx.PodsByNamespace[ns] {
		if parsed.Matches(labels.Set(p.Labels)) {
			out = append(out, p)
		}
	}
	return out
}

// PodsMatchingMap returns all pods in ns matching a simple key-value selector map (e.g. Service.Spec.Selector).
func (idx *SnapshotIndex) PodsMatchingMap(ns string, match map[string]string) []*corev1.Pod {
	if idx == nil || len(match) == 0 {
		return nil
	}
	sel := labels.SelectorFromSet(labels.Set(match))
	var out []*corev1.Pod
	for _, p := range idx.PodsByNamespace[ns] {
		if sel.Matches(labels.Set(p.Labels)) {
			out = append(out, p)
		}
	}
	return out
}

// PodsForDeployment returns pods owned by d (via ReplicaSet owner UIDs, falling back to selector match).
func (idx *SnapshotIndex) PodsForDeployment(d *appsv1.Deployment) []*corev1.Pod {
	if idx == nil || d == nil {
		return nil
	}
	if d.UID != "" {
		if rss := idx.RSByOwnerUID[string(d.UID)]; len(rss) > 0 {
			var out []*corev1.Pod
			for _, rs := range rss {
				if rs.UID != "" {
					out = append(out, idx.PodsByOwnerUID[string(rs.UID)]...)
				}
			}
			if len(out) > 0 {
				return out
			}
		}
	}
	return idx.PodsMatchingSelector(d.Namespace, d.Spec.Selector)
}

// PodsForStatefulSet returns pods owned by s (via owner UID, falling back to selector).
func (idx *SnapshotIndex) PodsForStatefulSet(s *appsv1.StatefulSet) []*corev1.Pod {
	if idx == nil || s == nil {
		return nil
	}
	if s.UID != "" {
		if pods := idx.PodsByOwnerUID[string(s.UID)]; len(pods) > 0 {
			return pods
		}
	}
	return idx.PodsMatchingSelector(s.Namespace, s.Spec.Selector)
}

// PodsForDaemonSet returns pods owned by ds (via owner UID, falling back to selector).
func (idx *SnapshotIndex) PodsForDaemonSet(ds *appsv1.DaemonSet) []*corev1.Pod {
	if idx == nil || ds == nil {
		return nil
	}
	if ds.UID != "" {
		if pods := idx.PodsByOwnerUID[string(ds.UID)]; len(pods) > 0 {
			return pods
		}
	}
	return idx.PodsMatchingSelector(ds.Namespace, ds.Spec.Selector)
}

func podResourceRequests(p *corev1.Pod) (cpuMilli int64, memBytes int64) {
	for _, c := range p.Spec.Containers {
		if q, ok := c.Resources.Requests[corev1.ResourceCPU]; ok {
			cpuMilli += q.MilliValue()
		}
		if q, ok := c.Resources.Requests[corev1.ResourceMemory]; ok {
			memBytes += q.Value()
		}
	}
	for _, ic := range p.Spec.InitContainers {
		if q, ok := ic.Resources.Requests[corev1.ResourceCPU]; ok && q.MilliValue() > cpuMilli {
			cpuMilli = q.MilliValue()
		}
		if q, ok := ic.Resources.Requests[corev1.ResourceMemory]; ok && q.Value() > memBytes {
			memBytes = q.Value()
		}
	}
	return cpuMilli, memBytes
}

func latestWarningMessage(events []corev1.Event, keyword string) string {
	for _, ev := range events {
		if ev.Type != corev1.EventTypeWarning {
			continue
		}
		if keyword == "" || containsFold(ev.Reason, keyword) || containsFold(ev.Message, keyword) {
			return fmt.Sprintf("[%s] %s", ev.Reason, ev.Message)
		}
	}
	for _, ev := range events {
		if ev.Type == corev1.EventTypeWarning {
			return fmt.Sprintf("[%s] %s", ev.Reason, ev.Message)
		}
	}
	return ""
}

func containsFold(s, sub string) bool {
	if len(sub) == 0 {
		return true
	}
	if len(s) < len(sub) {
		return false
	}
	for i := 0; i <= len(s)-len(sub); i++ {
		match := true
		for j := 0; j < len(sub); j++ {
			a, b := s[i+j], sub[j]
			if a >= 'A' && a <= 'Z' {
				a += 32
			}
			if b >= 'A' && b <= 'Z' {
				b += 32
			}
			if a != b {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}
