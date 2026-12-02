package diag

import (
	"fmt"
	"sort"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k666s/internal/k8s"
)

// SnapshotIndex provides O(1) in-memory cross-resource lookup tables built once per Engine run.
type SnapshotIndex struct {
	Snap               *k8s.ClusterSnapshot
	EventsByObj        map[string][]corev1.Event
	NodesByName        map[string]*corev1.Node
	PodsByKey          map[string]*corev1.Pod
	PodsByNode         map[string][]*corev1.Pod
	PodsByNamespace    map[string][]*corev1.Pod
	PodsByOwnerUID     map[string][]*corev1.Pod
	ServicesByKey      map[string]*corev1.Service
	EndpointsByKey     map[string]*corev1.Endpoints
	SAByKey            map[string]*corev1.ServiceAccount
	RolesByKey         map[string]*rbacv1.Role
	ClusterRolesByName map[string]*rbacv1.ClusterRole

	// Aggregated non-terminated Pod requests per node.
	NodeRequestedCPU map[string]int64 // milli-cores
	NodeRequestedMem map[string]int64 // bytes
}

// BuildSnapshotIndex constructs an in-memory cross-resource index from a ClusterSnapshot.
func BuildSnapshotIndex(snap *k8s.ClusterSnapshot) *SnapshotIndex {
	idx := &SnapshotIndex{
		Snap:               snap,
		EventsByObj:        make(map[string][]corev1.Event),
		NodesByName:        make(map[string]*corev1.Node),
		PodsByKey:          make(map[string]*corev1.Pod),
		PodsByNode:         make(map[string][]*corev1.Pod),
		PodsByNamespace:    make(map[string][]*corev1.Pod),
		PodsByOwnerUID:     make(map[string][]*corev1.Pod),
		ServicesByKey:      make(map[string]*corev1.Service),
		EndpointsByKey:     make(map[string]*corev1.Endpoints),
		SAByKey:            make(map[string]*corev1.ServiceAccount),
		RolesByKey:         make(map[string]*rbacv1.Role),
		ClusterRolesByName: make(map[string]*rbacv1.ClusterRole),
		NodeRequestedCPU:   make(map[string]int64),
		NodeRequestedMem:   make(map[string]int64),
	}
	if snap == nil {
		return idx
	}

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

func podResourceRequests(p *corev1.Pod) (cpuMilli int64, memBytes int64) {
	for _, c := range p.Spec.Containers {
		if q, ok := c.Resources.Requests[corev1.ResourceCPU]; ok {
			cpuMilli += q.MilliValue()
		}
		if q, ok := c.Resources.Requests[corev1.ResourceMemory]; ok {
			memBytes += q.Value()
		}
	}
	// Effective pod request is max(sum(regular containers), max(init containers)) per Kubernetes scheduler semantics.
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
