package render

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k666s/internal/k8s"
	"k666s/internal/k8s/discovery"
	"k666s/internal/k8s/store"
)

var eventsGVR = schema.GroupVersionResource{Group: "", Version: "v1", Resource: "events"}

// DetailBuilder produces structured ResourceDetail for both built-in resources and arbitrary CRDs.
type DetailBuilder interface {
	Build(ctx context.Context, meta *discovery.ResourceMeta, ns, name string) (*k8s.ResourceDetail, error)
}

// GenericDetailBuilder reads objects cache-first from ClusterStore (falling back to dynamicClient)
// and synthesizes structured Summary, Conditions, Spec Overview, Metadata, OwnerReferences, and Events.
type GenericDetailBuilder struct {
	client *k8s.Client
	store  store.ClusterStore
}

func NewGenericDetailBuilder(client *k8s.Client, st store.ClusterStore) *GenericDetailBuilder {
	return &GenericDetailBuilder{
		client: client,
		store:  st,
	}
}

func (b *GenericDetailBuilder) Build(ctx context.Context, meta *discovery.ResourceMeta, ns, name string) (*k8s.ResourceDetail, error) {
	if meta == nil {
		return nil, fmt.Errorf("resource metadata is nil")
	}
	// Built-in kinds continue to leverage domain-rich GetDetail (containers, Ingress rules, RBAC rules, Secret data).
	if meta.BuiltinKind != "" && b.client != nil {
		d, err := b.client.GetDetail(ctx, meta.BuiltinKind, ns, name)
		if err == nil && d != nil {
			d.GVR = meta.GVR
			d.Namespaced = meta.Namespaced
			return d, nil
		}
		if err != nil {
			return nil, err
		}
	}

	var u *unstructured.Unstructured
	var err error
	if b.store != nil {
		u, err = b.store.GetUnstructured(ctx, meta.GVR, ns, name)
	} else if b.client != nil && b.client.DynamicClient() != nil {
		if meta.Namespaced && ns != "" {
			u, err = b.client.DynamicClient().Resource(meta.GVR).Namespace(ns).Get(ctx, name, metav1.GetOptions{})
		} else {
			u, err = b.client.DynamicClient().Resource(meta.GVR).Get(ctx, name, metav1.GetOptions{})
		}
	} else {
		return nil, fmt.Errorf("no store or dynamic client available")
	}
	if err != nil {
		return nil, err
	}

	return b.BuildFromUnstructured(ctx, meta, u), nil
}

// BuildFromUnstructured constructs a structured ResourceDetail directly from an Unstructured object.
func (b *GenericDetailBuilder) BuildFromUnstructured(ctx context.Context, meta *discovery.ResourceMeta, u *unstructured.Unstructured) *k8s.ResourceDetail {
	status, health := inferUnstructuredHealth(u)
	kind := k8s.ResourceKind(meta.Plural)
	if meta.BuiltinKind != "" {
		kind = meta.BuiltinKind
	}

	overviewItems := []k8s.KeyValue{
		{Key: "API Version", Value: u.GetAPIVersion(), Level: k8s.HealthOK},
		{Key: "Kind", Value: u.GetKind(), Level: k8s.HealthOK},
		{Key: "Name", Value: u.GetName(), Level: k8s.HealthOK},
	}
	if u.GetNamespace() != "" {
		overviewItems = append(overviewItems, k8s.KeyValue{Key: "Namespace", Value: u.GetNamespace(), Level: k8s.HealthOK})
	}
	overviewItems = append(overviewItems, k8s.KeyValue{Key: "Status", Value: status, Level: health})
	if ts := u.GetCreationTimestamp().Time; !ts.IsZero() {
		overviewItems = append(overviewItems, k8s.KeyValue{
			Key:   "Created",
			Value: fmt.Sprintf("%s (%s ago)", ts.Local().Format("2006-01-02 15:04:05"), k8s.ShortAge(ts)),
			Level: k8s.HealthOK,
		})
	}
	if fins := u.GetFinalizers(); len(fins) > 0 {
		overviewItems = append(overviewItems, k8s.KeyValue{Key: "Finalizers", Value: strings.Join(fins, ", "), Level: k8s.HealthOK})
	}
	if del := u.GetDeletionTimestamp(); del != nil && !del.IsZero() {
		overviewItems = append(overviewItems, k8s.KeyValue{Key: "Deleting Since", Value: del.Local().Format("2006-01-02 15:04:05"), Level: k8s.HealthWarn})
	}

	sections := []k8s.DetailSection{
		{Title: "Overview", Items: overviewItems},
	}

	// Conditions section (from status.conditions)
	if condItems := extractConditionKVs(u); len(condItems) > 0 {
		sections = append(sections, k8s.DetailSection{Title: "Conditions", Items: condItems})
	}

	// Spec top-level summary section
	if specItems := extractMapSummary(u.Object["spec"], 16); len(specItems) > 0 {
		sections = append(sections, k8s.DetailSection{Title: "Spec Summary", Items: specItems})
	}

	// Labels & Annotations
	if lbls := u.GetLabels(); len(lbls) > 0 {
		sections = append(sections, k8s.DetailSection{Title: "Labels", Items: mapToSortedKVs(lbls, 20)})
	}
	if anns := u.GetAnnotations(); len(anns) > 0 {
		sections = append(sections, k8s.DetailSection{Title: "Annotations", Items: mapToSortedKVs(anns, 12)})
	}

	// OwnerReferences -> Relations
	var rels []k8s.ResourceRef
	for _, own := range u.GetOwnerReferences() {
		rels = append(rels, k8s.ResourceRef{
			Relation:  "Owner " + own.Kind,
			Kind:      guessKindFromAPIName(own.Kind),
			Namespace: u.GetNamespace(),
			Name:      own.Name,
			Status:    own.APIVersion,
			Health:    k8s.HealthOK,
		})
	}

	events := b.findCachedEvents(u.GetNamespace(), u.GetKind(), u.GetName())

	return &k8s.ResourceDetail{
		Kind:       kind,
		GVR:        meta.GVR,
		Namespaced: meta.Namespaced,
		IsCRD:      meta.IsCRD,
		Namespace:  u.GetNamespace(),
		Name:       u.GetName(),
		Status:     status,
		Health:     health,
		Sections:   sections,
		Events:     events,
		Relations:  rels,
		RawObject:  u.Object,
	}
}

func (b *GenericDetailBuilder) findCachedEvents(ns, involvedKind, name string) []corev1.Event {
	if b.store == nil {
		return nil
	}
	rawEvents, _, err := b.store.ListUnstructured(eventsGVR, ns)
	if err != nil || len(rawEvents) == 0 {
		return nil
	}
	var matched []corev1.Event
	for _, u := range rawEvents {
		var ev corev1.Event
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &ev); err != nil {
			continue
		}
		if ev.InvolvedObject.Name == name && (involvedKind == "" || strings.EqualFold(ev.InvolvedObject.Kind, involvedKind)) {
			matched = append(matched, ev)
		}
	}
	sort.Slice(matched, func(i, j int) bool {
		return k8s.EventTime(&matched[i]).After(k8s.EventTime(&matched[j]))
	})
	return matched
}

func extractConditionKVs(u *unstructured.Unstructured) []k8s.KeyValue {
	statusMap, _ := u.Object["status"].(map[string]any)
	if statusMap == nil {
		return nil
	}
	conds, ok := statusMap["conditions"].([]any)
	if !ok || len(conds) == 0 {
		return nil
	}
	var out []k8s.KeyValue
	for _, raw := range conds {
		cm, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		ct, _ := cm["type"].(string)
		cs, _ := cm["status"].(string)
		rsn, _ := cm["reason"].(string)
		msg, _ := cm["message"].(string)
		val := cs
		if rsn != "" {
			val += " (" + rsn + ")"
		}
		if msg != "" {
			val += " - " + msg
		}
		lvl := k8s.HealthOK
		if strings.EqualFold(cs, "False") {
			lvl = k8s.HealthError
		} else if strings.EqualFold(cs, "Unknown") {
			lvl = k8s.HealthWarn
		}
		out = append(out, k8s.KeyValue{Key: ct, Value: val, Level: lvl})
	}
	return out
}

func extractMapSummary(raw any, limit int) []k8s.KeyValue {
	m, ok := raw.(map[string]any)
	if !ok || len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]k8s.KeyValue, 0, len(keys))
	for i, k := range keys {
		if limit > 0 && i >= limit {
			break
		}
		out = append(out, k8s.KeyValue{
			Key:   k,
			Value: summarizeAny(m[k]),
			Level: k8s.HealthOK,
		})
	}
	return out
}

func summarizeAny(v any) string {
	switch tv := v.(type) {
	case nil:
		return "null"
	case string:
		return tv
	case bool, int, int64, float64:
		return fmt.Sprintf("%v", tv)
	default:
		b, err := json.Marshal(tv)
		if err != nil {
			return fmt.Sprintf("%v", tv)
		}
		s := string(b)
		if len(s) > 120 {
			s = s[:117] + "..."
		}
		return s
	}
}

func mapToSortedKVs(m map[string]string, limit int) []k8s.KeyValue {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]k8s.KeyValue, 0, len(keys))
	for i, k := range keys {
		if limit > 0 && i >= limit {
			break
		}
		out = append(out, k8s.KeyValue{Key: k, Value: m[k], Level: k8s.HealthOK})
	}
	return out
}

func guessKindFromAPIName(apiKind string) k8s.ResourceKind {
	switch strings.ToLower(apiKind) {
	case "pod":
		return k8s.KindPods
	case "deployment":
		return k8s.KindDeployments
	case "statefulset":
		return k8s.KindStatefulSets
	case "daemonset":
		return k8s.KindDaemonSets
	case "job":
		return k8s.KindJobs
	case "cronjob":
		return k8s.KindCronJobs
	case "service":
		return k8s.KindServices
	case "ingress":
		return k8s.KindIngresses
	case "configmap":
		return k8s.KindConfigMaps
	case "secret":
		return k8s.KindSecrets
	case "node":
		return k8s.KindNodes
	default:
		return k8s.ResourceKind(strings.ToLower(apiKind) + "s")
	}
}
