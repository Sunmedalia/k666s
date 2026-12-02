package render

import (
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k666s/internal/k8s"
	"k666s/internal/k8s/discovery"
)

// ProjectContext provides cached auxiliary data and optional column customization for row projection.
type ProjectContext struct {
	Snapshot     *k8s.ClusterSnapshot
	PodMetrics   map[string]k8s.PodMetric
	NodeMetrics  map[string]k8s.NodeMetric
	EndpointsMap map[string]int  // "ns/name" -> ready count
	SABindings   map[string]int  // "ns/name" -> binding count
	SAAdminSet   map[string]bool // "ns/name" -> cluster-admin
	ColumnConfig []string        // optional user visible column names from views.yaml
}

// RowProjector converts cached objects into a k8s.ResourceList for table rendering.
type RowProjector interface {
	Project(meta *discovery.ResourceMeta, objs []*unstructured.Unstructured, allNS bool, extra ProjectContext) *k8s.ResourceList
}

// CompositeProjector routes built-in snapshot-backed kinds to high-signal domain projectors
// and arbitrary CRDs / custom GVRs to DynamicCRDProjector, applying optional views.yaml column overrides.
type CompositeProjector struct {
	crd *DynamicCRDProjector
}

func NewCompositeProjector() *CompositeProjector {
	return &CompositeProjector{
		crd: NewDynamicCRDProjector(),
	}
}

func (p *CompositeProjector) Project(meta *discovery.ResourceMeta, objs []*unstructured.Unstructured, allNS bool, extra ProjectContext) *k8s.ResourceList {
	var list *k8s.ResourceList
	if meta != nil && meta.BuiltinKind != "" && extra.Snapshot != nil {
		ns := "all"
		if !allNS {
			ns = extra.Snapshot.Namespace
		}
		if built, ok := k8s.BuildListFromSnapshot(extra.Snapshot, meta.BuiltinKind, ns); ok {
			built.GVR = meta.GVR
			list = built
		}
	}
	if list == nil {
		list = p.crd.Project(meta, objs, allNS, extra)
	}
	if len(extra.ColumnConfig) > 0 && list != nil {
		list = ApplyColumnFilter(list, extra.ColumnConfig)
	}
	return list
}

// ApplyColumnFilter filters and reorders ResourceList columns according to views.yaml column names.
// Unknown column names are silently skipped; if none match, the original list is preserved.
func ApplyColumnFilter(list *k8s.ResourceList, visibleCols []string) *k8s.ResourceList {
	if list == nil || len(visibleCols) == 0 || len(list.Columns) == 0 {
		return list
	}
	idxByTitle := make(map[string]int, len(list.Columns))
	for i, c := range list.Columns {
		idxByTitle[strings.ToUpper(strings.TrimSpace(c.Title))] = i
	}
	var keepIdx []int
	var newCols []k8s.TableColumn
	for _, want := range visibleCols {
		if idx, ok := idxByTitle[strings.ToUpper(strings.TrimSpace(want))]; ok {
			keepIdx = append(keepIdx, idx)
			newCols = append(newCols, list.Columns[idx])
		}
	}
	if len(keepIdx) == 0 {
		return list
	}
	newItems := make([]k8s.ResourceItem, len(list.Items))
	for i, it := range list.Items {
		cells := make([]string, len(keepIdx))
		for ci, oldIdx := range keepIdx {
			if oldIdx < len(it.Cells) {
				cells[ci] = it.Cells[oldIdx]
			}
		}
		it.Cells = cells
		newItems[i] = it
	}
	return &k8s.ResourceList{
		Kind:    list.Kind,
		GVR:     list.GVR,
		IsCRD:   list.IsCRD,
		Columns: newCols,
		Items:   newItems,
	}
}
