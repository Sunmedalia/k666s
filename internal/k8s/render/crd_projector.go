package render

import (
	"bytes"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/util/jsonpath"
	"k666s/internal/k8s"
	"k666s/internal/k8s/discovery"
)

var ansiEscapeRe = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)

// DynamicCRDProjector renders any Kubernetes Unstructured object list using CRD
// additionalPrinterColumns evaluated via k8s.io/client-go/util/jsonpath.
// Note: client-go's jsonpath.JSONPath mutates internal parser/range state during Execute()
// and is not concurrency-safe, so we only cache parse validation results and instantiate
// a fresh JSONPath evaluator per call.
type DynamicCRDProjector struct {
	mu          sync.RWMutex
	invalidExpr map[string]struct{}
}

func NewDynamicCRDProjector() *DynamicCRDProjector {
	return &DynamicCRDProjector{
		invalidExpr: make(map[string]struct{}),
	}
}

func (p *DynamicCRDProjector) newEvaluator(expr string) (*jsonpath.JSONPath, error) {
	p.mu.RLock()
	_, bad := p.invalidExpr[expr]
	p.mu.RUnlock()
	if bad {
		return nil, fmt.Errorf("cached invalid jsonpath %q", expr)
	}
	jp := jsonpath.New(expr).AllowMissingKeys(true)
	template := expr
	if !strings.HasPrefix(template, "{") {
		template = "{" + template + "}"
	}
	if err := jp.Parse(template); err != nil {
		p.mu.Lock()
		if len(p.invalidExpr) < 1024 {
			p.invalidExpr[expr] = struct{}{}
		}
		p.mu.Unlock()
		return nil, err
	}
	return jp, nil
}

// Project converts Unstructured objects into a k8s.ResourceList for table rendering.
func (p *DynamicCRDProjector) Project(meta *discovery.ResourceMeta, objs []*unstructured.Unstructured, allNS bool, _ ProjectContext) *k8s.ResourceList {
	var kind k8s.ResourceKind
	namespaced := false
	isCRD := true
	var printerCols []discovery.PrinterColumn
	if meta != nil {
		if meta.BuiltinKind != "" {
			kind = meta.BuiltinKind
		} else {
			kind = k8s.ResourceKind(meta.Plural)
		}
		namespaced = meta.Namespaced
		isCRD = meta.IsCRD
		for _, pc := range meta.PrinterColumns {
			// Standard table displays Priority == 0 columns; skip redundant Name/Age/Namespace columns.
			if pc.Priority > 0 {
				continue
			}
			upper := strings.ToUpper(strings.TrimSpace(pc.Name))
			if upper == "NAME" || upper == "NAMESPACE" || upper == "AGE" {
				continue
			}
			printerCols = append(printerCols, pc)
		}
	}

	cols := make([]k8s.TableColumn, 0, len(printerCols)+4)
	if allNS && namespaced {
		cols = append(cols, k8s.TableColumn{Title: "NAMESPACE", Weight: 14, Min: 10})
	}
	cols = append(cols, k8s.TableColumn{Title: "NAME", Weight: 28, Min: 16})

	useFallbackStatus := len(printerCols) == 0
	if useFallbackStatus {
		cols = append(cols, k8s.TableColumn{Title: "STATUS", Weight: 18, Min: 10})
	} else {
		for _, pc := range printerCols {
			w, minW := 16, 8
			if pc.Type == "boolean" || pc.Type == "integer" {
				w, minW = 10, 6
			} else if pc.Type == "date" {
				w, minW = 12, 8
			}
			cols = append(cols, k8s.TableColumn{
				Title:  strings.ToUpper(pc.Name),
				Weight: w,
				Min:    minW,
			})
		}
	}
	cols = append(cols, k8s.TableColumn{Title: "CREATED", Weight: 19, Min: 19})

	sorted := make([]*unstructured.Unstructured, 0, len(objs))
	for _, u := range objs {
		if u != nil {
			sorted = append(sorted, u)
		}
	}
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].GetNamespace() != sorted[j].GetNamespace() {
			return sorted[i].GetNamespace() < sorted[j].GetNamespace()
		}
		return sorted[i].GetName() < sorted[j].GetName()
	})

	items := make([]k8s.ResourceItem, 0, len(sorted))
	for _, u := range sorted {
		if u == nil {
			continue
		}
		created := u.GetCreationTimestamp().Time
		createdStr := "-"
		if !created.IsZero() {
			createdStr = created.Local().Format("2006-01-02 15:04:05")
		}
		status, health := inferUnstructuredHealth(u)

		cells := make([]string, 0, len(cols))
		if allNS && namespaced {
			cells = append(cells, u.GetNamespace())
		}
		cells = append(cells, u.GetName())

		if useFallbackStatus {
			cells = append(cells, status)
		} else {
			for _, pc := range printerCols {
				val := p.evalColumn(u.Object, pc)
				cells = append(cells, val)
			}
		}
		cells = append(cells, createdStr)

		searchParts := make([]string, 0, len(cells)+2)
		searchParts = append(searchParts, u.GetNamespace(), u.GetName(), status)
		searchParts = append(searchParts, cells...)
		it := k8s.ResourceItem{
			Kind:       kind,
			Namespaced: namespaced,
			IsCRD:      isCRD,
			Namespace:  u.GetNamespace(),
			Name:       u.GetName(),
			Status:     status,
			Health:     health,
			Cells:      cells,
			SearchText: strings.ToLower(strings.Join(searchParts, " ")),
			CreatedAt:  created,
		}
		if meta != nil {
			it.GVR = meta.GVR
		}
		items = append(items, it)
	}

	rl := &k8s.ResourceList{
		Kind:    kind,
		IsCRD:   isCRD,
		Columns: cols,
		Items:   items,
	}
	if meta != nil {
		rl.GVR = meta.GVR
	}
	return rl
}

func (p *DynamicCRDProjector) evalColumn(obj map[string]any, pc discovery.PrinterColumn) string {
	jp, err := p.newEvaluator(pc.JSONPath)
	if err != nil {
		return "-"
	}
	var buf bytes.Buffer
	if err := jp.Execute(&buf, obj); err != nil {
		return "-"
	}
	val := sanitizeCellValue(buf.String())
	if val == "" || val == "<no value>" {
		return "-"
	}
	if strings.EqualFold(pc.Type, "date") {
		if ts, err := time.Parse(time.RFC3339, val); err == nil {
			return k8s.ShortAge(ts)
		}
		if ts, err := time.Parse(time.RFC3339Nano, val); err == nil {
			return k8s.ShortAge(ts)
		}
	}
	return val
}

func sanitizeCellValue(raw string) string {
	s := ansiEscapeRe.ReplaceAllString(raw, "")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\r' || r == '\n' || r == '\t' {
			b.WriteByte(' ')
			continue
		}
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

func inferUnstructuredHealth(u *unstructured.Unstructured) (string, k8s.HealthLevel) {
	statusMap, _ := u.Object["status"].(map[string]any)
	if statusMap == nil {
		return "Active", k8s.HealthOK
	}
	if phase, ok := statusMap["phase"].(string); ok && phase != "" {
		return phase, healthFromWord(phase)
	}
	if state, ok := statusMap["state"].(string); ok && state != "" {
		return state, healthFromWord(state)
	}
	if conds, ok := statusMap["conditions"].([]any); ok {
		for _, rawC := range conds {
			cm, ok := rawC.(map[string]any)
			if !ok {
				continue
			}
			ctype, _ := cm["type"].(string)
			cstatus, _ := cm["status"].(string)
			reason, _ := cm["reason"].(string)
			if strings.EqualFold(ctype, "Ready") || strings.EqualFold(ctype, "Available") || strings.EqualFold(ctype, "Synced") || strings.EqualFold(ctype, "Established") {
				switch strings.ToLower(cstatus) {
				case "true":
					return ctype, k8s.HealthOK
				case "false":
					if reason != "" {
						return fmt.Sprintf("Not%s(%s)", ctype, reason), k8s.HealthError
					}
					return "Not" + ctype, k8s.HealthError
				default:
					return ctype + ":Unknown", k8s.HealthWarn
				}
			}
		}
	}
	return "Active", k8s.HealthOK
}

func healthFromWord(s string) k8s.HealthLevel {
	low := strings.ToLower(s)
	switch {
	case strings.Contains(low, "fail"), strings.Contains(low, "error"), strings.Contains(low, "crash"), strings.Contains(low, "degraded"), strings.Contains(low, "false"):
		return k8s.HealthError
	case strings.Contains(low, "pend"), strings.Contains(low, "progress"), strings.Contains(low, "wait"), strings.Contains(low, "unknown"), strings.Contains(low, "terminat"):
		return k8s.HealthWarn
	case strings.Contains(low, "complete"), strings.Contains(low, "succeed"):
		return k8s.HealthMuted
	default:
		return k8s.HealthOK
	}
}
