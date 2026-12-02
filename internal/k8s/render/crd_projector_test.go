package render

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k666s/internal/k8s"
	"k666s/internal/k8s/discovery"
)

func TestDynamicCRDProjectorPrinterColumnsAndHealth(t *testing.T) {
	proj := NewDynamicCRDProjector()
	meta := &discovery.ResourceMeta{
		GVR:        schema.GroupVersionResource{Group: "cert-manager.io", Version: "v1", Resource: "certificates"},
		Kind:       "Certificate",
		Plural:     "certificates",
		Namespaced: true,
		IsCRD:      true,
		PrinterColumns: []discovery.PrinterColumn{
			{Name: "Ready", Type: "string", JSONPath: `.status.conditions[?(@.type=="Ready")].status`},
			{Name: "Secret", Type: "string", JSONPath: ".spec.secretName"},
			{Name: "Revision", Type: "integer", JSONPath: ".status.revision"},
			{Name: "Renewal", Type: "date", JSONPath: ".status.renewalTime"},
			{Name: "Missing", Type: "string", JSONPath: ".spec.nonexistent"},
			{Name: "WideOnly", Type: "string", JSONPath: ".spec.issuerRef.name", Priority: 1},
		},
	}

	ts := time.Now().Add(-3 * time.Hour).UTC().Format(time.RFC3339)
	objs := []*unstructured.Unstructured{
		{Object: map[string]any{
			"apiVersion": "cert-manager.io/v1",
			"kind":       "Certificate",
			"metadata": map[string]any{
				"name":              "web-tls",
				"namespace":         "prod",
				"creationTimestamp": ts,
			},
			"spec": map[string]any{
				"secretName": "web-tls-secret",
			},
			"status": map[string]any{
				"revision":    int64(4),
				"renewalTime": ts,
				"conditions": []any{
					map[string]any{"type": "Ready", "status": "True", "reason": "Ready"},
				},
			},
		}},
		{Object: map[string]any{
			"apiVersion": "cert-manager.io/v1",
			"kind":       "Certificate",
			"metadata": map[string]any{
				"name":              "broken-tls",
				"namespace":         "prod",
				"creationTimestamp": ts,
			},
			"spec": map[string]any{
				"secretName": "broken-secret",
			},
			"status": map[string]any{
				"conditions": []any{
					map[string]any{"type": "Ready", "status": "False", "reason": "IssuerNotReady"},
				},
			},
		}},
	}

	rl := proj.Project(meta, objs, true, ProjectContext{})
	if len(rl.Columns) != 8 { // NAMESPACE, NAME, READY, SECRET, REVISION, RENEWAL, MISSING, CREATED (WideOnly skipped)
		t.Fatalf("expected 8 columns (skipping Priority>0), got %d: %+v", len(rl.Columns), rl.Columns)
	}
	if len(rl.Items) != 2 {
		t.Fatalf("expected 2 items, got %d", len(rl.Items))
	}
	// Sorted alphabetically by name: broken-tls then web-tls
	broken := rl.Items[0]
	web := rl.Items[1]
	if broken.Name != "broken-tls" || broken.Health != k8s.HealthError {
		t.Fatalf("expected broken-tls HealthError, got %+v", broken)
	}
	if web.Name != "web-tls" || web.Health != k8s.HealthOK {
		t.Fatalf("expected web-tls HealthOK, got %+v", web)
	}
	if web.Cells[2] != "True" || web.Cells[3] != "web-tls-secret" || web.Cells[4] != "4" || web.Cells[6] != "-" {
		t.Fatalf("unexpected web-tls projected cells: %v", web.Cells)
	}

	// Test ApplyColumnFilter (used by views.yaml)
	filtered := ApplyColumnFilter(rl, []string{"NAME", "SECRET", "READY"})
	if len(filtered.Columns) != 3 || filtered.Columns[1].Title != "SECRET" || filtered.Items[1].Cells[1] != "web-tls-secret" {
		t.Fatalf("ApplyColumnFilter failed: cols=%+v cells=%v", filtered.Columns, filtered.Items[1].Cells)
	}

	// Test GenericDetailBuilder
	builder := NewGenericDetailBuilder(nil, nil)
	det := builder.BuildFromUnstructured(context.Background(), meta, objs[1])
	if det.Name != "broken-tls" || det.Health != k8s.HealthError || len(det.Sections) < 3 {
		t.Fatalf("unexpected GenericDetailBuilder output: %+v", det)
	}
}

func TestDynamicCRDProjectorFallbackWithoutColumns(t *testing.T) {
	proj := NewDynamicCRDProjector()
	meta := &discovery.ResourceMeta{
		GVR:        schema.GroupVersionResource{Group: "example.io", Version: "v1alpha1", Resource: "widgets"},
		Kind:       "Widget",
		Plural:     "widgets",
		Namespaced: false,
		IsCRD:      true,
	}
	objs := []*unstructured.Unstructured{
		{Object: map[string]any{
			"apiVersion": "example.io/v1alpha1",
			"kind":       "Widget",
			"metadata":   map[string]any{"name": "w1"},
			"status":     map[string]any{"phase": "Pending"},
		}},
	}
	rl := proj.Project(meta, objs, true, ProjectContext{})
	if len(rl.Columns) != 3 || rl.Columns[0].Title != "NAME" || rl.Columns[1].Title != "STATUS" || rl.Columns[2].Title != "CREATED" {
		t.Fatalf("unexpected fallback columns: %+v", rl.Columns)
	}
	if rl.Items[0].Status != "Pending" || rl.Items[0].Health != k8s.HealthWarn {
		t.Fatalf("expected Pending/HealthWarn, got %+v", rl.Items[0])
	}
}

func TestDynamicCRDProjectorConcurrencyNilAndSanitize(t *testing.T) {
	proj := NewDynamicCRDProjector()
	meta := &discovery.ResourceMeta{
		GVR:        schema.GroupVersionResource{Group: "example.io", Version: "v1", Resource: "apps"},
		Kind:       "App",
		Plural:     "apps",
		Namespaced: true,
		IsCRD:      true,
		PrinterColumns: []discovery.PrinterColumn{
			{Name: "HOSTS", Type: "string", JSONPath: `{range .spec.hosts[*]}{@},{end}`},
			{Name: "MSG", Type: "string", JSONPath: `.status.message`},
		},
	}
	objs := []*unstructured.Unstructured{
		nil,
		{Object: map[string]any{
			"metadata": map[string]any{"namespace": "prod", "name": "a"},
			"spec":     map[string]any{"hosts": []any{"h1.local", "h2.local"}},
			"status":   map[string]any{"message": "\x1b[31merr\x1b[0m\nline2"},
		}},
		{Object: map[string]any{
			"metadata": map[string]any{"namespace": "prod", "name": "b"},
			"spec":     map[string]any{"hosts": []any{"h3.local"}},
			"status":   map[string]any{"message": "ok"},
		}},
	}

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				rl := proj.Project(meta, objs, true, ProjectContext{})
				if len(rl.Items) != 2 {
					t.Errorf("expected 2 non-nil items, got %d", len(rl.Items))
					return
				}
				if rl.Items[0].Cells[2] != "h1.local,h2.local," || rl.Items[1].Cells[2] != "h3.local," {
					t.Errorf("range JSONPath state corrupted: %v / %v", rl.Items[0].Cells, rl.Items[1].Cells)
					return
				}
				if strings.Contains(rl.Items[0].Cells[3], "\x1b") || strings.Contains(rl.Items[0].Cells[3], "\n") {
					t.Errorf("expected sanitized cell without ANSI/newline, got %q", rl.Items[0].Cells[3])
					return
				}
			}
		}()
	}
	wg.Wait()
}
