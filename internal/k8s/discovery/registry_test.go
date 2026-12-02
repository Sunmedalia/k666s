package discovery

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k666s/internal/k8s"
)

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func jsonResp(status int, body any) *http.Response {
	var buf bytes.Buffer
	_ = json.NewEncoder(&buf).Encode(body)
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(&buf),
	}
}

func newMockDiscoveryClient(t *testing.T, fn rtFunc) *k8s.Client {
	t.Helper()
	rc := &rest.Config{Host: "http://mock.k8s.local", Transport: fn}
	cs, err := kubernetes.NewForConfig(rc)
	if err != nil {
		t.Fatal(err)
	}
	dyn, err := dynamic.NewForConfig(rc)
	if err != nil {
		t.Fatal(err)
	}
	return k8s.NewClientFromInterfaces("test", cs, dyn, nil, rc, false)
}

func TestRegistryDiscoversCRDsAndPrinterColumns(t *testing.T) {
	cl := newMockDiscoveryClient(t, func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/api":
			return jsonResp(http.StatusOK, metav1.APIVersions{Versions: []string{"v1"}}), nil
		case "/api/v1":
			return jsonResp(http.StatusOK, metav1.APIResourceList{
				GroupVersion: "v1",
				APIResources: []metav1.APIResource{
					{Name: "pods", SingularName: "pod", Kind: "Pod", Namespaced: true, ShortNames: []string{"po"}, Verbs: metav1.Verbs{"get", "list", "watch"}},
				},
			}), nil
		case "/apis":
			return jsonResp(http.StatusOK, metav1.APIGroupList{
				Groups: []metav1.APIGroup{
					{
						Name:             "cert-manager.io",
						PreferredVersion: metav1.GroupVersionForDiscovery{GroupVersion: "cert-manager.io/v1", Version: "v1"},
						Versions:         []metav1.GroupVersionForDiscovery{{GroupVersion: "cert-manager.io/v1", Version: "v1"}},
					},
				},
			}), nil
		case "/apis/cert-manager.io/v1":
			return jsonResp(http.StatusOK, metav1.APIResourceList{
				GroupVersion: "cert-manager.io/v1",
				APIResources: []metav1.APIResource{
					{Name: "certificates", SingularName: "certificate", Kind: "Certificate", Namespaced: true, ShortNames: []string{"cert", "certs"}, Verbs: metav1.Verbs{"get", "list", "watch", "delete", "update"}},
				},
			}), nil
		case "/apis/apiextensions.k8s.io/v1/customresourcedefinitions":
			return jsonResp(http.StatusOK, map[string]any{
				"apiVersion": "apiextensions.k8s.io/v1",
				"kind":       "CustomResourceDefinitionList",
				"items": []any{
					map[string]any{
						"apiVersion": "apiextensions.k8s.io/v1",
						"kind":       "CustomResourceDefinition",
						"metadata":   map[string]any{"name": "certificates.cert-manager.io"},
						"spec": map[string]any{
							"group": "cert-manager.io",
							"scope": "Namespaced",
							"names": map[string]any{
								"plural":     "certificates",
								"singular":   "certificate",
								"kind":       "Certificate",
								"shortNames": []any{"cert", "certs"},
							},
							"versions": []any{
								map[string]any{
									"name":    "v1",
									"served":  true,
									"storage": true,
									"additionalPrinterColumns": []any{
										map[string]any{"name": "Ready", "type": "string", "jsonPath": `.status.conditions[?(@.type=="Ready")].status`},
										map[string]any{"name": "Secret", "type": "string", "jsonPath": ".spec.secretName"},
										map[string]any{"name": "Age", "type": "date", "jsonPath": ".metadata.creationTimestamp"},
									},
								},
							},
						},
					},
				},
			}), nil
		default:
			return jsonResp(http.StatusNotFound, metav1.Status{Status: metav1.StatusFailure, Code: 404}), nil
		}
	})

	reg := NewRegistry(cl)
	if err := reg.Refresh(context.Background()); err != nil {
		t.Fatalf("Refresh failed: %v", err)
	}

	// Resolve CRD by short name "cert"
	cert, ok := reg.Resolve("cert")
	if !ok {
		t.Fatalf("expected Resolve('cert') to find Certificate CRD")
	}
	wantGVR := schema.GroupVersionResource{Group: "cert-manager.io", Version: "v1", Resource: "certificates"}
	if cert.GVR != wantGVR || !cert.IsCRD || !cert.Namespaced {
		t.Fatalf("unexpected Certificate meta: %+v", cert)
	}
	if len(cert.PrinterColumns) != 3 || cert.PrinterColumns[0].Name != "Ready" || cert.PrinterColumns[1].JSONPath != ".spec.secretName" {
		t.Fatalf("unexpected CRD printer columns: %+v", cert.PrinterColumns)
	}

	// Built-ins still resolve by short name
	po, ok := reg.Resolve("po")
	if !ok || po.BuiltinKind != k8s.KindPods {
		t.Fatalf("expected 'po' to resolve to KindPods, got %+v", po)
	}

	// FuzzyMatch powers ':' palette
	matches := reg.FuzzyMatch("cer")
	if len(matches) == 0 || matches[0].GVR != wantGVR {
		t.Fatalf("expected FuzzyMatch('cer') to rank Certificate first, got %+v", matches)
	}
	if len(reg.CRDs()) != 1 {
		t.Fatalf("expected 1 CRD in registry.CRDs(), got %d", len(reg.CRDs()))
	}
}

func TestRegistryGracefullySkipsCRDOn403(t *testing.T) {
	cl := newMockDiscoveryClient(t, func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/api":
			return jsonResp(http.StatusOK, metav1.APIVersions{Versions: []string{"v1"}}), nil
		case "/api/v1":
			return jsonResp(http.StatusOK, metav1.APIResourceList{
				GroupVersion: "v1",
				APIResources: []metav1.APIResource{
					{Name: "pods", Kind: "Pod", Namespaced: true, ShortNames: []string{"po"}, Verbs: metav1.Verbs{"get", "list"}},
				},
			}), nil
		case "/apis":
			return jsonResp(http.StatusOK, metav1.APIGroupList{}), nil
		case "/apis/apiextensions.k8s.io/v1/customresourcedefinitions":
			return jsonResp(http.StatusForbidden, metav1.Status{
				TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Status"},
				Status:   metav1.StatusFailure,
				Reason:   metav1.StatusReasonForbidden,
				Code:     403,
			}), nil
		default:
			return jsonResp(http.StatusNotFound, metav1.Status{Code: 404}), nil
		}
	})

	reg := NewRegistry(cl)
	if err := reg.Refresh(context.Background()); err != nil {
		t.Fatalf("expected 403 on CRD list to degrade silently, got err: %v", err)
	}
	if _, ok := reg.Resolve("po"); !ok {
		t.Fatalf("built-in pods must still resolve when CRD list returns 403")
	}
}
