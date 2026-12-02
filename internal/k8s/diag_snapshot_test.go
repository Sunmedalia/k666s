package k8s

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

func generateTestCertPEM(t *testing.T, cn string, notBefore, notAfter time.Time) []byte {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestFetchDiagSnapshotRBACDegradationAndSecretMetadataOnly(t *testing.T) {
	expTime := time.Now().Add(72 * time.Hour).UTC().Truncate(time.Second)
	certPEM := generateTestCertPEM(t, "api.example.com", time.Now().Add(-24*time.Hour), expTime)

	var sawTLSFieldSelector, sawPartialMeta, sawUnfilteredFullSecrets bool
	client := newMockK8sClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/nodes":
			writeK8sJSON(w, http.StatusOK, corev1.NodeList{
				Items: []corev1.Node{{ObjectMeta: metav1.ObjectMeta{Name: "node-1"}}},
			})
		case "/api/v1/secrets":
			fs := r.URL.Query().Get("fieldSelector")
			acc := r.Header.Get("Accept")
			if fs == "type=kubernetes.io/tls" {
				sawTLSFieldSelector = true
				writeK8sJSON(w, http.StatusOK, corev1.SecretList{
					Items: []corev1.Secret{
						{
							ObjectMeta: metav1.ObjectMeta{
								Namespace: "prod",
								Name:      "api-tls",
								Annotations: map[string]string{
									corev1.LastAppliedConfigAnnotation: `{"data":{"tls.key":"SHOULD-BE-STRIPPED"}}`,
									"team":                             "platform",
								},
							},
							Type: corev1.SecretTypeTLS,
							Data: map[string][]byte{
								"tls.crt": certPEM,
								"tls.key": []byte("SUPER-SENSITIVE-PRIVATE-KEY-DO-NOT-STORE"),
							},
						},
					},
				})
			} else if strings.Contains(acc, "PartialObjectMetadataList") {
				sawPartialMeta = true
				writeK8sJSON(w, http.StatusOK, metav1.PartialObjectMetadataList{
					TypeMeta: metav1.TypeMeta{APIVersion: "meta.k8s.io/v1", Kind: "PartialObjectMetadataList"},
					Items: []metav1.PartialObjectMetadata{
						{
							ObjectMeta: metav1.ObjectMeta{
								Namespace: "prod",
								Name:      "app-opaque",
								Annotations: map[string]string{
									corev1.LastAppliedConfigAnnotation: `{"data":{"password":"SECRET"}}`,
								},
							},
						},
					},
				})
			} else {
				sawUnfilteredFullSecrets = true
				writeK8sJSON(w, http.StatusOK, corev1.SecretList{})
			}
		case "/api/v1/configmaps":
			writeK8sJSON(w, http.StatusOK, corev1.ConfigMapList{
				Items: []corev1.ConfigMap{
					{
						ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "app-cfg"},
						Data:       map[string]string{"config.yaml": "hello: world"},
					},
				},
			})
		case "/apis/autoscaling/v2/horizontalpodautoscalers":
			writeK8sJSON(w, http.StatusForbidden, k8sStatusError(403, metav1.StatusReasonForbidden, "hpas forbidden"))
		default:
			writeK8sJSON(w, http.StatusOK, map[string]any{"apiVersion": "v1", "kind": "List", "items": []any{}})
		}
	}, true)

	ds, err := client.FetchDiagSnapshot(context.Background(), "all", nil)
	if err != nil {
		t.Fatalf("FetchDiagSnapshot failed: %v", err)
	}
	if !ds.Tier2Loaded {
		t.Fatalf("expected Tier2Loaded=true")
	}
	if got := ds.CollectedResources["hpas"]; got != CollectionForbidden {
		t.Fatalf("expected hpas state=%q, got %q", CollectionForbidden, got)
	}
	if got := ds.CollectedResources["secrets"]; got != CollectionCollected {
		t.Fatalf("expected secrets state=%q, got %q", CollectionCollected, got)
	}
	if !sawTLSFieldSelector || !sawPartialMeta || sawUnfilteredFullSecrets {
		t.Fatalf("expected TLS fieldSelector + PartialObjectMetadataList and NO unfiltered Secrets.List; tls=%v meta=%v unfiltered=%v",
			sawTLSFieldSelector, sawPartialMeta, sawUnfilteredFullSecrets)
	}
	if len(ds.Secrets) != 2 {
		t.Fatalf("expected 2 SecretSummaries (1 TLS + 1 metadata-only), got %d", len(ds.Secrets))
	}
	sec := ds.Secrets[0]
	if _, leaked := sec.Annotations[corev1.LastAppliedConfigAnnotation]; leaked {
		t.Fatalf("last-applied-configuration must be stripped from SecretSummary annotations")
	}
	if sec.Annotations["team"] != "platform" {
		t.Fatalf("expected safe annotations preserved, got %+v", sec.Annotations)
	}
	if !sec.HasTLSCert || sec.TLSCertSubject != "api.example.com" || !sec.TLSCertNotAfter.Equal(expTime) {
		t.Fatalf("unexpected TLS cert metadata: %+v", sec)
	}
	if !sec.Keys["tls.key"] || !sec.Keys["tls.crt"] {
		t.Fatalf("expected key names preserved, got %+v", sec.Keys)
	}
	// Structural security invariant: SecretSummary must not contain any plaintext Data field
	st := reflect.TypeOf(sec)
	for i := 0; i < st.NumField(); i++ {
		f := st.Field(i)
		if f.Name == "Data" || f.Name == "StringData" {
			t.Fatalf("SecretSummary must not carry plaintext field %q", f.Name)
		}
	}
}

func TestTier2ResourceDetailsAndLists(t *testing.T) {
	minR := int32(2)
	minAvail := intstr.FromInt(1)
	fp := admissionv1.Fail

	hpa := autoscalingv2.HorizontalPodAutoscaler{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "web-hpa"},
		Spec: autoscalingv2.HorizontalPodAutoscalerSpec{
			ScaleTargetRef: autoscalingv2.CrossVersionObjectReference{Kind: "Deployment", Name: "web"},
			MinReplicas:    &minR,
			MaxReplicas:    10,
		},
		Status: autoscalingv2.HorizontalPodAutoscalerStatus{CurrentReplicas: 4, DesiredReplicas: 4},
	}
	pdb := policyv1.PodDisruptionBudget{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "web-pdb"},
		Spec: policyv1.PodDisruptionBudgetSpec{
			MinAvailable: &minAvail,
			Selector:     &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
		},
		Status: policyv1.PodDisruptionBudgetStatus{CurrentHealthy: 2, ExpectedPods: 2, DisruptionsAllowed: 1},
	}
	rq := corev1.ResourceQuota{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "ns-quota"},
		Status: corev1.ResourceQuotaStatus{
			Hard: corev1.ResourceList{corev1.ResourcePods: resource.MustParse("10")},
			Used: corev1.ResourceList{corev1.ResourcePods: resource.MustParse("9")},
		},
	}
	lr := corev1.LimitRange{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "default-limits"},
		Spec: corev1.LimitRangeSpec{
			Limits: []corev1.LimitRangeItem{{Type: corev1.LimitTypeContainer}},
		},
	}
	mwh := admissionv1.MutatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: "mutate-wh"},
		Webhooks: []admissionv1.MutatingWebhook{
			{
				Name:          "inject.example.io",
				FailurePolicy: &fp,
				ClientConfig: admissionv1.WebhookClientConfig{
					Service: &admissionv1.ServiceReference{Namespace: "kube-system", Name: "mutator-svc"},
				},
			},
		},
	}
	vwh := admissionv1.ValidatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: "validate-wh"},
		Webhooks: []admissionv1.ValidatingWebhook{
			{
				Name:          "policy.example.io",
				FailurePolicy: &fp,
				ClientConfig: admissionv1.WebhookClientConfig{
					Service: &admissionv1.ServiceReference{Namespace: "kube-system", Name: "validator-svc"},
				},
			},
		},
	}

	client := newMockK8sClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/apis/autoscaling/v2/horizontalpodautoscalers":
			writeK8sJSON(w, http.StatusOK, autoscalingv2.HorizontalPodAutoscalerList{Items: []autoscalingv2.HorizontalPodAutoscaler{hpa}})
		case "/apis/autoscaling/v2/namespaces/prod/horizontalpodautoscalers/web-hpa":
			writeK8sJSON(w, http.StatusOK, hpa)
		case "/apis/policy/v1/poddisruptionbudgets":
			writeK8sJSON(w, http.StatusOK, policyv1.PodDisruptionBudgetList{Items: []policyv1.PodDisruptionBudget{pdb}})
		case "/apis/policy/v1/namespaces/prod/poddisruptionbudgets/web-pdb":
			writeK8sJSON(w, http.StatusOK, pdb)
		case "/api/v1/resourcequotas":
			writeK8sJSON(w, http.StatusOK, corev1.ResourceQuotaList{Items: []corev1.ResourceQuota{rq}})
		case "/api/v1/namespaces/prod/resourcequotas/ns-quota":
			writeK8sJSON(w, http.StatusOK, rq)
		case "/api/v1/limitranges":
			writeK8sJSON(w, http.StatusOK, corev1.LimitRangeList{Items: []corev1.LimitRange{lr}})
		case "/api/v1/namespaces/prod/limitranges/default-limits":
			writeK8sJSON(w, http.StatusOK, lr)
		case "/apis/admissionregistration.k8s.io/v1/mutatingwebhookconfigurations":
			writeK8sJSON(w, http.StatusOK, admissionv1.MutatingWebhookConfigurationList{Items: []admissionv1.MutatingWebhookConfiguration{mwh}})
		case "/apis/admissionregistration.k8s.io/v1/mutatingwebhookconfigurations/mutate-wh":
			writeK8sJSON(w, http.StatusOK, mwh)
		case "/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations":
			writeK8sJSON(w, http.StatusOK, admissionv1.ValidatingWebhookConfigurationList{Items: []admissionv1.ValidatingWebhookConfiguration{vwh}})
		case "/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations/validate-wh":
			writeK8sJSON(w, http.StatusOK, vwh)
		default:
			writeK8sJSON(w, http.StatusOK, map[string]any{"apiVersion": "v1", "kind": "List", "items": []any{}})
		}
	}, true)

	ctx := context.Background()
	cases := []struct {
		kind ResourceKind
		ns   string
		name string
	}{
		{KindHPAs, "prod", "web-hpa"},
		{KindPDBs, "prod", "web-pdb"},
		{KindResourceQuotas, "prod", "ns-quota"},
		{KindLimitRanges, "prod", "default-limits"},
		{KindMutatingWebhooks, "", "mutate-wh"},
		{KindValidatingWebhooks, "", "validate-wh"},
	}
	for _, tc := range cases {
		list, err := client.ListResource(ctx, tc.kind, "all")
		if err != nil {
			t.Fatalf("ListResource(%s): %v", tc.kind, err)
		}
		if len(list.Items) != 1 || list.Items[0].Name != tc.name {
			t.Fatalf("ListResource(%s) unexpected items: %+v", tc.kind, list.Items)
		}
		det, err := client.GetDetail(ctx, tc.kind, tc.ns, tc.name)
		if err != nil {
			t.Fatalf("GetDetail(%s): %v", tc.kind, err)
		}
		if det.RawObject == nil || len(det.Sections) == 0 {
			t.Fatalf("GetDetail(%s) missing raw object or sections: %+v", tc.kind, det)
		}
	}
}
