package rbac

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"
	"k666s/internal/k8s"
)

// SanitizedSnapshot is a security-scrubbed RBAC + workload posture baseline serialized to JSON.
// SECURITY INVARIANT: NEVER persists Secret.Data, container Env/EnvFrom values, Command/Args, or tokens.
type SanitizedSnapshot struct {
	SchemaVersion       string                        `json:"schemaVersion"`
	CapturedAt          time.Time                     `json:"capturedAt"`
	ClusterName         string                        `json:"clusterName"`
	Namespace           string                        `json:"namespace"`
	Namespaces          []corev1.Namespace            `json:"namespaces,omitempty"`
	Nodes               []corev1.Node                 `json:"nodes,omitempty"`
	Pods                []corev1.Pod                  `json:"pods,omitempty"`
	Deployments         []appsv1.Deployment           `json:"deployments,omitempty"`
	Services            []corev1.Service              `json:"services,omitempty"`
	Ingresses           []networkingv1.Ingress        `json:"ingresses,omitempty"`
	NetworkPolicies     []networkingv1.NetworkPolicy  `json:"networkPolicies,omitempty"`
	ServiceAccounts     []corev1.ServiceAccount       `json:"serviceAccounts,omitempty"`
	Roles               []rbacv1.Role                 `json:"roles,omitempty"`
	ClusterRoles        []rbacv1.ClusterRole          `json:"clusterRoles,omitempty"`
	RoleBindings        []rbacv1.RoleBinding          `json:"roleBindings,omitempty"`
	ClusterRoleBindings []rbacv1.ClusterRoleBinding   `json:"clusterRoleBindings,omitempty"`
	SecretMeta          []k8s.SecretMetadata          `json:"secretMeta,omitempty"`
}

// BuildSanitizedSnapshot strips all potentially sensitive fields (container Env, EnvFrom, Command, Args,
// Status secrets, and non-IAM annotations) before creating a baseline snapshot for disk persistence or CI diffing.
func BuildSanitizedSnapshot(in *RBACInput) *SanitizedSnapshot {
	if in == nil {
		return &SanitizedSnapshot{SchemaVersion: "k666s.rbac.snapshot/v1", CapturedAt: time.Now().UTC()}
	}
	snap := &SanitizedSnapshot{
		SchemaVersion:       "k666s.rbac.snapshot/v1",
		CapturedAt:          time.Now().UTC(),
		ClusterName:         in.ClusterName,
		Namespace:           in.Namespace,
		Roles:               scrubRoles(in.Roles),
		ClusterRoles:        scrubClusterRoles(in.ClusterRoles),
		RoleBindings:        scrubRoleBindings(in.RoleBindings),
		ClusterRoleBindings: scrubClusterRoleBindings(in.ClusterRoleBindings),
		SecretMeta:          scrubSecretMeta(in.SecretMeta),
	}

	for _, ns := range in.Namespaces {
		snap.Namespaces = append(snap.Namespaces, corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{Name: ns.Name, Labels: copyStrMap(ns.Labels)},
		})
	}
	for _, n := range in.Nodes {
		snap.Nodes = append(snap.Nodes, corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: n.Name, Labels: copyStrMap(n.Labels)},
		})
	}
	for _, sa := range in.ServiceAccounts {
		// Retain ONLY cloud workload identity annotations (IRSA / GKE WI / AKS WI).
		safeAnn := map[string]string{}
		for _, c := range DetectCloudIAMAnnotations(sa.Annotations) {
			safeAnn[c.Key] = c.Identity
		}
		snap.ServiceAccounts = append(snap.ServiceAccounts, corev1.ServiceAccount{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:   sa.Namespace,
				Name:        sa.Name,
				Labels:      copyStrMap(sa.Labels),
				Annotations: safeAnn,
			},
			AutomountServiceAccountToken: sa.AutomountServiceAccountToken,
		})
	}
	for _, p := range in.Pods {
		snap.Pods = append(snap.Pods, scrubPod(p))
	}
	for _, d := range in.Deployments {
		snap.Deployments = append(snap.Deployments, appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{Namespace: d.Namespace, Name: d.Name, Labels: copyStrMap(d.Labels)},
		})
	}
	for _, svc := range in.Services {
		snap.Services = append(snap.Services, corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Namespace: svc.Namespace, Name: svc.Name},
			Spec: corev1.ServiceSpec{
				Type:        svc.Spec.Type,
				Selector:    copyStrMap(svc.Spec.Selector),
				ExternalIPs: append([]string(nil), svc.Spec.ExternalIPs...),
			},
		})
	}
	for _, ing := range in.Ingresses {
		snap.Ingresses = append(snap.Ingresses, networkingv1.Ingress{
			ObjectMeta: metav1.ObjectMeta{Namespace: ing.Namespace, Name: ing.Name},
			Spec:       ing.Spec,
		})
	}
	for _, np := range in.NetworkPolicies {
		snap.NetworkPolicies = append(snap.NetworkPolicies, networkingv1.NetworkPolicy{
			ObjectMeta: metav1.ObjectMeta{Namespace: np.Namespace, Name: np.Name},
			Spec:       *np.Spec.DeepCopy(),
		})
	}
	return snap
}

func scrubSecretMeta(in []k8s.SecretMetadata) []k8s.SecretMetadata {
	if len(in) == 0 {
		return nil
	}
	out := make([]k8s.SecretMetadata, 0, len(in))
	for _, sm := range in {
		safeAnn := map[string]string{}
		if sa := strings.TrimSpace(sm.ServiceAccountName); sa != "" {
			safeAnn["kubernetes.io/service-account.name"] = sa
		} else if sm.Annotations != nil {
			if sa := strings.TrimSpace(sm.Annotations["kubernetes.io/service-account.name"]); sa != "" {
				safeAnn["kubernetes.io/service-account.name"] = sa
			}
		}
		out = append(out, k8s.SecretMetadata{
			Namespace:          sm.Namespace,
			Name:               sm.Name,
			Type:               sm.Type,
			ServiceAccountName: sm.ServiceAccountName,
			Annotations:        safeAnn,
		})
	}
	return out
}

func scrubPod(p corev1.Pod) corev1.Pod {
	scrubCont := func(c corev1.Container) corev1.Container {
		return corev1.Container{
			Name:            c.Name,
			Image:           c.Image,
			SecurityContext: c.SecurityContext.DeepCopy(),
			// Env, EnvFrom, Command, Args deliberately omitted to prevent credential leakage!
		}
	}
	var conts, inits []corev1.Container
	for _, c := range p.Spec.Containers {
		conts = append(conts, scrubCont(c))
	}
	for _, c := range p.Spec.InitContainers {
		inits = append(inits, scrubCont(c))
	}
	var ephems []corev1.EphemeralContainer
	for _, ec := range p.Spec.EphemeralContainers {
		ephems = append(ephems, corev1.EphemeralContainer{
			EphemeralContainerCommon: corev1.EphemeralContainerCommon{
				Name:            ec.Name,
				Image:           ec.Image,
				SecurityContext: ec.SecurityContext.DeepCopy(),
			},
		})
	}
	var vols []corev1.Volume
	for _, v := range p.Spec.Volumes {
		if v.HostPath != nil {
			vols = append(vols, corev1.Volume{
				Name:         v.Name,
				VolumeSource: corev1.VolumeSource{HostPath: v.HostPath.DeepCopy()},
			})
		}
	}
	return corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:       p.Namespace,
			Name:            p.Name,
			Labels:          copyStrMap(p.Labels),
			OwnerReferences: append([]metav1.OwnerReference(nil), p.OwnerReferences...),
		},
		Spec: corev1.PodSpec{
			NodeName:                     p.Spec.NodeName,
			ServiceAccountName:           p.Spec.ServiceAccountName,
			AutomountServiceAccountToken: p.Spec.AutomountServiceAccountToken,
			HostPID:                      p.Spec.HostPID,
			HostIPC:                      p.Spec.HostIPC,
			HostNetwork:                  p.Spec.HostNetwork,
			InitContainers:               inits,
			Containers:                   conts,
			EphemeralContainers:          ephems,
			Volumes:                      vols,
		},
		Status: corev1.PodStatus{Phase: p.Status.Phase},
	}
}

func scrubRoles(in []rbacv1.Role) []rbacv1.Role {
	out := make([]rbacv1.Role, 0, len(in))
	for _, r := range in {
		out = append(out, rbacv1.Role{
			ObjectMeta: metav1.ObjectMeta{Namespace: r.Namespace, Name: r.Name, Labels: copyStrMap(r.Labels)},
			Rules:      r.Rules,
		})
	}
	return out
}

func scrubClusterRoles(in []rbacv1.ClusterRole) []rbacv1.ClusterRole {
	out := make([]rbacv1.ClusterRole, 0, len(in))
	for _, cr := range in {
		out = append(out, rbacv1.ClusterRole{
			ObjectMeta:      metav1.ObjectMeta{Name: cr.Name, Labels: copyStrMap(cr.Labels)},
			Rules:           cr.Rules,
			AggregationRule: cr.AggregationRule.DeepCopy(),
		})
	}
	return out
}

func scrubRoleBindings(in []rbacv1.RoleBinding) []rbacv1.RoleBinding {
	out := make([]rbacv1.RoleBinding, 0, len(in))
	for _, rb := range in {
		out = append(out, rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Namespace: rb.Namespace, Name: rb.Name, Labels: copyStrMap(rb.Labels)},
			RoleRef:    rb.RoleRef,
			Subjects:   rb.Subjects,
		})
	}
	return out
}

func scrubClusterRoleBindings(in []rbacv1.ClusterRoleBinding) []rbacv1.ClusterRoleBinding {
	out := make([]rbacv1.ClusterRoleBinding, 0, len(in))
	for _, crb := range in {
		out = append(out, rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: crb.Name, Labels: copyStrMap(crb.Labels)},
			RoleRef:    crb.RoleRef,
			Subjects:   crb.Subjects,
		})
	}
	return out
}

// SaveSnapshot writes a SanitizedSnapshot JSON file with mode 0600.
func SaveSnapshot(snap *SanitizedSnapshot, path string) error {
	if snap == nil {
		return fmt.Errorf("snapshot is nil")
	}
	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return err
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, data, 0600)
}

// LoadSnapshot reads a SanitizedSnapshot JSON file from disk.
func LoadSnapshot(path string) (*SanitizedSnapshot, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read RBAC snapshot %s: %w", path, err)
	}
	var snap SanitizedSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return nil, fmt.Errorf("failed to parse RBAC snapshot %s: %w", path, err)
	}
	return &snap, nil
}

// SnapshotToInput converts a SanitizedSnapshot back into an RBACInput ready for AttackGraph analysis.
func SnapshotToInput(snap *SanitizedSnapshot) *RBACInput {
	if snap == nil {
		return &RBACInput{}
	}
	return &RBACInput{
		ClusterName:         snap.ClusterName,
		Namespace:           snap.Namespace,
		Namespaces:          append([]corev1.Namespace(nil), snap.Namespaces...),
		Nodes:               append([]corev1.Node(nil), snap.Nodes...),
		Pods:                append([]corev1.Pod(nil), snap.Pods...),
		Deployments:         append([]appsv1.Deployment(nil), snap.Deployments...),
		Services:            append([]corev1.Service(nil), snap.Services...),
		Ingresses:           append([]networkingv1.Ingress(nil), snap.Ingresses...),
		NetworkPolicies:     append([]networkingv1.NetworkPolicy(nil), snap.NetworkPolicies...),
		ServiceAccounts:     append([]corev1.ServiceAccount(nil), snap.ServiceAccounts...),
		Roles:               append([]rbacv1.Role(nil), snap.Roles...),
		ClusterRoles:        append([]rbacv1.ClusterRole(nil), snap.ClusterRoles...),
		RoleBindings:        append([]rbacv1.RoleBinding(nil), snap.RoleBindings...),
		ClusterRoleBindings: append([]rbacv1.ClusterRoleBinding(nil), snap.ClusterRoleBindings...),
		SecretMeta:          append([]k8s.SecretMetadata(nil), snap.SecretMeta...),
	}
}

// CloneInput creates a clean deep copy of RBACInput so What-If overlays never mutate base
// and never drop workload controllers (StatefulSets, DaemonSets, Jobs, CronJobs, etc.).
func CloneInput(in *RBACInput) *RBACInput {
	if in == nil {
		return &RBACInput{}
	}
	out := SnapshotToInput(BuildSanitizedSnapshot(in))
	out.StatefulSets = append(out.StatefulSets, in.StatefulSets...)
	out.DaemonSets = append(out.DaemonSets, in.DaemonSets...)
	out.Jobs = append(out.Jobs, in.Jobs...)
	out.CronJobs = append(out.CronJobs, in.CronJobs...)
	out.Endpoints = append(out.Endpoints, in.Endpoints...)
	out.MutatingWebhooks = append(out.MutatingWebhooks, in.MutatingWebhooks...)
	out.ValidatingWebhooks = append(out.ValidatingWebhooks, in.ValidatingWebhooks...)
	return out
}

// LoadManifestsOverlay parses local YAML/JSON manifest file(s) or directories and applies them
// in memory over a cloned copy of base (GitOps What-If pre-deploy simulation!).
// Returns the overlaid RBACInput and a sorted list of applied object summaries.
func LoadManifestsOverlay(base *RBACInput, manifestPaths ...string) (*RBACInput, []string, error) {
	out := CloneInput(base)
	var applied []string

	var files []string
	for _, p := range manifestPaths {
		if strings.TrimSpace(p) == "" {
			continue
		}
		info, err := os.Stat(p)
		if err != nil {
			return nil, nil, fmt.Errorf("manifest path %s: %w", p, err)
		}
		if !info.IsDir() {
			files = append(files, p)
			continue
		}
		err = filepath.WalkDir(p, func(fp string, d fs.DirEntry, werr error) error {
			if werr != nil {
				return werr
			}
			if d.IsDir() {
				return nil
			}
			ext := strings.ToLower(filepath.Ext(fp))
			if ext == ".yaml" || ext == ".yml" || ext == ".json" {
				files = append(files, fp)
			}
			return nil
		})
		if err != nil {
			return nil, nil, err
		}
	}

	for _, fp := range files {
		raw, err := os.ReadFile(fp)
		if err != nil {
			return nil, nil, fmt.Errorf("read manifest %s: %w", fp, err)
		}
		docs := splitYAMLDocuments(raw)
		for _, doc := range docs {
			if len(bytes.TrimSpace(doc)) == 0 {
				continue
			}
			var tm metav1.TypeMeta
			if err := yaml.Unmarshal(doc, &tm); err != nil {
				continue
			}
			switch tm.Kind {
			case "Role":
				var obj rbacv1.Role
				if err := yaml.Unmarshal(doc, &obj); err == nil && obj.Name != "" {
					if obj.Namespace == "" {
						obj.Namespace = "default"
					}
					upsertRole(&out.Roles, obj)
					applied = append(applied, fmt.Sprintf("Role/%s/%s", obj.Namespace, obj.Name))
				}
			case "ClusterRole":
				var obj rbacv1.ClusterRole
				if err := yaml.Unmarshal(doc, &obj); err == nil && obj.Name != "" {
					upsertClusterRole(&out.ClusterRoles, obj)
					applied = append(applied, "ClusterRole/"+obj.Name)
				}
			case "RoleBinding":
				var obj rbacv1.RoleBinding
				if err := yaml.Unmarshal(doc, &obj); err == nil && obj.Name != "" {
					if obj.Namespace == "" {
						obj.Namespace = "default"
					}
					upsertRoleBinding(&out.RoleBindings, obj)
					applied = append(applied, fmt.Sprintf("RoleBinding/%s/%s", obj.Namespace, obj.Name))
				}
			case "ClusterRoleBinding":
				var obj rbacv1.ClusterRoleBinding
				if err := yaml.Unmarshal(doc, &obj); err == nil && obj.Name != "" {
					upsertClusterRoleBinding(&out.ClusterRoleBindings, obj)
					applied = append(applied, "ClusterRoleBinding/"+obj.Name)
				}
			case "ServiceAccount":
				var obj corev1.ServiceAccount
				if err := yaml.Unmarshal(doc, &obj); err == nil && obj.Name != "" {
					if obj.Namespace == "" {
						obj.Namespace = "default"
					}
					upsertSA(&out.ServiceAccounts, obj)
					applied = append(applied, fmt.Sprintf("ServiceAccount/%s/%s", obj.Namespace, obj.Name))
				}
			case "Pod":
				var obj corev1.Pod
				if err := yaml.Unmarshal(doc, &obj); err == nil && obj.Name != "" {
					if obj.Namespace == "" {
						obj.Namespace = "default"
					}
					if obj.Status.Phase == "" {
						obj.Status.Phase = corev1.PodRunning
					}
					upsertPod(&out.Pods, obj)
					applied = append(applied, fmt.Sprintf("Pod/%s/%s", obj.Namespace, obj.Name))
				}
			case "Deployment":
				var obj appsv1.Deployment
				if err := yaml.Unmarshal(doc, &obj); err == nil && obj.Name != "" {
					if obj.Namespace == "" {
						obj.Namespace = "default"
					}
					upsertDeployment(&out.Deployments, obj)
					// Synthesize a representative Running Pod from Deployment template so What-If graph sees new workloads!
					repPod := corev1.Pod{
						ObjectMeta: metav1.ObjectMeta{
							Namespace:       obj.Namespace,
							Name:            obj.Name + "-whatif-pod",
							Labels:          copyStrMap(obj.Spec.Template.Labels),
							OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: obj.Name + "-whatif"}},
						},
						Spec:   obj.Spec.Template.Spec,
						Status: corev1.PodStatus{Phase: corev1.PodRunning},
					}
					upsertPod(&out.Pods, repPod)
					applied = append(applied, fmt.Sprintf("Deployment/%s/%s", obj.Namespace, obj.Name))
				}
			case "Service":
				var obj corev1.Service
				if err := yaml.Unmarshal(doc, &obj); err == nil && obj.Name != "" {
					if obj.Namespace == "" {
						obj.Namespace = "default"
					}
					upsertService(&out.Services, obj)
					applied = append(applied, fmt.Sprintf("Service/%s/%s", obj.Namespace, obj.Name))
				}
			case "Ingress":
				var obj networkingv1.Ingress
				if err := yaml.Unmarshal(doc, &obj); err == nil && obj.Name != "" {
					if obj.Namespace == "" {
						obj.Namespace = "default"
					}
					upsertIngress(&out.Ingresses, obj)
					applied = append(applied, fmt.Sprintf("Ingress/%s/%s", obj.Namespace, obj.Name))
				}
			case "NetworkPolicy":
				var obj networkingv1.NetworkPolicy
				if err := yaml.Unmarshal(doc, &obj); err == nil && obj.Name != "" {
					if obj.Namespace == "" {
						obj.Namespace = "default"
					}
					upsertNetworkPolicy(&out.NetworkPolicies, obj)
					applied = append(applied, fmt.Sprintf("NetworkPolicy/%s/%s", obj.Namespace, obj.Name))
				}
			case "Namespace":
				var obj corev1.Namespace
				if err := yaml.Unmarshal(doc, &obj); err == nil && obj.Name != "" {
					upsertNamespace(&out.Namespaces, obj)
					applied = append(applied, "Namespace/"+obj.Name)
				}
			}
		}
	}
	return out, applied, nil
}

func splitYAMLDocuments(raw []byte) [][]byte {
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	var docs [][]byte
	var cur []string
	flush := func() {
		if len(cur) > 0 {
			docs = append(docs, []byte(strings.Join(cur, "\n")))
			cur = nil
		}
	}
	for _, ln := range lines {
		// Only recognize column-0 YAML document start/end directives so indented "---" inside block scalars is preserved.
		if ln == "---" || strings.HasPrefix(ln, "--- ") || strings.HasPrefix(ln, "---\t") {
			flush()
			continue
		}
		if ln == "..." || strings.HasPrefix(ln, "... ") || strings.HasPrefix(ln, "...\t") {
			flush()
			continue
		}
		cur = append(cur, ln)
	}
	flush()
	return docs
}

func upsertService(list *[]corev1.Service, obj corev1.Service) {
	for i := range *list {
		if (*list)[i].Namespace == obj.Namespace && (*list)[i].Name == obj.Name {
			(*list)[i] = obj
			return
		}
	}
	*list = append(*list, obj)
}

func upsertIngress(list *[]networkingv1.Ingress, obj networkingv1.Ingress) {
	for i := range *list {
		if (*list)[i].Namespace == obj.Namespace && (*list)[i].Name == obj.Name {
			(*list)[i] = obj
			return
		}
	}
	*list = append(*list, obj)
}

func upsertNetworkPolicy(list *[]networkingv1.NetworkPolicy, obj networkingv1.NetworkPolicy) {
	for i := range *list {
		if (*list)[i].Namespace == obj.Namespace && (*list)[i].Name == obj.Name {
			(*list)[i] = obj
			return
		}
	}
	*list = append(*list, obj)
}

func upsertRole(list *[]rbacv1.Role, obj rbacv1.Role) {
	for i := range *list {
		if (*list)[i].Namespace == obj.Namespace && (*list)[i].Name == obj.Name {
			(*list)[i] = obj
			return
		}
	}
	*list = append(*list, obj)
}

func upsertClusterRole(list *[]rbacv1.ClusterRole, obj rbacv1.ClusterRole) {
	for i := range *list {
		if (*list)[i].Name == obj.Name {
			(*list)[i] = obj
			return
		}
	}
	*list = append(*list, obj)
}

func upsertRoleBinding(list *[]rbacv1.RoleBinding, obj rbacv1.RoleBinding) {
	for i := range *list {
		if (*list)[i].Namespace == obj.Namespace && (*list)[i].Name == obj.Name {
			(*list)[i] = obj
			return
		}
	}
	*list = append(*list, obj)
}

func upsertClusterRoleBinding(list *[]rbacv1.ClusterRoleBinding, obj rbacv1.ClusterRoleBinding) {
	for i := range *list {
		if (*list)[i].Name == obj.Name {
			(*list)[i] = obj
			return
		}
	}
	*list = append(*list, obj)
}

func upsertSA(list *[]corev1.ServiceAccount, obj corev1.ServiceAccount) {
	for i := range *list {
		if (*list)[i].Namespace == obj.Namespace && (*list)[i].Name == obj.Name {
			(*list)[i] = obj
			return
		}
	}
	*list = append(*list, obj)
}

func upsertPod(list *[]corev1.Pod, obj corev1.Pod) {
	for i := range *list {
		if (*list)[i].Namespace == obj.Namespace && (*list)[i].Name == obj.Name {
			(*list)[i] = obj
			return
		}
	}
	*list = append(*list, obj)
}

func upsertDeployment(list *[]appsv1.Deployment, obj appsv1.Deployment) {
	for i := range *list {
		if (*list)[i].Namespace == obj.Namespace && (*list)[i].Name == obj.Name {
			(*list)[i] = obj
			return
		}
	}
	*list = append(*list, obj)
}

func upsertNamespace(list *[]corev1.Namespace, obj corev1.Namespace) {
	for i := range *list {
		if (*list)[i].Name == obj.Name {
			(*list)[i] = obj
			return
		}
	}
	*list = append(*list, obj)
}

func copyStrMap(m map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}
