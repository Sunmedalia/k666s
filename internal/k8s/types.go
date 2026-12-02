package k8s

import (
	"errors"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
)

// ErrReadOnly is returned when a mutating operation is attempted in read-only mode.
var ErrReadOnly = errors.New("read-only mode (--readonly) is enabled; mutating actions are blocked")

// ResourceKind identifies a view or Kubernetes resource type in k666s.
type ResourceKind string

const (
	KindOverview        ResourceKind = "overview"
	KindHealth          ResourceKind = "health"
	KindIR              ResourceKind = "ir"
	KindPods            ResourceKind = "pods"
	KindDeployments     ResourceKind = "deployments"
	KindStatefulSets    ResourceKind = "statefulsets"
	KindDaemonSets      ResourceKind = "daemonsets"
	KindJobs            ResourceKind = "jobs"
	KindCronJobs        ResourceKind = "cronjobs"
	KindServices        ResourceKind = "services"
	KindIngresses       ResourceKind = "ingresses"
	KindEndpoints       ResourceKind = "endpoints"
	KindNetworkPolicies ResourceKind = "networkpolicies"
	KindConfigMaps      ResourceKind = "configmaps"
	KindSecrets         ResourceKind = "secrets"
	KindPVCs            ResourceKind = "pvcs"
	KindPVs             ResourceKind = "pvs"
	KindStorageClasses  ResourceKind = "storageclasses"
	KindNodes               ResourceKind = "nodes"
	KindNamespaces          ResourceKind = "namespaces"
	KindEvents              ResourceKind = "events"
	KindServiceAccounts     ResourceKind = "serviceaccounts"
	KindRoles               ResourceKind = "roles"
	KindClusterRoles        ResourceKind = "clusterroles"
	KindRoleBindings        ResourceKind = "rolebindings"
	KindClusterRoleBindings ResourceKind = "clusterrolebindings"
	KindMutatingWebhooks    ResourceKind = "mutatingwebhooks"
	KindValidatingWebhooks  ResourceKind = "validatingwebhooks"
)

// IsNamespaced returns true if the resource kind is scoped to a namespace.
func (k ResourceKind) IsNamespaced() bool {
	switch k {
	case KindNodes, KindNamespaces, KindPVs, KindStorageClasses, KindClusterRoles, KindClusterRoleBindings,
		KindMutatingWebhooks, KindValidatingWebhooks:
		return false
	default:
		return true
	}
}

// DisplayName returns a concise human-readable label for the resource kind.
func (k ResourceKind) DisplayName() string {
	switch k {
	case KindOverview:
		return "Overview"
	case KindHealth:
		return "Health Diagnostics"
	case KindIR:
		return "IR Hunt"
	case KindPods:
		return "Pods"
	case KindDeployments:
		return "Deployments"
	case KindStatefulSets:
		return "StatefulSets"
	case KindDaemonSets:
		return "DaemonSets"
	case KindJobs:
		return "Jobs"
	case KindCronJobs:
		return "CronJobs"
	case KindServices:
		return "Services"
	case KindIngresses:
		return "Ingresses"
	case KindEndpoints:
		return "Endpoints"
	case KindNetworkPolicies:
		return "NetworkPolicies"
	case KindConfigMaps:
		return "ConfigMaps"
	case KindSecrets:
		return "Secrets"
	case KindPVCs:
		return "PVCs"
	case KindPVs:
		return "PVs"
	case KindStorageClasses:
		return "StorageClasses"
	case KindNodes:
		return "Nodes"
	case KindNamespaces:
		return "Namespaces"
	case KindEvents:
		return "Events"
	case KindServiceAccounts:
		return "ServiceAccounts"
	case KindRoles:
		return "Roles"
	case KindClusterRoles:
		return "ClusterRoles"
	case KindRoleBindings:
		return "RoleBindings"
	case KindClusterRoleBindings:
		return "ClusterRoleBindings"
	case KindMutatingWebhooks:
		return "MutatingWebhooks"
	case KindValidatingWebhooks:
		return "ValidatingWebhooks"
	default:
		return string(k)
	}
}

// SupportsLogs returns true if logs can be streamed for this resource kind.
func (k ResourceKind) SupportsLogs() bool {
	switch k {
	case KindPods, KindDeployments, KindStatefulSets, KindDaemonSets:
		return true
	default:
		return false
	}
}

// SupportsScale returns true if replicas can be scaled for this resource kind.
func (k ResourceKind) SupportsScale() bool {
	return k == KindDeployments || k == KindStatefulSets
}

// SupportsRestart returns true if rollout restart is supported.
func (k ResourceKind) SupportsRestart() bool {
	return k == KindDeployments || k == KindStatefulSets || k == KindDaemonSets
}

// HealthLevel represents visual severity for statuses.
type HealthLevel int

const (
	HealthOK HealthLevel = iota
	HealthWarn
	HealthError
	HealthMuted
)

// TableColumn describes a column header and relative width weight.
type TableColumn struct {
	Title  string
	Weight int
	Min    int
}

// ResourceItem is a normalized row for any Kubernetes resource table.
type ResourceItem struct {
	Kind       ResourceKind
	Namespace  string
	Name       string
	Status     string
	Health     HealthLevel
	Cells      []string
	SearchText string
	CreatedAt  time.Time
	Extra      map[string]string
}

// ResourceList holds columns and rows for a resource view.
type ResourceList struct {
	Kind    ResourceKind
	Columns []TableColumn
	Items   []ResourceItem
}

// KeyValue is an ordered label/value pair for structured detail sections.
type KeyValue struct {
	Key   string
	Value string
	Level HealthLevel
}

// DetailSection groups related key-value metadata on the Summary tab.
type DetailSection struct {
	Title string
	Items []KeyValue
}

// ContainerInfo summarizes a container's runtime state, resources, and last termination.
type ContainerInfo struct {
	Name         string
	Image        string
	Command      []string
	Args         []string
	IsInit       bool
	Ready        bool
	State        string
	StateReason  string
	StateMessage string
	Restarts     int32
	LastReason   string
	LastExitCode int32
	CPURequest   string
	CPULimit     string
	MemRequest   string
	MemLimit     string
	Ports        []int32
	Health       HealthLevel
}

// ResourceRef points to a related Kubernetes object for one-click navigation.
type ResourceRef struct {
	Relation  string
	Kind      ResourceKind
	Namespace string
	Name      string
	Status    string
	Health    HealthLevel
}

// ConfigEntry represents a single key-value pair in a ConfigMap or Secret.
type ConfigEntry struct {
	Key      string
	RawBytes []byte
	IsSecret bool
	IsBinary bool
}

// PolicyRuleView renders a single RBAC rule or effective permission entry clearly.
type PolicyRuleView struct {
	Scope         string // "*" for cluster-wide, or specific namespace
	Source        string // e.g. "ClusterRole/view via CRB/dev-view"
	APIGroups     string
	Resources     string
	ResourceNames string
	Verbs         string
	HighRisk      bool
}

// PermissionCheckResult holds the outcome of a SubjectAccessReview check.
type PermissionCheckResult struct {
	Subject   string
	Namespace string
	Verb      string
	Resource  string
	APIGroup  string
	Allowed   bool
	Denied    bool
	Reason    string
}

// SATokenResult holds a newly requested short-lived ServiceAccount token.
type SATokenResult struct {
	Namespace string
	Name      string
	Token     string
	ExpiresAt time.Time
}

// ResourceDetail holds full structured inspection data for a single object.
type ResourceDetail struct {
	Kind          ResourceKind
	Namespace     string
	Name          string
	Status        string
	Health        HealthLevel
	Sections      []DetailSection
	Containers    []ContainerInfo
	Events        []corev1.Event
	Relations     []ResourceRef
	ConfigEntries []ConfigEntry
	Rules         []PolicyRuleView
	RawObject     any
	DefaultPorts  []int32
}

// NodeMetric summarizes optional node CPU/Memory usage.
type NodeMetric struct {
	CPUMilli    int64
	CPUCapMilli int64
	MemBytes    int64
	MemCapBytes int64
	Available   bool
}

// PodMetric summarizes optional pod CPU/Memory usage.
type PodMetric struct {
	CPUMilli  int64
	MemBytes  int64
	Available bool
}

// ClusterSnapshot captures core cluster state for both Overview and Diagnostics.
type ClusterSnapshot struct {
	FetchedAt     time.Time
	ServerVersion string
	Namespace     string
	Nodes         []corev1.Node
	Pods          []corev1.Pod
	Deployments   []appsv1.Deployment
	StatefulSets  []appsv1.StatefulSet
	DaemonSets    []appsv1.DaemonSet
	Services            []corev1.Service
	Endpoints           []corev1.Endpoints
	Events              []corev1.Event
	ServiceAccounts     []corev1.ServiceAccount
	Roles               []rbacv1.Role
	ClusterRoles        []rbacv1.ClusterRole
	RoleBindings        []rbacv1.RoleBinding
	ClusterRoleBindings []rbacv1.ClusterRoleBinding
	NodeMetrics         map[string]NodeMetric
	PodMetrics          map[string]PodMetric
	HasMetrics          bool
	Warnings            []string
}

// IRSnapshot extends ClusterSnapshot with security- and persistence-relevant resources.
type IRSnapshot struct {
	*ClusterSnapshot
	ClusterName                 string
	Namespaces                  []corev1.Namespace
	CronJobs                    []batchv1.CronJob
	Jobs                        []batchv1.Job
	Ingresses                   []networkingv1.Ingress
	NetworkPolicies             []networkingv1.NetworkPolicy
	MutatingWebhooks            []admissionv1.MutatingWebhookConfiguration
	ValidatingWebhooks          []admissionv1.ValidatingWebhookConfiguration
	ValidatingAdmissionPolicies []admissionv1.ValidatingAdmissionPolicy
	Warnings                    []string
}

// CNICapabilities describes detected cluster CNI plugins and NetworkPolicy enforcement capability.
type CNICapabilities struct {
	DetectedCNIs          []string `json:"detectedCNIs,omitempty"`
	PrimaryCNI            string   `json:"primaryCNI"`
	EnforcesNetworkPolicy bool     `json:"enforcesNetworkPolicy"`
	HasCiliumCRD          bool     `json:"hasCiliumCRD,omitempty"`
	HasCalicoCRD          bool     `json:"hasCalicoCRD,omitempty"`
	Warning               string   `json:"warning,omitempty"`
}

// QuarantineOptions controls enhanced CNI-aware Pod containment options.
type QuarantineOptions struct {
	DetachFromServices bool // Back up original labels in annotation and strip them to detach from Services & Allow NetworkPolicies
	CNINativeDeny      bool // Also create explicit high-priority Calico/Cilium deny policy via dynamicClient
}

// NodeProbePodOptions configures an ephemeral on-demand Node forensic probe Pod.
// Supports both "static" (read-only /host mount) and "ebpf" (minimal-capability CO-RE eBPF window).
type NodeProbePodOptions struct {
	NodeName       string
	ProbeNamespace string
	ProbeImage     string
	Mode           string // "static" (default) or "ebpf"
	Command        []string
	Args           []string
	MaxLogBytes    int
	PollInterval   time.Duration
}

// QuarantineResult describes the outcome of isolating a Pod with a deny-all NetworkPolicy
// and CNI/Additive-NetworkPolicy verification details.
type QuarantineResult struct {
	Namespace             string            `json:"namespace"`
	PodName               string            `json:"podName"`
	PolicyName            string            `json:"policyName"`
	CNIType               string            `json:"cniType,omitempty"`
	EnforcesNetworkPolicy bool              `json:"enforcesNetworkPolicy"`
	ConflictingPolicies   []string          `json:"conflictingPolicies,omitempty"`
	DetachedLabels        map[string]string `json:"detachedLabels,omitempty"`
	OwnerWarning          string            `json:"ownerWarning,omitempty"`
	CNINativePolicy       string            `json:"cniNativePolicy,omitempty"`
	ConntrackWarning      string            `json:"conntrackWarning,omitempty"`
	CNIWarning            string            `json:"cniWarning,omitempty"`
	Verified              bool              `json:"verified"`
	QuarantinedAt         time.Time         `json:"quarantinedAt"`
}
