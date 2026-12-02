package rbac

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k666s/internal/k8s"
)

// NodeKind classifies abstract attacker-perspective vertices in the in-memory AttackGraph.
type NodeKind string

const (
	NodeExternalEntry  NodeKind = "ExternalEntry"
	NodeWorkload       NodeKind = "Workload"
	NodePod            NodeKind = "Pod"
	NodeServiceAccount NodeKind = "ServiceAccount"
	NodeSubject        NodeKind = "Subject"
	NodeBinding        NodeKind = "Binding"
	NodeRole           NodeKind = "Role"
	NodeNamespace      NodeKind = "Namespace"
	NodeNode           NodeKind = "Node"
	NodeSink           NodeKind = "Sink"
)

// Five structured ultimate compromise targets (Sinks).
const (
	SinkClusterAdmin      = "sink:cluster-admin"
	SinkNodeEscape        = "sink:node-escape"
	SinkCredentialTheft   = "sink:credential-theft"
	SinkAdmissionBackdoor = "sink:admission-backdoor"
	SinkCloudIAM          = "sink:cloud-iam"
)

// AllSinks lists the five canonical ultimate compromise targets.
var AllSinks = []string{
	SinkClusterAdmin,
	SinkNodeEscape,
	SinkCredentialTheft,
	SinkAdmissionBackdoor,
	SinkCloudIAM,
}

// EdgeKind classifies directed weighted attack and structural edges in AttackGraph.
type EdgeKind string

const (
	// Entry & Workload edges
	EdgeExposes          EdgeKind = "EXPOSES"
	EdgeRunsPod          EdgeKind = "RUNS_POD"
	EdgeScheduledOn      EdgeKind = "SCHEDULED_ON"
	EdgeMountsToken      EdgeKind = "MOUNTS_TOKEN"
	EdgeContainerEscape  EdgeKind = "CONTAINER_ESCAPE"
	EdgeNodeControlPlane EdgeKind = "NODE_CONTROL_PLANE"

	// RBAC Authorization & Implicit Inheritance edges
	EdgeMemberOfGroup  EdgeKind = "MEMBER_OF_GROUP"
	EdgeBoundVia       EdgeKind = "BOUND_VIA"
	EdgeGrantsRole     EdgeKind = "GRANTS_ROLE"
	EdgeAggregatesFrom EdgeKind = "AGGREGATES_FROM"

	// Multi-hop Privilege Escalation & Lateral Movement primitives
	EdgeImpersonate      EdgeKind = "IMPERSONATE"
	EdgeRBACBind         EdgeKind = "RBAC_BIND"
	EdgeRBACEscalate     EdgeKind = "RBAC_ESCALATE"
	EdgeRBACMutate       EdgeKind = "RBAC_MUTATE"
	EdgePodCreateEscape  EdgeKind = "POD_CREATE_ESCAPE"
	EdgePodCreateMountSA EdgeKind = "POD_CREATE_SA"
	EdgePodExecSteal     EdgeKind = "POD_EXEC_STEAL"
	EdgeTokenMint        EdgeKind = "TOKEN_MINT"
	EdgeSecretRead       EdgeKind = "SECRET_READ"
	EdgeCSRApprove       EdgeKind = "CSR_APPROVE"
	EdgeWebhookHijack    EdgeKind = "WEBHOOK_HIJACK"
	EdgeNodeProxy        EdgeKind = "NODE_PROXY"
	EdgePVHostPathInject EdgeKind = "PV_HOSTPATH_INJECT"
	EdgeCloudIAMAssume   EdgeKind = "CLOUD_IAM_ASSUME"
)

// RemediationHint carries lightweight edge-level guidance attached to attack edges.
type RemediationHint struct {
	ActionType string `json:"actionType"`
	Summary    string `json:"summary"`
}

// GraphNode is a single vertex in the pure-Go in-memory AttackGraph.
type GraphNode struct {
	ID            string            `json:"id"`
	Kind          NodeKind          `json:"kind"`
	ResourceKind  k8s.ResourceKind  `json:"resourceKind,omitempty"`
	Namespace     string            `json:"namespace,omitempty"`
	Name          string            `json:"name"`
	Labels        map[string]string `json:"labels,omitempty"`
	ReplicaCount  int               `json:"replicaCount,omitempty"`
	SamplePods    []string          `json:"samplePods,omitempty"`
	IsSystem      bool              `json:"isSystem,omitempty"`
	IsWhitelisted bool              `json:"isWhitelisted,omitempty"`
	RiskScore     int               `json:"riskScore,omitempty"`
	Metadata      map[string]any    `json:"metadata,omitempty"`
}

// DisplayName formats a concise human-readable node label for ASCII trees and UI.
func (n *GraphNode) DisplayName() string {
	if n == nil {
		return ""
	}
	switch n.Kind {
	case NodeSink:
		return n.ID
	case NodeExternalEntry:
		if n.Namespace != "" {
			return fmt.Sprintf("%s/%s/%s", n.ResourceKind.DisplayName(), n.Namespace, n.Name)
		}
		return n.Name
	case NodeWorkload:
		lbl := fmt.Sprintf("%s/%s/%s", n.ResourceKind.DisplayName(), n.Namespace, n.Name)
		if n.ReplicaCount > 1 {
			lbl += fmt.Sprintf(" (x%d)", n.ReplicaCount)
		}
		return lbl
	case NodePod:
		return fmt.Sprintf("Pod/%s/%s", n.Namespace, n.Name)
	case NodeServiceAccount:
		return fmt.Sprintf("SA:%s/%s", n.Namespace, n.Name)
	case NodeSubject:
		if strings.HasPrefix(n.ID, "group:") {
			return "Group:" + n.Name
		}
		return "User:" + n.Name
	case NodeBinding:
		if n.ResourceKind == k8s.KindRoleBindings {
			return fmt.Sprintf("RB:%s/%s", n.Namespace, n.Name)
		}
		return "CRB:" + n.Name
	case NodeRole:
		if n.ResourceKind == k8s.KindRoles {
			return fmt.Sprintf("Role:%s/%s", n.Namespace, n.Name)
		}
		if n.Namespace != "" && n.Namespace != "*" {
			return fmt.Sprintf("ClusterRole:%s [ns=%s]", n.Name, n.Namespace)
		}
		return "ClusterRole:" + n.Name
	case NodeNode:
		return "Node:" + n.Name
	default:
		if n.Namespace != "" {
			return n.Namespace + "/" + n.Name
		}
		return n.Name
	}
}

// GraphEdge is a directed weighted edge in the AttackGraph.
type GraphEdge struct {
	ID          string           `json:"id"`
	From        string           `json:"from"`
	To          string           `json:"to"`
	Kind        EdgeKind         `json:"kind"`
	RuleID      string           `json:"ruleId,omitempty"`
	ScopeNS     string           `json:"scopeNS,omitempty"`
	Weight      int              `json:"weight"`
	Severity    Severity         `json:"severity"`
	MITRE       string           `json:"mitre,omitempty"`
	Evidence    string           `json:"evidence,omitempty"`
	Remediation *RemediationHint `json:"remediation,omitempty"`
	Immutable   bool             `json:"immutable,omitempty"`
}

// AttackGraph holds forward/reverse adjacency lists and pre-computed RBAC indexes in pure Go memory.
type AttackGraph struct {
	ClusterName       string                    `json:"clusterName"`
	Nodes             map[string]*GraphNode     `json:"nodes"`
	OutEdges          map[string][]*GraphEdge   `json:"outEdges"`
	InEdges           map[string][]*GraphEdge   `json:"inEdges"`
	AggregatedSources map[string][]string       `json:"aggregatedSources,omitempty"`
	Index             *IndexedRBAC              `json:"-"`
	Whitelist         *Whitelist                `json:"-"`

	edgeDedup map[string]bool
	edgeSeq   int
}

// GraphBuildOptions configures AttackGraph construction.
type GraphBuildOptions struct {
	Whitelist     *Whitelist
	IncludeSystem bool
}

// BuildAttackGraph constructs the complete pure-Go in-memory AttackGraph from RBACInput.
// Applies Pod-Template Equivalence Reduction so 5,000-Pod clusters stay compact (< 800 nodes).
func BuildAttackGraph(input *RBACInput, opts GraphBuildOptions) *AttackGraph {
	if input == nil {
		input = &RBACInput{}
	}
	wl := opts.Whitelist
	if wl == nil {
		wl = DefaultWhitelist()
	}
	idx := BuildIndex(input)

	g := &AttackGraph{
		ClusterName:       input.ClusterName,
		Nodes:             make(map[string]*GraphNode, 128),
		OutEdges:          make(map[string][]*GraphEdge, 128),
		InEdges:           make(map[string][]*GraphEdge, 128),
		AggregatedSources: make(map[string][]string),
		Index:             idx,
		Whitelist:         wl,
		edgeDedup:         make(map[string]bool, 512),
	}

	for crName, exp := range idx.ExpandedCRs {
		if len(exp.ContributingRoles) > 0 {
			g.AggregatedSources[crName] = append([]string(nil), exp.ContributingRoles...)
		}
	}

	// 1. Seed the 5 structured compromise Sinks.
	g.seedSinks()

	// 2. Seed Nodes (identifying Control-Plane nodes).
	controlPlaneNodes := g.seedClusterNodes(input)

	// 3. Seed ServiceAccounts (including Cloud IAM spillover edges -> sink:cloud-iam).
	saNodesByNS := g.seedServiceAccounts(idx, wl)

	// 4. Seed Workloads & Pods with Pod-Template Equivalence Reduction + Container Escape + External Exposure.
	wlNodesByNS := g.seedWorkloadsAndExposure(input, idx, wl, controlPlaneNodes)

	// 5. Seed RBAC Bindings, Scoped Role Nodes, Implicit Groups, and Aggregated ClusterRole lineage.
	roleInstances := g.seedRBACStructure(input, idx, wl)

	// 6. Wire all 16 privilege escalation & lateral movement attack primitive edges.
	g.wireEscalationPrimitives(input, idx, wl, roleInstances, saNodesByNS, wlNodesByNS, controlPlaneNodes)

	return g
}

func (g *AttackGraph) addNode(n *GraphNode) *GraphNode {
	if existing, ok := g.Nodes[n.ID]; ok {
		return existing
	}
	if n.Metadata == nil {
		n.Metadata = map[string]any{}
	}
	g.Nodes[n.ID] = n
	return n
}

func (g *AttackGraph) addEdge(e *GraphEdge) {
	if e == nil || e.From == "" || e.To == "" || e.From == e.To {
		return
	}
	if g.Nodes[e.From] == nil || g.Nodes[e.To] == nil {
		return
	}
	dedupKey := fmt.Sprintf("%s|%s|%s|%s|%s", e.From, e.To, e.Kind, e.RuleID, e.ScopeNS)
	if g.edgeDedup[dedupKey] {
		return
	}
	g.edgeDedup[dedupKey] = true
	g.edgeSeq++
	e.ID = fmt.Sprintf("e%d", g.edgeSeq)
	g.OutEdges[e.From] = append(g.OutEdges[e.From], e)
	g.InEdges[e.To] = append(g.InEdges[e.To], e)
}

func (g *AttackGraph) seedSinks() {
	sinks := []struct {
		id   string
		name string
		desc string
	}{
		{SinkClusterAdmin, "cluster-admin", "Full cluster takeover (cluster-admin / system:masters equivalent)"},
		{SinkNodeEscape, "node-escape", "Host root compromise or Kubelet RCE on cluster Node"},
		{SinkCredentialTheft, "credential-theft", "Cluster/namespace Secret & token exfiltration"},
		{SinkAdmissionBackdoor, "admission-backdoor", "Admission Webhook control-plane interception & mutation"},
		{SinkCloudIAM, "cloud-iam", "Cloud IAM identity assumption (EKS IRSA / GKE WI / AKS WI)"},
	}
	for _, s := range sinks {
		g.addNode(&GraphNode{
			ID:       s.id,
			Kind:     NodeSink,
			Name:     s.name,
			Metadata: map[string]any{"description": s.desc},
		})
	}
	// Admission Webhook hijack leads directly to full cluster-admin (can inject sidecar into kube-system or intercept all tokens).
	g.addEdge(&GraphEdge{
		From:     SinkAdmissionBackdoor,
		To:       SinkClusterAdmin,
		Kind:     EdgeWebhookHijack,
		RuleID:   "RBAC-012",
		ScopeNS:  "*",
		Weight:   1,
		Severity: SeverityCritical,
		MITRE:    "T1556 Admission Webhook Backdoor",
		Evidence: "Admission webhook can intercept Secrets or mutate kube-system Pods to achieve cluster-admin",
	})
}

func (g *AttackGraph) seedClusterNodes(in *RBACInput) map[string]bool {
	cpNodes := make(map[string]bool)
	// Detect control-plane nodes from kube-apiserver/etcd pods too
	for _, p := range in.Pods {
		if p.Namespace == "kube-system" && p.Spec.NodeName != "" {
			if strings.HasPrefix(p.Name, "kube-apiserver-") || strings.HasPrefix(p.Name, "etcd-") {
				cpNodes[p.Spec.NodeName] = true
			}
		}
	}
	for _, n := range in.Nodes {
		isCP := cpNodes[n.Name]
		if _, ok := n.Labels["node-role.kubernetes.io/control-plane"]; ok {
			isCP = true
		}
		if _, ok := n.Labels["node-role.kubernetes.io/master"]; ok {
			isCP = true
		}
		cpNodes[n.Name] = isCP
		nodeID := "node:" + n.Name
		g.addNode(&GraphNode{
			ID:           nodeID,
			Kind:         NodeNode,
			ResourceKind: k8s.KindNodes,
			Name:         n.Name,
			Labels:       n.Labels,
			IsSystem:     true,
			Metadata:     map[string]any{"controlPlane": isCP},
		})
		g.addEdge(&GraphEdge{
			From:     nodeID,
			To:       SinkNodeEscape,
			Kind:     EdgeNodeControlPlane,
			RuleID:   "RBAC-015",
			ScopeNS:  "*",
			Weight:   1,
			Severity: SeverityCritical,
			MITRE:    "T1611 Escape to Host",
			Evidence: "Root compromise on host Node " + n.Name,
		})
		if isCP {
			g.addEdge(&GraphEdge{
				From:     nodeID,
				To:       SinkClusterAdmin,
				Kind:     EdgeNodeControlPlane,
				RuleID:   "RBAC-015",
				ScopeNS:  "*",
				Weight:   1,
				Severity: SeverityCritical,
				MITRE:    "T1611 Escape to Host",
				Evidence: fmt.Sprintf("Control-plane Node %s holds etcd & /etc/kubernetes/admin.conf PKI", n.Name),
			})
		}
	}
	return cpNodes
}

func (g *AttackGraph) seedServiceAccounts(idx *IndexedRBAC, wl *Whitelist) map[string][]string {
	saByNS := make(map[string][]string)

	for _, subKey := range idx.SortedSubjectKeys() {
		sub := idx.AllSubjects[subKey]
		if sub.Kind != rbacv1.ServiceAccountKind {
			continue
		}
		nodeID := SubjectNodeID(sub)
		isSys := wl.IsSubjectExempt(sub)
		saObj := idx.ServiceAccount[sub.Namespace+"/"+sub.Name]
		auto := true
		if saObj.AutomountServiceAccountToken != nil {
			auto = *saObj.AutomountServiceAccountToken
		}
		clouds := DetectCloudIAMAnnotations(saObj.Annotations)
		meta := map[string]any{
			"automount": auto,
		}
		if len(clouds) > 0 {
			meta["cloudIAM"] = clouds
		}
		g.addNode(&GraphNode{
			ID:            nodeID,
			Kind:          NodeServiceAccount,
			ResourceKind:  k8s.KindServiceAccounts,
			Namespace:     sub.Namespace,
			Name:          sub.Name,
			Labels:        saObj.Labels,
			IsSystem:      isSys,
			IsWhitelisted: isSys,
			Metadata:      meta,
		})
		saByNS[sub.Namespace] = append(saByNS[sub.Namespace], nodeID)

		// RBAC-016: Cloud IAM identity spillover edge (zero cloud SDK dependencies)
		if len(clouds) > 0 {
			parts := make([]string, 0, len(clouds))
			for _, c := range clouds {
				parts = append(parts, fmt.Sprintf("%s (%s=%s)", c.Provider, c.Key, c.Identity))
			}
			g.addEdge(&GraphEdge{
				From:     nodeID,
				To:       SinkCloudIAM,
				Kind:     EdgeCloudIAMAssume,
				RuleID:   "RBAC-016",
				ScopeNS:  sub.Namespace,
				Weight:   2,
				Severity: SeverityHigh,
				MITRE:    "T1552.005 Cloud Instance Metadata API",
				Evidence: "SA cloud identity annotation: " + strings.Join(parts, "; "),
				Remediation: &RemediationHint{
					ActionType: "AUDIT_CLOUD_IAM",
					Summary:    "Restrict IAM role trust policy and isolate workloads mounting SA " + sub.Namespace + "/" + sub.Name,
				},
			})
		}
	}
	return saByNS
}

type workloadNodeInfo struct {
	nodeID         string
	namespace      string
	saNodeID       string
	automount      bool
	hasEscape      bool
	scheduledNodes map[string]bool
	isSystem       bool
}

func (g *AttackGraph) seedWorkloadsAndExposure(in *RBACInput, idx *IndexedRBAC, wl *Whitelist, cpNodes map[string]bool) map[string][]*workloadNodeInfo {
	exposure := ComputeExternalExposure(in)
	wlByNS := make(map[string][]*workloadNodeInfo)

	// Group pods by Pod-Template Equivalence Signature to prevent graph explosion on 5,000+ Pod clusters.
	type eqBucket struct {
		nodeID         string
		nodeKind       NodeKind
		resKind        k8s.ResourceKind
		ns             string
		name           string
		saName         string
		automount      bool
		escape         PodEscapeProfile
		exposedBy      []string
		replicas       int
		samples        []string
		scheduledNodes map[string]bool
		podLabels      map[string]string
	}
	buckets := make(map[string]*eqBucket)
	usedBaseIDs := make(map[string]bool)
	var bucketOrder []string

	for i := range in.Pods {
		p := &in.Pods[i]
		if p.Status.Phase == corev1.PodSucceeded {
			continue
		}
		saName := p.Spec.ServiceAccountName
		if saName == "" {
			saName = "default"
		}
		auto := PodAutomountEnabled(p, idx.ServiceAccount)
		esc := AnalyzePodEscape(p)
		ownerKind, ownerName := ResolvePodOwner(p, in)

		pk := p.Namespace + "/" + p.Name
		expStr := exposure.PodExposure[pk]

		// Keep standalone naked pods or pods with ephemeral containers as individual NodePod vertices.
		isStandalone := ownerKind == k8s.KindPods || len(p.Spec.EphemeralContainers) > 0
		var sigKey, nodeID string
		var nKind NodeKind
		if isStandalone {
			nodeID = fmt.Sprintf("pod:%s/%s", p.Namespace, p.Name)
			sigKey = nodeID
			nKind = NodePod
			ownerKind = k8s.KindPods
			ownerName = p.Name
		} else {
			profHash := podSecurityProfileHash(saName, auto, esc, expStr)
			sigKey = fmt.Sprintf("%s|%s|%s|%s", p.Namespace, ownerKind, ownerName, profHash)
			// Use canonical WorkloadNodeID for first equivalence class of this owner, suffixing only if distinct security profiles coexist.
			baseID := WorkloadNodeID(p.Namespace, ownerKind, ownerName)
			nodeID = baseID
			nKind = NodeWorkload
			if existing, taken := buckets[sigKey]; taken {
				nodeID = existing.nodeID
			} else if usedBaseIDs[baseID] || g.Nodes[baseID] != nil {
				nodeID = baseID + "#" + profHash[:6]
			}
			usedBaseIDs[baseID] = true
		}

		b := buckets[sigKey]
		if b == nil {
			b = &eqBucket{
				nodeID:         nodeID,
				nodeKind:       nKind,
				resKind:        ownerKind,
				ns:             p.Namespace,
				name:           ownerName,
				saName:         saName,
				automount:      auto,
				escape:         esc,
				scheduledNodes: make(map[string]bool),
				podLabels:      p.Labels,
			}
			buckets[sigKey] = b
			bucketOrder = append(bucketOrder, sigKey)
		}
		b.replicas++
		if len(b.samples) < 5 {
			b.samples = append(b.samples, p.Name)
		}
		if p.Spec.NodeName != "" {
			b.scheduledNodes[p.Spec.NodeName] = true
		}
		if expStr != "" {
			for _, part := range strings.Split(expStr, ", ") {
				b.exposedBy = appendUniqueStr(b.exposedBy, part)
			}
		}
	}

	sort.Strings(bucketOrder)

	// Index Ingress/Service ExternalEntry nodes so identical entrypoints deduplicate cleanly.
	for _, sig := range bucketOrder {
		b := buckets[sig]
		isSys := wl.IsSystemNamespace(b.ns)
		saNodeID := fmt.Sprintf("sa:%s/%s", b.ns, b.saName)
		// Ensure SA node exists (in case SA wasn't listed separately)
		if g.Nodes[saNodeID] == nil {
			g.addNode(&GraphNode{
				ID:            saNodeID,
				Kind:          NodeServiceAccount,
				ResourceKind:  k8s.KindServiceAccounts,
				Namespace:     b.ns,
				Name:          b.saName,
				IsSystem:      isSys,
				IsWhitelisted: isSys,
			})
		}

		meta := map[string]any{
			"serviceAccount": b.saName,
			"automount":      b.automount,
			"escapeVectors":  b.escape.Vectors,
			"exposedBy":      b.exposedBy,
		}
		g.addNode(&GraphNode{
			ID:            b.nodeID,
			Kind:          b.nodeKind,
			ResourceKind:  b.resKind,
			Namespace:     b.ns,
			Name:          b.name,
			Labels:        b.podLabels,
			ReplicaCount:  b.replicas,
			SamplePods:    b.samples,
			IsSystem:      isSys,
			IsWhitelisted: isSys,
			Metadata:      meta,
		})

		info := &workloadNodeInfo{
			nodeID:         b.nodeID,
			namespace:      b.ns,
			saNodeID:       saNodeID,
			automount:      b.automount,
			hasEscape:      b.escape.CanEscape,
			scheduledNodes: b.scheduledNodes,
			isSystem:       isSys,
		}
		wlByNS[b.ns] = append(wlByNS[b.ns], info)

		// Workload/Pod -> SA (MOUNTS_TOKEN) when automount=true
		if b.automount {
			g.addEdge(&GraphEdge{
				From:     b.nodeID,
				To:       saNodeID,
				Kind:     EdgeMountsToken,
				ScopeNS:  b.ns,
				Weight:   1,
				Severity: SeverityMedium,
				MITRE:    "T1528 Steal Application Access Token",
				Evidence: fmt.Sprintf("automountServiceAccountToken=true mounts SA %s/%s (%d pod(s))", b.ns, b.saName, b.replicas),
				Remediation: &RemediationHint{
					ActionType: "PATCH_AUTOMOUNT_FALSE",
					Summary:    "Set automountServiceAccountToken: false if workload does not call Kubernetes API",
				},
			})
		}

		// ExternalEntry -> Workload/Pod (EXPOSES)
		for _, expEntry := range b.exposedBy {
			extID, extKind, extNS, extName := parseExposureEntry(expEntry)
			g.addNode(&GraphNode{
				ID:           extID,
				Kind:         NodeExternalEntry,
				ResourceKind: extKind,
				Namespace:    extNS,
				Name:         extName,
				IsSystem:     isSys,
				Metadata:     map[string]any{"entryType": expEntry},
			})
			g.addEdge(&GraphEdge{
				From:     extID,
				To:       b.nodeID,
				Kind:     EdgeExposes,
				ScopeNS:  b.ns,
				Weight:   1,
				Severity: SeverityHigh,
				MITRE:    "T1190 Exploit Public-Facing Application",
				Evidence: fmt.Sprintf("%s routes external traffic to %s/%s", expEntry, b.ns, b.name),
			})
		}

		// Workload/Pod -> Node (CONTAINER_ESCAPE, RBAC-015)
		if b.escape.CanEscape && !isSys {
			ev := fmt.Sprintf("Runtime escape vectors: %s", strings.Join(b.escape.Vectors, ", "))
			if len(b.scheduledNodes) == 0 {
				// No node scheduled in snapshot -> connect directly to sink:node-escape
				g.addEdge(&GraphEdge{
					From:     b.nodeID,
					To:       SinkNodeEscape,
					Kind:     EdgeContainerEscape,
					RuleID:   "RBAC-015",
					ScopeNS:  b.ns,
					Weight:   b.escape.Weight,
					Severity: b.escape.Severity,
					MITRE:    "T1611 Escape to Host",
					Evidence: ev,
				})
			} else {
				var nodeNames []string
				for nn := range b.scheduledNodes {
					nodeNames = append(nodeNames, nn)
				}
				sort.Strings(nodeNames)
				for _, nn := range nodeNames {
					nodeID := "node:" + nn
					if g.Nodes[nodeID] == nil {
						g.addNode(&GraphNode{
							ID:           nodeID,
							Kind:         NodeNode,
							ResourceKind: k8s.KindNodes,
							Name:         nn,
							IsSystem:     true,
							Metadata:     map[string]any{"controlPlane": cpNodes[nn]},
						})
						g.addEdge(&GraphEdge{
							From:     nodeID,
							To:       SinkNodeEscape,
							Kind:     EdgeNodeControlPlane,
							RuleID:   "RBAC-015",
							ScopeNS:  "*",
							Weight:   1,
							Severity: SeverityCritical,
							MITRE:    "T1611 Escape to Host",
							Evidence: "Root compromise on host Node " + nn,
						})
					}
					g.addEdge(&GraphEdge{
						From:     b.nodeID,
						To:       nodeID,
						Kind:     EdgeContainerEscape,
						RuleID:   "RBAC-015",
						ScopeNS:  b.ns,
						Weight:   b.escape.Weight,
						Severity: b.escape.Severity,
						MITRE:    "T1611 Escape to Host",
						Evidence: ev + " on node " + nn,
					})
				}
			}
		}

		// Note: if a Pod mounts an SA and runs on Node N, compromising Node N allows stealing that Pod's SA token!
		// Only connect Node -> SA if that SA actually has permissions (wired in escalation pass to avoid noise).
	}

	// Ensure Ingress/Service selector matching for pods without labels is fine; also capture direct Service -> Pod edges already handled.
	_ = labels.Everything
	return wlByNS
}

type scopedRoleInstance struct {
	nodeID      string
	roleKind    string // "Role" or "ClusterRole"
	roleName    string
	scopeNS     string // "*" for ClusterRoleBinding, else namespace
	rules       []AttributedRule
	isAggParent bool
	contribCRs  []string
}

func (g *AttackGraph) seedRBACStructure(in *RBACInput, idx *IndexedRBAC, wl *Whitelist) []*scopedRoleInstance {
	roleInstMap := make(map[string]*scopedRoleInstance)
	var roleInstList []*scopedRoleInstance

	ensureRoleInstance := func(roleKind, roleName, scopeNS string) *scopedRoleInstance {
		id := fmt.Sprintf("role:%s/%s/%s", scopeNS, roleKind, roleName)
		if existing, ok := roleInstMap[id]; ok {
			return existing
		}
		var arules []AttributedRule
		var contrib []string
		isAgg := false
		rk := k8s.KindRoles
		rns := scopeNS
		if roleKind == "ClusterRole" {
			rk = k8s.KindClusterRoles
			rns = ""
			if exp, ok := idx.ExpandedCRs[roleName]; ok {
				arules = exp.Rules
				contrib = exp.ContributingRoles
				isAgg = exp.IsAggregated
			} else if roleName == "cluster-admin" {
				arules = []AttributedRule{{
					Rule: rbacv1.PolicyRule{
						APIGroups:       []string{"*"},
						Resources:       []string{"*"},
						Verbs:           []string{"*"},
						NonResourceURLs: []string{"*"},
					},
				}}
			}
		} else {
			if r, ok := idx.Roles[scopeNS+"/"+roleName]; ok {
				for _, pr := range r.Rules {
					arules = append(arules, AttributedRule{Rule: pr})
				}
			}
		}
		isSys := wl.IsRoleExempt(roleKind, rns, roleName)
		meta := map[string]any{
			"scopeNS":     scopeNS,
			"roleKind":    roleKind,
			"isAggParent": isAgg,
		}
		if len(contrib) > 0 {
			meta["aggregatedFrom"] = contrib
		}
		g.addNode(&GraphNode{
			ID:            id,
			Kind:          NodeRole,
			ResourceKind:  rk,
			Namespace:     scopeNS,
			Name:          roleName,
			IsSystem:      isSys,
			IsWhitelisted: isSys,
			Metadata:      meta,
		})

		// Create child ClusterRole aggregation lineage nodes & edges for provenance and Choke Point analysis.
		for _, childName := range contrib {
			childID := fmt.Sprintf("role:*/ClusterRole/%s", childName)
			childSys := wl.IsRoleExempt("ClusterRole", "", childName)
			g.addNode(&GraphNode{
				ID:            childID,
				Kind:          NodeRole,
				ResourceKind:  k8s.KindClusterRoles,
				Namespace:     "*",
				Name:          childName,
				IsSystem:      childSys,
				IsWhitelisted: childSys,
				Metadata: map[string]any{
					"scopeNS":         "*",
					"roleKind":        "ClusterRole",
					"aggregatesInto":  roleName,
				},
			})
			g.addEdge(&GraphEdge{
				From:     childID,
				To:       id,
				Kind:     EdgeAggregatesFrom,
				ScopeNS:  scopeNS,
				Weight:   0,
				Severity: SeverityMedium,
				Evidence: fmt.Sprintf("ClusterRole/%s aggregates rules into %s", childName, roleName),
			})
		}

		inst := &scopedRoleInstance{
			nodeID:      id,
			roleKind:    roleKind,
			roleName:    roleName,
			scopeNS:     scopeNS,
			rules:       arules,
			isAggParent: isAgg,
			contribCRs:  contrib,
		}
		roleInstMap[id] = inst
		roleInstList = append(roleInstList, inst)
		return inst
	}

	// Track which implicit groups actually have bindings so we only connect SAs to active groups.
	activeGroups := make(map[string]bool)

	ensureSubjectNode := func(sub CanonicalSubject) string {
		id := SubjectNodeID(sub)
		if g.Nodes[id] != nil {
			return id
		}
		isSys := wl.IsSubjectExempt(sub)
		if IsAnonymousKey(sub.Key) {
			// Anonymous / unauthenticated subjects are treated as ExternalEntry footholds!
			g.addNode(&GraphNode{
				ID:       id,
				Kind:     NodeExternalEntry,
				Name:     string(sub.Key),
				IsSystem: false,
				Metadata: map[string]any{"anonymous": true},
			})
			return id
		}
		nk := NodeSubject
		var rk k8s.ResourceKind
		if sub.Kind == rbacv1.ServiceAccountKind {
			nk = NodeServiceAccount
			rk = k8s.KindServiceAccounts
		}
		g.addNode(&GraphNode{
			ID:            id,
			Kind:          nk,
			ResourceKind:  rk,
			Namespace:     sub.Namespace,
			Name:          sub.Name,
			IsSystem:      isSys,
			IsWhitelisted: isSys,
		})
		return id
	}

	// Process RoleBindings
	for _, rb := range in.RoleBindings {
		if len(rb.Subjects) == 0 {
			continue
		}
		isSys := wl.IsBindingExempt("RoleBinding", rb.Namespace, rb.Name)
		hasAnon := false
		for _, sub := range rb.Subjects {
			if IsAnonymousSubject(sub) && !IsExpectedAnonymousRole(rb.RoleRef.Name) {
				hasAnon = true
				break
			}
		}
		bindID := fmt.Sprintf("rb:%s/%s", rb.Namespace, rb.Name)
		g.addNode(&GraphNode{
			ID:            bindID,
			Kind:          NodeBinding,
			ResourceKind:  k8s.KindRoleBindings,
			Namespace:     rb.Namespace,
			Name:          rb.Name,
			IsSystem:      isSys && !hasAnon,
			IsWhitelisted: isSys && !hasAnon,
			Metadata: map[string]any{
				"roleKind":     rb.RoleRef.Kind,
				"roleName":     rb.RoleRef.Name,
				"subjectCount": len(rb.Subjects),
			},
		})
		roleInst := ensureRoleInstance(rb.RoleRef.Kind, rb.RoleRef.Name, rb.Namespace)
		g.addEdge(&GraphEdge{
			From:     bindID,
			To:       roleInst.nodeID,
			Kind:     EdgeGrantsRole,
			ScopeNS:  rb.Namespace,
			Weight:   0,
			Severity: SeverityInfo,
			Evidence: fmt.Sprintf("RoleBinding %s/%s -> %s/%s", rb.Namespace, rb.Name, rb.RoleRef.Kind, rb.RoleRef.Name),
		})

		for _, sub := range rb.Subjects {
			if IsAnonymousSubject(sub) && IsExpectedAnonymousRole(rb.RoleRef.Name) {
				continue
			}
			cs := subjectToCanonical(sub, rb.Namespace)
			subID := ensureSubjectNode(cs)
			if cs.Kind == rbacv1.GroupKind {
				activeGroups[cs.Name] = true
			}
			g.addEdge(&GraphEdge{
				From:     subID,
				To:       bindID,
				Kind:     EdgeBoundVia,
				ScopeNS:  rb.Namespace,
				Weight:   0,
				Severity: SeverityInfo,
				Evidence: fmt.Sprintf("%s bound via RoleBinding %s/%s", cs.Key, rb.Namespace, rb.Name),
			})
		}
	}

	// Process ClusterRoleBindings
	for _, crb := range in.ClusterRoleBindings {
		if len(crb.Subjects) == 0 {
			continue
		}
		isSys := wl.IsBindingExempt("ClusterRoleBinding", "", crb.Name)
		hasAnonOrTamper := false
		for _, sub := range crb.Subjects {
			if IsAnonymousSubject(sub) && !IsExpectedAnonymousRole(crb.RoleRef.Name) {
				hasAnonOrTamper = true
				break
			}
			if crb.Name == "cluster-admin" && IsClusterAdminTamperedSubject(sub) {
				hasAnonOrTamper = true
				break
			}
		}
		bindID := "crb:" + crb.Name
		g.addNode(&GraphNode{
			ID:            bindID,
			Kind:          NodeBinding,
			ResourceKind:  k8s.KindClusterRoleBindings,
			Name:          crb.Name,
			IsSystem:      isSys && !hasAnonOrTamper,
			IsWhitelisted: isSys && !hasAnonOrTamper,
			Metadata: map[string]any{
				"roleKind":     "ClusterRole",
				"roleName":     crb.RoleRef.Name,
				"subjectCount": len(crb.Subjects),
			},
		})
		roleInst := ensureRoleInstance("ClusterRole", crb.RoleRef.Name, "*")
		g.addEdge(&GraphEdge{
			From:     bindID,
			To:       roleInst.nodeID,
			Kind:     EdgeGrantsRole,
			ScopeNS:  "*",
			Weight:   0,
			Severity: SeverityInfo,
			Evidence: fmt.Sprintf("ClusterRoleBinding/%s -> ClusterRole/%s", crb.Name, crb.RoleRef.Name),
		})

		for _, sub := range crb.Subjects {
			if IsAnonymousSubject(sub) && IsExpectedAnonymousRole(crb.RoleRef.Name) {
				continue
			}
			if crb.Name == "cluster-admin" && !IsClusterAdminTamperedSubject(sub) {
				continue
			}
			cs := subjectToCanonical(sub, "")
			subID := ensureSubjectNode(cs)
			if cs.Kind == rbacv1.GroupKind {
				activeGroups[cs.Name] = true
			}
			g.addEdge(&GraphEdge{
				From:     subID,
				To:       bindID,
				Kind:     EdgeBoundVia,
				ScopeNS:  "*",
				Weight:   0,
				Severity: SeverityInfo,
				Evidence: fmt.Sprintf("%s bound via ClusterRoleBinding/%s", cs.Key, crb.Name),
			})
		}
	}

	// Connect ServiceAccounts to active implicit groups (Immutable=true so Choke Points cut the Binding, not the K8s built-in group membership).
	for _, n := range g.Nodes {
		if n.Kind != NodeServiceAccount {
			continue
		}
		implicitGroupNames := []string{
			"system:serviceaccounts:" + n.Namespace,
			"system:serviceaccounts",
			"system:authenticated",
		}
		for _, gName := range implicitGroupNames {
			if !activeGroups[gName] {
				continue
			}
			gID := "group:" + gName
			if g.Nodes[gID] == nil {
				continue
			}
			g.addEdge(&GraphEdge{
				From:      n.ID,
				To:        gID,
				Kind:      EdgeMemberOfGroup,
				ScopeNS:   "*",
				Weight:    0,
				Severity:  SeverityInfo,
				Evidence:  fmt.Sprintf("ServiceAccount %s/%s implicitly belongs to Group:%s", n.Namespace, n.Name, gName),
				Immutable: true,
			})
		}
	}

	return roleInstList
}

func podSecurityProfileHash(sa string, auto bool, esc PodEscapeProfile, exp string) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s|%v|%v|%s|%s", sa, auto, esc.CanEscape, strings.Join(esc.Vectors, ","), exp)
	return hex.EncodeToString(h.Sum(nil))[:12]
}

func parseExposureEntry(entry string) (id string, rk k8s.ResourceKind, ns, name string) {
	// Formats: "Ingress/ns/name", "Service(LoadBalancer)/ns/name", "Service(NodePort)/ns/name", "Service(ExternalIP)/ns/name"
	parts := strings.SplitN(entry, "/", 3)
	if len(parts) == 3 {
		ns = parts[1]
		name = parts[2]
		if strings.HasPrefix(parts[0], "Ingress") {
			return fmt.Sprintf("ext:ingress/%s/%s", ns, name), k8s.KindIngresses, ns, name
		}
		return fmt.Sprintf("ext:svc/%s/%s", ns, name), k8s.KindServices, ns, name
	}
	return "ext:" + entry, k8s.KindServices, "", entry
}
