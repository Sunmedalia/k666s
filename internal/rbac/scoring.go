package rbac

import (
	"fmt"
	"math"
	"sort"
	"strings"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k666s/internal/k8s"
)

// ScoreFactor explains a single component of the transparent 0-100 joint risk score.
type ScoreFactor struct {
	Name   string `json:"name"`
	Impact string `json:"impact"`
	Detail string `json:"detail"`
}

// ChainReachability supplies multi-hop Sink reachability computed by AttackGraph (Phase 2)
// into the Pod-SA joint scoring formula. When nil, scoring falls back cleanly to single-hop BasePermScore.
type ChainReachability struct {
	// NodeSinks maps node ID (e.g. "sa:prod/ci", "wl:prod/Deployment/web") to best reachable Sink -> min total weight.
	NodeSinks map[string]map[string]int
	// NodePathCount maps node ID to number of distinct attack paths passing through or starting from it.
	NodePathCount map[string]int
}

// SubjectRiskScore holds the explainable 0-100 joint risk score for a principal (primarily ServiceAccounts).
type SubjectRiskScore struct {
	Subject              CanonicalSubject     `json:"subject"`
	Score                int                  `json:"score"`
	Severity             Severity             `json:"severity"`
	BasePermScore        int                  `json:"basePermScore"`
	ChainBonus           int                  `json:"chainBonus"`
	ScopeFactor          float64              `json:"scopeFactor"`
	ExposureFactor       float64              `json:"exposureFactor"`
	MountedByPods        int                  `json:"mountedByPods"`
	ExposedExternally    bool                 `json:"exposedExternally"`
	MissingNetworkPolicy bool                 `json:"missingNetworkPolicy"`
	HasContainerEscape   bool                 `json:"hasContainerEscape"`
	AutomountEnabled     bool                 `json:"automountEnabled"`
	PathCount            int                  `json:"pathCount"`
	ReachableSinks       []string             `json:"reachableSinks,omitempty"`
	CloudIAM             []CloudIAMAnnotation `json:"cloudIAM,omitempty"`
	RiskMatches          []RiskMatch          `json:"riskMatches,omitempty"`
	Breakdown            []ScoreFactor        `json:"breakdown"`
	IsSystem             bool                 `json:"isSystem"`
	IsWhitelisted        bool                 `json:"isWhitelisted"`
}

// WorkloadRiskScore holds the explainable 0-100 joint risk score for a running Workload/Pod group.
type WorkloadRiskScore struct {
	ID                   string           `json:"id"`
	Kind                 k8s.ResourceKind `json:"kind"`
	Namespace            string           `json:"namespace"`
	Name                 string           `json:"name"`
	ServiceAccount       string           `json:"serviceAccount"`
	ReplicaCount         int              `json:"replicaCount"`
	SamplePods           []string         `json:"samplePods,omitempty"`
	Score                int              `json:"score"`
	Severity             Severity         `json:"severity"`
	AutomountToken       bool             `json:"automountToken"`
	ExposedExternally    bool             `json:"exposedExternally"`
	ExposureDetail       string           `json:"exposureDetail,omitempty"`
	MissingNetworkPolicy bool             `json:"missingNetworkPolicy"`
	EscapeProfile        PodEscapeProfile `json:"escapeProfile"`
	SARiskScore          int              `json:"saRiskScore"`
	PathCount            int              `json:"pathCount"`
	ReachableSinks       []string         `json:"reachableSinks,omitempty"`
	Breakdown            []ScoreFactor    `json:"breakdown"`
	IsSystem             bool             `json:"isSystem"`
}

// PodAutomountEnabled resolves effective automountServiceAccountToken following K8s precedence:
// Pod.Spec.AutomountServiceAccountToken overrides ServiceAccount.AutomountServiceAccountToken, defaulting to true.
func PodAutomountEnabled(p *corev1.Pod, saMap map[string]corev1.ServiceAccount) bool {
	if p == nil {
		return false
	}
	if p.Spec.AutomountServiceAccountToken != nil {
		return *p.Spec.AutomountServiceAccountToken
	}
	saName := p.Spec.ServiceAccountName
	if saName == "" {
		saName = "default"
	}
	if sa, ok := saMap[p.Namespace+"/"+saName]; ok && sa.AutomountServiceAccountToken != nil {
		return *sa.AutomountServiceAccountToken
	}
	return true
}

// ExternalExposureMap indexes namespaces/pods exposed via Ingress, LoadBalancer, or NodePort Services.
type ExternalExposureMap struct {
	PodExposure map[string]string // "ns/pod" -> concise reason e.g. "Ingress/prod/web, Service(LoadBalancer)/prod/api"
	NSHasNetPol map[string]bool
}

// ComputeExternalExposure correlates Ingresses -> Services -> Pods (by label selector) and NetworkPolicies.
func ComputeExternalExposure(in *RBACInput) *ExternalExposureMap {
	res := &ExternalExposureMap{
		PodExposure: make(map[string]string),
		NSHasNetPol: make(map[string]bool),
	}
	if in == nil {
		return res
	}
	for _, np := range in.NetworkPolicies {
		res.NSHasNetPol[np.Namespace] = true
	}

	// Find services referenced by Ingresses
	ingressSvcReasons := make(map[string][]string)
	for _, ing := range in.Ingresses {
		addSvc := func(svcName string) {
			if svcName == "" {
				return
			}
			key := ing.Namespace + "/" + svcName
			ingressSvcReasons[key] = appendUniqueStr(ingressSvcReasons[key], fmt.Sprintf("Ingress/%s/%s", ing.Namespace, ing.Name))
		}
		if ing.Spec.DefaultBackend != nil && ing.Spec.DefaultBackend.Service != nil {
			addSvc(ing.Spec.DefaultBackend.Service.Name)
		}
		for _, rule := range ing.Spec.Rules {
			if rule.HTTP == nil {
				continue
			}
			for _, p := range rule.HTTP.Paths {
				if p.Backend.Service != nil {
					addSvc(p.Backend.Service.Name)
				}
			}
		}
	}

	podReasons := make(map[string][]string)
	for _, svc := range in.Services {
		svcKey := svc.Namespace + "/" + svc.Name
		var reasons []string
		if ingRs, ok := ingressSvcReasons[svcKey]; ok {
			reasons = append(reasons, ingRs...)
		}
		if svc.Spec.Type == corev1.ServiceTypeLoadBalancer || svc.Spec.Type == corev1.ServiceTypeNodePort {
			reasons = append(reasons, fmt.Sprintf("Service(%s)/%s/%s", svc.Spec.Type, svc.Namespace, svc.Name))
		}
		if len(svc.Spec.ExternalIPs) > 0 {
			reasons = append(reasons, fmt.Sprintf("Service(ExternalIP)/%s/%s", svc.Namespace, svc.Name))
		}
		if len(reasons) == 0 || len(svc.Spec.Selector) == 0 {
			continue
		}
		sel := labels.SelectorFromSet(svc.Spec.Selector)
		for _, p := range in.Pods {
			if p.Namespace != svc.Namespace || p.Status.Phase == corev1.PodSucceeded {
				continue
			}
			if sel.Matches(labels.Set(p.Labels)) {
				pk := p.Namespace + "/" + p.Name
				for _, r := range reasons {
					podReasons[pk] = appendUniqueStr(podReasons[pk], r)
				}
			}
		}
	}

	for pk, rs := range podReasons {
		sort.Strings(rs)
		res.PodExposure[pk] = strings.Join(rs, ", ")
	}
	return res
}

// ScoreSubjectsAndWorkloads computes explainable 0-100 joint risk scores for all principals and running workloads.
func ScoreSubjectsAndWorkloads(idx *IndexedRBAC, chain *ChainReachability, wl *Whitelist) ([]SubjectRiskScore, []WorkloadRiskScore) {
	if idx == nil || idx.Input == nil {
		return nil, nil
	}
	if wl == nil {
		wl = DefaultWhitelist()
	}
	exposure := ComputeExternalExposure(idx.Input)

	// Collect running pod statistics per SA and per Workload group.
	type saPodStats struct {
		mountedCount   int
		totalPods      int
		exposed        bool
		missingNetPol  bool
		hasEscape      bool
		automountFalse bool
	}
	saStats := make(map[string]*saPodStats)

	type wlGroup struct {
		kind        k8s.ResourceKind
		ns          string
		name        string
		sa          string
		replicas    int
		samples     []string
		automount   bool
		exposed     bool
		expDetail   string
		missNetPol  bool
		escape      PodEscapeProfile
	}
	wlGroups := make(map[string]*wlGroup)

	for i := range idx.Input.Pods {
		p := &idx.Input.Pods[i]
		if p.Status.Phase == corev1.PodSucceeded {
			continue
		}
		saName := p.Spec.ServiceAccountName
		if saName == "" {
			saName = "default"
		}
		saKey := p.Namespace + "/" + saName
		st := saStats[saKey]
		if st == nil {
			st = &saPodStats{}
			saStats[saKey] = st
		}
		st.totalPods++

		auto := PodAutomountEnabled(p, idx.ServiceAccount)
		if auto {
			st.mountedCount++
		}
		pk := p.Namespace + "/" + p.Name
		expStr, isExp := exposure.PodExposure[pk]
		missNP := !exposure.NSHasNetPol[p.Namespace]
		esc := AnalyzePodEscape(p)

		if auto {
			if isExp {
				st.exposed = true
			}
			if missNP {
				st.missingNetPol = true
			}
		}
		if esc.CanEscape {
			st.hasEscape = true
		}

		// Group into owning Workload (or standalone Pod)
		ownerKind, ownerName := ResolvePodOwner(p, idx.Input)
		gKey := fmt.Sprintf("%s/%s/%s/%s", p.Namespace, ownerKind, ownerName, saName)
		g := wlGroups[gKey]
		if g == nil {
			g = &wlGroup{
				kind:       ownerKind,
				ns:         p.Namespace,
				name:       ownerName,
				sa:         saName,
				missNetPol: missNP,
				escape:     PodEscapeProfile{Severity: SeverityInfo, Weight: 2},
			}
			wlGroups[gKey] = g
		}
		g.replicas++
		if len(g.samples) < 5 {
			g.samples = append(g.samples, p.Name)
		}
		if auto {
			g.automount = true
		}
		if isExp {
			g.exposed = true
			if g.expDetail == "" {
				g.expDetail = expStr
			}
		}
		if esc.CanEscape {
			g.escape.CanEscape = true
			if esc.Severity < g.escape.Severity {
				g.escape.Severity = esc.Severity
			}
			if esc.Weight < g.escape.Weight {
				g.escape.Weight = esc.Weight
			}
			for _, v := range esc.Vectors {
				g.escape.Vectors = appendUniqueStr(g.escape.Vectors, v)
			}
			g.escape.HasPrivileged = g.escape.HasPrivileged || esc.HasPrivileged
			g.escape.HasHostPID = g.escape.HasHostPID || esc.HasHostPID
			g.escape.HasHostPath = g.escape.HasHostPath || esc.HasHostPath
			g.escape.HasDangerCaps = g.escape.HasDangerCaps || esc.HasDangerCaps
		}
	}

	// Score all subjects
	subjectScores := make([]SubjectRiskScore, 0, len(idx.AllSubjects))
	saScoreMap := make(map[string]SubjectRiskScore)

	for _, subKey := range idx.SortedSubjectKeys() {
		sub := idx.AllSubjects[subKey]
		rsum := EvaluateSubjectRisks(idx, sub, true)
		isSys := wl.IsSubjectExempt(sub)

		var breakdown []ScoreFactor
		base := rsum.MaxBaseScore
		if base > 0 {
			breakdown = append(breakdown, ScoreFactor{
				Name:   "BasePermScore",
				Impact: fmt.Sprintf("+%d", base),
				Detail: summarizeRiskIDs(rsum.Matches, rsum.HasAnyRules),
			})
		}

		// ChainBonus (0-25) from AttackGraph sink reachability
		nodeID := SubjectNodeID(sub)
		chainBonus, sinks, pathCount := computeChainBonus(nodeID, chain)
		if chainBonus > 0 {
			breakdown = append(breakdown, ScoreFactor{
				Name:   "ChainBonus",
				Impact: fmt.Sprintf("+%d", chainBonus),
				Detail: fmt.Sprintf("reaches %s (%d path(s))", strings.Join(sinks, ", "), pathCount),
			})
		}

		// ScopeFactor (0.7 - 1.2)
		scopeFactor := 0.85
		scopeDesc := "single non-system namespace"
		switch {
		case rsum.ClusterScoped:
			scopeFactor = 1.2
			scopeDesc = "cluster-wide (*)"
		case rsum.TouchesKubeSys:
			scopeFactor = 1.15
			scopeDesc = "kube-system scope"
		case len(rsum.Namespaces) > 1:
			scopeFactor = 1.0
			scopeDesc = fmt.Sprintf("multi-namespace (%d)", len(rsum.Namespaces))
		case rsum.OnlyNamedRes:
			scopeFactor = 0.7
			scopeDesc = "restricted resourceNames"
		}
		breakdown = append(breakdown, ScoreFactor{
			Name:   "ScopeFactor",
			Impact: fmt.Sprintf("x%.2f", scopeFactor),
			Detail: scopeDesc,
		})

		// ExposureFactor (0.5 - 1.35)
		expFactor := 0.5
		mountedPods := 0
		exposedExt := false
		missNP := false
		hasEsc := false
		autoEnabled := true

		if sub.Kind == rbacv1.ServiceAccountKind {
			saKey := sub.Namespace + "/" + sub.Name
			if saObj, ok := idx.ServiceAccount[saKey]; ok && saObj.AutomountServiceAccountToken != nil && !*saObj.AutomountServiceAccountToken {
				autoEnabled = false
			}
			st := saStats[saKey]
			if st != nil && st.mountedCount > 0 {
				mountedPods = st.mountedCount
				autoEnabled = true
				expFactor = 1.0
				breakdown = append(breakdown, ScoreFactor{
					Name:   "RuntimeMount",
					Impact: "x1.00",
					Detail: fmt.Sprintf("mounted in %d running pod(s)", mountedPods),
				})
				if sub.Name == "default" && mountedPods > 1 {
					expFactor += 0.10
					breakdown = append(breakdown, ScoreFactor{
						Name:   "DefaultSAShared",
						Impact: "+0.10",
						Detail: fmt.Sprintf("shared default SA across %d pods", mountedPods),
					})
				}
				if st.exposed {
					exposedExt = true
					expFactor += 0.15
					breakdown = append(breakdown, ScoreFactor{
						Name:   "ExternalExposure",
						Impact: "+0.15",
						Detail: "mounted by Ingress/LB/NodePort exposed pod",
					})
				}
				if st.missingNetPol {
					missNP = true
					expFactor += 0.05
					breakdown = append(breakdown, ScoreFactor{
						Name:   "NoNetworkPolicy",
						Impact: "+0.05",
						Detail: "namespace has zero NetworkPolicies",
					})
				}
				if st.hasEscape {
					hasEsc = true
					expFactor += 0.15
					breakdown = append(breakdown, ScoreFactor{
						Name:   "ContainerEscape",
						Impact: "+0.15",
						Detail: "pod runs with privileged/hostPID/sensitive hostPath",
					})
				}
				if expFactor > 1.35 {
					expFactor = 1.35
				}
			} else {
				breakdown = append(breakdown, ScoreFactor{
					Name:   "DormantSA",
					Impact: "x0.50",
					Detail: "not mounted by any running pod (or automount=false)",
				})
			}
		} else {
			// User / Group: anonymous/unauthenticated gets maximum exposure; regular groups/users get 1.0
			if IsAnonymousKey(sub.Key) {
				expFactor = 1.35
				exposedExt = true
				breakdown = append(breakdown, ScoreFactor{
					Name:   "AnonymousExposure",
					Impact: "x1.35",
					Detail: "unauthenticated/anonymous principal accessible without credentials",
				})
			} else {
				expFactor = 1.0
				breakdown = append(breakdown, ScoreFactor{
					Name:   "PrincipalExposure",
					Impact: "x1.00",
					Detail: fmt.Sprintf("direct %s binding", sub.Kind),
				})
			}
		}

		rawScore := float64(base+chainBonus) * scopeFactor * expFactor
		finalScore := int(math.Round(rawScore))
		if finalScore > 100 {
			finalScore = 100
		}
		if finalScore < 0 {
			finalScore = 0
		}
		// Ensure benign zero-rule subjects score 0
		if base == 0 && chainBonus == 0 {
			finalScore = 0
		}

		var cloudIAMs []CloudIAMAnnotation
		if sub.Kind == rbacv1.ServiceAccountKind {
			if saObj, ok := idx.ServiceAccount[sub.Namespace+"/"+sub.Name]; ok {
				cloudIAMs = DetectCloudIAMAnnotations(saObj.Annotations)
			}
		}

		sc := SubjectRiskScore{
			Subject:              sub,
			Score:                finalScore,
			Severity:             scoreToSeverity(finalScore),
			BasePermScore:        base,
			ChainBonus:           chainBonus,
			ScopeFactor:          scopeFactor,
			ExposureFactor:       expFactor,
			MountedByPods:        mountedPods,
			ExposedExternally:    exposedExt,
			MissingNetworkPolicy: missNP,
			HasContainerEscape:   hasEsc,
			AutomountEnabled:     autoEnabled,
			PathCount:            pathCount,
			ReachableSinks:       sinks,
			CloudIAM:             cloudIAMs,
			RiskMatches:          rsum.Matches,
			Breakdown:            breakdown,
			IsSystem:             isSys,
			IsWhitelisted:        isSys,
		}
		subjectScores = append(subjectScores, sc)
		if sub.Kind == rbacv1.ServiceAccountKind {
			saScoreMap[sub.Namespace+"/"+sub.Name] = sc
		}
	}

	sort.SliceStable(subjectScores, func(i, j int) bool {
		if subjectScores[i].Score != subjectScores[j].Score {
			return subjectScores[i].Score > subjectScores[j].Score
		}
		return subjectScores[i].Subject.Key < subjectScores[j].Subject.Key
	})

	// Score all running workload groups (combining SA RBAC score + workload escape & exposure)
	wlScores := make([]WorkloadRiskScore, 0, len(wlGroups))
	for _, g := range wlGroups {
		saSc := saScoreMap[g.ns+"/"+g.sa]
		wlID := WorkloadNodeID(g.ns, g.kind, g.name)
		wlChainBonus, wlSinks, wlPathCount := computeChainBonus(wlID, chain)

		base := 0
		if g.automount {
			base = saSc.BasePermScore
		}
		if g.escape.CanEscape && base < 45 {
			base = 45
		}
		if wlChainBonus < saSc.ChainBonus && g.automount {
			wlChainBonus = saSc.ChainBonus
			wlSinks = mergeStrSets(wlSinks, saSc.ReachableSinks)
		}

		scopeFactor := saSc.ScopeFactor
		if scopeFactor == 0 {
			scopeFactor = 0.85
		}
		if g.escape.CanEscape && scopeFactor < 1.1 {
			scopeFactor = 1.1
		}

		expFactor := 1.0
		var bd []ScoreFactor
		if base > 0 {
			bd = append(bd, ScoreFactor{
				Name:   "BaseRisk",
				Impact: fmt.Sprintf("+%d", base),
				Detail: fmt.Sprintf("SA(%s) perm=%d, escape=%v", g.sa, saSc.BasePermScore, g.escape.CanEscape),
			})
		}
		if wlChainBonus > 0 {
			bd = append(bd, ScoreFactor{
				Name:   "ChainBonus",
				Impact: fmt.Sprintf("+%d", wlChainBonus),
				Detail: fmt.Sprintf("reaches %s", strings.Join(wlSinks, ", ")),
			})
		}
		if !g.automount && !g.escape.CanEscape {
			expFactor = 0.5
			bd = append(bd, ScoreFactor{Name: "AutomountDisabled", Impact: "x0.50", Detail: "automountServiceAccountToken=false"})
		} else {
			if g.exposed {
				expFactor += 0.15
				bd = append(bd, ScoreFactor{Name: "ExternalExposure", Impact: "+0.15", Detail: g.expDetail})
			}
			if g.missNetPol {
				expFactor += 0.05
				bd = append(bd, ScoreFactor{Name: "NoNetworkPolicy", Impact: "+0.05", Detail: "namespace lacks NetworkPolicy"})
			}
			if g.escape.CanEscape {
				expFactor += 0.15
				bd = append(bd, ScoreFactor{Name: "ContainerEscape", Impact: "+0.15", Detail: strings.Join(g.escape.Vectors, ", ")})
			}
			if g.sa == "default" && g.replicas > 1 {
				expFactor += 0.10
				bd = append(bd, ScoreFactor{Name: "SharedDefaultSA", Impact: "+0.10", Detail: "default SA across multiple replicas"})
			}
			if expFactor > 1.35 {
				expFactor = 1.35
			}
		}

		score := int(math.Round(float64(base+wlChainBonus) * scopeFactor * expFactor))
		if score > 100 {
			score = 100
		}
		if base == 0 && wlChainBonus == 0 {
			score = 0
		}

		wlScores = append(wlScores, WorkloadRiskScore{
			ID:                   wlID,
			Kind:                 g.kind,
			Namespace:            g.ns,
			Name:                 g.name,
			ServiceAccount:       g.sa,
			ReplicaCount:         g.replicas,
			SamplePods:           g.samples,
			Score:                score,
			Severity:             scoreToSeverity(score),
			AutomountToken:       g.automount,
			ExposedExternally:    g.exposed,
			ExposureDetail:       g.expDetail,
			MissingNetworkPolicy: g.missNetPol,
			EscapeProfile:        g.escape,
			SARiskScore:          saSc.Score,
			PathCount:            wlPathCount,
			ReachableSinks:       wlSinks,
			Breakdown:            bd,
			IsSystem:             wl.IsSystemNamespace(g.ns),
		})
	}

	sort.SliceStable(wlScores, func(i, j int) bool {
		if wlScores[i].Score != wlScores[j].Score {
			return wlScores[i].Score > wlScores[j].Score
		}
		return wlScores[i].ID < wlScores[j].ID
	})

	return subjectScores, wlScores
}

// ResolvePodOwner maps a Pod to its controlling Workload (Deployment/DaemonSet/StatefulSet/CronJob/Job)
// or returns (KindPods, pod.Name) for standalone naked Pods.
func ResolvePodOwner(p *corev1.Pod, in *RBACInput) (k8s.ResourceKind, string) {
	if p == nil || len(p.OwnerReferences) == 0 {
		if p == nil {
			return k8s.KindPods, ""
		}
		return k8s.KindPods, p.Name
	}
	owner := p.OwnerReferences[0]
	switch owner.Kind {
	case "ReplicaSet":
		// Infer Deployment name from ReplicaSet name prefix (standard <deploy>-<hash>)
		// and verify against Deployments in snapshot when available.
		if in != nil {
			for _, d := range in.Deployments {
				if d.Namespace == p.Namespace && strings.HasPrefix(owner.Name, d.Name+"-") {
					return k8s.KindDeployments, d.Name
				}
			}
		}
		if idx := strings.LastIndex(owner.Name, "-"); idx > 0 {
			return k8s.KindDeployments, owner.Name[:idx]
		}
		return k8s.KindDeployments, owner.Name
	case "DaemonSet":
		return k8s.KindDaemonSets, owner.Name
	case "StatefulSet":
		return k8s.KindStatefulSets, owner.Name
	case "Job":
		if in != nil {
			for _, cj := range in.CronJobs {
				if cj.Namespace == p.Namespace && strings.HasPrefix(owner.Name, cj.Name+"-") {
					return k8s.KindCronJobs, cj.Name
				}
			}
		}
		return k8s.KindJobs, owner.Name
	default:
		return k8s.KindPods, p.Name
	}
}

// SubjectNodeID returns the canonical AttackGraph node ID for a principal.
func SubjectNodeID(sub CanonicalSubject) string {
	switch sub.Kind {
	case rbacv1.ServiceAccountKind:
		return fmt.Sprintf("sa:%s/%s", sub.Namespace, sub.Name)
	case rbacv1.UserKind:
		return "user:" + sub.Name
	case rbacv1.GroupKind:
		return "group:" + sub.Name
	default:
		return strings.ToLower(string(sub.Key))
	}
}

// WorkloadNodeID returns the canonical AttackGraph node ID for a workload or standalone Pod.
func WorkloadNodeID(ns string, kind k8s.ResourceKind, name string) string {
	if kind == k8s.KindPods {
		return fmt.Sprintf("pod:%s/%s", ns, name)
	}
	return fmt.Sprintf("wl:%s/%s/%s", ns, kind, name)
}

func computeChainBonus(nodeID string, chain *ChainReachability) (bonus int, sinks []string, pathCount int) {
	if chain == nil {
		return 0, nil, 0
	}
	pathCount = chain.NodePathCount[nodeID]
	sinkWeights := chain.NodeSinks[nodeID]
	if len(sinkWeights) == 0 {
		return 0, nil, pathCount
	}
	sinkBase := map[string]int{
		"sink:cluster-admin":      25,
		"sink:admission-backdoor": 23,
		"sink:node-escape":        20,
		"sink:credential-theft":   15,
		"sink:cloud-iam":          10,
	}
	for sink, minW := range sinkWeights {
		sinks = append(sinks, sink)
		b := sinkBase[sink]
		if b == 0 {
			b = 12
		}
		// Weight decay: lower weight (easier attack) keeps higher bonus; min 50% of sink base.
		decay := 1.0
		if minW > 2 {
			decay = math.Max(0.5, 1.0-float64(minW-2)*0.08)
		}
		val := int(math.Round(float64(b) * decay))
		if val > bonus {
			bonus = val
		}
	}
	sort.Strings(sinks)
	if bonus > 25 {
		bonus = 25
	}
	return bonus, sinks, pathCount
}

func scoreToSeverity(score int) Severity {
	switch {
	case score >= 75:
		return SeverityCritical
	case score >= 50:
		return SeverityHigh
	case score >= 25:
		return SeverityMedium
	case score > 0:
		return SeverityLow
	default:
		return SeverityInfo
	}
}

func summarizeRiskIDs(matches []RiskMatch, hasRules bool) string {
	if len(matches) == 0 {
		if hasRules {
			return "non-privileged rules only"
		}
		return "no permissions"
	}
	ids := make([]string, 0, len(matches))
	for _, m := range matches {
		ids = append(ids, m.RuleID+"("+m.Category+")")
	}
	return strings.Join(ids, ", ")
}

func appendUniqueStr(xs []string, val string) []string {
	for _, x := range xs {
		if x == val {
			return xs
		}
	}
	return append(xs, val)
}

func mergeStrSets(a, b []string) []string {
	out := append([]string(nil), a...)
	for _, x := range b {
		out = appendUniqueStr(out, x)
	}
	sort.Strings(out)
	return out
}
