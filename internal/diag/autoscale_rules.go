package diag

import (
	"context"
	"fmt"
	"strings"

	autoscalingv2 "k8s.io/api/autoscaling/v2"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k666s/internal/k8s"
)

var (
	ruleHPABroken = RuleMeta{
		ID:              "K6D-AVAIL-014",
		Name:            "HPA Missing Target or Metrics Failure",
		Pillar:          PillarAvailability,
		DefaultSeverity: SeverityWarning,
		DefaultWeight:   6,
		MinProfile:      ProfileTriage,
		Description:     "Detects HorizontalPodAutoscalers targeting a missing workload or reporting ScalingActive=False / AbleToScale=False.",
		Remediation:     "Verify HPA scaleTargetRef, ensure metrics-server/custom metrics adapter is healthy, and set container CPU/memory requests.",
		RequiredRes:     []ResourceKey{ResHPAs},
	}
	ruleHPAMaxedOut = RuleMeta{
		ID:              "K6D-AVAIL-015",
		Name:            "HPA Scaling At Max Replicas",
		Pillar:          PillarAvailability,
		DefaultSeverity: SeverityWarning,
		DefaultWeight:   5,
		MinProfile:      ProfileTriage,
		Description:     "Detects HorizontalPodAutoscalers capped at maxReplicas with ScalingLimited=True.",
		Remediation:     "Review traffic load and raise spec.maxReplicas or optimize application CPU/memory efficiency.",
		RequiredRes:     []ResourceKey{ResHPAs},
	}
	ruleMissingPDB = RuleMeta{
		ID:              "K6D-REL-005",
		Name:            "Multi-Replica Workload Without PDB",
		Pillar:          PillarReliability,
		DefaultSeverity: SeverityInfo,
		DefaultWeight:   3,
		MinProfile:      ProfileAudit,
		Description:     "Detects Deployments or StatefulSets with >= 2 replicas not covered by any PodDisruptionBudget.",
		Remediation:     "Create a PodDisruptionBudget (e.g. minAvailable: 50% or maxUnavailable: 1) to protect availability during node drains.",
		RequiredRes:     []ResourceKey{ResPDBs},
	}
	rulePDBDeadlockOrDangling = RuleMeta{
		ID:              "K6D-REL-006",
		Name:            "PDB Eviction Deadlock or Unmatched Selector",
		Pillar:          PillarReliability,
		DefaultSeverity: SeverityCritical,
		DefaultWeight:   7,
		MinProfile:      ProfileTriage,
		Description:     "Detects PodDisruptionBudgets with disruptionsAllowed=0 on healthy pods (blocking node drain) or matching zero Pods.",
		Remediation:     "Adjust PDB minAvailable/maxUnavailable (or increase workload replicas) so voluntary evictions can proceed, or fix selector.",
		RequiredRes:     []ResourceKey{ResPDBs},
	}
)

type autoscaleAnalyzer struct{}

func (a *autoscaleAnalyzer) ID() string { return "autoscale" }
func (a *autoscaleAnalyzer) Description() string {
	return "Checks HorizontalPodAutoscaler targets, metrics health, and maxReplicas saturation"
}
func (a *autoscaleAnalyzer) RequiredResources() []ResourceKey { return []ResourceKey{ResHPAs} }
func (a *autoscaleAnalyzer) OptionalResources() []ResourceKey {
	return []ResourceKey{ResDeployments, ResStatefulSets, ResReplicaSets}
}
func (a *autoscaleAnalyzer) Rules() []RuleMeta {
	return []RuleMeta{ruleHPABroken, ruleHPAMaxedOut}
}

func (a *autoscaleAnalyzer) Analyze(_ context.Context, ac *AnalysisContext) (AnalyzerResult, error) {
	ds := ac.Index.Diag
	if ds == nil {
		return AnalyzerResult{}, nil
	}
	st := newStatTracker()
	var out []Finding

	enBroken := ac.IsRuleEnabled(ruleHPABroken.ID)
	enMax := ac.IsRuleEnabled(ruleHPAMaxedOut.ID)
	if enBroken {
		st.eval(ac, ruleHPABroken, k8s.KindHPAs, len(ds.HPAs))
	}
	if enMax {
		st.eval(ac, ruleHPAMaxedOut, k8s.KindHPAs, len(ds.HPAs))
	}

	for i := range ds.HPAs {
		hpa := &ds.HPAs[i]
		ref := hpa.Spec.ScaleTargetRef
		tKey := hpa.Namespace + "/" + ref.Name
		targetKind, hasKind := k8s.InvolvedKindToResourceKind(ref.Kind)

		if enBroken {
			missingTarget := false
			switch ref.Kind {
			case "Deployment":
				if ac.HasResource(ResDeployments) && ac.Index.DeploymentsByKey[tKey] == nil {
					missingTarget = true
				}
			case "StatefulSet":
				if ac.HasResource(ResStatefulSets) && ac.Index.StatefulSetsByKey[tKey] == nil {
					missingTarget = true
				}
			case "ReplicaSet":
				if ac.HasResource(ResReplicaSets) && ac.Index.RSByKey[tKey] == nil {
					missingTarget = true
				}
			}
			if missingTarget {
				f := ac.NewFinding(ruleHPABroken, SeverityWarning, "HPA MissingTarget", k8s.KindHPAs, hpa.Namespace, hpa.Name)
				f.Title = fmt.Sprintf("Missing Target %s/%s", ref.Kind, ref.Name)
				f.RootCause = fmt.Sprintf("HPA %s/%s references nonexistent %s/%s", hpa.Namespace, hpa.Name, ref.Kind, ref.Name)
				f.Suggestion = "Update spec.scaleTargetRef to an existing workload or delete the orphaned HPA"
				f.TUIHint = "Enter: HPA Details | y: Inspect YAML"
				f.Labels = hpa.Labels
				f.Annotations = hpa.Annotations
				out = append(out, f)
			} else {
				for _, cond := range hpa.Status.Conditions {
					if (cond.Type == autoscalingv2.ScalingActive || cond.Type == autoscalingv2.AbleToScale) && cond.Status == corev1.ConditionFalse {
						f := ac.NewFinding(ruleHPABroken, SeverityWarning, "HPA ScalingError", k8s.KindHPAs, hpa.Namespace, hpa.Name)
						f.Title = fmt.Sprintf("%s=False (%s)", cond.Type, cond.Reason)
						f.RootCause = fmt.Sprintf("HPA %s/%s cannot scale %s/%s: %s", hpa.Namespace, hpa.Name, ref.Kind, ref.Name, cond.Message)
						f.Suggestion = "Verify metrics-server or custom metrics API availability and ensure target Pods declare CPU/memory requests"
						f.TUIHint = "Enter: HPA Details | J: Jump to Target Workload"
						f.Labels = hpa.Labels
						f.Annotations = hpa.Annotations
						f.Evidence = append(f.Evidence, fmt.Sprintf("Condition %s=False Reason=%s", cond.Type, cond.Reason))
						if hasKind {
							f.Related = append(f.Related, k8s.ResourceRef{
								Relation:  "Scale Target",
								Kind:      targetKind,
								Namespace: hpa.Namespace,
								Name:      ref.Name,
								Status:    cond.Reason,
								Health:    k8s.HealthWarn,
							})
						}
						out = append(out, f)
						break
					}
				}
			}
		}

		if enMax && hpa.Spec.MaxReplicas > 0 && hpa.Status.CurrentReplicas >= hpa.Spec.MaxReplicas {
			scalingLimited := false
			limitReason := ""
			for _, cond := range hpa.Status.Conditions {
				if cond.Type == autoscalingv2.ScalingLimited && cond.Status == corev1.ConditionTrue {
					scalingLimited = true
					limitReason = cond.Message
					break
				}
			}
			if scalingLimited {
				f := ac.NewFinding(ruleHPAMaxedOut, SeverityWarning, "HPA MaxedOut", k8s.KindHPAs, hpa.Namespace, hpa.Name)
				f.Title = fmt.Sprintf("At Max Replicas (%d/%d)", hpa.Status.CurrentReplicas, hpa.Spec.MaxReplicas)
				cause := fmt.Sprintf("HPA %s/%s for %s/%s is capped at maxReplicas=%d", hpa.Namespace, hpa.Name, ref.Kind, ref.Name, hpa.Spec.MaxReplicas)
				if limitReason != "" {
					cause += " (" + limitReason + ")"
				}
				f.RootCause = cause
				f.Suggestion = "Evaluate sustained load and increase spec.maxReplicas or scale resources vertically"
				f.TUIHint = "Enter: HPA Details | J: Jump to Target Workload"
				f.Labels = hpa.Labels
				f.Annotations = hpa.Annotations
				if hasKind {
					f.Related = append(f.Related, k8s.ResourceRef{
						Relation:  "Scale Target",
						Kind:      targetKind,
						Namespace: hpa.Namespace,
						Name:      ref.Name,
						Status:    fmt.Sprintf("%d/%d", hpa.Status.CurrentReplicas, hpa.Spec.MaxReplicas),
						Health:    k8s.HealthWarn,
					})
				}
				out = append(out, f)
			}
		}
	}

	return AnalyzerResult{
		Findings: out,
		Stats:    st.finalize(out),
	}, nil
}

type disruptionAnalyzer struct{}

func (a *disruptionAnalyzer) ID() string { return "disruption" }
func (a *disruptionAnalyzer) Description() string {
	return "Checks PodDisruptionBudget eviction deadlocks, dangling selectors, and workload PDB coverage"
}
func (a *disruptionAnalyzer) RequiredResources() []ResourceKey { return []ResourceKey{ResPDBs} }
func (a *disruptionAnalyzer) OptionalResources() []ResourceKey {
	return []ResourceKey{ResPods, ResDeployments, ResStatefulSets}
}
func (a *disruptionAnalyzer) Rules() []RuleMeta {
	return []RuleMeta{rulePDBDeadlockOrDangling, ruleMissingPDB}
}

func (a *disruptionAnalyzer) Analyze(_ context.Context, ac *AnalysisContext) (AnalyzerResult, error) {
	ds := ac.Index.Diag
	if ds == nil {
		return AnalyzerResult{}, nil
	}
	st := newStatTracker()
	var out []Finding

	enDeadlock := ac.IsRuleEnabled(rulePDBDeadlockOrDangling.ID)
	enMissing := ac.IsRuleEnabled(ruleMissingPDB.ID)

	if enDeadlock {
		st.eval(ac, rulePDBDeadlockOrDangling, k8s.KindPDBs, len(ds.PDBs))
		for i := range ds.PDBs {
			pdb := &ds.PDBs[i]
			matchedPods := ac.Index.PodsMatchingSelector(pdb.Namespace, pdb.Spec.Selector)

			// 1. Dangling PDB matching 0 pods
			if pdb.Status.ExpectedPods == 0 && (!ac.HasResource(ResPods) || len(matchedPods) == 0) {
				f := ac.NewFinding(rulePDBDeadlockOrDangling, SeverityWarning, "PDB Dangling", k8s.KindPDBs, pdb.Namespace, pdb.Name)
				f.Title = "PDB Matches 0 Pods"
				f.RootCause = fmt.Sprintf("PodDisruptionBudget %s/%s selector (%s) matches no Pods", pdb.Namespace, pdb.Name, metav1.FormatLabelSelector(pdb.Spec.Selector))
				f.Suggestion = "Align spec.selector with target workload Pod labels or remove the stale PDB"
				f.TUIHint = "Enter: PDB Details | y: Inspect Selector"
				f.Labels = pdb.Labels
				f.Annotations = pdb.Annotations
				out = append(out, f)
				continue
			}

			// 2. Eviction deadlock: disruptionsAllowed == 0 even though pods are healthy
			// (e.g. minAvailable == replicas or maxUnavailable == 0)
			if pdb.Status.ExpectedPods > 0 && pdb.Status.DisruptionsAllowed == 0 && pdb.Status.CurrentHealthy >= pdb.Status.ExpectedPods {
				minAvail := "-"
				if pdb.Spec.MinAvailable != nil {
					minAvail = pdb.Spec.MinAvailable.String()
				}
				maxUnavail := "-"
				if pdb.Spec.MaxUnavailable != nil {
					maxUnavail = pdb.Spec.MaxUnavailable.String()
				}
				f := ac.NewFinding(rulePDBDeadlockOrDangling, SeverityCritical, "PDB EvictionBlock", k8s.KindPDBs, pdb.Namespace, pdb.Name)
				f.Title = fmt.Sprintf("Blocking Drain (Allowed=0, Healthy=%d/%d)", pdb.Status.CurrentHealthy, pdb.Status.ExpectedPods)
				f.RootCause = fmt.Sprintf("PDB %s/%s allows 0 disruptions while all %d pod(s) are healthy (minAvailable=%s, maxUnavailable=%s), permanently blocking node drain/upgrades",
					pdb.Namespace, pdb.Name, pdb.Status.ExpectedPods, minAvail, maxUnavail)
				f.Suggestion = "Set maxUnavailable >= 1 or minAvailable < desired replicas (or scale workload to >= 2 replicas)"
				f.TUIHint = "Enter: PDB Details & Matched Pods | y: Edit YAML"
				f.GroupKey = fmt.Sprintf("pdb-block:%s/%s", pdb.Namespace, pdb.Name)
				f.Labels = pdb.Labels
				f.Annotations = pdb.Annotations
				f.Evidence = append(f.Evidence, fmt.Sprintf("MinAvailable=%s MaxUnavailable=%s CurrentHealthy=%d Expected=%d Allowed=0",
					minAvail, maxUnavail, pdb.Status.CurrentHealthy, pdb.Status.ExpectedPods))
				limit := len(matchedPods)
				if limit > 5 {
					limit = 5
				}
				for _, p := range matchedPods[:limit] {
					_, _, _, pst, hl := k8s.PodStatusSummary(p)
					f.Related = append(f.Related, k8s.ResourceRef{
						Relation:  "Protected Pod",
						Kind:      k8s.KindPods,
						Namespace: p.Namespace,
						Name:      p.Name,
						Status:    pst,
						Health:    hl,
					})
				}
				out = append(out, f)
			}
		}
	}

	if enMissing && ac.Index.Snap != nil {
		// Pre-compile PDB selectors per namespace.
		type compiledPDB struct {
			sel labels.Selector
		}
		pdbSels := make(map[string][]compiledPDB)
		for ns, list := range ac.Index.PDBByNS {
			for _, pdb := range list {
				if pdb.Spec.Selector == nil {
					continue
				}
				if s, err := metav1.LabelSelectorAsSelector(pdb.Spec.Selector); err == nil {
					pdbSels[ns] = append(pdbSels[ns], compiledPDB{sel: s})
				}
			}
		}
		isCovered := func(ns string, podLabels map[string]string) bool {
			ls := labels.Set(podLabels)
			for _, cp := range pdbSels[ns] {
				if cp.sel.Matches(ls) {
					return true
				}
			}
			return false
		}

		if ac.HasResource(ResDeployments) {
			evalCount := 0
			for i := range ac.Index.Snap.Deployments {
				d := &ac.Index.Snap.Deployments[i]
				if k8s.IsSystemNamespace(d.Namespace) {
					continue
				}
				desired := int32(1)
				if d.Spec.Replicas != nil {
					desired = *d.Spec.Replicas
				}
				if desired < 2 {
					continue
				}
				evalCount++
				if !isCovered(d.Namespace, d.Spec.Template.Labels) {
					f := ac.NewFinding(ruleMissingPDB, SeverityInfo, "Missing PDB", k8s.KindDeployments, d.Namespace, d.Name)
					f.Title = fmt.Sprintf("No PDB for %d-Replica Deployment", desired)
					f.RootCause = fmt.Sprintf("Multi-replica Deployment %s/%s (%d replicas) is not protected by any PodDisruptionBudget", d.Namespace, d.Name, desired)
					f.Suggestion = "Add a PodDisruptionBudget matching the Deployment pod labels to preserve quorum during voluntary node drains"
					f.TUIHint = "Enter: Deployment Details"
					f.Labels = d.Labels
					f.Annotations = d.Annotations
					out = append(out, f)
				}
			}
			st.eval(ac, ruleMissingPDB, k8s.KindDeployments, evalCount)
		}

		if ac.HasResource(ResStatefulSets) {
			evalCount := 0
			for i := range ac.Index.Snap.StatefulSets {
				s := &ac.Index.Snap.StatefulSets[i]
				if k8s.IsSystemNamespace(s.Namespace) {
					continue
				}
				desired := int32(1)
				if s.Spec.Replicas != nil {
					desired = *s.Spec.Replicas
				}
				if desired < 2 {
					continue
				}
				evalCount++
				if !isCovered(s.Namespace, s.Spec.Template.Labels) {
					f := ac.NewFinding(ruleMissingPDB, SeverityInfo, "Missing PDB", k8s.KindStatefulSets, s.Namespace, s.Name)
					f.Title = fmt.Sprintf("No PDB for %d-Replica StatefulSet", desired)
					f.RootCause = fmt.Sprintf("Multi-replica StatefulSet %s/%s (%d replicas) is not protected by any PodDisruptionBudget", s.Namespace, s.Name, desired)
					f.Suggestion = "Add a PodDisruptionBudget matching the StatefulSet pod labels to maintain availability during node maintenance"
					f.TUIHint = "Enter: StatefulSet Details"
					f.Labels = s.Labels
					f.Annotations = s.Annotations
					out = append(out, f)
				}
			}
			st.eval(ac, ruleMissingPDB, k8s.KindStatefulSets, evalCount)
		}
	}

	return AnalyzerResult{
		Findings: out,
		Stats:    st.finalize(out),
	}, nil
}

// Keep strings import used when needed
var _ = strings.TrimSpace
