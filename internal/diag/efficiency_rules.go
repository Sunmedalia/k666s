package diag

import (
	"context"
	"fmt"
	"sort"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k666s/internal/k8s"
)

// auditSubject represents a deduplicated workload unit (Deployment/STS/DS or standalone Pod)
// so configuration baseline rules fire once per controller instead of N times per replica Pod.
type auditSubject struct {
	Kind        k8s.ResourceKind
	Namespace   string
	Name        string
	Labels      map[string]string
	Annotations map[string]string
	Spec        *corev1.PodSpec
	IsDaemonSet bool
}

func mergeStringMaps(a, b map[string]string) map[string]string {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	out := make(map[string]string, len(a)+len(b))
	for k, v := range b {
		out[k] = v
	}
	for k, v := range a {
		out[k] = v
	}
	return out
}

func collectAuditSubjects(ac *AnalysisContext, includeSystem bool) []auditSubject {
	snap := ac.Index.Snap
	if snap == nil {
		return nil
	}
	var subjects []auditSubject

	if ac.HasResource(ResDeployments) {
		for i := range snap.Deployments {
			d := &snap.Deployments[i]
			if !includeSystem && k8s.IsSystemNamespace(d.Namespace) {
				continue
			}
			subjects = append(subjects, auditSubject{
				Kind:        k8s.KindDeployments,
				Namespace:   d.Namespace,
				Name:        d.Name,
				Labels:      mergeStringMaps(d.Labels, d.Spec.Template.Labels),
				Annotations: mergeStringMaps(d.Annotations, d.Spec.Template.Annotations),
				Spec:        &d.Spec.Template.Spec,
			})
		}
	}
	if ac.HasResource(ResStatefulSets) {
		for i := range snap.StatefulSets {
			s := &snap.StatefulSets[i]
			if !includeSystem && k8s.IsSystemNamespace(s.Namespace) {
				continue
			}
			subjects = append(subjects, auditSubject{
				Kind:        k8s.KindStatefulSets,
				Namespace:   s.Namespace,
				Name:        s.Name,
				Labels:      mergeStringMaps(s.Labels, s.Spec.Template.Labels),
				Annotations: mergeStringMaps(s.Annotations, s.Spec.Template.Annotations),
				Spec:        &s.Spec.Template.Spec,
			})
		}
	}
	if ac.HasResource(ResDaemonSets) {
		for i := range snap.DaemonSets {
			ds := &snap.DaemonSets[i]
			if !includeSystem && k8s.IsSystemNamespace(ds.Namespace) {
				continue
			}
			subjects = append(subjects, auditSubject{
				Kind:        k8s.KindDaemonSets,
				Namespace:   ds.Namespace,
				Name:        ds.Name,
				Labels:      mergeStringMaps(ds.Labels, ds.Spec.Template.Labels),
				Annotations: mergeStringMaps(ds.Annotations, ds.Spec.Template.Annotations),
				Spec:        &ds.Spec.Template.Spec,
				IsDaemonSet: true,
			})
		}
	}
	collectedCronJobs := make(map[string]bool)
	if ac.Index.Diag != nil && ac.HasResource(ResCronJobs) {
		for i := range ac.Index.Diag.CronJobs {
			cj := &ac.Index.Diag.CronJobs[i]
			if !includeSystem && k8s.IsSystemNamespace(cj.Namespace) {
				continue
			}
			collectedCronJobs[cj.Namespace+"/"+cj.Name] = true
			subjects = append(subjects, auditSubject{
				Kind:        k8s.KindCronJobs,
				Namespace:   cj.Namespace,
				Name:        cj.Name,
				Labels:      mergeStringMaps(cj.Labels, cj.Spec.JobTemplate.Spec.Template.Labels),
				Annotations: mergeStringMaps(cj.Annotations, cj.Spec.JobTemplate.Spec.Template.Annotations),
				Spec:        &cj.Spec.JobTemplate.Spec.Template.Spec,
			})
		}
	}
	if ac.Index.Diag != nil && ac.HasResource(ResJobs) {
		for i := range ac.Index.Diag.Jobs {
			jb := &ac.Index.Diag.Jobs[i]
			if !includeSystem && k8s.IsSystemNamespace(jb.Namespace) {
				continue
			}
			ownedByCJ := false
			for _, ow := range jb.OwnerReferences {
				if ow.Kind == "CronJob" && collectedCronJobs[jb.Namespace+"/"+ow.Name] {
					ownedByCJ = true
					break
				}
			}
			if ownedByCJ {
				continue
			}
			subjects = append(subjects, auditSubject{
				Kind:        k8s.KindJobs,
				Namespace:   jb.Namespace,
				Name:        jb.Name,
				Labels:      mergeStringMaps(jb.Labels, jb.Spec.Template.Labels),
				Annotations: mergeStringMaps(jb.Annotations, jb.Spec.Template.Annotations),
				Spec:        &jb.Spec.Template.Spec,
			})
		}
	}
	if ac.HasResource(ResPods) {
		for i := range snap.Pods {
			p := &snap.Pods[i]
			if p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
				continue
			}
			if p.Labels[k8s.LabelIRProbe] == "true" {
				continue
			}
			if !includeSystem && k8s.IsSystemNamespace(p.Namespace) {
				continue
			}
			if isManagedByCollectedController(p, ac.Index) {
				continue
			}
			subjects = append(subjects, auditSubject{
				Kind:        k8s.KindPods,
				Namespace:   p.Namespace,
				Name:        p.Name,
				Labels:      p.Labels,
				Annotations: p.Annotations,
				Spec:        &p.Spec,
			})
		}
	}
	return subjects
}

// isManagedByCollectedController returns true if p belongs to a Deployment/StatefulSet/DaemonSet/Job
// that is present in the snapshot (preventing N-times duplicate baseline findings per replica).
func isManagedByCollectedController(p *corev1.Pod, idx *SnapshotIndex) bool {
	if idx == nil || len(p.OwnerReferences) == 0 {
		return false
	}
	for _, ow := range p.OwnerReferences {
		switch ow.Kind {
		case "StatefulSet":
			if idx.StatefulSetsByKey[p.Namespace+"/"+ow.Name] != nil {
				return true
			}
		case "DaemonSet":
			if idx.DaemonSetsByKey[p.Namespace+"/"+ow.Name] != nil {
				return true
			}
		case "Deployment":
			if idx.DeploymentsByKey[p.Namespace+"/"+ow.Name] != nil {
				return true
			}
		case "ReplicaSet":
			if rs := idx.RSByKey[p.Namespace+"/"+ow.Name]; rs != nil {
				for _, rsOw := range rs.OwnerReferences {
					if rsOw.Kind == "Deployment" && idx.DeploymentsByKey[p.Namespace+"/"+rsOw.Name] != nil {
						return true
					}
				}
			}
			// Fallback when Tier 2 ReplicaSets weren't fetched: match RS name prefix "<deploy>-<hash>".
			if idx.Snap != nil {
				for i := range idx.Snap.Deployments {
					d := &idx.Snap.Deployments[i]
					if d.Namespace == p.Namespace && strings.HasPrefix(ow.Name, d.Name+"-") {
						return true
					}
				}
			}
		case "Job":
			if idx.JobsByKey[p.Namespace+"/"+ow.Name] != nil {
				return true
			}
		}
	}
	return false
}

var (
	ruleMissingRequests = RuleMeta{
		ID:              "K6D-EFF-001",
		Name:            "Missing CPU or Memory Requests",
		Pillar:          PillarEfficiency,
		DefaultSeverity: SeverityWarning,
		DefaultWeight:   5,
		MinProfile:      ProfileAudit,
		Description:     "Detects containers without CPU or Memory requests, which hurts scheduler bin-packing and yields BestEffort QoS.",
		Remediation:     "Define realistic resources.requests.cpu and resources.requests.memory on all containers.",
		RequiredRes:     nil,
	}
	ruleMissingMemLimits = RuleMeta{
		ID:              "K6D-EFF-002",
		Name:            "Missing Memory Limits",
		Pillar:          PillarEfficiency,
		DefaultSeverity: SeverityWarning,
		DefaultWeight:   5,
		MinProfile:      ProfileAudit,
		Description:     "Detects containers without resources.limits.memory, exposing nodes to cascading OOM evictions.",
		Remediation:     "Set resources.limits.memory to bound per-container memory consumption.",
		RequiredRes:     nil,
	}
	ruleHighBurstRatio = RuleMeta{
		ID:              "K6D-EFF-003",
		Name:            "High Resource Limit-to-Request Burst Ratio",
		Pillar:          PillarEfficiency,
		DefaultSeverity: SeverityInfo,
		DefaultWeight:   2,
		MinProfile:      ProfileStrict,
		Description:     "Detects containers whose limits/requests ratio exceeds the configured threshold (default 4x), causing overcommit/noisy-neighbor risk.",
		Remediation:     "Tighten the ratio between resources.requests and resources.limits for predictable performance.",
		RequiredRes:     nil,
	}
	rulePodMetricsSaturation = RuleMeta{
		ID:              "K6D-EFF-006",
		Name:            "Pod Live CPU/Memory Approaching Limits",
		Pillar:          PillarEfficiency,
		DefaultSeverity: SeverityWarning,
		DefaultWeight:   6,
		MinProfile:      ProfileTriage,
		Description:     "Uses live PodMetrics to warn when memory usage approaches limits.memory (>= 85%) or CPU hits limits.cpu (>= 90%).",
		Remediation:     "Raise container limits or scale out replicas before OOMKill or heavy CFS CPU throttling occurs.",
		RequiredRes:     []ResourceKey{ResPods, ResMetrics},
	}
	ruleQuotaNearOrFull = RuleMeta{
		ID:              "K6D-EFF-007",
		Name:            "Namespace ResourceQuota Saturated",
		Pillar:          PillarEfficiency,
		DefaultSeverity: SeverityWarning,
		DefaultWeight:   6,
		MinProfile:      ProfileTriage,
		Description:     "Detects ResourceQuotas at >= 85% (Warning) or >= 100% (Critical, blocking new workloads).",
		Remediation:     "Request a quota increase, clean up stale Pods/Jobs/PVCs, or right-size workload requests.",
		RequiredRes:     []ResourceKey{ResResourceQuotas},
	}
	ruleNSNoQuotaOrLimitRange = RuleMeta{
		ID:              "K6D-EFF-008",
		Name:            "Namespace Missing ResourceQuota or LimitRange",
		Pillar:          PillarEfficiency,
		DefaultSeverity: SeverityInfo,
		DefaultWeight:   2,
		MinProfile:      ProfileStrict,
		Description:     "Detects non-system Namespaces without ResourceQuota or LimitRange guardrails.",
		Remediation:     "Attach a ResourceQuota and default LimitRange to tenant namespaces to prevent unbounded consumption.",
		RequiredRes:     []ResourceKey{ResNamespaces},
	}
)

type efficiencyAnalyzer struct{}

func (a *efficiencyAnalyzer) ID() string { return "efficiency" }
func (a *efficiencyAnalyzer) Description() string {
	return "Checks container requests/limits baselines, burst ratios, and live PodMetrics saturation"
}
func (a *efficiencyAnalyzer) RequiredResources() []ResourceKey { return nil }
func (a *efficiencyAnalyzer) OptionalResources() []ResourceKey {
	return []ResourceKey{ResDeployments, ResStatefulSets, ResDaemonSets, ResPods, ResMetrics}
}
func (a *efficiencyAnalyzer) Rules() []RuleMeta {
	return []RuleMeta{
		ruleMissingRequests,
		ruleMissingMemLimits,
		ruleHighBurstRatio,
		rulePodMetricsSaturation,
	}
}

func (a *efficiencyAnalyzer) Analyze(_ context.Context, ac *AnalysisContext) (AnalyzerResult, error) {
	st := newStatTracker()
	var out []Finding

	enReq := ac.IsRuleEnabled(ruleMissingRequests.ID)
	enLim := ac.IsRuleEnabled(ruleMissingMemLimits.ID)
	enBurst := ac.IsRuleEnabled(ruleHighBurstRatio.ID)
	enPodMet := ac.IsRuleEnabled(rulePodMetricsSaturation.ID) && ac.HasResource(ResPods) && ac.HasResource(ResMetrics)

	if enReq || enLim || enBurst {
		subjects := collectAuditSubjects(ac, false)
		maxRatio := ac.Thresholds.LimitToRequestMaxRatio
		if maxRatio <= 0 {
			maxRatio = 4.0
		}

		for _, sub := range subjects {
			if sub.Spec == nil {
				continue
			}
			for _, c := range sub.Spec.Containers {
				if enReq {
					st.eval(ac, ruleMissingRequests, sub.Kind, 1)
					_, hasCPU := c.Resources.Requests[corev1.ResourceCPU]
					_, hasMem := c.Resources.Requests[corev1.ResourceMemory]
					if !hasCPU || !hasMem {
						var missing []string
						if !hasCPU {
							missing = append(missing, "cpu")
						}
						if !hasMem {
							missing = append(missing, "memory")
						}
						f := ac.NewFinding(ruleMissingRequests, SeverityWarning, "Missing Requests", sub.Kind, sub.Namespace, sub.Name)
						f.Container = c.Name
						f.Title = fmt.Sprintf("Missing %s request (%s)", strings.Join(missing, "/"), c.Name)
						f.RootCause = fmt.Sprintf("Container %s in %s %s/%s does not declare resources.requests (%s)", c.Name, sub.Kind.DisplayName(), sub.Namespace, sub.Name, strings.Join(missing, ", "))
						f.Suggestion = "Set resources.requests.cpu and resources.requests.memory so the scheduler can pack pods reliably"
						f.TUIHint = "y: Inspect/Edit YAML"
						f.Labels = sub.Labels
						f.Annotations = sub.Annotations
						out = append(out, f)
					}
				}

				if enLim {
					st.eval(ac, ruleMissingMemLimits, sub.Kind, 1)
					if _, hasMemLim := c.Resources.Limits[corev1.ResourceMemory]; !hasMemLim {
						f := ac.NewFinding(ruleMissingMemLimits, SeverityWarning, "Missing Limits", sub.Kind, sub.Namespace, sub.Name)
						f.Container = c.Name
						f.Title = fmt.Sprintf("Missing memory limit (%s)", c.Name)
						f.RootCause = fmt.Sprintf("Container %s in %s %s/%s has no resources.limits.memory; runaway allocations can trigger node-wide OOM evictions", c.Name, sub.Kind.DisplayName(), sub.Namespace, sub.Name)
						f.Suggestion = "Set resources.limits.memory based on observed peak usage plus safety headroom"
						f.TUIHint = "y: Inspect/Edit YAML"
						f.Labels = sub.Labels
						f.Annotations = sub.Annotations
						out = append(out, f)
					}
				}

				if enBurst {
					st.eval(ac, ruleHighBurstRatio, sub.Kind, 1)
					var ratios []string
					if reqCPU, okR := c.Resources.Requests[corev1.ResourceCPU]; okR && reqCPU.MilliValue() > 0 {
						if limCPU, okL := c.Resources.Limits[corev1.ResourceCPU]; okL {
							ratio := float64(limCPU.MilliValue()) / float64(reqCPU.MilliValue())
							if ratio > maxRatio {
								ratios = append(ratios, fmt.Sprintf("CPU %.1fx (%s/%s)", ratio, limCPU.String(), reqCPU.String()))
							}
						}
					}
					if reqMem, okR := c.Resources.Requests[corev1.ResourceMemory]; okR && reqMem.Value() > 0 {
						if limMem, okL := c.Resources.Limits[corev1.ResourceMemory]; okL {
							ratio := float64(limMem.Value()) / float64(reqMem.Value())
							if ratio > maxRatio {
								ratios = append(ratios, fmt.Sprintf("Mem %.1fx (%s/%s)", ratio, limMem.String(), reqMem.String()))
							}
						}
					}
					if len(ratios) > 0 {
						f := ac.NewFinding(ruleHighBurstRatio, SeverityInfo, "High BurstRatio", sub.Kind, sub.Namespace, sub.Name)
						f.Container = c.Name
						f.Title = fmt.Sprintf("High Limit/Request Ratio (%s: %s)", c.Name, strings.Join(ratios, ", "))
						f.RootCause = fmt.Sprintf("Container %s burst ratio exceeds %.1fx threshold: %s", c.Name, maxRatio, strings.Join(ratios, "; "))
						f.Suggestion = "Bring requests closer to limits to prevent overcommit and unpredictable latency spikes"
						f.TUIHint = "y: Inspect YAML"
						f.Labels = sub.Labels
						f.Annotations = sub.Annotations
						out = append(out, f)
					}
				}
			}
		}
	}

	// K6D-EFF-006: Live PodMetrics saturation against Pod container limits
	if enPodMet && ac.Index.Snap != nil && len(ac.Index.Snap.PodMetrics) > 0 {
		memWarnPct := ac.Thresholds.PodMemUsageLimitWarnPct
		if memWarnPct <= 0 {
			memWarnPct = 85
		}
		cpuWarnPct := ac.Thresholds.PodCPUUsageLimitWarnPct
		if cpuWarnPct <= 0 {
			cpuWarnPct = 85
		}
		evalCount := 0
		for i := range ac.Index.Snap.Pods {
			p := &ac.Index.Snap.Pods[i]
			if p.Status.Phase != corev1.PodRunning {
				continue
			}
			pm, ok := ac.Index.Snap.PodMetrics[p.Namespace+"/"+p.Name]
			if !ok || !pm.Available {
				continue
			}
			var limCPU, limMem int64
			allHaveCPU, allHaveMem := len(p.Spec.Containers) > 0, len(p.Spec.Containers) > 0
			for _, c := range p.Spec.Containers {
				if q, ok := c.Resources.Limits[corev1.ResourceCPU]; ok && q.MilliValue() > 0 {
					limCPU += q.MilliValue()
				} else {
					allHaveCPU = false
				}
				if q, ok := c.Resources.Limits[corev1.ResourceMemory]; ok && q.Value() > 0 {
					limMem += q.Value()
				} else {
					allHaveMem = false
				}
			}
			if !allHaveCPU && !allHaveMem {
				continue
			}
			evalCount++
			var issues []string
			if allHaveMem && limMem > 0 {
				pct := float64(pm.MemBytes) * 100.0 / float64(limMem)
				if pct >= memWarnPct {
					issues = append(issues, fmt.Sprintf("Memory %.0f%% of limit (%s/%s)", pct, k8s.FormatMem(pm.MemBytes), k8s.FormatMem(limMem)))
				}
			}
			if allHaveCPU && limCPU > 0 {
				pct := float64(pm.CPUMilli) * 100.0 / float64(limCPU)
				if pct >= cpuWarnPct {
					issues = append(issues, fmt.Sprintf("CPU %.0f%% of limit (%s/%s)", pct, k8s.FormatCPU(pm.CPUMilli), k8s.FormatCPU(limCPU)))
				}
			}
			if len(issues) > 0 {
				f := ac.NewFinding(rulePodMetricsSaturation, SeverityWarning, "Pod Saturation", k8s.KindPods, p.Namespace, p.Name)
				f.Title = "Near Limit (" + strings.Join(issues, ", ") + ")"
				f.RootCause = fmt.Sprintf("Pod %s/%s live utilization is near configured limits: %s", p.Namespace, p.Name, strings.Join(issues, "; "))
				f.Suggestion = "Increase container limits or scale replicas horizontally to prevent OOMKill or CPU throttling"
				f.TUIHint = "Enter: Pod Details | L: Logs"
				f.Labels = p.Labels
				f.Annotations = p.Annotations
				f.Evidence = issues
				out = append(out, f)
			}
		}
		st.eval(ac, rulePodMetricsSaturation, k8s.KindPods, evalCount)
	}

	return AnalyzerResult{
		Findings: out,
		Stats:    st.finalize(out),
	}, nil
}

type quotaAnalyzer struct{}

func (a *quotaAnalyzer) ID() string { return "quota" }
func (a *quotaAnalyzer) Description() string {
	return "Checks Namespace ResourceQuota saturation and missing ResourceQuota/LimitRange guardrails"
}
func (a *quotaAnalyzer) RequiredResources() []ResourceKey { return nil }
func (a *quotaAnalyzer) OptionalResources() []ResourceKey {
	return []ResourceKey{ResResourceQuotas, ResLimitRanges, ResNamespaces}
}
func (a *quotaAnalyzer) Rules() []RuleMeta {
	return []RuleMeta{ruleQuotaNearOrFull, ruleNSNoQuotaOrLimitRange}
}

func (a *quotaAnalyzer) Analyze(_ context.Context, ac *AnalysisContext) (AnalyzerResult, error) {
	ds := ac.Index.Diag
	if ds == nil {
		return AnalyzerResult{}, nil
	}
	st := newStatTracker()
	var out []Finding

	if ac.IsRuleEnabled(ruleQuotaNearOrFull.ID) && ac.HasResource(ResResourceQuotas) {
		st.eval(ac, ruleQuotaNearOrFull, k8s.KindResourceQuotas, len(ds.ResourceQuotas))
		for i := range ds.ResourceQuotas {
			rq := &ds.ResourceQuotas[i]
			var hot []string
			sev := SeverityPass
			hardKeys := make([]corev1.ResourceName, 0, len(rq.Status.Hard))
			for resName := range rq.Status.Hard {
				hardKeys = append(hardKeys, resName)
			}
			sort.Slice(hardKeys, func(i, j int) bool { return hardKeys[i] < hardKeys[j] })
			for _, resName := range hardKeys {
				hard := rq.Status.Hard[resName]
				if hard.MilliValue() <= 0 {
					continue
				}
				used := rq.Status.Used[resName]
				pct := float64(used.MilliValue()) * 100.0 / float64(hard.MilliValue())
				if pct >= 100 {
					sev = SeverityCritical
					hot = append(hot, fmt.Sprintf("%s %.0f%% (%s/%s)", resName, pct, used.String(), hard.String()))
				} else if pct >= 85 {
					if sev > SeverityWarning {
						sev = SeverityWarning
					}
					hot = append(hot, fmt.Sprintf("%s %.0f%% (%s/%s)", resName, pct, used.String(), hard.String()))
				}
			}
			if len(hot) > 0 {
				f := ac.NewFinding(ruleQuotaNearOrFull, sev, "Quota Saturated", k8s.KindResourceQuotas, rq.Namespace, rq.Name)
				f.Title = fmt.Sprintf("ResourceQuota %s", strings.Join(hot, ", "))
				f.RootCause = fmt.Sprintf("ResourceQuota %s/%s usage is near/at hard limit: %s", rq.Namespace, rq.Name, strings.Join(hot, "; "))
				f.Suggestion = "Increase ResourceQuota hard limits, prune completed Jobs/unused PVCs, or optimize workload requests"
				f.TUIHint = "Enter: Quota Breakdown"
				f.Labels = rq.Labels
				f.Annotations = rq.Annotations
				f.Evidence = hot
				out = append(out, f)
			}
		}
	}

	if ac.IsRuleEnabled(ruleNSNoQuotaOrLimitRange.ID) && ac.HasResource(ResNamespaces) &&
		(ac.HasResource(ResResourceQuotas) || ac.HasResource(ResLimitRanges)) {
		evalCount := 0
		scopeNS := strings.TrimSpace(ac.Namespace)
		singleNS := scopeNS != "" && scopeNS != "all"
		for i := range ds.Namespaces {
			ns := &ds.Namespaces[i]
			if singleNS && ns.Name != scopeNS {
				continue
			}
			if k8s.IsSystemNamespace(ns.Name) || ns.Status.Phase == corev1.NamespaceTerminating {
				continue
			}
			evalCount++
			hasQuota := len(ac.Index.QuotasByNS[ns.Name]) > 0
			hasLR := len(ac.Index.LimitRangesByNS[ns.Name]) > 0
			var missing []string
			if ac.HasResource(ResResourceQuotas) && !hasQuota {
				missing = append(missing, "ResourceQuota")
			}
			if ac.HasResource(ResLimitRanges) && !hasLR {
				missing = append(missing, "LimitRange")
			}
			if len(missing) > 0 {
				f := ac.NewFinding(ruleNSNoQuotaOrLimitRange, SeverityInfo, "Namespace Guardrails", k8s.KindNamespaces, "", ns.Name)
				f.Title = "Missing " + strings.Join(missing, " & ")
				f.RootCause = fmt.Sprintf("Non-system Namespace %q has no %s configured", ns.Name, strings.Join(missing, " or "))
				f.Suggestion = "Configure a Namespace ResourceQuota and LimitRange to bound tenant resource usage and provide default requests/limits"
				f.TUIHint = "Enter: Namespace Details"
				f.Labels = ns.Labels
				f.Annotations = ns.Annotations
				out = append(out, f)
			}
		}
		st.eval(ac, ruleNSNoQuotaOrLimitRange, k8s.KindNamespaces, evalCount)
	}

	return AnalyzerResult{
		Findings: out,
		Stats:    st.finalize(out),
	}, nil
}
