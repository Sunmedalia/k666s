package diag

import (
	"fmt"
	"sort"

	"k666s/internal/k8s"
)

// correlateFindings links secondary symptoms to upstream root-cause findings,
// deduplicates Related resource references, and builds CorrelationGroups for TUI/CLI rollups.
func correlateFindings(findings []Finding, idx *SnapshotIndex) ([]Finding, []CorrelationGroup) {
	if len(findings) == 0 {
		return findings, nil
	}

	// Track known root causes from findings.
	notReadyNodes := make(map[string]bool)
	unboundPVCs := make(map[string]bool)
	emptySvcs := make(map[string]bool)
	for _, f := range findings {
		switch f.RuleID {
		case ruleNodeNotReady.ID:
			notReadyNodes[f.Name] = true
		case "K6D-AVAIL-011":
			unboundPVCs[f.Namespace+"/"+f.Name] = true
		case ruleServiceNoEndpoints.ID:
			emptySvcs[f.Namespace+"/"+f.Name] = true
		}
	}

	// Enrich GroupKeys and cross-resource links.
	for i := range findings {
		f := &findings[i]

		// 1. Pod failure on a NotReady node -> group under node-notready:<node>
		if f.Kind == k8s.KindPods && f.Pillar == PillarAvailability && idx != nil {
			if p := idx.PodsByKey[f.Namespace+"/"+f.Name]; p != nil && p.Spec.NodeName != "" && notReadyNodes[p.Spec.NodeName] {
				if f.GroupKey == "" {
					f.GroupKey = "node-notready:" + p.Spec.NodeName
				}
				f.Related = append(f.Related, k8s.ResourceRef{
					Relation: "NotReady Node",
					Kind:     k8s.KindNodes,
					Name:     p.Spec.NodeName,
					Status:   "NotReady",
					Health:   k8s.HealthError,
				})
			}
		}

		// 2. Pod Pending with an unbound PVC in Related -> share pvc-unbound group
		if f.RuleID == rulePodScheduling.ID && f.GroupKey == "" {
			for _, rel := range f.Related {
				if rel.Kind == k8s.KindPVCs && unboundPVCs[rel.Namespace+"/"+rel.Name] {
					f.GroupKey = "pvc-unbound:" + rel.Namespace + "/" + rel.Name
					break
				}
			}
		}

		// 3. Ingress pointing to an empty Service -> share svc-noendpoints group
		if f.RuleID == "K6D-NET-003" && f.GroupKey == "" {
			for _, rel := range f.Related {
				if rel.Kind == k8s.KindServices && emptySvcs[rel.Namespace+"/"+rel.Name] {
					f.GroupKey = "svc-noendpoints:" + rel.Namespace + "/" + rel.Name
					break
				}
			}
		}

		// 4. Deduplicate Related entries
		f.Related = dedupeRelated(f.Related)
	}

	// Assemble CorrelationGroups for findings sharing a GroupKey (or multi-hop Related chains).
	groupMap := make(map[string]*CorrelationGroup)
	for _, f := range findings {
		gk := f.GroupKey
		if gk == "" {
			continue
		}
		g, ok := groupMap[gk]
		if !ok {
			g = &CorrelationGroup{
				GroupKey: gk,
				Title:    f.Title,
				Severity: f.Severity,
				Pillar:   f.Pillar,
				RootTarget: k8s.ResourceRef{
					Relation:  "Root Cause",
					Kind:      f.Kind,
					Namespace: f.Namespace,
					Name:      f.Name,
					Status:    f.Severity.String(),
					Health:    severityToHealth(f.Severity),
				},
			}
			groupMap[gk] = g
		}
		// Prefer the primary root cause finding (Node / PVC / Webhook / Service) as the group title/rootTarget.
		if isPrimaryRootCause(f.RuleID) {
			g.Title = fmt.Sprintf("%s: %s", f.TargetID(), f.Title)
			g.RootTarget = k8s.ResourceRef{
				Relation:  "Root Cause",
				Kind:      f.Kind,
				Namespace: f.Namespace,
				Name:      f.Name,
				Status:    f.Severity.String(),
				Health:    severityToHealth(f.Severity),
			}
		}
		if f.Severity < g.Severity {
			g.Severity = f.Severity
		}
		g.Findings = append(g.Findings, f)
		g.Count = len(g.Findings)
	}

	groups := make([]CorrelationGroup, 0, len(groupMap))
	for _, g := range groupMap {
		sortFindings(g.Findings)
		groups = append(groups, *g)
	}
	sort.Slice(groups, func(i, j int) bool {
		if groups[i].Severity != groups[j].Severity {
			return groups[i].Severity < groups[j].Severity
		}
		if groups[i].Count != groups[j].Count {
			return groups[i].Count > groups[j].Count
		}
		return groups[i].GroupKey < groups[j].GroupKey
	})
	return findings, groups
}

func isPrimaryRootCause(ruleID string) bool {
	switch ruleID {
	case "K6D-AVAIL-001", "K6D-AVAIL-002", "K6D-AVAIL-011", "K6D-AVAIL-013", "K6D-NET-001", "K6D-REL-006":
		return true
	default:
		return false
	}
}

func severityToHealth(sev Severity) k8s.HealthLevel {
	switch sev {
	case SeverityCritical:
		return k8s.HealthError
	case SeverityWarning:
		return k8s.HealthWarn
	default:
		return k8s.HealthMuted
	}
}

func dedupeRelated(in []k8s.ResourceRef) []k8s.ResourceRef {
	if len(in) <= 1 {
		return in
	}
	seen := make(map[string]bool, len(in))
	out := make([]k8s.ResourceRef, 0, len(in))
	for _, r := range in {
		k := string(r.Kind) + "|" + r.Namespace + "|" + r.Name
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, r)
	}
	return out
}
