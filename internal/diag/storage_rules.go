package diag

import (
	"context"
	"fmt"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k666s/internal/k8s"
)

var (
	rulePVCPendingOrLost = RuleMeta{
		ID:              "K6D-AVAIL-011",
		Name:            "PVC Pending or Lost",
		Pillar:          PillarAvailability,
		DefaultSeverity: SeverityCritical,
		DefaultWeight:   8,
		MinProfile:      ProfileTriage,
		Description:     "Detects PersistentVolumeClaims stuck in Pending or Lost phase, cross-checking StorageClass and PV binding events.",
		Remediation:     "Verify StorageClass provisioner, default StorageClass configuration, access modes, and PV capacity.",
		RequiredRes:     []ResourceKey{ResPVCs},
	}
	rulePVFailedOrReleased = RuleMeta{
		ID:              "K6D-AVAIL-012",
		Name:            "PV Failed or Released",
		Pillar:          PillarAvailability,
		DefaultSeverity: SeverityWarning,
		DefaultWeight:   4,
		MinProfile:      ProfileAudit,
		Description:     "Detects PersistentVolumes in Failed or Released state that block rebinding or require cleanup/reclamation.",
		Remediation:     "Back up data if needed, inspect reclaim policy, and remove claimRef or delete stale Released/Failed PVs.",
		RequiredRes:     []ResourceKey{ResPVs},
	}
	ruleOrphanedPVC = RuleMeta{
		ID:              "K6D-EFF-009",
		Name:            "Orphaned Unused PVC",
		Pillar:          PillarEfficiency,
		DefaultSeverity: SeverityInfo,
		DefaultWeight:   2,
		MinProfile:      ProfileAudit,
		Description:     "Detects Bound PersistentVolumeClaims not mounted by any active Pod or StatefulSet template.",
		Remediation:     "Verify whether data is still required and delete unused PVCs to reclaim storage cost.",
		RequiredRes:     []ResourceKey{ResPVCs, ResPods},
	}
)

type storageAnalyzer struct{}

func (a *storageAnalyzer) ID() string { return "storage" }
func (a *storageAnalyzer) Description() string {
	return "Checks PVC/PV/StorageClass binding health and orphaned storage claims"
}
func (a *storageAnalyzer) RequiredResources() []ResourceKey { return nil }
func (a *storageAnalyzer) OptionalResources() []ResourceKey {
	return []ResourceKey{ResPVCs, ResPVs, ResStorageClasses, ResPods, ResStatefulSets, ResEvents}
}
func (a *storageAnalyzer) Rules() []RuleMeta {
	return []RuleMeta{
		rulePVCPendingOrLost,
		rulePVFailedOrReleased,
		ruleOrphanedPVC,
	}
}

func (a *storageAnalyzer) Analyze(_ context.Context, ac *AnalysisContext) (AnalyzerResult, error) {
	ds := ac.Index.Diag
	if ds == nil {
		return AnalyzerResult{}, nil
	}
	st := newStatTracker()
	var out []Finding

	enPVC := ac.IsRuleEnabled(rulePVCPendingOrLost.ID) && ac.HasResource(ResPVCs)
	enPV := ac.IsRuleEnabled(rulePVFailedOrReleased.ID) && ac.HasResource(ResPVs)
	enOrphan := ac.IsRuleEnabled(ruleOrphanedPVC.ID) && ac.HasResource(ResPVCs) && ac.HasResource(ResPods)

	if enPVC {
		st.eval(ac, rulePVCPendingOrLost, k8s.KindPVCs, len(ds.PVCs))
	}
	if enPV {
		st.eval(ac, rulePVFailedOrReleased, k8s.KindPVs, len(ds.PVs))
	}
	if enOrphan {
		st.eval(ac, ruleOrphanedPVC, k8s.KindPVCs, len(ds.PVCs))
	}

	hasSC := ac.HasResource(ResStorageClasses)

	for i := range ds.PVCs {
		pvc := &ds.PVCs[i]
		pvcKey := pvc.Namespace + "/" + pvc.Name
		mountedPods := ac.Index.PVCsMountedByPods[pvcKey]

		if enPVC && (pvc.Status.Phase == corev1.ClaimPending || pvc.Status.Phase == corev1.ClaimLost) {
			f := ac.NewFinding(rulePVCPendingOrLost, SeverityCritical, "Storage PVC", k8s.KindPVCs, pvc.Namespace, pvc.Name)
			f.Title = fmt.Sprintf("PVC %s", pvc.Status.Phase)
			f.GroupKey = "pvc-unbound:" + pvcKey
			f.Labels = pvc.Labels
			f.Annotations = pvc.Annotations
			f.TUIHint = "Enter: PVC Events & YAML | J: Jump to StorageClass/Pods"

			var causes []string
			scName := ""
			if pvc.Spec.StorageClassName != nil {
				scName = *pvc.Spec.StorageClassName
			}
			if pvc.Status.Phase == corev1.ClaimLost {
				causes = append(causes, fmt.Sprintf("Underlying PersistentVolume %q is missing or lost", pvc.Spec.VolumeName))
				if pvc.Spec.VolumeName != "" {
					f.Related = append(f.Related, k8s.ResourceRef{
						Relation: "Lost PV",
						Kind:     k8s.KindPVs,
						Name:     pvc.Spec.VolumeName,
						Status:   "Lost",
						Health:   k8s.HealthError,
					})
				}
			} else {
				if hasSC {
					if scName != "" {
						if sc := ac.Index.SCByName[scName]; sc == nil {
							causes = append(causes, fmt.Sprintf("Referenced StorageClass %q does not exist", scName))
							f.Evidence = append(f.Evidence, fmt.Sprintf("Missing StorageClass: %s", scName))
						} else {
							f.Related = append(f.Related, k8s.ResourceRef{
								Relation: "StorageClass",
								Kind:     k8s.KindStorageClasses,
								Name:     sc.Name,
								Status:   sc.Provisioner,
								Health:   k8s.HealthOK,
							})
							// Note WaitForFirstConsumer only binds once a Pod mounts it
							if sc.VolumeBindingMode != nil && string(*sc.VolumeBindingMode) == "WaitForFirstConsumer" && len(mountedPods) == 0 {
								f.Severity = ac.EffectiveSeverity(rulePVCPendingOrLost.ID, SeverityInfo)
								f.SeverityStr = f.Severity.String()
								causes = append(causes, fmt.Sprintf("StorageClass %q uses WaitForFirstConsumer and no Pod currently mounts this PVC", sc.Name))
							}
						}
					} else if pvc.Spec.StorageClassName == nil && ac.Index.DefaultSCName == "" {
						causes = append(causes, "No storageClassName specified and cluster has no default StorageClass")
						f.Evidence = append(f.Evidence, "Cluster default StorageClass: none")
					}
				}
				if evMsg := ac.Index.LatestWarningEvent("PersistentVolumeClaim", pvc.Namespace, pvc.Name, "ProvisioningFailed"); evMsg != "" {
					causes = append(causes, evMsg)
					f.Evidence = append(f.Evidence, "Event: "+evMsg)
				}
			}
			if len(causes) == 0 {
				causes = append(causes, fmt.Sprintf("PVC %s is in %s phase waiting for volume binding", pvcKey, pvc.Status.Phase))
			}
			f.RootCause = strings.Join(causes, "; ")
			f.Suggestion = "Verify StorageClass name and CSI provisioner health, check PVC events, and ensure matching PV capacity/accessModes"

			for _, p := range mountedPods {
				_, _, _, pst, hl := k8s.PodStatusSummary(p)
				f.Related = append(f.Related, k8s.ResourceRef{
					Relation:  "Mounting Pod",
					Kind:      k8s.KindPods,
					Namespace: p.Namespace,
					Name:      p.Name,
					Status:    pst,
					Health:    hl,
				})
			}
			out = append(out, f)
		}

		if enOrphan && pvc.Status.Phase == corev1.ClaimBound && len(mountedPods) == 0 && !pvcOwnedByStatefulSet(pvc, ac.Index) {
			f := ac.NewFinding(ruleOrphanedPVC, SeverityInfo, "Orphaned PVC", k8s.KindPVCs, pvc.Namespace, pvc.Name)
			capStr := ""
			if q, ok := pvc.Status.Capacity[corev1.ResourceStorage]; ok {
				capStr = q.String()
			}
			f.Title = fmt.Sprintf("Unused Bound PVC (%s)", capStr)
			f.RootCause = fmt.Sprintf("PVC %s is Bound (%s) but not mounted by any Pod in namespace %s", pvcKey, capStr, pvc.Namespace)
			f.Suggestion = "Confirm whether stored data is still needed; delete stale PVCs to reduce storage waste"
			f.TUIHint = "Enter: PVC Details | Ctrl+D in PVCs view to delete"
			f.Labels = pvc.Labels
			f.Annotations = pvc.Annotations
			if pvc.Spec.VolumeName != "" {
				f.Related = append(f.Related, k8s.ResourceRef{
					Relation: "Bound PV",
					Kind:     k8s.KindPVs,
					Name:     pvc.Spec.VolumeName,
					Status:   capStr,
					Health:   k8s.HealthOK,
				})
			}
			out = append(out, f)
		}
	}

	if enPV {
		for i := range ds.PVs {
			pv := &ds.PVs[i]
			if pv.Status.Phase != corev1.VolumeFailed && pv.Status.Phase != corev1.VolumeReleased {
				continue
			}
			sev := SeverityWarning
			if pv.Status.Phase == corev1.VolumeFailed {
				sev = SeverityWarning
			}
			f := ac.NewFinding(rulePVFailedOrReleased, sev, "Storage PV", k8s.KindPVs, "", pv.Name)
			f.Title = fmt.Sprintf("PV %s (%s)", pv.Status.Phase, pv.Spec.PersistentVolumeReclaimPolicy)
			cause := fmt.Sprintf("PersistentVolume %s is in %s phase (reclaimPolicy=%s)", pv.Name, pv.Status.Phase, pv.Spec.PersistentVolumeReclaimPolicy)
			if pv.Status.Message != "" {
				cause += ": " + pv.Status.Message
			}
			f.RootCause = cause
			f.Suggestion = "Inspect backing storage data, then clear spec.claimRef to reuse or delete the stale PersistentVolume"
			f.TUIHint = "Enter: PV Details | y: Inspect YAML"
			f.Labels = pv.Labels
			f.Annotations = pv.Annotations
			if pv.Spec.ClaimRef != nil && pv.Spec.ClaimRef.Name != "" {
				f.Evidence = append(f.Evidence, fmt.Sprintf("Former ClaimRef: %s/%s", pv.Spec.ClaimRef.Namespace, pv.Spec.ClaimRef.Name))
				if ac.Index.PVCsByKey[pv.Spec.ClaimRef.Namespace+"/"+pv.Spec.ClaimRef.Name] != nil {
					f.Related = append(f.Related, k8s.ResourceRef{
						Relation:  "ClaimRef PVC",
						Kind:      k8s.KindPVCs,
						Namespace: pv.Spec.ClaimRef.Namespace,
						Name:      pv.Spec.ClaimRef.Name,
						Status:    string(pv.Status.Phase),
						Health:    k8s.HealthWarn,
					})
				}
			}
			out = append(out, f)
		}
	}

	return AnalyzerResult{
		Findings: out,
		Stats:    st.finalize(out),
	}, nil
}

func pvcOwnedByStatefulSet(pvc *corev1.PersistentVolumeClaim, idx *SnapshotIndex) bool {
	if idx == nil || idx.Snap == nil {
		return false
	}
	for i := range idx.Snap.StatefulSets {
		s := &idx.Snap.StatefulSets[i]
		if s.Namespace != pvc.Namespace {
			continue
		}
		for _, vct := range s.Spec.VolumeClaimTemplates {
			prefix := vct.Name + "-" + s.Name + "-"
			if strings.HasPrefix(pvc.Name, prefix) {
				return true
			}
		}
	}
	return false
}
