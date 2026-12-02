package ir

import (
	"fmt"
	"sort"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k666s/internal/k8s"
)

// BuildTimeline constructs a reverse-chronological forensic timeline from an IRSnapshot.
// If window > 0, only events within [now-window, now] are included.
func BuildTimeline(snap *k8s.IRSnapshot, window time.Duration) []TimelineEvent {
	if snap == nil || snap.ClusterSnapshot == nil {
		return nil
	}
	cutoff := time.Time{}
	if window > 0 {
		cutoff = time.Now().Add(-window)
	}
	inWindow := func(t time.Time) bool {
		if t.IsZero() {
			return false
		}
		if cutoff.IsZero() {
			return true
		}
		return !t.Before(cutoff)
	}

	cluster := snap.ClusterName
	var evs []TimelineEvent

	for _, p := range snap.Pods {
		if inWindow(p.CreationTimestamp.Time) {
			sev := SeverityInfo
			if len(p.OwnerReferences) == 0 && !isSystemNS(p.Namespace) {
				sev = SeverityMedium
			}
			evs = append(evs, TimelineEvent{
				Time:        p.CreationTimestamp.Time,
				Cluster:     cluster,
				Source:      "Pod",
				Kind:        k8s.KindPods,
				Namespace:   p.Namespace,
				Name:        p.Name,
				Action:      "Created",
				Severity:    sev,
				SeverityStr: sev.String(),
				Detail:      fmt.Sprintf("node=%s phase=%s images=%s", p.Spec.NodeName, p.Status.Phase, truncateEvidence(joinPodImages(&p), 90)),
			})
		}
	}

	for _, d := range snap.Deployments {
		if inWindow(d.CreationTimestamp.Time) {
			evs = append(evs, TimelineEvent{
				Time:        d.CreationTimestamp.Time,
				Cluster:     cluster,
				Source:      "Deployment",
				Kind:        k8s.KindDeployments,
				Namespace:   d.Namespace,
				Name:        d.Name,
				Action:      "Created",
				Severity:    SeverityInfo,
				SeverityStr: SeverityInfo.String(),
				Detail:      fmt.Sprintf("ready=%d/%d", d.Status.ReadyReplicas, d.Status.Replicas),
			})
		}
	}

	for _, ds := range snap.DaemonSets {
		if inWindow(ds.CreationTimestamp.Time) {
			sev := SeverityLow
			if !isSystemNS(ds.Namespace) {
				sev = SeverityMedium
			}
			evs = append(evs, TimelineEvent{
				Time:        ds.CreationTimestamp.Time,
				Cluster:     cluster,
				Source:      "DaemonSet",
				Kind:        k8s.KindDaemonSets,
				Namespace:   ds.Namespace,
				Name:        ds.Name,
				Action:      "Created",
				Severity:    sev,
				SeverityStr: sev.String(),
				Detail:      fmt.Sprintf("ready=%d/%d", ds.Status.NumberReady, ds.Status.DesiredNumberScheduled),
			})
		}
	}

	for _, cj := range snap.CronJobs {
		if inWindow(cj.CreationTimestamp.Time) {
			sev := SeverityMedium
			if isSystemNS(cj.Namespace) {
				sev = SeverityInfo
			}
			evs = append(evs, TimelineEvent{
				Time:        cj.CreationTimestamp.Time,
				Cluster:     cluster,
				Source:      "CronJob",
				Kind:        k8s.KindCronJobs,
				Namespace:   cj.Namespace,
				Name:        cj.Name,
				Action:      "Created",
				Severity:    sev,
				SeverityStr: sev.String(),
				Detail:      fmt.Sprintf("schedule=%q", cj.Spec.Schedule),
			})
		}
	}

	for _, job := range snap.Jobs {
		if inWindow(job.CreationTimestamp.Time) {
			evs = append(evs, TimelineEvent{
				Time:        job.CreationTimestamp.Time,
				Cluster:     cluster,
				Source:      "Job",
				Kind:        k8s.KindJobs,
				Namespace:   job.Namespace,
				Name:        job.Name,
				Action:      "Created",
				Severity:    SeverityInfo,
				SeverityStr: SeverityInfo.String(),
				Detail:      fmt.Sprintf("active=%d succeeded=%d failed=%d", job.Status.Active, job.Status.Succeeded, job.Status.Failed),
			})
		}
	}

	for _, rb := range snap.RoleBindings {
		if !isSystemRBACBinding(rb.Namespace, rb.Name) && inWindow(rb.CreationTimestamp.Time) {
			evs = append(evs, TimelineEvent{
				Time:        rb.CreationTimestamp.Time,
				Cluster:     cluster,
				Source:      "RoleBinding",
				Kind:        k8s.KindRoleBindings,
				Namespace:   rb.Namespace,
				Name:        rb.Name,
				Action:      "Created",
				Severity:    SeverityMedium,
				SeverityStr: SeverityMedium.String(),
				Detail:      fmt.Sprintf("roleRef=%s/%s subjects=%d", rb.RoleRef.Kind, rb.RoleRef.Name, len(rb.Subjects)),
			})
		}
	}

	for _, crb := range snap.ClusterRoleBindings {
		if !isSystemRBACBinding("", crb.Name) && inWindow(crb.CreationTimestamp.Time) {
			sev := SeverityHigh
			if crb.RoleRef.Name == "cluster-admin" {
				sev = SeverityCritical
			}
			evs = append(evs, TimelineEvent{
				Time:        crb.CreationTimestamp.Time,
				Cluster:     cluster,
				Source:      "ClusterRoleBinding",
				Kind:        k8s.KindClusterRoleBindings,
				Name:        crb.Name,
				Action:      "Created",
				Severity:    sev,
				SeverityStr: sev.String(),
				Detail:      fmt.Sprintf("roleRef=%s subjects=%d", crb.RoleRef.Name, len(crb.Subjects)),
			})
		}
	}

	for _, mwc := range snap.MutatingWebhooks {
		if inWindow(mwc.CreationTimestamp.Time) {
			evs = append(evs, TimelineEvent{
				Time:        mwc.CreationTimestamp.Time,
				Cluster:     cluster,
				Source:      "MutatingWebhook",
				Kind:        k8s.KindMutatingWebhooks,
				Name:        mwc.Name,
				Action:      "Created",
				Severity:    SeverityHigh,
				SeverityStr: SeverityHigh.String(),
				Detail:      fmt.Sprintf("webhooks=%d", len(mwc.Webhooks)),
			})
		}
	}

	for _, vwc := range snap.ValidatingWebhooks {
		if inWindow(vwc.CreationTimestamp.Time) {
			evs = append(evs, TimelineEvent{
				Time:        vwc.CreationTimestamp.Time,
				Cluster:     cluster,
				Source:      "ValidatingWebhook",
				Kind:        k8s.KindValidatingWebhooks,
				Name:        vwc.Name,
				Action:      "Created",
				Severity:    SeverityMedium,
				SeverityStr: SeverityMedium.String(),
				Detail:      fmt.Sprintf("webhooks=%d", len(vwc.Webhooks)),
			})
		}
	}

	for _, ev := range snap.Events {
		if ev.Type != corev1.EventTypeWarning {
			continue
		}
		ts := ev.LastTimestamp.Time
		if ts.IsZero() {
			ts = ev.EventTime.Time
		}
		if ts.IsZero() {
			ts = ev.CreationTimestamp.Time
		}
		if !inWindow(ts) {
			continue
		}
		evs = append(evs, TimelineEvent{
			Time:        ts,
			Cluster:     cluster,
			Source:      "Event",
			Kind:        eventInvolvedKind(ev.InvolvedObject.Kind),
			Namespace:   ev.InvolvedObject.Namespace,
			Name:        ev.InvolvedObject.Name,
			Action:      ev.Reason,
			Severity:    SeverityMedium,
			SeverityStr: SeverityMedium.String(),
			Detail:      truncateEvidence(strings.TrimSpace(ev.Message), 110),
		})
	}

	sort.SliceStable(evs, func(i, j int) bool {
		return evs[i].Time.After(evs[j].Time)
	})
	return evs
}

func eventInvolvedKind(k string) k8s.ResourceKind {
	switch strings.ToLower(k) {
	case "pod":
		return k8s.KindPods
	case "deployment":
		return k8s.KindDeployments
	case "daemonset":
		return k8s.KindDaemonSets
	case "statefulset":
		return k8s.KindStatefulSets
	case "node":
		return k8s.KindNodes
	case "service":
		return k8s.KindServices
	case "job":
		return k8s.KindJobs
	case "cronjob":
		return k8s.KindCronJobs
	default:
		return k8s.KindEvents
	}
}
