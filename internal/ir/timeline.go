package ir

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k666s/internal/k8s"
)

// TimelineOptions configures forensic timeline extraction from a cluster snapshot.
type TimelineOptions struct {
	Window              time.Duration
	IncludeNormalEvents bool
}

var highValueNormalEventReasons = map[string]bool{
	"Started":   true,
	"Pulled":    true,
	"Created":   true,
	"Killing":   true,
	"Scheduled": true,
	"PulledImage": true,
}

// BuildTimeline constructs a reverse-chronological forensic timeline from an IRSnapshot.
// If window > 0, only events within [now-window, now] are included.
func BuildTimeline(snap *k8s.IRSnapshot, window time.Duration) []TimelineEvent {
	return BuildTimelineWithOptions(snap, TimelineOptions{Window: window})
}

// BuildTimelineWithOptions extracts CreationTimestamp, metadata.managedFields modification timestamps,
// Webhooks, and K8s Events into a unified forensic timeline.
func BuildTimelineWithOptions(snap *k8s.IRSnapshot, opts TimelineOptions) []TimelineEvent {
	if snap == nil || snap.ClusterSnapshot == nil {
		return nil
	}
	cutoff := time.Time{}
	if opts.Window > 0 {
		cutoff = time.Now().Add(-opts.Window)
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

	addManagedFieldMod := func(meta metav1.ObjectMeta, source string, kind k8s.ResourceKind, sev Severity) {
		modTime, manager := latestManagedFieldUpdate(meta)
		if modTime.IsZero() || !inWindow(modTime) {
			return
		}
		evs = append(evs, TimelineEvent{
			Time:        modTime,
			Cluster:     cluster,
			Source:      source,
			Kind:        kind,
			Namespace:   meta.Namespace,
			Name:        meta.Name,
			Action:      "Modified",
			Severity:    sev,
			SeverityStr: sev.String(),
			Actor:       manager,
			Detail:      fmt.Sprintf("managedFields updated by %s", manager),
			Tags:        []string{"managed-fields", "mutation"},
		})
	}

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
		if !isSystemNS(p.Namespace) {
			addManagedFieldMod(p.ObjectMeta, "Pod", k8s.KindPods, SeverityLow)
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
		if !isSystemNS(d.Namespace) {
			addManagedFieldMod(d.ObjectMeta, "Deployment", k8s.KindDeployments, SeverityLow)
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
		if !isSystemNS(ds.Namespace) {
			addManagedFieldMod(ds.ObjectMeta, "DaemonSet", k8s.KindDaemonSets, SeverityMedium)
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
		if !isSystemNS(cj.Namespace) {
			addManagedFieldMod(cj.ObjectMeta, "CronJob", k8s.KindCronJobs, SeverityMedium)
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
		if !isSystemRBACBinding(rb.Namespace, rb.Name) {
			if inWindow(rb.CreationTimestamp.Time) {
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
			addManagedFieldMod(rb.ObjectMeta, "RoleBinding", k8s.KindRoleBindings, SeverityMedium)
		}
	}

	for _, crb := range snap.ClusterRoleBindings {
		if !isSystemRBACBinding("", crb.Name) {
			if inWindow(crb.CreationTimestamp.Time) {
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
			addManagedFieldMod(crb.ObjectMeta, "ClusterRoleBinding", k8s.KindClusterRoleBindings, SeverityHigh)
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
		addManagedFieldMod(mwc.ObjectMeta, "MutatingWebhook", k8s.KindMutatingWebhooks, SeverityHigh)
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
		addManagedFieldMod(vwc.ObjectMeta, "ValidatingWebhook", k8s.KindValidatingWebhooks, SeverityMedium)
	}

	for _, ev := range snap.Events {
		isWarn := ev.Type == corev1.EventTypeWarning
		if !isWarn && !(opts.IncludeNormalEvents && highValueNormalEventReasons[ev.Reason]) {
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
		sev := SeverityMedium
		if !isWarn {
			sev = SeverityInfo
		}
		evs = append(evs, TimelineEvent{
			Time:        ts,
			Cluster:     cluster,
			Source:      "Event",
			Kind:        eventInvolvedKind(ev.InvolvedObject.Kind),
			Namespace:   ev.InvolvedObject.Namespace,
			Name:        ev.InvolvedObject.Name,
			Action:      ev.Reason,
			Severity:    sev,
			SeverityStr: sev.String(),
			Detail:      truncateEvidence(strings.TrimSpace(ev.Message), 110),
		})
	}

	sort.SliceStable(evs, func(i, j int) bool {
		return evs[i].Time.After(evs[j].Time)
	})
	return evs
}

// latestManagedFieldUpdate finds the newest non-status Update/Apply managedFields timestamp
// that occurred noticeably (>10s) after CreationTimestamp, surfacing post-creation mutations.
func latestManagedFieldUpdate(meta metav1.ObjectMeta) (time.Time, string) {
	var best time.Time
	var mgr string
	created := meta.CreationTimestamp.Time
	for _, mf := range meta.ManagedFields {
		if mf.Subresource == "status" || mf.Time == nil || mf.Time.Time.IsZero() {
			continue
		}
		t := mf.Time.Time
		if !created.IsZero() && t.Sub(created) <= 10*time.Second {
			continue
		}
		if t.After(best) {
			best = t
			mgr = mf.Manager
			if mgr == "" {
				mgr = "unknown"
			}
		}
	}
	return best, mgr
}

// MergeAndCorrelateTimeline merges control-plane snapshot events, imported K8s Audit Log events,
// runtime alerts, and eBPF real-time events into one unified reverse-chronological timeline.
func MergeAndCorrelateTimeline(snapEvents, auditEvents []TimelineEvent, runtimeAlerts []IRFinding, ebpfEvents []TimelineEvent) []TimelineEvent {
	total := len(snapEvents) + len(auditEvents) + len(runtimeAlerts) + len(ebpfEvents)
	merged := make([]TimelineEvent, 0, total)
	merged = append(merged, snapEvents...)
	merged = append(merged, auditEvents...)
	merged = append(merged, ebpfEvents...)

	for _, al := range runtimeAlerts {
		ts := al.Timestamp
		if ts.IsZero() {
			ts = time.Now().UTC()
		}
		merged = append(merged, TimelineEvent{
			Time:        ts,
			Cluster:     al.Cluster,
			Source:      "RuntimeAlert",
			Kind:        al.Kind,
			Namespace:   al.Namespace,
			Name:        al.Name,
			Action:      al.RuleID,
			Severity:    al.Severity,
			SeverityStr: al.Severity.String(),
			Detail:      al.Title + " | " + al.Evidence,
			MITRE:       al.MITRE,
			Tags:        []string{"runtime", strings.ToLower(al.Category)},
		})
	}

	sort.SliceStable(merged, func(i, j int) bool {
		return merged[i].Time.After(merged[j].Time)
	})
	return merged
}

// FilterTimeline filters timeline events by actor substring, source name, or namespace.
func FilterTimeline(events []TimelineEvent, actor, source, namespace string) []TimelineEvent {
	actor = strings.ToLower(strings.TrimSpace(actor))
	source = strings.ToLower(strings.TrimSpace(source))
	namespace = strings.TrimSpace(namespace)
	if actor == "" && source == "" && (namespace == "" || namespace == "all") {
		return events
	}
	out := make([]TimelineEvent, 0, len(events))
	for _, ev := range events {
		if actor != "" && !strings.Contains(strings.ToLower(ev.Actor), actor) {
			continue
		}
		if source != "" && !strings.Contains(strings.ToLower(ev.Source), source) {
			continue
		}
		if namespace != "" && namespace != "all" && ev.Namespace != "" && ev.Namespace != namespace {
			continue
		}
		out = append(out, ev)
	}
	return out
}

// ExportTimeline serializes timeline events into standard forensic / SIEM formats:
// timesketch (JSONL), ecs (Elastic Common Schema JSONL), csv, json, or md.
// If outPath is non-empty, writes the serialized payload to disk (mode 0600).
func ExportTimeline(events []TimelineEvent, format, outPath string) ([]byte, string, error) {
	fmtLower := strings.ToLower(strings.TrimSpace(format))
	if fmtLower == "" {
		fmtLower = "timesketch"
	}

	var (
		data []byte
		err  error
	)
	switch fmtLower {
	case "timesketch", "jsonl":
		data, err = renderTimesketchJSONL(events)
	case "ecs", "siem":
		data, err = renderECSJSONL(events)
	case "csv":
		data, err = renderTimelineCSV(events)
	case "json":
		data, err = json.MarshalIndent(events, "", "  ")
	case "md", "markdown":
		data = []byte(renderTimelineMarkdown(events))
	default:
		return nil, "", fmt.Errorf("unsupported timeline export format %q (use timesketch, ecs, csv, json, md)", format)
	}
	if err != nil {
		return nil, "", err
	}

	if outPath != "" {
		if dir := filepath.Dir(outPath); dir != "." && dir != "" {
			if mkErr := os.MkdirAll(dir, 0o755); mkErr != nil {
				return nil, "", mkErr
			}
		}
		if werr := os.WriteFile(outPath, data, 0o600); werr != nil {
			return nil, "", werr
		}
	}
	return data, outPath, nil
}

// renderTimesketchJSONL outputs Timesketch-compliant JSON Lines with mandatory fields:
// message, datetime (RFC3339Nano UTC), and timestamp_desc.
func renderTimesketchJSONL(events []TimelineEvent) ([]byte, error) {
	var buf bytes.Buffer
	for _, ev := range events {
		tags := append([]string{}, ev.Tags...)
		if ev.Source != "" {
			tags = appendUnique(tags, strings.ToLower(ev.Source))
		}
		if ev.Severity <= SeverityHigh {
			tags = appendUnique(tags, strings.ToLower(ev.Severity.String()))
		}
		msg := fmt.Sprintf("[%s] %s %s/%s: %s", ev.Source, ev.Action, ev.Cluster, ev.TargetID(), ev.Detail)
		if ev.Actor != "" {
			msg = fmt.Sprintf("[%s] actor=%s %s %s/%s: %s", ev.Source, ev.Actor, ev.Action, ev.Cluster, ev.TargetID(), ev.Detail)
		}
		rec := map[string]any{
			"message":        msg,
			"datetime":       ev.Time.UTC().Format(time.RFC3339Nano),
			"timestamp_desc": ev.Source + " " + ev.Action,
			"cluster":        ev.Cluster,
			"namespace":      ev.Namespace,
			"resource_kind":  string(ev.Kind),
			"resource_name":  ev.Name,
			"action":         ev.Action,
			"severity":       ev.Severity.String(),
			"tag":            tags,
		}
		if ev.Actor != "" {
			rec["actor"] = ev.Actor
		}
		if ev.SourceIP != "" {
			rec["source_ip"] = ev.SourceIP
		}
		if ev.MITRE != "" {
			rec["mitre"] = ev.MITRE
		}
		if ev.AuditID != "" {
			rec["audit_id"] = ev.AuditID
		}
		if ev.StatusCode > 0 {
			rec["status_code"] = ev.StatusCode
		}
		line, err := json.Marshal(rec)
		if err != nil {
			return nil, err
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	return buf.Bytes(), nil
}

// renderECSJSONL outputs Elastic Common Schema (ECS) JSON Lines for SIEM ingestion.
func renderECSJSONL(events []TimelineEvent) ([]byte, error) {
	var buf bytes.Buffer
	for _, ev := range events {
		sevNum := 1
		switch ev.Severity {
		case SeverityCritical:
			sevNum = 90
		case SeverityHigh:
			sevNum = 70
		case SeverityMedium:
			sevNum = 50
		case SeverityLow:
			sevNum = 30
		default:
			sevNum = 10
		}
		outcome := "unknown"
		if ev.StatusCode >= 200 && ev.StatusCode < 300 {
			outcome = "success"
		} else if ev.StatusCode >= 400 {
			outcome = "failure"
		}
		rec := map[string]any{
			"@timestamp": ev.Time.UTC().Format(time.RFC3339Nano),
			"ecs":        map[string]any{"version": "8.11.0"},
			"message":    fmt.Sprintf("[%s] %s %s: %s", ev.Source, ev.Action, ev.TargetID(), ev.Detail),
			"event": map[string]any{
				"kind":     "event",
				"module":   "k666s-ir",
				"dataset":  "k666s." + strings.ToLower(ev.Source),
				"action":   ev.Action,
				"severity": sevNum,
				"outcome":  outcome,
			},
			"orchestrator": map[string]any{
				"type":      "kubernetes",
				"cluster":   map[string]any{"name": ev.Cluster},
				"namespace": ev.Namespace,
				"resource": map[string]any{
					"type": string(ev.Kind),
					"name": ev.Name,
				},
			},
		}
		if ev.Actor != "" {
			rec["user"] = map[string]any{"name": ev.Actor}
		}
		if ev.SourceIP != "" {
			rec["source"] = map[string]any{"ip": ev.SourceIP}
		}
		if ev.UserAgent != "" {
			rec["user_agent"] = map[string]any{"original": ev.UserAgent}
		}
		if ev.MITRE != "" {
			techID := strings.Fields(ev.MITRE)[0]
			rec["threat"] = map[string]any{
				"framework": "MITRE ATT&CK",
				"technique": map[string]any{
					"id":   techID,
					"name": ev.MITRE,
				},
			}
		}
		line, err := json.Marshal(rec)
		if err != nil {
			return nil, err
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	return buf.Bytes(), nil
}

func renderTimelineCSV(events []TimelineEvent) ([]byte, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{"time_utc", "cluster", "source", "severity", "action", "kind", "namespace", "name", "actor", "source_ip", "mitre", "detail"})
	for _, ev := range events {
		_ = w.Write([]string{
			ev.Time.UTC().Format(time.RFC3339),
			ev.Cluster,
			ev.Source,
			ev.Severity.String(),
			ev.Action,
			string(ev.Kind),
			ev.Namespace,
			ev.Name,
			ev.Actor,
			ev.SourceIP,
			ev.MITRE,
			ev.Detail,
		})
	}
	w.Flush()
	return buf.Bytes(), w.Error()
}

func renderTimelineMarkdown(events []TimelineEvent) string {
	var b strings.Builder
	b.WriteString("# k666s Forensic Timeline\n\n")
	b.WriteString("| Time (UTC) | Cluster | Source | Severity | Action | Target | Actor | Source IP | Detail |\n")
	b.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
	for _, ev := range events {
		b.WriteString(fmt.Sprintf("| %s | %s | %s | %s | %s | `%s` | %s | %s | %s |\n",
			ev.Time.UTC().Format("2006-01-02 15:04:05Z"),
			ev.Cluster, ev.Source, ev.Severity.String(), escMD(ev.Action), ev.TargetID(),
			escMD(ev.Actor), escMD(ev.SourceIP), escMD(truncateEvidence(ev.Detail, 120))))
	}
	return b.String()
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
