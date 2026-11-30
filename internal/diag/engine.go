package diag

import (
	"fmt"
	"sort"

	corev1 "k8s.io/api/core/v1"
	"k666s/internal/k8s"
)

// Severity ranks diagnostic findings.
type Severity int

const (
	SeverityCritical Severity = iota
	SeverityWarning
	SeverityInfo
)

func (s Severity) String() string {
	switch s {
	case SeverityCritical:
		return "CRITICAL"
	case SeverityWarning:
		return "WARNING"
	default:
		return "INFO"
	}
}

// Finding represents a single diagnosed issue with root cause and actionable hint.
type Finding struct {
	Severity   Severity
	Category   string
	Kind       k8s.ResourceKind
	Namespace  string
	Name       string
	Title      string
	RootCause  string
	Suggestion string
}

// TargetID returns namespace/name or name for cluster-scoped resources.
func (f Finding) TargetID() string {
	if f.Namespace != "" {
		return f.Namespace + "/" + f.Name
	}
	return f.Name
}

// Report aggregates all findings from a cluster snapshot.
type Report struct {
	Findings      []Finding
	CriticalCount int
	WarningCount  int
	InfoCount     int
}

// Summary returns a short Chinese status line.
func (r *Report) Summary() string {
	if len(r.Findings) == 0 {
		return "集群健康：未发现异常问题"
	}
	return fmt.Sprintf("发现 %d 项异常（严重 %d / 警告 %d / 提示 %d）", len(r.Findings), r.CriticalCount, r.WarningCount, r.InfoCount)
}

// Analyze inspects a ClusterSnapshot and produces sorted, deduplicated diagnostics.
func Analyze(snap *k8s.ClusterSnapshot) *Report {
	rep := &Report{}
	if snap == nil {
		return rep
	}

	evIndex := indexEvents(snap.Events)

	var findings []Finding
	findings = append(findings, analyzeNodes(snap.Nodes)...)
	findings = append(findings, analyzePods(snap.Pods, evIndex)...)
	findings = append(findings, analyzeWorkloads(snap)...)
	findings = append(findings, analyzeServices(snap.Services, snap.Endpoints)...)
	findings = append(findings, analyzeRBAC(snap)...)

	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].Severity != findings[j].Severity {
			return findings[i].Severity < findings[j].Severity
		}
		if findings[i].Category != findings[j].Category {
			return findings[i].Category < findings[j].Category
		}
		return findings[i].TargetID() < findings[j].TargetID()
	})

	for _, f := range findings {
		switch f.Severity {
		case SeverityCritical:
			rep.CriticalCount++
		case SeverityWarning:
			rep.WarningCount++
		default:
			rep.InfoCount++
		}
	}
	rep.Findings = findings
	return rep
}

func indexEvents(events []corev1.Event) map[string][]corev1.Event {
	idx := make(map[string][]corev1.Event, len(events))
	for _, ev := range events {
		key := ev.InvolvedObject.Kind + "/" + ev.InvolvedObject.Namespace + "/" + ev.InvolvedObject.Name
		idx[key] = append(idx[key], ev)
	}
	return idx
}

func latestWarningMessage(events []corev1.Event, keyword string) string {
	for _, ev := range events {
		if ev.Type != corev1.EventTypeWarning {
			continue
		}
		if keyword == "" || containsFold(ev.Reason, keyword) || containsFold(ev.Message, keyword) {
			return fmt.Sprintf("[%s] %s", ev.Reason, ev.Message)
		}
	}
	for _, ev := range events {
		if ev.Type == corev1.EventTypeWarning {
			return fmt.Sprintf("[%s] %s", ev.Reason, ev.Message)
		}
	}
	return ""
}

func containsFold(s, sub string) bool {
	if len(sub) == 0 {
		return true
	}
	if len(s) < len(sub) {
		return false
	}
	// ASCII case-insensitive check sufficient for K8s reason strings
	for i := 0; i <= len(s)-len(sub); i++ {
		match := true
		for j := 0; j < len(sub); j++ {
			a, b := s[i+j], sub[j]
			if a >= 'A' && a <= 'Z' {
				a += 32
			}
			if b >= 'A' && b <= 'Z' {
				b += 32
			}
			if a != b {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}
