package diag

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"k666s/internal/k8s"
)

// ClusterDiagStatus summarizes diagnostic execution and health grade for one cluster context.
type ClusterDiagStatus struct {
	Cluster       string `json:"cluster"`
	ServerVersion string `json:"serverVersion,omitempty"`
	Score         int    `json:"score"`
	Grade         string `json:"grade"`
	Nodes         int    `json:"nodes"`
	ReadyNodes    int    `json:"readyNodes"`
	Pods          int    `json:"pods"`
	Deployments   int    `json:"deployments"`
	Services      int    `json:"services"`
	Critical      int    `json:"critical"`
	Warning       int    `json:"warning"`
	Info          int    `json:"info"`
	Suppressed    int    `json:"suppressed"`
	DurationMs    int64  `json:"durationMs"`
	Error         string `json:"error,omitempty"`
}

// MultiDiagReport aggregates diagnostic reports across one or more Kubernetes contexts.
type MultiDiagReport struct {
	SchemaVersion      string              `json:"schemaVersion"`
	GeneratedAt        time.Time           `json:"generatedAt"`
	Namespace          string              `json:"namespace"`
	Profile            Profile             `json:"profile"`
	ConfigPath         string              `json:"configPath,omitempty"`
	Clusters           []ClusterDiagStatus `json:"clusters"`
	Reports            []*Report           `json:"reports,omitempty"`
	Findings           []Finding           `json:"findings"`
	SuppressedFindings []Finding           `json:"suppressedFindings,omitempty"`
	Correlations       []CorrelationGroup  `json:"correlations,omitempty"`
	Stats              []CheckStat         `json:"stats,omitempty"`
	Scorecard          Scorecard           `json:"scorecard"`
	Warnings           []string            `json:"warnings,omitempty"`
	SkippedRules       []string            `json:"skippedRules,omitempty"`
	ActiveRules        []RuleMeta          `json:"activeRules,omitempty"`
	CriticalCount      int                 `json:"criticalCount"`
	WarningCount       int                 `json:"warningCount"`
	InfoCount          int                 `json:"infoCount"`
	SuppressedCount    int                 `json:"suppressedCount"`
}

// Summary returns a concise multi-cluster diagnostic summary string.
func (m *MultiDiagReport) Summary() string {
	if m == nil {
		return "No diagnostic report"
	}
	failed := 0
	for _, c := range m.Clusters {
		if c.Error != "" {
			failed++
		}
	}
	if failed > 0 && len(m.Reports) == 0 {
		return fmt.Sprintf("Grade %s (%d/100) — Collection failed for %d/%d cluster(s)", m.Scorecard.Grade, m.Scorecard.Overall, failed, len(m.Clusters))
	}
	if failed > 0 {
		return fmt.Sprintf("Grade %s (%d/100) — %d/%d cluster(s) failed collection; Found %d issue(s) (Critical: %d, Warning: %d, Info: %d, Suppressed: %d)",
			m.Scorecard.Grade, m.Scorecard.Overall, failed, len(m.Clusters), len(m.Findings), m.CriticalCount, m.WarningCount, m.InfoCount, m.SuppressedCount)
	}
	if len(m.Findings) == 0 {
		return fmt.Sprintf("Grade %s (%d/100) — Cluster Healthy: no active issues detected", m.Scorecard.Grade, m.Scorecard.Overall)
	}
	return fmt.Sprintf("Grade %s (%d/100) — Found %d issue(s) (Critical: %d, Warning: %d, Info: %d, Suppressed: %d)",
		m.Scorecard.Grade, m.Scorecard.Overall, len(m.Findings), m.CriticalCount, m.WarningCount, m.InfoCount, m.SuppressedCount)
}

// WrapSingleReport wraps a single-cluster Report into a MultiDiagReport for unified formatting/export.
func WrapSingleReport(rep *Report) *MultiDiagReport {
	if rep == nil {
		return &MultiDiagReport{
			SchemaVersion: SchemaVersion,
			GeneratedAt:   time.Now(),
			Scorecard:     ComputeScorecard(nil, nil, nil, nil),
		}
	}
	clusterName := rep.Cluster
	if clusterName == "" {
		clusterName = "default"
	}
	return &MultiDiagReport{
		SchemaVersion: SchemaVersion,
		GeneratedAt:   rep.GeneratedAt,
		Namespace:     rep.Namespace,
		Profile:       rep.Profile,
		Clusters: []ClusterDiagStatus{
			{
				Cluster:       clusterName,
				ServerVersion: rep.ServerVersion,
				Score:         rep.Score(),
				Grade:         rep.Grade(),
				Nodes:         rep.NodeCount,
				ReadyNodes:    rep.ReadyNodeCount,
				Pods:          rep.PodCount,
				Deployments:   rep.DeploymentCount,
				Services:      rep.ServiceCount,
				Critical:      rep.CriticalCount,
				Warning:       rep.WarningCount,
				Info:          rep.InfoCount,
				Suppressed:    rep.SuppressedCount,
				DurationMs:    rep.DurationMs,
			},
		},
		Reports:            []*Report{rep},
		Findings:           rep.Findings,
		SuppressedFindings: rep.SuppressedFindings,
		Correlations:       rep.Correlations,
		Stats:              rep.Stats,
		Scorecard:          rep.Scorecard,
		Warnings:           rep.Warnings,
		SkippedRules:       rep.SkippedRules,
		ActiveRules:        rep.ActiveRules,
		CriticalCount:      rep.CriticalCount,
		WarningCount:       rep.WarningCount,
		InfoCount:          rep.InfoCount,
		SuppressedCount:    rep.SuppressedCount,
	}
}

// RunMultiCluster runs diagnostics concurrently across all clusters in mc.
// When fast is true, only Tier 1 ClusterSnapshots are fetched.
func RunMultiCluster(ctx context.Context, mc *k8s.MultiClient, namespace string, fast bool, perClusterTimeout time.Duration, eng *Engine, opts ...Option) *MultiDiagReport {
	if eng == nil {
		eng = DefaultEngine()
	}
	ro := eng.effectiveOptions(opts...)
	out := &MultiDiagReport{
		SchemaVersion: SchemaVersion,
		GeneratedAt:   time.Now(),
		Namespace:     namespace,
		Profile:       ro.Profile,
	}
	if mc == nil {
		out.Scorecard = ComputeScorecard(nil, nil, nil, ro.PillarWeights)
		return out
	}

	var mu sync.Mutex
	reportsByCluster := make(map[string]*Report)
	statusByCluster := make(map[string]ClusterDiagStatus)

	errs := mc.ForEachCluster(ctx, 4, perClusterTimeout, func(cctx context.Context, cluster string, client *k8s.Client) error {
		runOpts := append(append([]Option(nil), opts...), WithCluster(cluster))
		var rep *Report
		if fast {
			snap, err := client.FetchSnapshot(cctx, namespace)
			if err != nil {
				return err
			}
			rep = eng.Run(cctx, snap, runOpts...)
		} else {
			ds, err := client.FetchDiagSnapshot(cctx, namespace, nil)
			if err != nil {
				return err
			}
			rep = eng.RunDiag(cctx, ds, runOpts...)
		}
		mu.Lock()
		reportsByCluster[cluster] = rep
		statusByCluster[cluster] = ClusterDiagStatus{
			Cluster:       cluster,
			ServerVersion: rep.ServerVersion,
			Score:         rep.Score(),
			Grade:         rep.Grade(),
			Nodes:         rep.NodeCount,
			ReadyNodes:    rep.ReadyNodeCount,
			Pods:          rep.PodCount,
			Deployments:   rep.DeploymentCount,
			Services:      rep.ServiceCount,
			Critical:      rep.CriticalCount,
			Warning:       rep.WarningCount,
			Info:          rep.InfoCount,
			Suppressed:    rep.SuppressedCount,
			DurationMs:    rep.DurationMs,
		}
		mu.Unlock()
		return nil
	})

	for _, ce := range errs {
		statusByCluster[ce.Cluster] = ClusterDiagStatus{
			Cluster: ce.Cluster,
			Score:   0,
			Grade:   "F",
			Error:   ce.Err.Error(),
		}
		out.Warnings = append(out.Warnings, fmt.Sprintf("[%s] %v", ce.Cluster, ce.Err))
	}

	var clusterNames []string
	for cname := range statusByCluster {
		clusterNames = append(clusterNames, cname)
	}
	sort.Strings(clusterNames)

	var allStats []CheckStat
	for _, cname := range clusterNames {
		out.Clusters = append(out.Clusters, statusByCluster[cname])
		rep := reportsByCluster[cname]
		if rep == nil {
			continue
		}
		out.Reports = append(out.Reports, rep)
		out.Findings = append(out.Findings, rep.Findings...)
		out.SuppressedFindings = append(out.SuppressedFindings, rep.SuppressedFindings...)
		for _, cg := range rep.Correlations {
			if len(clusterNames) > 1 && cg.GroupKey != "" && !strings.HasPrefix(cg.GroupKey, cname+":") {
				cg.GroupKey = cname + ":" + cg.GroupKey
				cg.Title = "[" + cname + "] " + cg.Title
			}
			out.Correlations = append(out.Correlations, cg)
		}
		allStats = append(allStats, rep.Stats...)
		for _, w := range rep.Warnings {
			if len(clusterNames) > 1 {
				out.Warnings = append(out.Warnings, fmt.Sprintf("[%s] %s", cname, w))
			} else {
				out.Warnings = append(out.Warnings, w)
			}
		}
		for _, sr := range rep.SkippedRules {
			out.SkippedRules = append(out.SkippedRules, sr)
		}
		if len(out.ActiveRules) == 0 && len(rep.ActiveRules) > 0 {
			out.ActiveRules = rep.ActiveRules
		}
	}

	sortFindings(out.Findings)
	sortFindings(out.SuppressedFindings)
	for _, f := range out.Findings {
		switch f.Severity {
		case SeverityCritical:
			out.CriticalCount++
		case SeverityWarning:
			out.WarningCount++
		case SeverityInfo:
			out.InfoCount++
		}
	}
	out.SuppressedCount = len(out.SuppressedFindings)
	out.Stats = mergeStats(allStats)
	// When single-cluster or all clusters ran, preserve pre-MinSeverity scorecards accurately
	// and never mask cluster collection failures as Grade A (100/100).
	failedClusters := 0
	for _, cs := range out.Clusters {
		if cs.Error != "" {
			failedClusters++
		}
	}
	if len(out.Reports) == 0 && len(out.Clusters) > 0 {
		out.Scorecard = Scorecard{
			Overall:   0,
			Grade:     "F",
			Capped:    true,
			CapReason: fmt.Sprintf("Collection failed for %d/%d cluster(s)", failedClusters, len(out.Clusters)),
		}
	} else if len(out.Reports) == 1 && failedClusters == 0 {
		// Preserve single-cluster scorecard computed before MinSeverity filtering.
		out.Scorecard = out.Reports[0].Scorecard
	} else {
		out.Scorecard = ComputeScorecard(out.Findings, out.SuppressedFindings, out.Stats, ro.PillarWeights)
		if failedClusters > 0 {
			if out.Scorecard.Overall > 59 {
				out.Scorecard.Overall = 59
				out.Scorecard.Grade = GradeForScore(out.Scorecard.Overall)
			}
			out.Scorecard.Capped = true
			out.Scorecard.CapReason = fmt.Sprintf("Collection failed for %d/%d cluster(s)", failedClusters, len(out.Clusters))
		}
	}
	out.Warnings = dedupeStrings(out.Warnings)
	out.SkippedRules = dedupeStrings(out.SkippedRules)
	return out
}

// EvaluateGate checks CI/CD exit gate thresholds and returns the standardized exit code:
//   - 0: Passed all gates
//   - 1: Cluster collection failed (unreachable/auth/timeout)
//   - 2: Failed --fail-on severity threshold
//   - 3: Failed --min-score threshold
func EvaluateGate(rep *MultiDiagReport, failOn string, minScore int) (int, string) {
	if rep == nil {
		return 0, ""
	}
	var failedNames []string
	for _, cs := range rep.Clusters {
		if strings.TrimSpace(cs.Error) != "" {
			failedNames = append(failedNames, cs.Cluster+": "+cs.Error)
		}
	}
	if len(failedNames) > 0 {
		return 1, fmt.Sprintf("cluster collection failed (%d/%d): %s", len(failedNames), len(rep.Clusters), strings.Join(failedNames, "; "))
	}
	if len(rep.Clusters) > 0 && len(rep.Reports) == 0 {
		return 1, "cluster collection produced no diagnostic reports"
	}
	switch strings.ToLower(strings.TrimSpace(failOn)) {
	case "", "none", "off":
		// no severity gate
	case "critical", "crit":
		if rep.CriticalCount > 0 {
			return 2, fmt.Sprintf("gate failed (--fail-on=critical): found %d critical finding(s)", rep.CriticalCount)
		}
	case "warning", "warn":
		if rep.CriticalCount+rep.WarningCount > 0 {
			return 2, fmt.Sprintf("gate failed (--fail-on=warning): found %d critical, %d warning finding(s)", rep.CriticalCount, rep.WarningCount)
		}
	case "info", "any":
		if len(rep.Findings) > 0 {
			return 2, fmt.Sprintf("gate failed (--fail-on=info): found %d finding(s)", len(rep.Findings))
		}
	}

	if minScore > 0 && rep.Scorecard.Overall < minScore {
		return 3, fmt.Sprintf("gate failed (--min-score=%d): cluster health score is %d (Grade %s)", minScore, rep.Scorecard.Overall, rep.Scorecard.Grade)
	}
	return 0, ""
}
