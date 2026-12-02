package format

import (
	"fmt"
	"io"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"k666s/internal/diag"
	kfmt "k666s/internal/format"
)

// TableFormatter renders a colorized, human-readable terminal diagnostic report with Scorecard & Pillar bars.
type TableFormatter struct{}

func (f *TableFormatter) Name() string      { return "table" }
func (f *TableFormatter) Extension() string { return "txt" }

func (f *TableFormatter) Format(w io.Writer, rep *diag.MultiDiagReport, opts FormatOptions) error {
	if rep == nil {
		return nil
	}

	titleStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("#89b4fa")).Bold(true)
	okStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("#a6e3a1")).Bold(true)
	warnStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("#f9e2af")).Bold(true)
	errStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("#f38ba8")).Bold(true)
	mutedStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("#6c7086"))
	subStyle := lipgloss.NewStyle().Foreground(lipgloss.Color("#94e2d5")).Bold(true)

	render := func(st lipgloss.Style, s string) string {
		if opts.NoColor {
			return s
		}
		return st.Render(s)
	}

	gradeStyle := func(grade string) lipgloss.Style {
		switch grade {
		case "A", "B":
			return okStyle
		case "C":
			return warnStyle
		default:
			return errStyle
		}
	}

	sep := render(mutedStyle, strings.Repeat("─", 84))

	fmt.Fprintln(w, render(titleStyle, "k666s Cluster Health & Diagnostics Report"))
	nsLabel := rep.Namespace
	if nsLabel == "" {
		nsLabel = "all"
	}
	metaLine := fmt.Sprintf("  Profile: %s  |  Namespace: %s  |  Rules: %d active", rep.Profile, nsLabel, len(rep.ActiveRules))
	if rep.ConfigPath != "" {
		metaLine += "  |  Config: " + rep.ConfigPath
	}
	fmt.Fprintln(w, metaLine)

	for _, c := range rep.Clusters {
		if c.Error != "" {
			fmt.Fprintf(w, "  Cluster: %-18s  %s\n", c.Cluster, render(errStyle, "ERROR: "+c.Error))
		} else {
			gBadge := render(gradeStyle(c.Grade), fmt.Sprintf("Grade %s (%d)", c.Grade, c.Score))
			fmt.Fprintf(w, "  Cluster: %-18s  Ver: %-10s  Nodes: %d/%d  Pods: %d  Deploy: %d  Svc: %d  %s\n",
				c.Cluster, c.ServerVersion, c.ReadyNodes, c.Nodes, c.Pods, c.Deployments, c.Services, gBadge)
		}
	}

	fmt.Fprintln(w, sep)

	// Overall Scorecard + Pillar bars
	sc := rep.Scorecard
	overallBadge := render(gradeStyle(sc.Grade), fmt.Sprintf("GRADE %s  %d/100", sc.Grade, sc.Overall))
	fmt.Fprintf(w, "  Scorecard: %s   (Runtime: %d | Compliance: %d | Evaluated: %d)\n",
		overallBadge, sc.RuntimeScore, sc.ComplianceScore, sc.TotalEvaluated)
	if sc.Capped && sc.CapReason != "" {
		fmt.Fprintf(w, "  %s\n", render(warnStyle, "Note: "+sc.CapReason))
	}
	for _, ps := range sc.Pillars {
		if !ps.Available {
			fmt.Fprintf(w, "    %-14s  %s  (N/A)\n", ps.Pillar, render(mutedStyle, "──────────"))
			continue
		}
		bar := kfmt.ProgressBar(float64(ps.Score)/100.0, 12)
		fmt.Fprintf(w, "    %-14s  %s  %3d/100 (%s)  [Crit:%d Warn:%d Info:%d Supp:%d]\n",
			ps.Pillar, bar, ps.Score, render(gradeStyle(ps.Grade), ps.Grade),
			ps.Critical, ps.Warning, ps.Info, ps.Suppressed)
	}

	fmt.Fprintln(w, sep)

	if len(rep.Warnings) > 0 {
		for _, warn := range rep.Warnings {
			fmt.Fprintln(w, render(warnStyle, "  WARN: "+warn))
		}
		fmt.Fprintln(w, sep)
	}

	if len(rep.Findings) == 0 {
		fmt.Fprintln(w, render(okStyle, "OK: "+rep.Summary()))
	} else {
		fmt.Fprintln(w, render(errStyle, "! "+rep.Summary()))
		fmt.Fprintln(w)
		multiCluster := len(rep.Clusters) > 1
		for i, item := range rep.Findings {
			sevSt := warnStyle
			if item.Severity == diag.SeverityCritical {
				sevSt = errStyle
			} else if item.Severity == diag.SeverityInfo {
				sevSt = mutedStyle
			}
			clusterPrefix := ""
			if multiCluster && item.Cluster != "" {
				clusterPrefix = "[" + item.Cluster + "] "
			}
			fmt.Fprintf(w, "%d. %s %s %s%s %s — %s\n",
				i+1,
				render(sevSt, "["+item.Severity.String()+"]"),
				render(subStyle, item.RuleID),
				clusterPrefix,
				render(titleStyle, string(item.Pillar)+"/"+item.Category),
				item.TargetID(),
				item.Title,
			)
			if item.Container != "" {
				fmt.Fprintf(w, "   Container:   %s\n", item.Container)
			}
			fmt.Fprintf(w, "   Root Cause:  %s\n", item.RootCause)
			if len(item.Evidence) > 0 {
				fmt.Fprintf(w, "   Evidence:    %s\n", strings.Join(item.Evidence, " | "))
			}
			if len(item.Related) > 0 {
				var rels []string
				for _, r := range item.Related {
					t := r.Name
					if r.Namespace != "" {
						t = r.Namespace + "/" + r.Name
					}
					if r.Status != "" {
						rels = append(rels, fmt.Sprintf("%s(%s:%s [%s])", r.Relation, r.Kind, t, r.Status))
					} else {
						rels = append(rels, fmt.Sprintf("%s(%s:%s)", r.Relation, r.Kind, t))
					}
				}
				fmt.Fprintf(w, "   Related:     %s\n", strings.Join(rels, " -> "))
			}
			fmt.Fprintf(w, "   Suggestion:  %s\n", render(okStyle, item.Suggestion))
			if item.Suppressed != nil && item.Suppressed.Expired {
				fmt.Fprintf(w, "   %s\n", render(warnStyle, fmt.Sprintf("Exemption Expired: rule %q expired on %s", item.Suppressed.RuleName, item.Suppressed.ExpiresAt)))
			}
			if item.Explanation != nil && item.Explanation.Summary != "" {
				fmt.Fprintf(w, "   AI Explain:  %s\n", render(subStyle, item.Explanation.Summary))
				for idx, step := range item.Explanation.Steps {
					fmt.Fprintf(w, "     %d) %s\n", idx+1, step)
				}
			}
			fmt.Fprintln(w)
		}
	}

	if opts.ShowSuppressed && len(rep.SuppressedFindings) > 0 {
		fmt.Fprintln(w, sep)
		fmt.Fprintln(w, render(mutedStyle, fmt.Sprintf("Suppressed Findings (%d):", len(rep.SuppressedFindings))))
		for i, sf := range rep.SuppressedFindings {
			reason := ""
			if sf.Suppressed != nil {
				reason = fmt.Sprintf("[%s:%s] %s", sf.Suppressed.Source, sf.Suppressed.RuleName, sf.Suppressed.Reason)
			}
			fmt.Fprintf(w, "  %d. [%s] %s %s — %s (%s)\n", i+1, sf.Severity.String(), sf.RuleID, sf.TargetID(), sf.Title, strings.TrimSpace(reason))
		}
	} else if rep.SuppressedCount > 0 {
		fmt.Fprintln(w, render(mutedStyle, fmt.Sprintf("  (%d finding(s) suppressed by config/annotations; pass --show-suppressed to list)", rep.SuppressedCount)))
	}

	return nil
}
