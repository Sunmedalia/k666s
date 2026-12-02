package format

import (
	"fmt"
	"io"
	"strings"
	"time"

	"k666s/internal/diag"
)

// MarkdownFormatter renders a GitHub-flavored Markdown cluster health report.
type MarkdownFormatter struct{}

func (f *MarkdownFormatter) Name() string      { return "markdown" }
func (f *MarkdownFormatter) Extension() string { return "md" }

func (f *MarkdownFormatter) Format(w io.Writer, rep *diag.MultiDiagReport, opts FormatOptions) error {
	if rep == nil {
		return nil
	}
	var b strings.Builder
	b.WriteString("# k666s Cluster Health & Diagnostics Report\n\n")
	b.WriteString(fmt.Sprintf("- **Generated:** %s\n", rep.GeneratedAt.UTC().Format(time.RFC3339)))
	b.WriteString(fmt.Sprintf("- **Profile:** `%s` | **Namespace:** `%s`\n", rep.Profile, rep.Namespace))
	b.WriteString(fmt.Sprintf("- **Overall Grade:** **%s (%d/100)** (Runtime: `%d`, Compliance: `%d`, Evaluated: `%d`)\n",
		rep.Scorecard.Grade, rep.Scorecard.Overall, rep.Scorecard.RuntimeScore, rep.Scorecard.ComplianceScore, rep.Scorecard.TotalEvaluated))
	b.WriteString(fmt.Sprintf("- **Findings:** Critical `%d` | Warning `%d` | Info `%d` | Suppressed `%d`\n",
		rep.CriticalCount, rep.WarningCount, rep.InfoCount, rep.SuppressedCount))
	if rep.Scorecard.Capped && rep.Scorecard.CapReason != "" {
		b.WriteString(fmt.Sprintf("- **Score Cap:** %s\n", rep.Scorecard.CapReason))
	}
	b.WriteString("\n")

	if len(rep.Clusters) > 0 {
		b.WriteString("## Clusters\n\n")
		b.WriteString("| Cluster | Version | Grade | Score | Nodes | Pods | Crit | Warn | Info | Status |\n")
		b.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
		for _, c := range rep.Clusters {
			st := "OK"
			if c.Error != "" {
				st = "ERROR: " + escapeMD(c.Error)
			}
			b.WriteString(fmt.Sprintf("| `%s` | `%s` | **%s** | %d | %d/%d | %d | %d | %d | %d | %s |\n",
				c.Cluster, c.ServerVersion, c.Grade, c.Score, c.ReadyNodes, c.Nodes, c.Pods, c.Critical, c.Warning, c.Info, st))
		}
		b.WriteString("\n")
	}

	b.WriteString("## Pillar Scorecard\n\n")
	b.WriteString("| Pillar | Score | Grade | Weight | Evaluated | Critical | Warning | Info | Suppressed |\n")
	b.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")
	for _, ps := range rep.Scorecard.Pillars {
		scoreCell := fmt.Sprintf("%d/100", ps.Score)
		gradeCell := fmt.Sprintf("**%s**", ps.Grade)
		if !ps.Available {
			scoreCell = "N/A"
			gradeCell = "-"
		}
		b.WriteString(fmt.Sprintf("| %s | %s | %s | %d%% | %d | %d | %d | %d | %d |\n",
			ps.Pillar, scoreCell, gradeCell, ps.Weight, ps.Evaluated, ps.Critical, ps.Warning, ps.Info, ps.Suppressed))
	}
	b.WriteString("\n")

	if len(rep.Findings) == 0 {
		b.WriteString("## Findings\n\nNo active issues detected.\n")
	} else {
		b.WriteString("## Findings\n\n")
		for _, sev := range []diag.Severity{diag.SeverityCritical, diag.SeverityWarning, diag.SeverityInfo} {
			var subset []diag.Finding
			for _, item := range rep.Findings {
				if item.Severity == sev {
					subset = append(subset, item)
				}
			}
			if len(subset) == 0 {
				continue
			}
			openAttr := ""
			if sev == diag.SeverityCritical {
				openAttr = " open"
			}
			b.WriteString(fmt.Sprintf("<details%s>\n<summary><strong>%s (%d)</strong></summary>\n\n", openAttr, sev.String(), len(subset)))
			for i, item := range subset {
				b.WriteString(fmt.Sprintf("### %d. `%s` [%s] %s — %s\n\n", i+1, item.RuleID, item.Pillar, item.TargetID(), escapeMD(item.Title)))
				if item.Cluster != "" {
					b.WriteString(fmt.Sprintf("- **Cluster:** `%s` | **Kind:** `%s`", item.Cluster, item.Kind))
					if item.Container != "" {
						b.WriteString(fmt.Sprintf(" | **Container:** `%s`", item.Container))
					}
					b.WriteString("\n")
				}
				b.WriteString(fmt.Sprintf("- **Root Cause:** %s\n", escapeMD(item.RootCause)))
				if len(item.Evidence) > 0 {
					b.WriteString(fmt.Sprintf("- **Evidence:** %s\n", escapeMD(strings.Join(item.Evidence, "; "))))
				}
				if len(item.Related) > 0 {
					var rels []string
					for _, r := range item.Related {
						t := r.Name
						if r.Namespace != "" {
							t = r.Namespace + "/" + r.Name
						}
						rels = append(rels, fmt.Sprintf("`%s/%s` (%s)", r.Kind, t, r.Relation))
					}
					b.WriteString(fmt.Sprintf("- **Related:** %s\n", strings.Join(rels, " -> ")))
				}
				b.WriteString(fmt.Sprintf("- **Remediation:** %s\n", escapeMD(item.Suggestion)))
				if item.Explanation != nil && item.Explanation.Summary != "" {
					b.WriteString(fmt.Sprintf("- **AI Explanation (%s):** %s\n", item.Explanation.Model, escapeMD(item.Explanation.Summary)))
					for idx, step := range item.Explanation.Steps {
						b.WriteString(fmt.Sprintf("  %d. %s\n", idx+1, escapeMD(step)))
					}
				}
				b.WriteString("\n")
			}
			b.WriteString("</details>\n\n")
		}
	}

	if opts.ShowSuppressed && len(rep.SuppressedFindings) > 0 {
		b.WriteString(fmt.Sprintf("## Suppressed Findings (%d)\n\n", len(rep.SuppressedFindings)))
		b.WriteString("| Rule | Target | Title | Source | Reason |\n")
		b.WriteString("| --- | --- | --- | --- | --- |\n")
		for _, sf := range rep.SuppressedFindings {
			src, rsn := "-", "-"
			if sf.Suppressed != nil {
				src = sf.Suppressed.Source + ":" + sf.Suppressed.RuleName
				rsn = sf.Suppressed.Reason
			}
			b.WriteString(fmt.Sprintf("| `%s` | `%s` | %s | `%s` | %s |\n", sf.RuleID, sf.TargetID(), escapeMD(sf.Title), src, escapeMD(rsn)))
		}
		b.WriteString("\n")
	}

	if len(rep.Warnings) > 0 {
		b.WriteString("## Warnings\n\n")
		for _, warn := range rep.Warnings {
			b.WriteString(fmt.Sprintf("- %s\n", escapeMD(warn)))
		}
		b.WriteString("\n")
	}

	_, err := io.WriteString(w, b.String())
	return err
}

func escapeMD(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "|", "\\|")
	return s
}
