package format

import (
	"fmt"
	"html/template"
	"io"
	"strings"
	"time"

	"k666s/internal/diag"
)

// HTMLFormatter produces a zero-external-link, self-contained interactive HTML health report.
type HTMLFormatter struct{}

func (f *HTMLFormatter) Name() string      { return "html" }
func (f *HTMLFormatter) Extension() string { return "html" }

type htmlViewData struct {
	Report         *diag.MultiDiagReport
	GeneratedAtStr string
	RingOffset     float64
	GradeColor     string
	ShowSuppressed bool
}

func gradeHexColor(grade string) string {
	switch grade {
	case "A", "B":
		return "#a6e3a1"
	case "C":
		return "#f9e2af"
	case "D":
		return "#fab387"
	default:
		return "#f38ba8"
	}
}

var htmlReportTmpl = template.Must(template.New("k666s-html-report").Funcs(template.FuncMap{
	"lower": strings.ToLower,
	"join":  strings.Join,
	"gradeColor": func(g string) string {
		return gradeHexColor(g)
	},
	"sevClass": func(s diag.Severity) string {
		switch s {
		case diag.SeverityCritical:
			return "sev-crit"
		case diag.SeverityWarning:
			return "sev-warn"
		default:
			return "sev-info"
		}
	},
	"relTarget": func(ns, name string) string {
		if ns != "" {
			return ns + "/" + name
		}
		return name
	},
}).Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>k666s Cluster Diagnostics Report</title>
<style>
  :root {
    --bg: #11111b; --surface: #1e1e2e; --surface2: #24273a; --border: #313244;
    --text: #cdd6f4; --muted: #9399b2; --blue: #89b4fa; --teal: #94e2d5;
    --green: #a6e3a1; --yellow: #f9e2af; --peach: #fab387; --red: #f38ba8;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, monospace; background: var(--bg); color: var(--text); line-height: 1.5; }
  .wrap { max-width: 1280px; margin: 0 auto; padding: 24px; }
  h1 { margin: 0 0 6px 0; color: var(--blue); font-size: 22px; }
  .meta { color: var(--muted); font-size: 13px; margin-bottom: 20px; }
  .grid { display: grid; grid-template-columns: 240px 1fr; gap: 16px; margin-bottom: 20px; }
  @media (max-width: 820px) { .grid { grid-template-columns: 1fr; } }
  .card { background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 16px; }
  .gauge-box { display: flex; flex-direction: column; align-items: center; justify-content: center; text-align: center; }
  .cap-note { font-size: 12px; color: var(--yellow); margin-top: 8px; }
  .pillar-row { display: grid; grid-template-columns: 120px 1fr 74px 160px; align-items: center; gap: 10px; margin: 9px 0; font-size: 13px; }
  .bar-bg { background: var(--surface2); height: 10px; border-radius: 5px; overflow: hidden; }
  .bar-fill { height: 100%; border-radius: 5px; }
  .controls { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 14px; }
  input.search { background: var(--surface); border: 1px solid var(--border); color: var(--text); padding: 7px 11px; border-radius: 6px; min-width: 240px; font-size: 13px; }
  button.pill { background: var(--surface); border: 1px solid var(--border); color: var(--text); padding: 6px 11px; border-radius: 16px; cursor: pointer; font-size: 12px; }
  button.pill.active { background: var(--blue); color: #11111b; border-color: var(--blue); font-weight: 700; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
  th { color: var(--teal); font-size: 12px; text-transform: uppercase; letter-spacing: 0.04em; background: var(--surface2); }
  .badge { display: inline-block; padding: 2px 7px; border-radius: 4px; font-size: 11px; font-weight: 700; }
  .sev-crit { background: rgba(243,139,168,0.18); color: var(--red); border: 1px solid rgba(243,139,168,0.4); }
  .sev-warn { background: rgba(249,226,175,0.16); color: var(--yellow); border: 1px solid rgba(249,226,175,0.35); }
  .sev-info { background: rgba(137,180,250,0.16); color: var(--blue); border: 1px solid rgba(137,180,250,0.35); }
  .detail-sub { font-size: 12px; color: var(--muted); margin-top: 4px; }
  .rem { color: var(--green); }
  .ai-box { margin-top: 6px; padding: 8px 10px; background: var(--surface2); border-left: 3px solid var(--teal); border-radius: 4px; font-size: 12px; }
  .hidden { display: none !important; }
  .warn-banner { background: rgba(249,226,175,0.1); border: 1px solid rgba(249,226,175,0.35); color: var(--yellow); padding: 10px 14px; border-radius: 8px; margin-bottom: 16px; font-size: 12px; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; color: var(--teal); }
</style>
</head>
<body>
<div class="wrap">
  <h1>k666s Cluster Health &amp; Diagnostics Report</h1>
  <div class="meta">
    Generated: <code>{{.GeneratedAtStr}}</code> &middot;
    Profile: <code>{{.Report.Profile}}</code> &middot;
    Namespace: <code>{{.Report.Namespace}}</code> &middot;
    Findings: <strong>{{len .Report.Findings}}</strong> (Crit: {{.Report.CriticalCount}}, Warn: {{.Report.WarningCount}}, Info: {{.Report.InfoCount}}, Suppressed: {{.Report.SuppressedCount}})
  </div>

  {{if .Report.Warnings}}
  <div class="warn-banner">
    <strong>Warnings ({{len .Report.Warnings}}):</strong>
    {{range .Report.Warnings}}<div>&bull; {{.}}</div>{{end}}
  </div>
  {{end}}

  <div class="grid">
    <div class="card gauge-box">
      <svg width="144" height="144" viewBox="0 0 120 120">
        <circle cx="60" cy="60" r="50" fill="none" stroke="#313244" stroke-width="10"/>
        <circle cx="60" cy="60" r="50" fill="none" stroke="{{.GradeColor}}" stroke-width="10"
          stroke-dasharray="314.16" stroke-dashoffset="{{printf "%.2f" .RingOffset}}"
          stroke-linecap="round" transform="rotate(-90 60 60)"/>
        <text x="60" y="56" text-anchor="middle" fill="{{.GradeColor}}" font-size="28" font-weight="700">{{.Report.Scorecard.Grade}}</text>
        <text x="60" y="76" text-anchor="middle" fill="#cdd6f4" font-size="14">{{.Report.Scorecard.Overall}}/100</text>
      </svg>
      <div class="detail-sub">Runtime: {{.Report.Scorecard.RuntimeScore}} &middot; Compliance: {{.Report.Scorecard.ComplianceScore}}</div>
      {{if .Report.Scorecard.Capped}}<div class="cap-note">{{.Report.Scorecard.CapReason}}</div>{{end}}
    </div>

    <div class="card">
      <div style="font-weight:700;margin-bottom:8px;color:var(--blue)">Five-Pillar Health Breakdown</div>
      {{range .Report.Scorecard.Pillars}}
      <div class="pillar-row">
        <div><strong>{{.Pillar}}</strong></div>
        <div class="bar-bg"><div class="bar-fill" style="width:{{if .Available}}{{.Score}}{{else}}0{{end}}%;background:{{gradeColor .Grade}}"></div></div>
        <div>{{if .Available}}<strong>{{.Score}}</strong> ({{.Grade}}){{else}}<span style="color:var(--muted)">N/A</span>{{end}}</div>
        <div class="detail-sub">C:{{.Critical}} W:{{.Warning}} I:{{.Info}} S:{{.Suppressed}}</div>
      </div>
      {{end}}
    </div>
  </div>

  <div class="card">
    <div class="controls">
      <input id="q" class="search" type="search" placeholder="Filter by rule, target, cause...">
      <button class="pill active" data-sev="ALL">All ({{len .Report.Findings}})</button>
      <button class="pill" data-sev="CRITICAL">Critical ({{.Report.CriticalCount}})</button>
      <button class="pill" data-sev="WARNING">Warning ({{.Report.WarningCount}})</button>
      <button class="pill" data-sev="INFO">Info ({{.Report.InfoCount}})</button>
    </div>

    <table>
      <thead>
        <tr>
          <th style="width:92px">Severity</th>
          <th style="width:128px">Rule</th>
          <th style="width:110px">Pillar</th>
          <th style="width:220px">Target</th>
          <th>Diagnosis, Evidence &amp; Remediation</th>
        </tr>
      </thead>
      <tbody id="rows">
        {{if not .Report.Findings}}
        <tr><td colspan="5" style="color:var(--green);padding:18px">OK: Cluster Healthy — no active issues detected.</td></tr>
        {{end}}
        {{range .Report.Findings}}
        <tr class="f-row" data-sev="{{.Severity.String}}" data-text="{{lower .RuleID}} {{lower (printf "%s" .Pillar)}} {{lower .TargetID}} {{lower .Title}} {{lower .RootCause}} {{lower .Cluster}}">
          <td><span class="badge {{sevClass .Severity}}">{{.Severity.String}}</span></td>
          <td><code>{{.RuleID}}</code><div class="detail-sub">{{.Category}}</div></td>
          <td>{{.Pillar}}</td>
          <td><code>{{.TargetID}}</code><div class="detail-sub">{{.Kind}}{{if .Cluster}} &middot; {{.Cluster}}{{end}}{{if .Container}} &middot; {{.Container}}{{end}}</div></td>
          <td>
            <div><strong>{{.Title}}</strong></div>
            <div class="detail-sub">{{.RootCause}}</div>
            {{if .Evidence}}<div class="detail-sub">Evidence: {{join .Evidence " | "}}</div>{{end}}
            {{if .Related}}<div class="detail-sub">Related: {{range $i, $r := .Related}}{{if $i}} &rarr; {{end}}<code>{{$r.Kind}}/{{relTarget $r.Namespace $r.Name}}</code> ({{$r.Relation}}){{end}}</div>{{end}}
            <div class="detail-sub rem">Remediation: {{.Suggestion}}</div>
            {{if .Explanation}}
            <div class="ai-box">
              <strong>AI Explain ({{.Explanation.Model}}):</strong> {{.Explanation.Summary}}
              {{if .Explanation.Steps}}<ol style="margin:4px 0 0 18px;padding:0">{{range .Explanation.Steps}}<li>{{.}}</li>{{end}}</ol>{{end}}
            </div>
            {{end}}
          </td>
        </tr>
        {{end}}
      </tbody>
    </table>
  </div>

  {{if and .ShowSuppressed .Report.SuppressedFindings}}
  <div class="card" style="margin-top:16px">
    <div style="font-weight:700;margin-bottom:8px;color:var(--muted)">Suppressed Findings ({{len .Report.SuppressedFindings}})</div>
    <table>
      <thead><tr><th>Rule</th><th>Target</th><th>Title</th><th>Suppression</th></tr></thead>
      <tbody>
        {{range .Report.SuppressedFindings}}
        <tr>
          <td><code>{{.RuleID}}</code></td>
          <td><code>{{.TargetID}}</code></td>
          <td>{{.Title}}</td>
          <td class="detail-sub">{{if .Suppressed}}{{.Suppressed.Source}}:{{.Suppressed.RuleName}} — {{.Suppressed.Reason}}{{end}}</td>
        </tr>
        {{end}}
      </tbody>
    </table>
  </div>
  {{end}}
</div>
<script>
(function(){
  var activeSev = "ALL";
  var input = document.getElementById("q");
  var rows = document.querySelectorAll(".f-row");
  var btns = document.querySelectorAll("button.pill");
  function apply(){
    var q = (input.value || "").toLowerCase().trim();
    rows.forEach(function(r){
      var okSev = activeSev === "ALL" || r.getAttribute("data-sev") === activeSev;
      var okQ = !q || (r.getAttribute("data-text") || "").indexOf(q) !== -1;
      r.classList.toggle("hidden", !(okSev && okQ));
    });
  }
  btns.forEach(function(b){
    b.addEventListener("click", function(){
      btns.forEach(function(x){ x.classList.remove("active"); });
      b.classList.add("active");
      activeSev = b.getAttribute("data-sev");
      apply();
    });
  });
  input.addEventListener("input", apply);
})();
</script>
</body>
</html>
`))

func (f *HTMLFormatter) Format(w io.Writer, rep *diag.MultiDiagReport, opts FormatOptions) error {
	if rep == nil {
		rep = diag.WrapSingleReport(nil)
	}
	const circ = 314.16
	score := rep.Scorecard.Overall
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}
	data := htmlViewData{
		Report:         rep,
		GeneratedAtStr: rep.GeneratedAt.UTC().Format(time.RFC3339),
		RingOffset:     circ * (1.0 - float64(score)/100.0),
		GradeColor:     gradeHexColor(rep.Scorecard.Grade),
		ShowSuppressed: opts.ShowSuppressed,
	}
	if err := htmlReportTmpl.Execute(w, data); err != nil {
		return fmt.Errorf("render html report: %w", err)
	}
	return nil
}
