package ir

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"
	"k666s/internal/ir/policy"
	"k666s/internal/k8s"
)

// EvidenceManifest records files collected for a forensic incident bundle.
type EvidenceManifest struct {
	BundleDir   string            `json:"bundleDir"`
	Cluster     string            `json:"cluster"`
	Namespace   string            `json:"namespace"`
	PodName     string            `json:"podName"`
	CollectedAt time.Time         `json:"collectedAt"`
	Files       map[string]string `json:"sha256"` // filename -> sha256 hex
	Warnings    []string          `json:"warnings,omitempty"`
}

// RenderMarkdownReport produces a clean English Markdown incident response report.
func RenderMarkdownReport(rep *MultiIRReport) string {
	if rep == nil {
		return "# k666s Incident Response Report\n\nNo scan data available.\n"
	}
	var b strings.Builder
	b.WriteString("# k666s Incident Response Report\n\n")
	b.WriteString(fmt.Sprintf("- **Generated At**: %s\n", rep.GeneratedAt.Format(time.RFC3339)))
	b.WriteString(fmt.Sprintf("- **Namespace Scope**: `%s`\n", rep.Namespace))
	b.WriteString(fmt.Sprintf("- **Summary**: %s\n\n", rep.Summary()))

	b.WriteString("## 1. Cluster Scope\n\n")
	b.WriteString("| Cluster | Version | Nodes | Pods | CRIT | HIGH | MED | LOW | Status |\n")
	b.WriteString("| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |\n")
	for _, c := range rep.Clusters {
		st := "OK"
		if c.Error != "" {
			st = "ERR: " + strings.ReplaceAll(c.Error, "|", "/")
		}
		b.WriteString(fmt.Sprintf("| %s | %s | %d | %d | %d | %d | %d | %d | %s |\n",
			c.Cluster, c.ServerVersion, c.Nodes, c.Pods, c.Critical, c.High, c.Medium, c.Low, st))
	}
	b.WriteString("\n")

	if len(rep.Warnings) > 0 {
		b.WriteString("## Scope & Permission Warnings\n\n")
		for _, w := range rep.Warnings {
			b.WriteString(fmt.Sprintf("- %s\n", w))
		}
		b.WriteString("\n")
	}

	if len(rep.Compliance) > 0 {
		b.WriteString("## Compliance Framework Scorecard\n\n")
		b.WriteString("| Framework | Version | Score | Passed | Failed | Excepted | Total |\n")
		b.WriteString("| --- | --- | ---: | ---: | ---: | ---: | ---: |\n")
		for _, c := range rep.Compliance {
			b.WriteString(fmt.Sprintf("| %s (`%s`) | %s | **%.1f%%** | %d | %d | %d | %d |\n",
				c.FrameworkName, c.FrameworkID, c.Version, c.ScorePercent, c.Passed, c.Failed, c.Excepted, c.TotalControls))
		}
		b.WriteString("\n")
	}

	b.WriteString(fmt.Sprintf("## 2. Security Findings (%d)\n\n", len(rep.Findings)))
	if len(rep.Findings) == 0 {
		b.WriteString("No security findings detected.\n\n")
	} else {
		b.WriteString("| Severity | Cluster | MITRE | Category | Target | Finding | Evidence |\n")
		b.WriteString("| --- | --- | --- | --- | --- | --- | --- |\n")
		for _, f := range rep.Findings {
			b.WriteString(fmt.Sprintf("| **%s** | %s | %s | %s | `%s` | %s | %s |\n",
				f.Severity.String(), f.Cluster, escMD(f.MITRE), f.Category, f.TargetID(), escMD(f.Title), escMD(truncateEvidence(f.Evidence, 140))))
		}
		b.WriteString("\n")
	}

	if len(rep.NodeRisks) > 0 {
		b.WriteString(fmt.Sprintf("## 3. Node Risk Baseline (%d)\n\n", len(rep.NodeRisks)))
		b.WriteString("| Cluster | Node | IP | Pods | Privileged | HostPath | HostNS | Static(Rogue) | Risk |\n")
		b.WriteString("| --- | --- | --- | ---: | ---: | ---: | ---: | --- | --- |\n")
		for _, n := range rep.NodeRisks {
			b.WriteString(fmt.Sprintf("| %s | `%s` | %s | %d | %d | %d | %d | %d (%d) | %s |\n",
				n.Cluster, n.NodeName, n.InternalIP, n.TotalPods, n.PrivilegedPods, n.HostPathPods, n.HostNSProcs, n.StaticPods, n.RogueStatics, n.RiskSummary))
		}
		b.WriteString("\n")
	}

	if len(rep.RuntimeResults) > 0 {
		b.WriteString(fmt.Sprintf("## 4. Live Runtime Hunt (%d target(s))\n\n", len(rep.RuntimeResults)))
		b.WriteString("| Cluster | Type | Target | Status | Procs | Conns (Ext) | Alerts |\n")
		b.WriteString("| --- | --- | --- | --- | ---: | --- | ---: |\n")
		for _, r := range rep.RuntimeResults {
			ext := 0
			for _, c := range r.Connections {
				if c.External {
					ext++
				}
			}
			b.WriteString(fmt.Sprintf("| %s | %s | `%s` | %s | %d | %d (%d) | %d |\n",
				r.Cluster, r.TargetType, r.TargetLabel(), escMD(r.Status), len(r.Processes), len(r.Connections), ext, len(r.Alerts)))
		}
		b.WriteString("\n")
	}

	if len(rep.Timeline) > 0 {
		limit := len(rep.Timeline)
		if limit > 50 {
			limit = 50
		}
		b.WriteString(fmt.Sprintf("## 5. Forensic Timeline (Latest %d of %d)\n\n", limit, len(rep.Timeline)))
		b.WriteString("| Time | Cluster | Source | Target | Action | Detail |\n")
		b.WriteString("| --- | --- | --- | --- | --- | --- |\n")
		for _, e := range rep.Timeline[:limit] {
			b.WriteString(fmt.Sprintf("| %s | %s | %s | `%s` | %s | %s |\n",
				e.Time.Format("2006-01-02 15:04:05"), e.Cluster, e.Source, e.TargetID(), escMD(e.Action), escMD(truncateEvidence(e.Detail, 100))))
		}
		b.WriteString("\n")
	}

	return b.String()
}

// RenderSARIFReport serializes a MultiIRReport into SARIF 2.1.0 JSON format.
func RenderSARIFReport(rep *MultiIRReport, toolVersion string) ([]byte, error) {
	if rep == nil {
		return nil, fmt.Errorf("no IR report to render as SARIF")
	}
	var rules []*policy.SecurityRule
	if eng, err := policy.DefaultEngine(); err == nil && eng != nil {
		rules = eng.Rules()
	}
	inputs := make([]policy.SARIFInputFinding, 0, len(rep.Findings))
	for _, f := range rep.Findings {
		inputs = append(inputs, policy.SARIFInputFinding{
			RuleID:        f.RuleID,
			Severity:      f.Severity.String(),
			Confidence:    f.Confidence,
			Category:      f.Category,
			MITRE:         f.MITRE,
			Frameworks:    f.Frameworks,
			Cluster:       f.Cluster,
			Kind:          string(f.Kind),
			Namespace:     f.Namespace,
			Name:          f.Name,
			Title:         f.Title,
			Evidence:      f.Evidence,
			Remediation:   f.Remediation,
			Suppressed:    f.Suppressed,
			ExceptionName: f.ExceptionName,
		})
	}
	return policy.RenderSARIF(toolVersion, rules, inputs)
}

// ExportReport writes the report in JSON, Markdown, or SARIF 2.1.0 format to outPath
// (or auto-generates a filename when outPath is empty).
func ExportReport(rep *MultiIRReport, format, outPath string) (string, error) {
	if rep == nil {
		return "", fmt.Errorf("no IR report to export")
	}
	fmtLower := strings.ToLower(strings.TrimSpace(format))
	if fmtLower == "" {
		fmtLower = "md"
	}

	var data []byte
	var err error
	ext := ".md"
	switch fmtLower {
	case "json":
		ext = ".json"
		data, err = json.MarshalIndent(rep, "", "  ")
	case "md", "markdown":
		ext = ".md"
		data = []byte(RenderMarkdownReport(rep))
	case "sarif":
		ext = ".sarif.json"
		data, err = RenderSARIFReport(rep, "k666s")
	default:
		return "", fmt.Errorf("unsupported export format %q (use json, md, or sarif)", format)
	}
	if err != nil {
		return "", err
	}

	if outPath == "" {
		outPath = fmt.Sprintf("k666s-ir-report-%s%s", time.Now().Format("20060102-150405"), ext)
	}
	if dir := filepath.Dir(outPath); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return "", err
		}
	}
	if err := os.WriteFile(outPath, data, 0o600); err != nil {
		return "", err
	}
	return outPath, nil
}

// CollectPodEvidence captures volatile & control-plane evidence for a Pod and writes a SHA256SUMS manifest.
func CollectPodEvidence(ctx context.Context, client *k8s.Client, namespace, podName, baseOutDir string) (*EvidenceManifest, error) {
	if client == nil {
		return nil, fmt.Errorf("kubernetes client is nil")
	}
	cs := client.Clientset()
	pod, err := cs.CoreV1().Pods(namespace).Get(ctx, podName, metav1.GetOptions{})
	if err != nil {
		return nil, fmt.Errorf("failed to get pod %s/%s: %w", namespace, podName, err)
	}

	if baseOutDir == "" {
		baseOutDir = "ir-evidence"
	}
	cluster := client.CurrentContext()
	if cluster == "" {
		cluster = "cluster"
	}
	dirName := fmt.Sprintf("%s_%s_%s_%s", safeFileName(cluster), safeFileName(namespace), safeFileName(podName), time.Now().Format("20060102-150405"))
	bundleDir := filepath.Join(baseOutDir, dirName)
	if err := os.MkdirAll(bundleDir, 0o700); err != nil {
		return nil, fmt.Errorf("failed to create evidence directory: %w", err)
	}

	manifest := &EvidenceManifest{
		BundleDir:   bundleDir,
		Cluster:     cluster,
		Namespace:   namespace,
		PodName:     podName,
		CollectedAt: time.Now().UTC(),
		Files:       make(map[string]string),
	}

	writeArtifact := func(name string, content []byte) error {
		full := filepath.Join(bundleDir, name)
		if err := os.WriteFile(full, content, 0o600); err != nil {
			return err
		}
		sum := sha256.Sum256(content)
		manifest.Files[name] = hex.EncodeToString(sum[:])
		return nil
	}

	// 1. Pod YAML
	if y, yerr := yaml.Marshal(pod); yerr == nil {
		if werr := writeArtifact("pod.yaml", y); werr != nil {
			manifest.Warnings = append(manifest.Warnings, "pod.yaml: "+werr.Error())
		}
	}

	// 2. Pod Events
	evList, err := cs.CoreV1().Events(namespace).List(ctx, metav1.ListOptions{
		FieldSelector: fmt.Sprintf("involvedObject.name=%s,involvedObject.kind=Pod", podName),
	})
	if err == nil {
		if b, jerr := json.MarshalIndent(evList.Items, "", "  "); jerr == nil {
			if werr := writeArtifact("events.json", b); werr != nil {
				manifest.Warnings = append(manifest.Warnings, "events.json: "+werr.Error())
			}
		}
	} else {
		manifest.Warnings = append(manifest.Warnings, "events: "+err.Error())
	}

	// 3. Container logs (regular, init, and ephemeral containers; current & previous)
	containerNames := make([]string, 0, len(pod.Spec.Containers)+len(pod.Spec.InitContainers)+len(pod.Spec.EphemeralContainers))
	seenCont := make(map[string]bool)
	addCont := func(name string) {
		if name != "" && !seenCont[name] {
			seenCont[name] = true
			containerNames = append(containerNames, name)
		}
	}
	for _, c := range pod.Spec.Containers {
		addCont(c.Name)
	}
	for _, c := range pod.Spec.InitContainers {
		addCont(c.Name)
	}
	for _, c := range pod.Spec.EphemeralContainers {
		addCont(c.Name)
	}

	for _, cname := range containerNames {
		for _, prev := range []bool{false, true} {
			tail := int64(2000)
			stream, lerr := cs.CoreV1().Pods(namespace).GetLogs(podName, &corev1.PodLogOptions{
				Container:  cname,
				Previous:   prev,
				TailLines:  &tail,
				Timestamps: true,
			}).Stream(ctx)
			if lerr != nil {
				continue
			}
			data, _ := io.ReadAll(io.LimitReader(stream, 2*1024*1024))
			_ = stream.Close()
			if len(data) == 0 {
				continue
			}
			fname := fmt.Sprintf("logs_%s.txt", safeFileName(cname))
			if prev {
				fname = fmt.Sprintf("logs_%s_previous.txt", safeFileName(cname))
			}
			if werr := writeArtifact(fname, data); werr != nil {
				manifest.Warnings = append(manifest.Warnings, fname+": "+werr.Error())
			}
		}
	}

	// 4. ServiceAccount effective RBAC snapshot (best-effort)
	saName := pod.Spec.ServiceAccountName
	if saName == "" {
		saName = "default"
	}
	if detail, derr := client.GetDetail(ctx, k8s.KindServiceAccounts, namespace, saName); derr == nil && detail != nil {
		if b, jerr := json.MarshalIndent(detail.Rules, "", "  "); jerr == nil {
			if werr := writeArtifact("rbac_effective.json", b); werr != nil {
				manifest.Warnings = append(manifest.Warnings, "rbac_effective.json: "+werr.Error())
			}
		}
	} else if derr != nil {
		manifest.Warnings = append(manifest.Warnings, "rbac: "+derr.Error())
	}

	// 5. Live volatile /proc runtime snapshot directly on this Pod (no extra namespace-wide List)
	rtResults := huntSinglePod(ctx, client, cluster, pod, nil, 6*time.Second)
	if len(rtResults) > 0 {
		if b, jerr := json.MarshalIndent(rtResults, "", "  "); jerr == nil {
			if werr := writeArtifact("runtime_proc.json", b); werr != nil {
				manifest.Warnings = append(manifest.Warnings, "runtime_proc.json: "+werr.Error())
			}
		}
	}

	// 6. Write SHA256SUMS + manifest.json
	if err := WriteSHA256Sums(bundleDir, manifest.Files); err != nil {
		return nil, err
	}
	if b, jerr := json.MarshalIndent(manifest, "", "  "); jerr == nil {
		if werr := os.WriteFile(filepath.Join(bundleDir, "manifest.json"), b, 0o600); werr != nil {
			return nil, fmt.Errorf("failed to write manifest.json: %w", werr)
		}
	}
	return manifest, nil
}

// WriteSHA256Sums writes a standard sha256sum-compatible checksum file.
func WriteSHA256Sums(dir string, hashes map[string]string) error {
	names := make([]string, 0, len(hashes))
	for k := range hashes {
		names = append(names, k)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, n := range names {
		b.WriteString(fmt.Sprintf("%s  %s\n", hashes[n], n))
	}
	return os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(b.String()), 0o600)
}

func safeFileName(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	s = strings.Trim(b.String(), ".")
	if s == "" {
		return "item"
	}
	return s
}

func escMD(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}
