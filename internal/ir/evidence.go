package ir

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"sigs.k8s.io/yaml"
	"k666s/internal/ir/policy"
	"k666s/internal/k8s"
)

// ImageDigestCheck verifies container spec.image against status.imageID immutable digests.
type ImageDigestCheck struct {
	Container   string `json:"container"`
	SpecImage   string `json:"specImage"`
	StatusImage string `json:"statusImage,omitempty"`
	ImageID     string `json:"imageID,omitempty"`
	ContainerID string `json:"containerID,omitempty"`
	HasDigest   bool   `json:"hasDigest"`
	PinnedSpec  bool   `json:"pinnedSpec"`
	RawIP       bool   `json:"rawIP"`
	DriftAlert  string `json:"driftAlert,omitempty"`
}

// ConfigRefMetadata records redacted ConfigMap/Secret reference metadata (keys + SHA256 only; NEVER raw secret values).
type ConfigRefMetadata struct {
	Kind       string                 `json:"kind"` // "ConfigMap" or "Secret"
	Namespace  string                 `json:"namespace"`
	Name       string                 `json:"name"`
	Redacted   bool                   `json:"redacted"`
	KeyHashes  map[string]ConfigKeyMD `json:"keys,omitempty"`
	FetchError string                 `json:"fetchError,omitempty"`
}

// ConfigKeyMD holds non-sensitive size and SHA256 digest of a config/secret key.
type ConfigKeyMD struct {
	ByteLength int    `json:"byteLength"`
	SHA256     string `json:"sha256"`
}

// FSDiffEntry represents a modified file discovered in a container's OverlayFS upperdir.
type FSDiffEntry struct {
	Container   string `json:"container"`
	ContainerID string `json:"containerID,omitempty"`
	UpperDir    string `json:"upperDir,omitempty"`
	Path        string `json:"path"`
	Mode        string `json:"mode,omitempty"`
	Size        string `json:"size,omitempty"`
	MTime       string `json:"mtime,omitempty"`
	SHA256      string `json:"sha256,omitempty"`
}

// EvidenceManifest records Chain-of-Custody metadata and SHA256 checksums for a forensic bundle.
type EvidenceManifest struct {
	CaseID        string             `json:"caseID,omitempty"`
	Collector     string             `json:"collector,omitempty"`
	K666sVersion  string             `json:"k666sVersion,omitempty"`
	BundleDir     string             `json:"bundleDir"`
	Cluster       string             `json:"cluster"`
	Namespace     string             `json:"namespace"`
	PodName       string             `json:"podName"`
	NodeName      string             `json:"nodeName,omitempty"`
	CollectedAt   time.Time          `json:"collectedAt"`
	CompletedAt   time.Time          `json:"completedAt,omitempty"`
	ImageDigests  []ImageDigestCheck `json:"imageDigests,omitempty"`
	Files         map[string]string  `json:"sha256"` // relative path -> sha256 hex
	ArchivePath   string             `json:"archivePath,omitempty"`
	ArchiveSHA256 string             `json:"archiveSha256,omitempty"`
	Warnings      []string           `json:"warnings,omitempty"`
}

// CollectEvidenceOptions controls forensic Pod evidence acquisition.
type CollectEvidenceOptions struct {
	OutDir            string
	CaseID            string
	K666sVersion      string
	EphemeralFallback bool   // Opt-in: fallback to ephemeral debug container for distroless pods (blocked in --readonly)
	DebugImage        string
	DebugProfile      string
	IncludeFSDiff     bool   // Opt-in: launch read-only node probe to inspect OverlayFS upperdir diff (blocked in --readonly)
	ProbeImage        string
	ProbeNamespace    string
	AuditLogPath      string // Optional offline K8s Audit Log file/dir to correlate into bundle
	Archive           bool   // Create .tar.gz + .tar.gz.sha256 immutable archive
}

// VerifyResult reports the outcome of offline cryptographic Chain-of-Custody bundle verification.
type VerifyResult struct {
	Valid           bool     `json:"valid"`
	BundlePath      string   `json:"bundlePath"`
	IsArchive       bool     `json:"isArchive"`
	CheckedFiles    int      `json:"checkedFiles"`
	ArchiveSHA256OK *bool    `json:"archiveSha256OK,omitempty"`
	MissingFiles    []string `json:"missingFiles,omitempty"`
	TamperedFiles   []string `json:"tamperedFiles,omitempty"`
	ExtraFiles      []string `json:"extraFiles,omitempty"`
	Errors          []string `json:"errors,omitempty"`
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

// CollectPodEvidence captures volatile & control-plane evidence for a Pod with default read-only options.
func CollectPodEvidence(ctx context.Context, client *k8s.Client, namespace, podName, baseOutDir string) (*EvidenceManifest, error) {
	return CollectPodEvidenceWithOptions(ctx, client, namespace, podName, CollectEvidenceOptions{
		OutDir: baseOutDir,
	})
}

// CollectPodEvidenceWithOptions captures a Chain-of-Custody forensic bundle for a Pod:
// controlplane/ (pod, owner chain, events, effective RBAC, matching NetworkPolicies, redacted ConfigMap/Secret metadata, node info),
// logs/ (current & previous), runtime/ (proc snapshot, image digest verify, optional OverlayFS upperdir diff),
// timeline/ (Timesketch pod timeline + optional Audit Log correlation), SHA256SUMS, manifest.json, and optional .tar.gz archive.
func CollectPodEvidenceWithOptions(ctx context.Context, client *k8s.Client, namespace, podName string, opts CollectEvidenceOptions) (*EvidenceManifest, error) {
	if client == nil {
		return nil, fmt.Errorf("kubernetes client is nil")
	}
	if (opts.IncludeFSDiff || opts.EphemeralFallback) && client.ReadOnly() {
		return nil, k8s.ErrReadOnly
	}

	cs := client.Clientset()
	pod, err := cs.CoreV1().Pods(namespace).Get(ctx, podName, metav1.GetOptions{})
	if err != nil {
		return nil, fmt.Errorf("failed to get pod %s/%s: %w", namespace, podName, err)
	}

	baseOutDir := opts.OutDir
	if baseOutDir == "" {
		baseOutDir = "ir-evidence"
	}
	cluster := client.CurrentContext()
	if cluster == "" {
		cluster = "cluster"
	}
	startedAt := time.Now().UTC()
	dirName := fmt.Sprintf("%s_%s_%s_%s", safeFileName(cluster), safeFileName(namespace), safeFileName(podName), startedAt.Format("20060102-150405Z"))
	bundleDir := filepath.Join(baseOutDir, dirName)
	if err := os.MkdirAll(bundleDir, 0o700); err != nil {
		return nil, fmt.Errorf("failed to create evidence directory: %w", err)
	}

	manifest := &EvidenceManifest{
		CaseID:       opts.CaseID,
		Collector:    currentCollectorIdentity(),
		K666sVersion: opts.K666sVersion,
		BundleDir:    bundleDir,
		Cluster:      cluster,
		Namespace:    namespace,
		PodName:      podName,
		NodeName:     pod.Spec.NodeName,
		CollectedAt:  startedAt,
		Files:        make(map[string]string),
	}

	writeArtifact := func(relPath string, content []byte) error {
		cleanRel := filepath.ToSlash(filepath.Clean(relPath))
		full := filepath.Join(bundleDir, filepath.FromSlash(cleanRel))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(full, content, 0o600); err != nil {
			return err
		}
		sum := sha256.Sum256(content)
		manifest.Files[cleanRel] = hex.EncodeToString(sum[:])
		return nil
	}

	// 1. Control-plane: Pod YAML
	if y, yerr := yaml.Marshal(pod); yerr == nil {
		if werr := writeArtifact("controlplane/pod.yaml", y); werr != nil {
			manifest.Warnings = append(manifest.Warnings, "controlplane/pod.yaml: "+werr.Error())
		}
	}

	// 2. Control-plane: Owner controller chain (ReplicaSet -> Deployment / DaemonSet / StatefulSet / Job -> CronJob)
	ownerChain := collectOwnerChain(ctx, client, pod)
	if len(ownerChain) > 0 {
		if y, yerr := yaml.Marshal(ownerChain); yerr == nil {
			if werr := writeArtifact("controlplane/owner_chain.yaml", y); werr != nil {
				manifest.Warnings = append(manifest.Warnings, "controlplane/owner_chain.yaml: "+werr.Error())
			}
		}
	}

	// 3. Control-plane: Pod Events
	var podEvents []corev1.Event
	evList, err := cs.CoreV1().Events(namespace).List(ctx, metav1.ListOptions{
		FieldSelector: fmt.Sprintf("involvedObject.name=%s,involvedObject.kind=Pod", podName),
	})
	if err == nil && evList != nil {
		podEvents = evList.Items
		if b, jerr := json.MarshalIndent(evList.Items, "", "  "); jerr == nil {
			if werr := writeArtifact("controlplane/events.json", b); werr != nil {
				manifest.Warnings = append(manifest.Warnings, "controlplane/events.json: "+werr.Error())
			}
		}
	} else if err != nil {
		manifest.Warnings = append(manifest.Warnings, "events: "+err.Error())
	}

	// 4. Control-plane: ServiceAccount effective RBAC snapshot
	saName := pod.Spec.ServiceAccountName
	if saName == "" {
		saName = "default"
	}
	if detail, derr := client.GetDetail(ctx, k8s.KindServiceAccounts, namespace, saName); derr == nil && detail != nil {
		if b, jerr := json.MarshalIndent(detail.Rules, "", "  "); jerr == nil {
			if werr := writeArtifact("controlplane/rbac_effective.json", b); werr != nil {
				manifest.Warnings = append(manifest.Warnings, "controlplane/rbac_effective.json: "+werr.Error())
			}
		}
	} else if derr != nil {
		manifest.Warnings = append(manifest.Warnings, "rbac: "+derr.Error())
	}

	// 5. Control-plane: Same-namespace NetworkPolicies (annotated with whether they select this Pod)
	if npList, nperr := cs.NetworkingV1().NetworkPolicies(namespace).List(ctx, metav1.ListOptions{}); nperr == nil && npList != nil {
		type npSummary struct {
			Selected bool                       `json:"selectsTargetPod"`
			Policy   networkingv1.NetworkPolicy `json:"policy"`
		}
		podLbls := labels.Set(pod.Labels)
		nps := make([]npSummary, 0, len(npList.Items))
		for _, np := range npList.Items {
			matched := false
			if sel, serr := metav1.LabelSelectorAsSelector(&np.Spec.PodSelector); serr == nil {
				matched = sel.Matches(podLbls)
			}
			nps = append(nps, npSummary{Selected: matched, Policy: np})
		}
		if y, yerr := yaml.Marshal(nps); yerr == nil {
			if werr := writeArtifact("controlplane/networkpolicies.yaml", y); werr != nil {
				manifest.Warnings = append(manifest.Warnings, "controlplane/networkpolicies.yaml: "+werr.Error())
			}
		}
	} else if nperr != nil {
		manifest.Warnings = append(manifest.Warnings, "networkpolicies: "+nperr.Error())
	}

	// 6. Control-plane: Referenced ConfigMap & Secret metadata (STRICTLY REDACTED — keys + byteLength + SHA256 only!)
	cfgMeta := collectRedactedConfigMetadata(ctx, client, pod)
	if len(cfgMeta) > 0 {
		if b, jerr := json.MarshalIndent(cfgMeta, "", "  "); jerr == nil {
			if werr := writeArtifact("controlplane/config_meta.json", b); werr != nil {
				manifest.Warnings = append(manifest.Warnings, "controlplane/config_meta.json: "+werr.Error())
			}
		}
	}

	// 7. Control-plane: Host Node metadata
	if pod.Spec.NodeName != "" {
		if nodeObj, nerr := cs.CoreV1().Nodes().Get(ctx, pod.Spec.NodeName, metav1.GetOptions{}); nerr == nil && nodeObj != nil {
			if b, jerr := json.MarshalIndent(nodeObj, "", "  "); jerr == nil {
				if werr := writeArtifact("controlplane/node_info.json", b); werr != nil {
					manifest.Warnings = append(manifest.Warnings, "controlplane/node_info.json: "+werr.Error())
				}
			}
		} else if nerr != nil {
			manifest.Warnings = append(manifest.Warnings, "node_info: "+nerr.Error())
		}
	}

	// 8. Container logs (regular, init, and ephemeral; current & previous)
	containerNames := collectAllContainerNames(pod)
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
			fname := fmt.Sprintf("logs/%s.log", safeFileName(cname))
			if prev {
				fname = fmt.Sprintf("logs/%s_previous.log", safeFileName(cname))
			}
			if werr := writeArtifact(fname, data); werr != nil {
				manifest.Warnings = append(manifest.Warnings, fname+": "+werr.Error())
			}
		}
	}

	// 9. Runtime: Image digest & provenance verification (spec.image vs status.imageID)
	imgChecks := VerifyPodImageDigests(pod)
	manifest.ImageDigests = imgChecks
	if b, jerr := json.MarshalIndent(imgChecks, "", "  "); jerr == nil {
		if werr := writeArtifact("runtime/image_verify.json", b); werr != nil {
			manifest.Warnings = append(manifest.Warnings, "runtime/image_verify.json: "+werr.Error())
		}
	}

	// 10. Runtime: Volatile /proc snapshot (exec + optional opt-in ephemeral fallback)
	rtResults := huntSinglePodWithOptions(ctx, client, cluster, pod, PodHuntOptions{
		PerPodTimeout:     8 * time.Second,
		Concurrency:       4,
		EphemeralFallback: opts.EphemeralFallback,
		DebugImage:        opts.DebugImage,
		DebugProfile:      opts.DebugProfile,
	})
	var rtAlerts []IRFinding
	if len(rtResults) > 0 {
		for _, r := range rtResults {
			rtAlerts = append(rtAlerts, r.Alerts...)
		}
		if b, jerr := json.MarshalIndent(rtResults, "", "  "); jerr == nil {
			if werr := writeArtifact("runtime/proc_snapshot.json", b); werr != nil {
				manifest.Warnings = append(manifest.Warnings, "runtime/proc_snapshot.json: "+werr.Error())
			}
		}
	}

	// 11. Runtime (Opt-in): Container OverlayFS upperdir changed files & SHA256 (zero docker/crictl CLI dependency!)
	if opts.IncludeFSDiff {
		diffs, ferr := collectOverlayFSDiff(ctx, client, pod, opts.ProbeNamespace, opts.ProbeImage)
		if ferr != nil {
			manifest.Warnings = append(manifest.Warnings, "fs_diff: "+ferr.Error())
		} else {
			if b, jerr := json.MarshalIndent(diffs, "", "  "); jerr == nil {
				if werr := writeArtifact("runtime/fs_diff.json", b); werr != nil {
					manifest.Warnings = append(manifest.Warnings, "runtime/fs_diff.json: "+werr.Error())
				}
			}
		}
	}

	// 12. Timeline: Single-Pod Timesketch timeline + optional Audit Log correlation
	podSnap := &k8s.IRSnapshot{
		ClusterName: cluster,
		ClusterSnapshot: &k8s.ClusterSnapshot{
			Pods:   []corev1.Pod{*pod},
			Events: podEvents,
		},
	}
	snapTL := BuildTimelineWithOptions(podSnap, TimelineOptions{IncludeNormalEvents: true})
	var auditTL []TimelineEvent
	if strings.TrimSpace(opts.AuditLogPath) != "" {
		aEvs, rawLines, _, aerr := ImportAuditLogs(opts.AuditLogPath, AuditImportOptions{
			Cluster:      cluster,
			Namespace:    namespace,
			ResourceName: podName,
			CaptureRaw:   true,
		})
		if aerr != nil {
			manifest.Warnings = append(manifest.Warnings, "audit_log: "+aerr.Error())
		} else {
			auditTL = aEvs
			if len(rawLines) > 0 {
				var rawBuf bytes.Buffer
				for _, rl := range rawLines {
					rawBuf.Write(rl)
					rawBuf.WriteByte('\n')
				}
				if werr := writeArtifact("timeline/audit_matched.jsonl", rawBuf.Bytes()); werr != nil {
					manifest.Warnings = append(manifest.Warnings, "timeline/audit_matched.jsonl: "+werr.Error())
				}
			}
		}
	}
	podTimeline := MergeAndCorrelateTimeline(snapTL, auditTL, rtAlerts, nil)
	if tlBytes, _, terr := ExportTimeline(podTimeline, "timesketch", ""); terr == nil && len(tlBytes) > 0 {
		if werr := writeArtifact("timeline/pod_timeline.jsonl", tlBytes); werr != nil {
			manifest.Warnings = append(manifest.Warnings, "timeline/pod_timeline.jsonl: "+werr.Error())
		}
	}

	// 13. Finalize manifest.json + SHA256SUMS (include manifest.json hash in SHA256SUMS so tampering
	// CaseID, Collector, ImageDigests, or Warnings is cryptographically detected during offline verification!)
	manifest.CompletedAt = time.Now().UTC()
	manBytes, jerr := json.MarshalIndent(manifest, "", "  ")
	if jerr != nil {
		return nil, fmt.Errorf("failed to marshal manifest.json: %w", jerr)
	}
	if werr := os.WriteFile(filepath.Join(bundleDir, "manifest.json"), manBytes, 0o600); werr != nil {
		return nil, fmt.Errorf("failed to write manifest.json: %w", werr)
	}
	allSums := make(map[string]string, len(manifest.Files)+1)
	for k, v := range manifest.Files {
		allSums[k] = v
	}
	manHash := sha256.Sum256(manBytes)
	allSums["manifest.json"] = hex.EncodeToString(manHash[:])
	if err := WriteSHA256Sums(bundleDir, allSums); err != nil {
		return nil, err
	}

	// 14. Optional immutable .tar.gz + .tar.gz.sha256 archive
	if opts.Archive {
		archivePath := bundleDir + ".tar.gz"
		archHash, aerr := createBundleTarGz(bundleDir, archivePath)
		if aerr != nil {
			return nil, fmt.Errorf("archive evidence bundle: %w", aerr)
		}
		manifest.ArchivePath = archivePath
		manifest.ArchiveSHA256 = archHash
		shaLine := fmt.Sprintf("%s  %s\n", archHash, filepath.Base(archivePath))
		if werr := os.WriteFile(archivePath+".sha256", []byte(shaLine), 0o600); werr != nil {
			return nil, fmt.Errorf("write archive sha256: %w", werr)
		}
	}

	return manifest, nil
}

// VerifyPodImageDigests compares each container's spec.image with its running status.imageID digest.
func VerifyPodImageDigests(pod *corev1.Pod) []ImageDigestCheck {
	if pod == nil {
		return nil
	}
	statusByName := make(map[string]corev1.ContainerStatus)
	for _, st := range pod.Status.ContainerStatuses {
		statusByName[st.Name] = st
	}
	for _, st := range pod.Status.InitContainerStatuses {
		statusByName[st.Name] = st
	}
	for _, st := range pod.Status.EphemeralContainerStatuses {
		statusByName[st.Name] = st
	}

	var out []ImageDigestCheck
	checkOne := func(name, specImg string) {
		st := statusByName[name]
		pinned := strings.Contains(specImg, "@sha256:")
		hasDig := strings.Contains(st.ImageID, "sha256:")
		rawIP := policy.RawIPImageRe.MatchString(specImg)
		var alerts []string
		if rawIP {
			alerts = append(alerts, "image pulled from raw IP registry")
		}
		if pinned && hasDig {
			specDig := specImg[strings.Index(specImg, "sha256:"):]
			statusDig := st.ImageID[strings.Index(st.ImageID, "sha256:"):]
			if !strings.EqualFold(specDig, statusDig) {
				alerts = append(alerts, fmt.Sprintf("DIGEST MISMATCH: spec=%s vs runtime=%s", specDig, statusDig))
			}
		} else if !pinned {
			alerts = append(alerts, "mutable tag (spec.image not pinned to @sha256 digest)")
		}
		if st.Image != "" && st.Image != specImg && !strings.HasSuffix(st.Image, "/"+specImg) {
			alerts = append(alerts, fmt.Sprintf("status.image (%s) differs from spec.image (%s)", st.Image, specImg))
		}
		out = append(out, ImageDigestCheck{
			Container:   name,
			SpecImage:   specImg,
			StatusImage: st.Image,
			ImageID:     st.ImageID,
			ContainerID: st.ContainerID,
			HasDigest:   hasDig,
			PinnedSpec:  pinned,
			RawIP:       rawIP,
			DriftAlert:  strings.Join(alerts, "; "),
		})
	}
	for _, c := range pod.Spec.InitContainers {
		checkOne(c.Name, c.Image)
	}
	for _, c := range pod.Spec.Containers {
		checkOne(c.Name, c.Image)
	}
	for _, ec := range pod.Spec.EphemeralContainers {
		checkOne(ec.Name, ec.Image)
	}
	return out
}

// VerifyEvidenceBundle offline-verifies a Chain-of-Custody evidence bundle directory OR .tar.gz archive.
// Detects missing files, single-byte tampering (including manifest.json metadata), symlink/non-regular
// entry injection, duplicate tar entries, manifest/SHA256SUMS discrepancies, and injected extra files.
// Uses streaming SHA256 hashing so arbitrarily large bundles never OOM or silently truncate.
func VerifyEvidenceBundle(bundlePath string) (*VerifyResult, error) {
	bundlePath = expandHomePath(strings.TrimSpace(bundlePath))
	if bundlePath == "" {
		return nil, fmt.Errorf("empty bundle path")
	}
	info, err := os.Lstat(bundlePath)
	if err != nil {
		return nil, fmt.Errorf("stat bundle %q: %w", bundlePath, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing to verify symlink bundle path %q", bundlePath)
	}
	if !info.IsDir() && !info.Mode().IsRegular() {
		return nil, fmt.Errorf("bundle path %q is neither a directory nor a regular file", bundlePath)
	}

	res := &VerifyResult{
		BundlePath: bundlePath,
		IsArchive:  !info.IsDir(),
	}

	const maxMetadataBytes = 16 * 1024 * 1024 // 16 MiB cap for SHA256SUMS and manifest.json
	actualHashes := make(map[string]string)
	var sumsBytes, manifestBytes []byte
	var manifestActualHex string

	if info.IsDir() {
		if err := filepath.WalkDir(bundlePath, func(p string, d fs.DirEntry, werr error) error {
			if werr != nil {
				return werr
			}
			if p == bundlePath {
				return nil
			}
			rel, rerr := filepath.Rel(bundlePath, p)
			if rerr != nil {
				return rerr
			}
			rel = filepath.ToSlash(rel)
			if d.Type()&os.ModeSymlink != 0 {
				res.Errors = append(res.Errors, fmt.Sprintf("disallowed symlink %q in evidence bundle", rel))
				return nil
			}
			if d.IsDir() {
				return nil
			}
			linfo, lerr := os.Lstat(p)
			if lerr != nil {
				return lerr
			}
			if !linfo.Mode().IsRegular() {
				res.Errors = append(res.Errors, fmt.Sprintf("disallowed non-regular file %q in evidence bundle", rel))
				return nil
			}
			switch rel {
			case "SHA256SUMS":
				content, cerr := readBoundedRegularFile(p, maxMetadataBytes)
				if cerr != nil {
					res.Errors = append(res.Errors, "read SHA256SUMS: "+cerr.Error())
					return nil
				}
				sumsBytes = content
			case "manifest.json":
				content, cerr := readBoundedRegularFile(p, maxMetadataBytes)
				if cerr != nil {
					res.Errors = append(res.Errors, "read manifest.json: "+cerr.Error())
					return nil
				}
				manifestBytes = content
				sum := sha256.Sum256(content)
				manifestActualHex = hex.EncodeToString(sum[:])
			default:
				h, herr := hashFileStreaming(p)
				if herr != nil {
					return herr
				}
				actualHashes[rel] = h
			}
			return nil
		}); err != nil {
			return nil, err
		}
	} else {
		// Verify adjacent .sha256 sidecar using streaming hash (no full-archive os.ReadFile OOM)
		if sidecar, serr := readBoundedRegularFile(bundlePath+".sha256", 64*1024); serr == nil {
			expectedHex := ""
			if fields := strings.Fields(strings.TrimSpace(string(sidecar))); len(fields) >= 1 {
				expectedHex = strings.ToLower(fields[0])
			}
			archHex, herr := hashFileStreaming(bundlePath)
			if herr != nil {
				return nil, herr
			}
			ok := archHex == expectedHex
			res.ArchiveSHA256OK = &ok
			if !ok {
				res.Errors = append(res.Errors, fmt.Sprintf("archive SHA256 mismatch against %s.sha256", filepath.Base(bundlePath)))
			}
		}

		f, ferr := os.Open(bundlePath)
		if ferr != nil {
			return nil, ferr
		}
		defer f.Close()
		gz, gerr := gzip.NewReader(f)
		if gerr != nil {
			return nil, fmt.Errorf("open tar.gz archive: %w", gerr)
		}
		defer gz.Close()
		tr := tar.NewReader(gz)
		seenEntries := make(map[string]bool)
		for {
			hdr, terr := tr.Next()
			if terr == io.EOF {
				break
			}
			if terr != nil {
				return nil, fmt.Errorf("read tar entry: %w", terr)
			}
			switch hdr.Typeflag {
			case tar.TypeDir, tar.TypeXHeader, tar.TypeXGlobalHeader:
				continue
			case tar.TypeReg, tar.TypeRegA:
				// Allowed regular file entry
			default:
				res.Errors = append(res.Errors, fmt.Sprintf("disallowed non-regular tar entry %q (type=%q)", hdr.Name, string(hdr.Typeflag)))
				continue
			}
			clean := filepath.ToSlash(filepath.Clean(hdr.Name))
			if clean == "." || strings.HasPrefix(clean, "..") || strings.HasPrefix(clean, "/") {
				res.Errors = append(res.Errors, fmt.Sprintf("unsafe tar entry path %q", hdr.Name))
				continue
			}
			if seenEntries[clean] {
				res.Errors = append(res.Errors, fmt.Sprintf("duplicate tar entry path %q", clean))
				continue
			}
			seenEntries[clean] = true

			switch clean {
			case "SHA256SUMS":
				content, rerr := readBoundedStream(tr, maxMetadataBytes)
				if rerr != nil {
					res.Errors = append(res.Errors, "read SHA256SUMS from archive: "+rerr.Error())
					continue
				}
				sumsBytes = content
			case "manifest.json":
				content, rerr := readBoundedStream(tr, maxMetadataBytes)
				if rerr != nil {
					res.Errors = append(res.Errors, "read manifest.json from archive: "+rerr.Error())
					continue
				}
				manifestBytes = content
				sum := sha256.Sum256(content)
				manifestActualHex = hex.EncodeToString(sum[:])
			default:
				hasher := sha256.New()
				if _, cerr := io.Copy(hasher, tr); cerr != nil {
					return nil, fmt.Errorf("hash tar entry %q: %w", clean, cerr)
				}
				actualHashes[clean] = hex.EncodeToString(hasher.Sum(nil))
			}
		}
	}

	if len(sumsBytes) == 0 {
		res.Errors = append(res.Errors, "missing SHA256SUMS file")
	}
	expectedSums := parseSHA256Sums(sumsBytes)

	// Cross-check manifest.json integrity and consistency with SHA256SUMS
	if len(manifestBytes) == 0 {
		res.Errors = append(res.Errors, "missing manifest.json file")
	} else {
		if expManHex, hasManSum := expectedSums["manifest.json"]; hasManSum {
			res.CheckedFiles++
			if !strings.EqualFold(manifestActualHex, expManHex) {
				res.TamperedFiles = append(res.TamperedFiles, "manifest.json")
			}
		} else if len(expectedSums) > 0 {
			res.Errors = append(res.Errors, "SHA256SUMS missing integrity hash for manifest.json")
		}
		var man EvidenceManifest
		if uerr := json.Unmarshal(manifestBytes, &man); uerr != nil {
			res.Errors = append(res.Errors, "corrupted manifest.json: "+uerr.Error())
		} else {
			for k, mh := range man.Files {
				if sh, ok := expectedSums[k]; !ok {
					res.Errors = append(res.Errors, fmt.Sprintf("manifest lists %q missing from SHA256SUMS", k))
				} else if !strings.EqualFold(mh, sh) {
					res.Errors = append(res.Errors, fmt.Sprintf("manifest/SHA256SUMS hash mismatch for %q", k))
				}
			}
			for k := range expectedSums {
				if k == "manifest.json" {
					continue
				}
				if _, ok := man.Files[k]; !ok {
					res.Errors = append(res.Errors, fmt.Sprintf("SHA256SUMS lists %q missing from manifest.json", k))
				}
			}
		}
	}

	// Verify every expected artifact file against actual bytes
	for rel, expHex := range expectedSums {
		if rel == "manifest.json" {
			continue
		}
		actHex, exists := actualHashes[rel]
		if !exists {
			res.MissingFiles = append(res.MissingFiles, rel)
			continue
		}
		res.CheckedFiles++
		if !strings.EqualFold(actHex, expHex) {
			res.TamperedFiles = append(res.TamperedFiles, rel)
		}
	}
	// Detect injected/unexpected extra files
	for rel := range actualHashes {
		if _, listed := expectedSums[rel]; !listed {
			res.ExtraFiles = append(res.ExtraFiles, rel)
		}
	}

	sort.Strings(res.MissingFiles)
	sort.Strings(res.TamperedFiles)
	sort.Strings(res.ExtraFiles)
	res.Valid = len(res.Errors) == 0 && len(res.MissingFiles) == 0 && len(res.TamperedFiles) == 0 && len(res.ExtraFiles) == 0 && len(expectedSums) > 0
	return res, nil
}

func hashFileStreaming(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func readBoundedRegularFile(path string, maxBytes int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%q is not a regular file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readBoundedStream(f, maxBytes)
}

func readBoundedStream(r io.Reader, maxBytes int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("exceeds maximum allowed size (%d bytes)", maxBytes)
	}
	return data, nil
}

func parseSHA256Sums(data []byte) map[string]string {
	out := make(map[string]string)
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		// Standard sha256sum format: "<64-hex>  <path>"
		parts := strings.SplitN(line, "  ", 2)
		if len(parts) != 2 {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				parts = []string{fields[0], strings.Join(fields[1:], " ")}
			} else {
				continue
			}
		}
		out[filepath.ToSlash(strings.TrimSpace(parts[1]))] = strings.ToLower(strings.TrimSpace(parts[0]))
	}
	return out
}

func createBundleTarGz(srcDir, dstPath string) (string, error) {
	var files []string
	if err := filepath.WalkDir(srcDir, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil || d.IsDir() {
			return werr
		}
		rel, rerr := filepath.Rel(srcDir, p)
		if rerr != nil {
			return rerr
		}
		files = append(files, filepath.ToSlash(rel))
		return nil
	}); err != nil {
		return "", err
	}
	sort.Strings(files)

	outFile, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	hasher := sha256.New()
	mw := io.MultiWriter(outFile, hasher)
	gz := gzip.NewWriter(mw)
	tw := tar.NewWriter(gz)

	for _, rel := range files {
		full := filepath.Join(srcDir, filepath.FromSlash(rel))
		info, serr := os.Stat(full)
		if serr != nil {
			_ = tw.Close()
			_ = gz.Close()
			_ = outFile.Close()
			return "", serr
		}
		data, rerr := os.ReadFile(full)
		if rerr != nil {
			_ = tw.Close()
			_ = gz.Close()
			_ = outFile.Close()
			return "", rerr
		}
		hdr := &tar.Header{
			Name:    rel,
			Mode:    0o600,
			Size:    int64(len(data)),
			ModTime: info.ModTime().UTC(),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			_ = tw.Close()
			_ = gz.Close()
			_ = outFile.Close()
			return "", err
		}
		if _, err := tw.Write(data); err != nil {
			_ = tw.Close()
			_ = gz.Close()
			_ = outFile.Close()
			return "", err
		}
	}
	if err := tw.Close(); err != nil {
		_ = gz.Close()
		_ = outFile.Close()
		return "", err
	}
	if err := gz.Close(); err != nil {
		_ = outFile.Close()
		return "", err
	}
	if err := outFile.Close(); err != nil {
		return "", err
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

func collectOwnerChain(ctx context.Context, client *k8s.Client, pod *corev1.Pod) []any {
	if client == nil || pod == nil || len(pod.OwnerReferences) == 0 {
		return nil
	}
	cs := client.Clientset()
	var chain []any
	for _, ref := range pod.OwnerReferences {
		switch ref.Kind {
		case "ReplicaSet":
			if rs, err := cs.AppsV1().ReplicaSets(pod.Namespace).Get(ctx, ref.Name, metav1.GetOptions{}); err == nil && rs != nil {
				chain = append(chain, rs)
				for _, rsRef := range rs.OwnerReferences {
					if rsRef.Kind == "Deployment" {
						if dep, derr := cs.AppsV1().Deployments(pod.Namespace).Get(ctx, rsRef.Name, metav1.GetOptions{}); derr == nil && dep != nil {
							chain = append(chain, dep)
						}
					}
				}
			}
		case "DaemonSet":
			if ds, err := cs.AppsV1().DaemonSets(pod.Namespace).Get(ctx, ref.Name, metav1.GetOptions{}); err == nil && ds != nil {
				chain = append(chain, ds)
			}
		case "StatefulSet":
			if sts, err := cs.AppsV1().StatefulSets(pod.Namespace).Get(ctx, ref.Name, metav1.GetOptions{}); err == nil && sts != nil {
				chain = append(chain, sts)
			}
		case "Job":
			if job, err := cs.BatchV1().Jobs(pod.Namespace).Get(ctx, ref.Name, metav1.GetOptions{}); err == nil && job != nil {
				chain = append(chain, job)
				for _, jRef := range job.OwnerReferences {
					if jRef.Kind == "CronJob" {
						if cj, cerr := cs.BatchV1().CronJobs(pod.Namespace).Get(ctx, jRef.Name, metav1.GetOptions{}); cerr == nil && cj != nil {
							chain = append(chain, cj)
						}
					}
				}
			}
		}
	}
	return chain
}

func collectRedactedConfigMetadata(ctx context.Context, client *k8s.Client, pod *corev1.Pod) []ConfigRefMetadata {
	if client == nil || pod == nil {
		return nil
	}
	cmNames := map[string]bool{}
	secNames := map[string]bool{}
	for _, v := range pod.Spec.Volumes {
		if v.ConfigMap != nil && v.ConfigMap.Name != "" {
			cmNames[v.ConfigMap.Name] = true
		}
		if v.Secret != nil && v.Secret.SecretName != "" {
			secNames[v.Secret.SecretName] = true
		}
	}
	allConts := append(append([]corev1.Container{}, pod.Spec.InitContainers...), pod.Spec.Containers...)
	for _, c := range allConts {
		for _, ef := range c.EnvFrom {
			if ef.ConfigMapRef != nil && ef.ConfigMapRef.Name != "" {
				cmNames[ef.ConfigMapRef.Name] = true
			}
			if ef.SecretRef != nil && ef.SecretRef.Name != "" {
				secNames[ef.SecretRef.Name] = true
			}
		}
		for _, e := range c.Env {
			if e.ValueFrom == nil {
				continue
			}
			if e.ValueFrom.ConfigMapKeyRef != nil && e.ValueFrom.ConfigMapKeyRef.Name != "" {
				cmNames[e.ValueFrom.ConfigMapKeyRef.Name] = true
			}
			if e.ValueFrom.SecretKeyRef != nil && e.ValueFrom.SecretKeyRef.Name != "" {
				secNames[e.ValueFrom.SecretKeyRef.Name] = true
			}
		}
	}

	cs := client.Clientset()
	var out []ConfigRefMetadata

	sortedKeys := func(m map[string]bool) []string {
		ks := make([]string, 0, len(m))
		for k := range m {
			ks = append(ks, k)
		}
		sort.Strings(ks)
		return ks
	}

	for _, name := range sortedKeys(cmNames) {
		entry := ConfigRefMetadata{Kind: "ConfigMap", Namespace: pod.Namespace, Name: name, Redacted: true}
		cm, err := cs.CoreV1().ConfigMaps(pod.Namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			entry.FetchError = err.Error()
		} else {
			entry.KeyHashes = make(map[string]ConfigKeyMD, len(cm.Data)+len(cm.BinaryData))
			for k, v := range cm.Data {
				sum := sha256.Sum256([]byte(v))
				entry.KeyHashes[k] = ConfigKeyMD{ByteLength: len(v), SHA256: hex.EncodeToString(sum[:])}
			}
			for k, v := range cm.BinaryData {
				sum := sha256.Sum256(v)
				entry.KeyHashes[k] = ConfigKeyMD{ByteLength: len(v), SHA256: hex.EncodeToString(sum[:])}
			}
		}
		out = append(out, entry)
	}

	for _, name := range sortedKeys(secNames) {
		entry := ConfigRefMetadata{Kind: "Secret", Namespace: pod.Namespace, Name: name, Redacted: true}
		sec, err := cs.CoreV1().Secrets(pod.Namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			entry.FetchError = err.Error()
		} else {
			entry.KeyHashes = make(map[string]ConfigKeyMD, len(sec.Data))
			for k, v := range sec.Data {
				// NEVER write raw Secret values to disk — hash only!
				sum := sha256.Sum256(v)
				entry.KeyHashes[k] = ConfigKeyMD{ByteLength: len(v), SHA256: hex.EncodeToString(sum[:])}
			}
		}
		out = append(out, entry)
	}
	return out
}

// collectOverlayFSDiff uses a read-only /host node probe to locate the Pod's container(s) via /proc/*/cgroup
// and parse /proc/<pid>/mountinfo for OverlayFS upperdir= (zero docker/crictl CLI dependency!),
// returning modified file paths, permissions, sizes, mtimes, and SHA256 digests.
func collectOverlayFSDiff(ctx context.Context, client *k8s.Client, pod *corev1.Pod, probeNS, probeImg string) ([]FSDiffEntry, error) {
	if pod == nil || pod.Spec.NodeName == "" {
		return nil, fmt.Errorf("pod has no scheduled nodeName")
	}
	var cidPairs []string
	for _, st := range pod.Status.ContainerStatuses {
		cid := normalizeContainerID(st.ContainerID)
		if len(cid) >= 12 {
			cidPairs = append(cidPairs, st.Name+"="+cid)
		}
	}
	if len(cidPairs) == 0 {
		return nil, fmt.Errorf("pod has no running containerIDs")
	}

	script := buildOverlayFSDiffScript(cidPairs)
	stdout, err := client.RunNodeProbePod(ctx, pod.Spec.NodeName, probeNS, probeImg, []string{"/bin/sh", "-c", script})
	if err != nil {
		return nil, err
	}
	return ParseOverlayFSDiffOutput(stdout), nil
}

// buildOverlayFSDiffScript constructs a read-only POSIX script that resolves OverlayFS upperdir
// directly from /proc/<pid>/mountinfo for each containerID (works across containerd, CRI-O, and Docker).
func buildOverlayFSDiffScript(containerIDPairs []string) string {
	var b strings.Builder
	b.WriteString("set +e\n")
	for _, pair := range containerIDPairs {
		parts := strings.SplitN(pair, "=", 2)
		if len(parts) != 2 {
			continue
		}
		cname := safeFileName(parts[0])
		cid := parts[1]
		if len(cid) > 64 {
			cid = cid[:64]
		}
		// Validate cid is strictly hex
		validHex := true
		for _, r := range cid {
			if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
				validHex = false
				break
			}
		}
		if !validHex || len(cid) < 12 {
			continue
		}
		b.WriteString(fmt.Sprintf(`target_pid=""
for p in /proc/[0-9]*; do
  [ -r "$p/cgroup" ] || continue
  if grep -q '%s' "$p/cgroup" 2>/dev/null; then
    target_pid="${p##*/}"
    break
  fi
done
if [ -n "$target_pid" ] && [ -r "/proc/$target_pid/mountinfo" ]; then
  upper=$(grep 'overlay' "/proc/$target_pid/mountinfo" 2>/dev/null | tr ',' '\n' | grep '^upperdir=' | head -n 1 | sed 's/^upperdir=//')
  if [ -n "$upper" ] && [ -d "/host$upper" ]; then
    clean_upper=$(printf '%%s' "$upper" | tr '\r\n|' '   ')
    find "/host$upper" -maxdepth 6 -type f 2>/dev/null | head -n 200 | while IFS= read -r fp; do
      rel="${fp#/host$upper}"
      clean_rel=$(printf '%%s' "$rel" | tr '\r\n|' '   ')
      sum=""
      if command -v sha256sum >/dev/null 2>&1; then
        sum=$(sha256sum "$fp" 2>/dev/null | cut -d' ' -f1)
      fi
      meta=$(ls -ld -- "$fp" 2>/dev/null)
      set -f
      set -- $meta
      set +f
      printf 'FSDIFF|%%s|%%s|%%s|%%s|%%s|%%s|%%s\n' '%s' '%s' "$clean_upper" "$clean_rel" "$1" "$5" "$sum"
    done
  fi
fi
`, cid, cname, cid))
	}
	return b.String()
}

// ParseOverlayFSDiffOutput parses FSDIFF lines emitted by buildOverlayFSDiffScript.
func ParseOverlayFSDiffOutput(raw string) []FSDiffEntry {
	var out []FSDiffEntry
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "FSDIFF|") {
			continue
		}
		parts := strings.SplitN(line, "|", 8)
		if len(parts) < 8 {
			continue
		}
		out = append(out, FSDiffEntry{
			Container:   parts[1],
			ContainerID: parts[2],
			UpperDir:    parts[3],
			Path:        parts[4],
			Mode:        parts[5],
			Size:        parts[6],
			SHA256:      parts[7],
		})
	}
	return out
}

func collectAllContainerNames(pod *corev1.Pod) []string {
	names := make([]string, 0, len(pod.Spec.Containers)+len(pod.Spec.InitContainers)+len(pod.Spec.EphemeralContainers))
	seen := make(map[string]bool)
	add := func(name string) {
		if name != "" && !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	for _, c := range pod.Spec.Containers {
		add(c.Name)
	}
	for _, c := range pod.Spec.InitContainers {
		add(c.Name)
	}
	for _, c := range pod.Spec.EphemeralContainers {
		add(c.Name)
	}
	return names
}

func currentCollectorIdentity() string {
	uname := "unknown"
	if u, err := user.Current(); err == nil && u != nil && u.Username != "" {
		uname = u.Username
	}
	host, _ := os.Hostname()
	if host != "" {
		return uname + "@" + host
	}
	return uname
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
