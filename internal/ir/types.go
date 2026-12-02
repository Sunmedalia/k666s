package ir

import (
	"fmt"
	"net"
	"regexp"
	"strings"
	"sync"
	"time"

	"k666s/internal/ir/policy"
	"k666s/internal/k8s"
	"k666s/internal/rbac"
)

// Severity ranks Incident Response findings from Critical to Info.
type Severity int

const (
	SeverityCritical Severity = iota
	SeverityHigh
	SeverityMedium
	SeverityLow
	SeverityInfo
)

func (s Severity) String() string {
	switch s {
	case SeverityCritical:
		return "CRITICAL"
	case SeverityHigh:
		return "HIGH"
	case SeverityMedium:
		return "MEDIUM"
	case SeverityLow:
		return "LOW"
	default:
		return "INFO"
	}
}

// ParseSeverity converts a severity name to Severity.
func ParseSeverity(s string) Severity {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical", "crit":
		return SeverityCritical
	case "high":
		return SeverityHigh
	case "medium", "med":
		return SeverityMedium
	case "low":
		return SeverityLow
	default:
		return SeverityInfo
	}
}

// IRFinding represents a single security or intrusion finding mapped to MITRE ATT&CK and compliance frameworks.
type IRFinding struct {
	RuleID        string              `json:"ruleID,omitempty"`
	Cluster       string              `json:"cluster"`
	Severity      Severity            `json:"severity"`
	SeverityStr   string              `json:"severityLabel"`
	Confidence    string              `json:"confidence,omitempty"`
	Category      string              `json:"category"`
	MITRE         string              `json:"mitre"`
	Frameworks    map[string][]string `json:"frameworks,omitempty"`
	Kind          k8s.ResourceKind    `json:"kind"`
	Namespace     string              `json:"namespace,omitempty"`
	Name          string              `json:"name"`
	NodeName      string              `json:"nodeName,omitempty"`
	ContainerName string              `json:"containerName,omitempty"`
	PID           string              `json:"pid,omitempty"`
	ProcessTree   string              `json:"processTree,omitempty"`
	Title         string              `json:"title"`
	Evidence      string              `json:"evidence"`
	Remediation   string              `json:"remediation"`
	Source        string              `json:"source,omitempty"` // "runtime" for live hunt findings
	Suppressed    bool                `json:"suppressed,omitempty"`
	ExceptionName string              `json:"exceptionName,omitempty"`
	Timestamp     time.Time           `json:"timestamp,omitempty"`
}

// TargetID returns namespace/name or name for cluster-scoped resources.
func (f IRFinding) TargetID() string {
	if f.Namespace != "" {
		return f.Namespace + "/" + f.Name
	}
	return f.Name
}

// TimelineEvent represents a chronological change, audit action, or runtime alert across clusters.
type TimelineEvent struct {
	Time        time.Time        `json:"time"`
	Cluster     string           `json:"cluster"`
	Source      string           `json:"source"`
	Kind        k8s.ResourceKind `json:"kind"`
	Namespace   string           `json:"namespace,omitempty"`
	Name        string           `json:"name"`
	Action      string           `json:"action"`
	Severity    Severity         `json:"severity"`
	SeverityStr string           `json:"severityLabel"`
	Detail      string           `json:"detail"`
	Actor       string           `json:"actor,omitempty"`
	SourceIP    string           `json:"sourceIP,omitempty"`
	UserAgent   string           `json:"userAgent,omitempty"`
	Verb        string           `json:"verb,omitempty"`
	StatusCode  int              `json:"statusCode,omitempty"`
	AuditID     string           `json:"auditID,omitempty"`
	MITRE       string           `json:"mitre,omitempty"`
	Tags        []string         `json:"tags,omitempty"`
}

// TargetID returns namespace/name or name.
func (e TimelineEvent) TargetID() string {
	if e.Namespace != "" {
		return e.Namespace + "/" + e.Name
	}
	return e.Name
}

// NodeRisk summarizes API-level security exposure for a single Node.
type NodeRisk struct {
	Cluster        string   `json:"cluster"`
	NodeName       string   `json:"nodeName"`
	InternalIP     string   `json:"internalIP"`
	OSImage        string   `json:"osImage"`
	KubeletVersion string   `json:"kubeletVersion"`
	Runtime        string   `json:"runtime"`
	Cordoned       bool     `json:"cordoned"`
	TotalPods      int      `json:"totalPods"`
	PrivilegedPods int      `json:"privilegedPods"`
	HostPathPods   int      `json:"hostPathPods"`
	HostNSProcs    int      `json:"hostNSPods"`
	StaticPods     int      `json:"staticPods"`
	RogueStatics   int      `json:"rogueStaticPods"`
	RiskLevel      Severity `json:"riskLevel"`
	RiskSummary    string   `json:"riskSummary"`
}

// QuarantinedPod tracks a Pod currently isolated by k666s IR.
type QuarantinedPod struct {
	Cluster       string `json:"cluster"`
	Namespace     string `json:"namespace"`
	Name          string `json:"name"`
	NodeName      string `json:"nodeName"`
	QuarantinedAt string `json:"quarantinedAt"`
	Phase         string `json:"phase"`
}

type compiledKeyword struct {
	raw string
	re  *regexp.Regexp
}

// IOCQuery defines analyst-supplied indicators of compromise for runtime sweeps.
// Supports both inline CLI flags and offline YAML/JSON IOC threat intelligence bundles.
type IOCQuery struct {
	IPs      []string `json:"ips,omitempty" yaml:"ips,omitempty"`
	CIDRs    []string `json:"cidrs,omitempty" yaml:"cidrs,omitempty"`
	Domains  []string `json:"domains,omitempty" yaml:"domains,omitempty"`
	Keywords []string `json:"keywords,omitempty" yaml:"keywords,omitempty"`
	Ports    []int    `json:"ports,omitempty" yaml:"ports,omitempty"`
	Paths    []string `json:"paths,omitempty" yaml:"paths,omitempty"`
	SHA256s  []string `json:"sha256s,omitempty" yaml:"sha256s,omitempty"`

	compileOnce   sync.Once
	parsedCIDRs   []*net.IPNet
	parsedIPs     []net.IP
	parsedRegex   []compiledKeyword
	parsedDomains []string
	parsedSHA256  map[string]bool
}

// Compile pre-parses CIDRs, IPs, domains, SHA256s, and optional regexes in an IOCQuery safely once.
func (q *IOCQuery) Compile() {
	if q == nil {
		return
	}
	q.compileOnce.Do(func() {
		addIPOrCIDR := func(raw string) {
			raw = strings.TrimSpace(raw)
			if raw == "" {
				return
			}
			if strings.Contains(raw, "/") {
				if _, cidr, err := net.ParseCIDR(raw); err == nil {
					q.parsedCIDRs = append(q.parsedCIDRs, cidr)
				}
			} else if ip := net.ParseIP(raw); ip != nil {
				q.parsedIPs = append(q.parsedIPs, ip)
			}
		}
		for _, raw := range q.IPs {
			addIPOrCIDR(raw)
		}
		for _, raw := range q.CIDRs {
			addIPOrCIDR(raw)
		}
		for _, dom := range q.Domains {
			d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(dom), "."))
			if d != "" {
				q.parsedDomains = append(q.parsedDomains, d)
			}
		}
		for _, kw := range q.Keywords {
			kw = strings.TrimSpace(kw)
			if kw == "" {
				continue
			}
			re, err := regexp.Compile("(?i)" + kw)
			if err != nil {
				// Fallback to literal substring matching when user enters regex metacharacters
				re, err = regexp.Compile("(?i)" + regexp.QuoteMeta(kw))
			}
			if err == nil {
				q.parsedRegex = append(q.parsedRegex, compiledKeyword{raw: kw, re: re})
			}
		}
		if len(q.SHA256s) > 0 {
			q.parsedSHA256 = make(map[string]bool, len(q.SHA256s))
			for _, h := range q.SHA256s {
				lh := strings.ToLower(strings.TrimSpace(h))
				if lh != "" {
					q.parsedSHA256[lh] = true
				}
			}
		}
	})
}

// Empty returns true when no custom IOC criteria are set.
func (q *IOCQuery) Empty() bool {
	if q == nil {
		return true
	}
	return len(q.IPs) == 0 && len(q.CIDRs) == 0 && len(q.Domains) == 0 &&
		len(q.Keywords) == 0 && len(q.Ports) == 0 && len(q.Paths) == 0 && len(q.SHA256s) == 0
}

// ProcEntry holds parsed /proc process metadata from a container or node.
type ProcEntry struct {
	PID                string   `json:"pid"`
	PPID               string   `json:"ppid"`
	UID                string   `json:"uid"`
	Exe                string   `json:"exe"`
	Cmdline            string   `json:"cmdline"`
	Deleted            bool     `json:"deleted"`
	MemFD              bool     `json:"memfd,omitempty"`
	CapEff             string   `json:"capEff,omitempty"`
	CapEffNames        []string `json:"capEffNames,omitempty"`
	NoNewPrivs         string   `json:"noNewPrivs,omitempty"`
	Seccomp            string   `json:"seccomp,omitempty"`
	Cgroup             string   `json:"cgroup,omitempty"`
	ContainerID        string   `json:"containerID,omitempty"`
	PodRef             string   `json:"podRef,omitempty"`
	AncestorChain      string   `json:"ancestorChain,omitempty"`
	OpenSockets        []string `json:"openSockets,omitempty"`
	OpenSensitiveFiles []string `json:"openSensitiveFiles,omitempty"`
	SuspiciousEnv      []string `json:"suspiciousEnv,omitempty"`
}

// NetConn holds a decoded Linux TCP/UDP/RAW socket entry from /proc/net/*.
type NetConn struct {
	Proto      string `json:"proto"`
	LocalIP    string `json:"localIP"`
	LocalPort  int    `json:"localPort"`
	RemoteIP   string `json:"remoteIP"`
	RemotePort int    `json:"remotePort"`
	State      string `json:"state"`
	External   bool   `json:"external"`
	Inode      string `json:"inode,omitempty"`
	PID        string `json:"pid,omitempty"`
	Process    string `json:"process,omitempty"`
	PodRef     string `json:"podRef,omitempty"`
}

// RuntimeTargetResult captures the live forensic output for one Pod container or Node.
type RuntimeTargetResult struct {
	Cluster           string            `json:"cluster"`
	TargetType        string            `json:"targetType"` // "Pod" or "Node"
	Namespace         string            `json:"namespace,omitempty"`
	Name              string            `json:"name"`
	Container         string            `json:"container,omitempty"`
	NodeName          string            `json:"nodeName,omitempty"`
	CollectionMode    string            `json:"collectionMode,omitempty"` // "exec", "ephemeral", "node-static", "node-ebpf"
	DegradationReason string            `json:"degradationReason,omitempty"`
	Status            string            `json:"status"` // "OK", "ALERTS (N)", "Skipped (no /bin/sh)", "Error"
	Error             string            `json:"error,omitempty"`
	DurationMs        int64             `json:"durationMs"`
	Processes         []ProcEntry       `json:"processes,omitempty"`
	Connections       []NetConn         `json:"connections,omitempty"`
	Files             []string          `json:"files,omitempty"`
	FileHashes        map[string]string `json:"fileHashes,omitempty"`
	Persistence       []string          `json:"persistence,omitempty"`
	KernelModules     []string          `json:"kernelModules,omitempty"`
	DNSQueries        []string          `json:"dnsQueries,omitempty"`
	EBPFEvents        []EBPFEvent       `json:"ebpfEvents,omitempty"`
	Alerts            []IRFinding       `json:"alerts,omitempty"`
}

// TargetLabel returns a readable identifier for display.
func (r RuntimeTargetResult) TargetLabel() string {
	if r.TargetType == "Node" {
		return "node/" + r.Name
	}
	base := r.Namespace + "/" + r.Name
	if r.Container != "" {
		return base + " (" + r.Container + ")"
	}
	return base
}

// ClusterStatus summarizes connectivity and finding counts for one cluster.
type ClusterStatus struct {
	Cluster       string `json:"cluster"`
	ServerVersion string `json:"serverVersion"`
	Nodes         int    `json:"nodes"`
	Pods          int    `json:"pods"`
	Critical      int    `json:"critical"`
	High          int    `json:"high"`
	Medium        int    `json:"medium"`
	Low           int    `json:"low"`
	Error         string `json:"error,omitempty"`
}

// MultiIRReport aggregates all control-plane findings, compliance scores, timeline events, node risks, RBAC attack paths, and runtime hunts.
type MultiIRReport struct {
	GeneratedAt     time.Time               `json:"generatedAt"`
	Namespace       string                  `json:"namespace"`
	Window          time.Duration           `json:"window"`
	Clusters        []ClusterStatus         `json:"clusters"`
	Findings        []IRFinding             `json:"findings"`
	Compliance      []policy.FrameworkScore `json:"compliance,omitempty"`
	SuppressedCount int                     `json:"suppressedCount,omitempty"`
	Timeline        []TimelineEvent         `json:"timeline"`
	NodeRisks       []NodeRisk              `json:"nodeRisks"`
	QuarantinedPods []QuarantinedPod        `json:"quarantinedPods"`
	RuntimeResults  []RuntimeTargetResult   `json:"runtimeResults,omitempty"`
	AttackPaths     []*rbac.AttackPath      `json:"attackPaths,omitempty"`
	PodBlastRadius  map[string]string       `json:"podBlastRadius,omitempty"` // "ns/pod" or "cluster/ns/pod" -> concise blast radius summary
	Warnings        []string                `json:"warnings,omitempty"`
	CriticalCount   int                     `json:"criticalCount"`
	HighCount       int                     `json:"highCount"`
	MediumCount     int                     `json:"mediumCount"`
	LowCount        int                     `json:"lowCount"`
	InfoCount       int                     `json:"infoCount"`
}

// Summary returns a concise English status string for TUI headers and CLI banners.
func (r *MultiIRReport) Summary() string {
	if r == nil {
		return "No IR scan executed yet"
	}
	if len(r.Findings) == 0 {
		return fmt.Sprintf("Clean (%d cluster(s) scanned, 0 security findings)", len(r.Clusters))
	}
	return fmt.Sprintf("Found %d finding(s) across %d cluster(s) [CRIT:%d HIGH:%d MED:%d LOW:%d]",
		len(r.Findings), len(r.Clusters), r.CriticalCount, r.HighCount, r.MediumCount, r.LowCount)
}
