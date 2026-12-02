package ir

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k666s/internal/k8s"
)

// EBPFEvent represents one real-time event captured during a short CO-RE eBPF node observation window
// (exec, tcp, dns, open, or probe status/preflight diagnostics).
type EBPFEvent struct {
	Type         string    `json:"type"` // "exec", "tcp", "dns", "open", "status"
	Timestamp    time.Time `json:"timestamp,omitempty"`
	PID          uint32    `json:"pid,omitempty"`
	PPID         uint32    `json:"ppid,omitempty"`
	UID          uint32    `json:"uid,omitempty"`
	Comm         string    `json:"comm,omitempty"`
	Exe          string    `json:"exe,omitempty"`
	Cmdline      string    `json:"cmdline,omitempty"`
	Cgroup       string    `json:"cgroup,omitempty"`
	ContainerID  string    `json:"containerID,omitempty"`
	PodRef       string    `json:"podRef,omitempty"` // enriched client-side in k666s!
	Proto        string    `json:"proto,omitempty"`
	SrcIP        string    `json:"srcIP,omitempty"`
	SrcPort      int       `json:"srcPort,omitempty"`
	DstIP        string    `json:"dstIP,omitempty"`
	DstPort      int       `json:"dstPort,omitempty"`
	Domain       string    `json:"domain,omitempty"`
	QType        string    `json:"qtype,omitempty"`
	Path         string    `json:"path,omitempty"`
	Flags        string    `json:"flags,omitempty"`
	Mode         string    `json:"mode,omitempty"`
	BTFAvailable *bool     `json:"btfAvailable,omitempty"`
	Warning      string    `json:"warning,omitempty"`
	Error        string    `json:"error,omitempty"`
}

var kernelVerRe = regexp.MustCompile(`^(\d+)\.(\d+)`)

// CheckEBPFKernelSupport verifies whether a Linux kernel version string supports CO-RE BTF + CAP_BPF (>= 5.8).
func CheckEBPFKernelSupport(kernelVersion string) (bool, string) {
	kv := strings.TrimSpace(kernelVersion)
	if kv == "" {
		// Unknown kernel version: allow probe to perform in-container /sys/kernel/btf/vmlinux check
		return true, ""
	}
	m := kernelVerRe.FindStringSubmatch(kv)
	if len(m) < 3 {
		return true, ""
	}
	major, err1 := strconv.Atoi(m[1])
	minor, err2 := strconv.Atoi(m[2])
	if err1 != nil || err2 != nil {
		return true, ""
	}
	if major > 5 || (major == 5 && minor >= 8) {
		return true, ""
	}
	return false, fmt.Sprintf("node kernel %s is older than minimum 5.8 required for CO-RE eBPF + CAP_BPF", kv)
}

// ParseEBPFStream parses newline-delimited JSON (NDJSON) output from k666s-ebpf-probe.
// Returns captured events and a non-empty btfOrProbeErr if the probe reported BTF/kernel unavailability.
func ParseEBPFStream(raw string) ([]EBPFEvent, string) {
	events, btfErr, _ := ParseEBPFStreamWithWarnings(raw)
	return events, btfErr
}

// ParseEBPFStreamWithWarnings parses NDJSON output from k666s-ebpf-probe and also returns any
// non-fatal status warnings (e.g. proc-poll fallback mode or partial hook attachment).
func ParseEBPFStreamWithWarnings(raw string) ([]EBPFEvent, string, []string) {
	var events []EBPFEvent
	var btfErr string
	var warnings []string
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] != '{' {
			continue
		}
		var ev EBPFEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			continue
		}
		if ev.Type == "status" {
			if ev.BTFAvailable != nil && !*ev.BTFAvailable {
				if ev.Error != "" {
					btfErr = ev.Error
				} else {
					btfErr = "BTF unavailable (/sys/kernel/btf/vmlinux missing or unreadable)"
				}
			} else if ev.Error != "" {
				btfErr = ev.Error
			} else if ev.Warning != "" {
				warnings = append(warnings, ev.Warning)
			}
			continue
		}
		if ev.ContainerID == "" && ev.Cgroup != "" {
			ev.ContainerID = ExtractContainerIDFromCgroup(ev.Cgroup)
		}
		if ev.Timestamp.IsZero() {
			ev.Timestamp = time.Now().UTC()
		}
		events = append(events, ev)
	}
	return events, btfErr, warnings
}

// ApplyEBPFEventsToResult enriches captured CO-RE eBPF events with client-side Kubernetes Pod metadata
// (requiring zero APIServer RBAC inside the eBPF probe pod) and feeds exec/tcp/dns/open events into
// RuntimeTargetResult for unified Falco/Tracee runtime + IOC detection.
func ApplyEBPFEventsToResult(res *RuntimeTargetResult, events []EBPFEvent, pods []corev1.Pod) {
	if res == nil {
		return
	}
	cidIdx := BuildContainerIDIndex(pods)
	procByPID := make(map[string]int)
	for i := range res.Processes {
		procByPID[res.Processes[i].PID] = i
	}

	resolvePodRef := func(cid, cgroup string) string {
		norm := normalizeContainerID(cid)
		if norm == "" && cgroup != "" {
			norm = ExtractContainerIDFromCgroup(cgroup)
		}
		if norm == "" {
			return "[Host]"
		}
		if info, ok := cidIdx[norm]; ok {
			return info.FormatPodRef()
		}
		if len(norm) >= 12 {
			if info, ok := cidIdx[norm[:12]]; ok {
				return info.FormatPodRef()
			}
		}
		return "[Container:" + norm[:minIntLocal(len(norm), 12)] + "]"
	}

	seenDNS := make(map[string]bool)
	for i := range events {
		ev := &events[i]
		ev.PodRef = resolvePodRef(ev.ContainerID, ev.Cgroup)
		pidStr := strconv.FormatUint(uint64(ev.PID), 10)
		ppidStr := strconv.FormatUint(uint64(ev.PPID), 10)
		uidStr := strconv.FormatUint(uint64(ev.UID), 10)

		switch ev.Type {
		case "exec":
			cmd := ev.Cmdline
			if cmd == "" {
				cmd = ev.Comm
			}
			exe := ev.Exe
			if exe == "" {
				exe = ev.Comm
			}
			entry := ProcEntry{
				PID:         pidStr,
				PPID:        ppidStr,
				UID:         uidStr,
				Exe:         exe,
				Cmdline:     cmd,
				Deleted:     strings.Contains(exe, "(deleted)"),
				MemFD:       isMemFDPath(exe) || isMemFDPath(cmd),
				Cgroup:      ev.Cgroup,
				ContainerID: ev.ContainerID,
				PodRef:      ev.PodRef,
			}
			if idx, exists := procByPID[pidStr]; exists {
				res.Processes[idx] = entry
			} else {
				procByPID[pidStr] = len(res.Processes)
				res.Processes = append(res.Processes, entry)
			}

		case "tcp":
			proto := ev.Proto
			if proto == "" {
				proto = "tcp"
			}
			res.Connections = append(res.Connections, NetConn{
				Proto:      proto,
				LocalIP:    ev.SrcIP,
				LocalPort:  ev.SrcPort,
				RemoteIP:   ev.DstIP,
				RemotePort: ev.DstPort,
				State:      "SYN_SENT",
				External:   isExternalIP(ev.DstIP),
				PID:        pidStr,
				Process:    ev.Comm,
				PodRef:     ev.PodRef,
			})

		case "dns":
			dom := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(ev.Domain)), ".")
			if dom != "" {
				label := fmt.Sprintf("%s (pid=%s %s %s)", dom, pidStr, ev.Comm, ev.PodRef)
				if !seenDNS[label] {
					seenDNS[label] = true
					res.DNSQueries = append(res.DNSQueries, label)
				}
			}

		case "open":
			if ev.Path != "" {
				idx, exists := procByPID[pidStr]
				if !exists {
					idx = len(res.Processes)
					procByPID[pidStr] = idx
					res.Processes = append(res.Processes, ProcEntry{
						PID:         pidStr,
						PPID:        ppidStr,
						UID:         uidStr,
						Exe:         ev.Comm,
						Cmdline:     ev.Comm,
						Cgroup:      ev.Cgroup,
						ContainerID: ev.ContainerID,
						PodRef:      ev.PodRef,
					})
				}
				res.Processes[idx].OpenSensitiveFiles = appendUnique(res.Processes[idx].OpenSensitiveFiles, ev.Path)
				if isMemFDPath(ev.Path) {
					res.Processes[idx].MemFD = true
				}
			}
		}
	}
	res.EBPFEvents = events
}

// EBPFEventsToTimeline converts real-time eBPF window captures into correlated TimelineEvents.
func EBPFEventsToTimeline(cluster, nodeName string, events []EBPFEvent) []TimelineEvent {
	if len(events) == 0 {
		return nil
	}
	out := make([]TimelineEvent, 0, len(events))
	for _, ev := range events {
		sev := SeverityInfo
		var detail, mitre string
		switch ev.Type {
		case "exec":
			detail = fmt.Sprintf("%s pid=%d ppid=%d exe=%s cmd=%s", ev.PodRef, ev.PID, ev.PPID, ev.Exe, truncateEvidence(ev.Cmdline, 120))
			sev = SeverityLow
		case "tcp":
			detail = fmt.Sprintf("%s pid=%d(%s) %s:%d -> %s:%d", ev.PodRef, ev.PID, ev.Comm, ev.SrcIP, ev.SrcPort, ev.DstIP, ev.DstPort)
			if isExternalIP(ev.DstIP) {
				sev = SeverityMedium
			}
		case "dns":
			detail = fmt.Sprintf("%s pid=%d(%s) DNS %s (%s)", ev.PodRef, ev.PID, ev.Comm, ev.Domain, ev.QType)
			sev = SeverityLow
		case "open":
			detail = fmt.Sprintf("%s pid=%d(%s) opened %s", ev.PodRef, ev.PID, ev.Comm, ev.Path)
			if strings.Contains(ev.Path, "serviceaccount/token") || strings.Contains(ev.Path, "ld.so.preload") || strings.Contains(ev.Path, "/etc/shadow") {
				sev = SeverityHigh
				mitre = "T1528 / T1552 Sensitive File Open"
			}
		default:
			continue
		}
		out = append(out, TimelineEvent{
			Time:        ev.Timestamp,
			Cluster:     cluster,
			Source:      "eBPF",
			Kind:        k8s.KindNodes,
			Name:        nodeName,
			Action:      "ebpf:" + ev.Type,
			Severity:    sev,
			SeverityStr: sev.String(),
			Detail:      detail,
			MITRE:       mitre,
			Tags:        []string{"ebpf", ev.Type},
		})
	}
	return out
}
