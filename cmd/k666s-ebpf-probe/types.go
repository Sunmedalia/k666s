package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"
)

// Event is the NDJSON telemetry schema consumed by k666s internal/ir/ebpf.go.
// Notice the probe has ZERO Kubernetes APIServer credentials (AutomountServiceAccountToken=false);
// it emits raw cgroup/containerID so k666s enriches Pod metadata client-side.
type Event struct {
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

var cid64Re = regexp.MustCompile(`(?:cri-containerd-|docker-|crio-|containerd-)?([0-9a-f]{64})(?:\.scope)?`)

func extractContainerID(cgroup string) string {
	m := cid64Re.FindStringSubmatch(strings.ToLower(cgroup))
	if len(m) >= 2 {
		return m[1]
	}
	return ""
}

func checkBTFAvailable(btfPath string) (bool, string) {
	if strings.TrimSpace(btfPath) == "" {
		btfPath = "/sys/kernel/btf/vmlinux"
	}
	info, err := os.Stat(btfPath)
	if err != nil {
		return false, fmt.Sprintf("CO-RE BTF unavailable at %s: %v", btfPath, err)
	}
	if info.IsDir() || info.Size() == 0 {
		return false, fmt.Sprintf("CO-RE BTF file invalid at %s", btfPath)
	}
	f, err := os.Open(btfPath)
	if err != nil {
		return false, fmt.Sprintf("CO-RE BTF unreadable at %s: %v", btfPath, err)
	}
	_ = f.Close()
	return true, ""
}

func emitEvent(w io.Writer, ev Event) error {
	if ev.Timestamp.IsZero() && ev.Type != "status" {
		ev.Timestamp = time.Now().UTC()
	}
	b, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "%s\n", b)
	return err
}

// parseDNSQueryName decodes a standard RFC 1035 DNS wire-format QNAME starting at payload[12:].
func parseDNSQueryName(udpPayload []byte) (string, string) {
	if len(udpPayload) < 17 {
		return "", ""
	}
	// Check QR bit == 0 (standard query)
	if (udpPayload[2] & 0x80) != 0 {
		return "", ""
	}
	pos := 12
	var labels []string
	for pos < len(udpPayload) {
		l := int(udpPayload[pos])
		if l == 0 {
			pos++
			break
		}
		// Reject compression pointers or malformed lengths
		if l > 63 || pos+1+l > len(udpPayload) {
			return "", ""
		}
		labels = append(labels, string(udpPayload[pos+1:pos+1+l]))
		pos += 1 + l
		if len(labels) > 32 {
			return "", ""
		}
	}
	if len(labels) == 0 {
		return "", ""
	}
	qtype := ""
	if pos+2 <= len(udpPayload) {
		qt := uint16(udpPayload[pos])<<8 | uint16(udpPayload[pos+1])
		switch qt {
		case 1:
			qtype = "A"
		case 28:
			qtype = "AAAA"
		case 16:
			qtype = "TXT"
		case 5:
			qtype = "CNAME"
		case 33:
			qtype = "SRV"
		default:
			qtype = fmt.Sprintf("TYPE%d", qt)
		}
	}
	return strings.ToLower(strings.Join(labels, ".")), qtype
}

func isSensitiveOpenPath(p string) bool {
	lower := strings.ToLower(p)
	for _, needle := range []string{
		"serviceaccount/token",
		"/etc/ld.so.preload",
		"/etc/shadow",
		"/etc/kubernetes/manifests",
		"/etc/kubernetes/admin.conf",
		"/root/.ssh/authorized_keys",
		"memfd:",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}
