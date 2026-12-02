package ir

import (
	"encoding/hex"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"k666s/internal/k8s"
)

const (
	markerProcs       = "===K666S_PROCS==="
	markerTCP4        = "===K666S_TCP4==="
	markerTCP6        = "===K666S_TCP6==="
	markerFiles       = "===K666S_FILES==="
	markerPersistence = "===K666S_PERSIST==="
	markerCustomPaths = "===K666S_CUSTOM==="
)

var (
	suspiciousRemotePorts = map[int]string{
		3333:  "Mining pool / stratum port",
		4444:  "Metasploit / reverse shell default port",
		5555:  "Common backdoor / mining port",
		6666:  "Common IRC / C2 port",
		6667:  "IRC C2 port",
		7777:  "Common C2 / mining port",
		9001:  "Tor / common reverse shell port",
		14433: "Mining pool TLS port",
		14444: "Mining pool stratum port",
		45700: "Mining pool port",
	}

	tcpStateNames = map[string]string{
		"01": "ESTABLISHED",
		"02": "SYN_SENT",
		"03": "SYN_RECV",
		"04": "FIN_WAIT1",
		"05": "FIN_WAIT2",
		"06": "TIME_WAIT",
		"07": "CLOSE",
		"08": "CLOSE_WAIT",
		"09": "LAST_ACK",
		"0A": "LISTEN",
		"0B": "CLOSING",
	}
)

// ParseProcNetTCP parses Linux /proc/net/tcp or /proc/net/tcp6 content in pure Go.
func ParseProcNetTCP(raw string, isV6 bool) []NetConn {
	var out []NetConn
	proto := "tcp"
	if isV6 {
		proto = "tcp6"
	}
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 4 || fields[0] == "sl" {
			continue
		}
		lip, lport, ok1 := decodeHexAddrPort(fields[1], isV6)
		rip, rport, ok2 := decodeHexAddrPort(fields[2], isV6)
		if !ok1 || !ok2 {
			continue
		}
		stHex := strings.ToUpper(fields[3])
		stName := tcpStateNames[stHex]
		if stName == "" {
			stName = stHex
		}
		ext := false
		if stName == "ESTABLISHED" || stName == "SYN_SENT" {
			ext = isExternalIP(rip)
		}
		out = append(out, NetConn{
			Proto:      proto,
			LocalIP:    lip,
			LocalPort:  lport,
			RemoteIP:   rip,
			RemotePort: rport,
			State:      stName,
			External:   ext,
		})
	}
	return out
}

func decodeHexAddrPort(token string, isV6 bool) (string, int, bool) {
	parts := strings.Split(token, ":")
	if len(parts) != 2 {
		return "", 0, false
	}
	port64, err := strconv.ParseInt(parts[1], 16, 32)
	if err != nil {
		return "", 0, false
	}
	addrHex := parts[0]
	if !isV6 {
		if len(addrHex) != 8 {
			return "", 0, false
		}
		b, err := hex.DecodeString(addrHex)
		if err != nil || len(b) != 4 {
			return "", 0, false
		}
		// Linux /proc/net/tcp stores IPv4 in little-endian byte order on x86/arm64.
		ip := net.IPv4(b[3], b[2], b[1], b[0])
		return ip.String(), int(port64), true
	}

	if len(addrHex) != 32 {
		return "", 0, false
	}
	b, err := hex.DecodeString(addrHex)
	if err != nil || len(b) != 16 {
		return "", 0, false
	}
	// Linux /proc/net/tcp6 stores four 32-bit little-endian words.
	ipBytes := make(net.IP, 16)
	for word := 0; word < 4; word++ {
		off := word * 4
		ipBytes[off+0] = b[off+3]
		ipBytes[off+1] = b[off+2]
		ipBytes[off+2] = b[off+1]
		ipBytes[off+3] = b[off+0]
	}
	return ipBytes.String(), int(port64), true
}

func isExternalIP(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsPrivate() {
		return false
	}
	// Exclude CGNAT 100.64.0.0/10
	if ip4 := ip.To4(); ip4 != nil {
		if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
			return false
		}
	}
	return true
}

// ParseCollectorOutput parses the delimited forensic snapshot returned by pod_hunter or node_hunter.
func ParseCollectorOutput(raw string) (procs []ProcEntry, conns []NetConn, files []string, persist []string) {
	section := ""
	var tcp4Lines, tcp6Lines []string

	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimRight(line, "\r")
		switch trimmed {
		case markerProcs, markerTCP4, markerTCP6, markerFiles, markerPersistence, markerCustomPaths:
			section = trimmed
			continue
		}
		if strings.TrimSpace(trimmed) == "" {
			continue
		}
		switch section {
		case markerProcs:
			// Format: pid|ppid|uid|exe|cmdline
			parts := strings.SplitN(trimmed, "|", 5)
			if len(parts) < 5 {
				continue
			}
			exe := strings.TrimSpace(parts[3])
			cmd := strings.TrimSpace(parts[4])
			// Ignore the transient collector shell itself
			if strings.Contains(cmd, markerProcs) || strings.Contains(cmd, "K666S_PROCS") {
				continue
			}
			deleted := strings.Contains(exe, "(deleted)")
			procs = append(procs, ProcEntry{
				PID:     strings.TrimSpace(parts[0]),
				PPID:    strings.TrimSpace(parts[1]),
				UID:     strings.TrimSpace(parts[2]),
				Exe:     exe,
				Cmdline: cmd,
				Deleted: deleted,
			})
		case markerTCP4:
			tcp4Lines = append(tcp4Lines, trimmed)
		case markerTCP6:
			tcp6Lines = append(tcp6Lines, trimmed)
		case markerFiles, markerCustomPaths:
			files = append(files, strings.TrimSpace(trimmed))
		case markerPersistence:
			persist = append(persist, strings.TrimSpace(trimmed))
		}
	}

	if len(tcp4Lines) > 0 {
		conns = append(conns, ParseProcNetTCP(strings.Join(tcp4Lines, "\n"), false)...)
	}
	if len(tcp6Lines) > 0 {
		conns = append(conns, ParseProcNetTCP(strings.Join(tcp6Lines, "\n"), true)...)
	}
	return procs, conns, files, persist
}

// EvaluateRuntimeArtifacts runs heuristic intrusion detection and optional IOC matching on collected runtime data.
func EvaluateRuntimeArtifacts(res *RuntimeTargetResult, ioc *IOCQuery) []IRFinding {
	if res == nil {
		return nil
	}
	if ioc != nil {
		ioc.Compile()
	}

	kind := k8s.KindPods
	if res.TargetType == "Node" {
		kind = k8s.KindNodes
	}
	now := time.Now()
	var alerts []IRFinding

	// 1. Process analysis: deleted binaries, intrusion patterns, custom IOC keywords
	for _, p := range res.Processes {
		if p.Deleted {
			alerts = append(alerts, IRFinding{
				Cluster:     res.Cluster,
				Severity:    SeverityCritical,
				Category:    "Runtime",
				MITRE:       "T1620 Fileless / Deleted Binary Execution",
				Kind:        kind,
				Namespace:   res.Namespace,
				Name:        res.Name,
				NodeName:    res.NodeName,
				Title:       fmt.Sprintf("Running process backed by deleted binary (PID %s)", p.PID),
				Evidence:    fmt.Sprintf("target=%s pid=%s uid=%s exe=%s cmd=%s", res.TargetLabel(), p.PID, p.UID, p.Exe, truncateEvidence(p.Cmdline, 120)),
				Remediation: "Collect evidence ('B') and quarantine Pod ('Q') immediately; inspect /proc/" + p.PID + "/exe before termination",
				Timestamp:   now,
			})
		}

		combined := p.Exe + " " + p.Cmdline
		for _, pat := range suspiciousCmdPatterns {
			if pat.pattern.MatchString(combined) {
				alerts = append(alerts, IRFinding{
					Cluster:     res.Cluster,
					Severity:    pat.sev,
					Category:    "Runtime",
					MITRE:       pat.mitre,
					Kind:        kind,
					Namespace:   res.Namespace,
					Name:        res.Name,
					NodeName:    res.NodeName,
					Title:       fmt.Sprintf("Suspicious live process: %s (PID %s)", pat.label, p.PID),
					Evidence:    fmt.Sprintf("target=%s pid=%s uid=%s cmd=%s", res.TargetLabel(), p.PID, p.UID, truncateEvidence(p.Cmdline, 140)),
					Remediation: "Preserve volatile evidence ('B'), isolate workload ('Q'), and hunt peer pods/nodes",
					Timestamp:   now,
				})
				break
			}
		}

		if ioc != nil && !ioc.Empty() {
			for _, ck := range ioc.parsedRegex {
				if ck.re.MatchString(combined) {
					alerts = append(alerts, IRFinding{
						Cluster:     res.Cluster,
						Severity:    SeverityCritical,
						Category:    "IOC",
						MITRE:       "IOC Process Match",
						Kind:        kind,
						Namespace:   res.Namespace,
						Name:        res.Name,
						NodeName:    res.NodeName,
						Title:       fmt.Sprintf("IOC keyword match %q in process PID %s", ck.raw, p.PID),
						Evidence:    fmt.Sprintf("target=%s pid=%s exe=%s cmd=%s", res.TargetLabel(), p.PID, p.Exe, truncateEvidence(p.Cmdline, 140)),
						Remediation: "Confirmed IOC hit — preserve evidence and quarantine affected target",
						Timestamp:   now,
					})
					break
				}
			}
		}
	}

	// 2. Network connection analysis: mining/C2 ports, external outbound sockets, IOC IPs/ports
	for _, c := range res.Connections {
		if reason, risky := suspiciousRemotePorts[c.RemotePort]; risky && (c.State == "ESTABLISHED" || c.State == "SYN_SENT") {
			alerts = append(alerts, IRFinding{
				Cluster:     res.Cluster,
				Severity:    SeverityCritical,
				Category:    "Runtime",
				MITRE:       "T1071 Suspicious C2 / Mining Port",
				Kind:        kind,
				Namespace:   res.Namespace,
				Name:        res.Name,
				NodeName:    res.NodeName,
				Title:       fmt.Sprintf("Outbound connection to risky port %d (%s)", c.RemotePort, c.RemoteIP),
				Evidence:    fmt.Sprintf("target=%s %s %s:%d -> %s:%d [%s] (%s)", res.TargetLabel(), c.Proto, c.LocalIP, c.LocalPort, c.RemoteIP, c.RemotePort, c.State, reason),
				Remediation: "Quarantine Pod ('Q') and block remote IP " + c.RemoteIP + " at egress firewall",
				Timestamp:   now,
			})
		}

		if ioc != nil && !ioc.Empty() {
			if matchIOCIP(ioc, c.RemoteIP) || matchIOCIP(ioc, c.LocalIP) {
				alerts = append(alerts, IRFinding{
					Cluster:     res.Cluster,
					Severity:    SeverityCritical,
					Category:    "IOC",
					MITRE:       "IOC Network IP Match",
					Kind:        kind,
					Namespace:   res.Namespace,
					Name:        res.Name,
					NodeName:    res.NodeName,
					Title:       fmt.Sprintf("IOC IP hit: %s:%d -> %s:%d [%s]", c.LocalIP, c.LocalPort, c.RemoteIP, c.RemotePort, c.State),
					Evidence:    fmt.Sprintf("target=%s matched IOC IP on socket %s %s:%d -> %s:%d [%s]", res.TargetLabel(), c.Proto, c.LocalIP, c.LocalPort, c.RemoteIP, c.RemotePort, c.State),
					Remediation: "Confirmed C2/IOC network hit — preserve evidence and isolate immediately",
					Timestamp:   now,
				})
			}
			for _, port := range ioc.Ports {
				if port > 0 && (c.RemotePort == port || c.LocalPort == port) {
					alerts = append(alerts, IRFinding{
						Cluster:     res.Cluster,
						Severity:    SeverityHigh,
						Category:    "IOC",
						MITRE:       "IOC Network Port Match",
						Kind:        kind,
						Namespace:   res.Namespace,
						Name:        res.Name,
						NodeName:    res.NodeName,
						Title:       fmt.Sprintf("IOC port %d hit (%s:%d -> %s:%d)", port, c.LocalIP, c.LocalPort, c.RemoteIP, c.RemotePort),
						Evidence:    fmt.Sprintf("target=%s socket state=%s", res.TargetLabel(), c.State),
						Remediation: "Inspect process holding this socket and isolate if unauthorized",
						Timestamp:   now,
					})
					break
				}
			}
		}
	}

	// 3. Persistence & staged file indicators (/etc/ld.so.preload, /tmp executables, IOC keywords)
	for _, entry := range res.Persistence {
		if strings.Contains(entry, "ld.so.preload:") {
			alerts = append(alerts, IRFinding{
				Cluster:     res.Cluster,
				Severity:    SeverityCritical,
				Category:    "Persistence",
				MITRE:       "T1574.006 LD_PRELOAD Hijacking",
				Kind:        kind,
				Namespace:   res.Namespace,
				Name:        res.Name,
				NodeName:    res.NodeName,
				Title:       "Non-empty /etc/ld.so.preload detected",
				Evidence:    fmt.Sprintf("target=%s %s", res.TargetLabel(), truncateEvidence(entry, 160)),
				Remediation: "Classic userland rootkit persistence (e.g. libprocesshider) — isolate immediately and inspect shared library",
				Timestamp:   now,
			})
		}
	}
	for _, f := range res.Files {
		if ioc != nil && !ioc.Empty() {
			for _, ck := range ioc.parsedRegex {
				if ck.re.MatchString(f) {
					alerts = append(alerts, IRFinding{
						Cluster:     res.Cluster,
						Severity:    SeverityHigh,
						Category:    "IOC",
						MITRE:       "IOC File Match",
						Kind:        kind,
						Namespace:   res.Namespace,
						Name:        res.Name,
						NodeName:    res.NodeName,
						Title:       fmt.Sprintf("IOC keyword %q matched file entry", ck.raw),
						Evidence:    fmt.Sprintf("target=%s file=%s", res.TargetLabel(), truncateEvidence(f, 150)),
						Remediation: "Collect file hash & forensic snapshot before removing",
						Timestamp:   now,
					})
					break
				}
			}
		}
		if strings.HasPrefix(f, "FOUND_CUSTOM_PATH:") {
			alerts = append(alerts, IRFinding{
				Cluster:     res.Cluster,
				Severity:    SeverityHigh,
				Category:    "IOC",
				MITRE:       "IOC Path Match",
				Kind:        kind,
				Namespace:   res.Namespace,
				Name:        res.Name,
				NodeName:    res.NodeName,
				Title:       "IOC file path exists: " + strings.TrimPrefix(f, "FOUND_CUSTOM_PATH:"),
				Evidence:    fmt.Sprintf("target=%s path=%s", res.TargetLabel(), strings.TrimPrefix(f, "FOUND_CUSTOM_PATH:")),
				Remediation: "Inspect matched path contents and preserve evidence",
				Timestamp:   now,
			})
		}
	}

	for i := range alerts {
		alerts[i].SeverityStr = alerts[i].Severity.String()
		alerts[i].Source = "runtime"
	}
	return alerts
}

func matchIOCIP(ioc *IOCQuery, ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	for _, target := range ioc.parsedIPs {
		if target.Equal(ip) {
			return true
		}
	}
	for _, cidr := range ioc.parsedCIDRs {
		if cidr.Contains(ip) {
			return true
		}
	}
	return false
}
