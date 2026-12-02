package ir

import (
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"sigs.k8s.io/yaml"
	"k666s/internal/ir/policy"
	"k666s/internal/k8s"
)

const (
	markerProcs       = "===K666S_PROCS==="
	markerProcMeta    = "===K666S_PROCMETA==="
	markerTCP4        = "===K666S_TCP4==="
	markerTCP6        = "===K666S_TCP6==="
	markerUDP4        = "===K666S_UDP4==="
	markerUDP6        = "===K666S_UDP6==="
	markerRAW4        = "===K666S_RAW4==="
	markerFiles       = "===K666S_FILES==="
	markerFileHashes  = "===K666S_HASHES==="
	markerPersistence = "===K666S_PERSIST==="
	markerModules      = "===K666S_MODULES==="
	markerCustomPaths  = "===K666S_CUSTOM==="
	markerEphemeralErr = "===K666S_EPHEMERAL_ERR==="
)

// ParsedCollectorData holds full parsed runtime snapshot output from a container or node probe.
type ParsedCollectorData struct {
	Processes       []ProcEntry
	Connections     []NetConn
	Files           []string
	FileHashes      map[string]string
	Persistence     []string
	KernelModules   []string
	CollectorErrors []string
}

var (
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

	// Linux capability bit index -> name (include/uapi/linux/capability.h)
	linuxCapabilityNames = []string{
		"CAP_CHOWN",              // 0
		"CAP_DAC_OVERRIDE",       // 1
		"CAP_DAC_READ_SEARCH",    // 2
		"CAP_FOWNER",             // 3
		"CAP_FSETID",             // 4
		"CAP_KILL",               // 5
		"CAP_SETGID",             // 6
		"CAP_SETUID",             // 7
		"CAP_SETPCAP",            // 8
		"CAP_LINUX_IMMUTABLE",    // 9
		"CAP_NET_BIND_SERVICE",   // 10
		"CAP_NET_BROADCAST",      // 11
		"CAP_NET_ADMIN",          // 12
		"CAP_NET_RAW",            // 13
		"CAP_IPC_LOCK",           // 14
		"CAP_IPC_OWNER",          // 15
		"CAP_SYS_MODULE",         // 16
		"CAP_SYS_RAWIO",          // 17
		"CAP_SYS_CHROOT",         // 18
		"CAP_SYS_PTRACE",         // 19
		"CAP_SYS_PACCT",          // 20
		"CAP_SYS_ADMIN",          // 21
		"CAP_SYS_BOOT",           // 22
		"CAP_SYS_NICE",           // 23
		"CAP_SYS_RESOURCE",       // 24
		"CAP_SYS_TIME",           // 25
		"CAP_SYS_TTY_CONFIG",     // 26
		"CAP_MKNOD",              // 27
		"CAP_LEASE",              // 28
		"CAP_AUDIT_WRITE",        // 29
		"CAP_AUDIT_CONTROL",      // 30
		"CAP_SETFCAP",            // 31
		"CAP_MAC_OVERRIDE",       // 32
		"CAP_MAC_ADMIN",          // 33
		"CAP_SYSLOG",             // 34
		"CAP_WAKE_ALARM",         // 35
		"CAP_BLOCK_SUSPEND",      // 36
		"CAP_AUDIT_READ",         // 37
		"CAP_PERFMON",            // 38
		"CAP_BPF",                // 39
		"CAP_CHECKPOINT_RESTORE", // 40
	}

	containerID64Re     = regexp.MustCompile(`(?:cri-containerd-|docker-|crio-|containerd-)?([0-9a-f]{64})(?:\.scope)?`)
	suspiciousSystemdRe = regexp.MustCompile(`(?i)(curl|wget|bash\s+-i|/dev/tcp|/tmp/|/dev/shm/|xmrig|nc\s+-|python[23]?\s+-c|base64\s+-d)`)
)

type compiledRuntimePack struct {
	riskyPorts       map[int]string
	imdsIPs          map[string]bool
	webParents       map[string]bool
	shellChildren    map[string]bool
	benignDeleted    []string
	highRiskCaps     map[string]bool
	fakeKernelRe     *regexp.Regexp
	cmdSignatures    []compiledRuntimeSig
}

type compiledRuntimeSig struct {
	id          string
	title       string
	re          *regexp.Regexp
	sev         Severity
	confidence  string
	category    string
	mitre       string
	frameworks  map[string][]string
	remediation string
}

var (
	runtimePackOnce sync.Once
	runtimePackInst *compiledRuntimePack
)

func getRuntimeSignaturePack() *compiledRuntimePack {
	runtimePackOnce.Do(func() {
		pack, err := policy.LoadBuiltinRuntimePack("")
		if err != nil || pack == nil {
			runtimePackInst = fallbackRuntimePack()
			return
		}
		runtimePackInst = compileRuntimePack(pack)
	})
	return runtimePackInst
}

func compileRuntimePack(p *policy.RuntimeSignaturePack) *compiledRuntimePack {
	cp := &compiledRuntimePack{
		riskyPorts:    make(map[int]string, len(p.Spec.RiskyPorts)),
		imdsIPs:       make(map[string]bool, len(p.Spec.IMDSIPs)),
		webParents:    make(map[string]bool, len(p.Spec.WebParentProcs)),
		shellChildren: make(map[string]bool, len(p.Spec.ShellChildProcs)),
		benignDeleted: append([]string(nil), p.Spec.BenignDeletedPaths...),
		highRiskCaps:  make(map[string]bool, len(p.Spec.HighRiskCaps)),
	}
	for port, desc := range p.Spec.RiskyPorts {
		cp.riskyPorts[port] = desc
	}
	for _, ip := range p.Spec.IMDSIPs {
		cp.imdsIPs[strings.ToLower(strings.TrimSpace(ip))] = true
	}
	for _, wp := range p.Spec.WebParentProcs {
		cp.webParents[strings.ToLower(strings.TrimSpace(wp))] = true
	}
	for _, sc := range p.Spec.ShellChildProcs {
		cp.shellChildren[strings.ToLower(strings.TrimSpace(sc))] = true
	}
	for _, c := range p.Spec.HighRiskCaps {
		cp.highRiskCaps[strings.ToUpper(strings.TrimSpace(c))] = true
	}
	if p.Spec.FakeKernelThreadRe != "" {
		cp.fakeKernelRe, _ = regexp.Compile(p.Spec.FakeKernelThreadRe)
	}
	for _, sig := range p.Spec.CommandSignatures {
		re, err := regexp.Compile(sig.Pattern)
		if err != nil {
			continue
		}
		cp.cmdSignatures = append(cp.cmdSignatures, compiledRuntimeSig{
			id:          sig.ID,
			title:       sig.Title,
			re:          re,
			sev:         ParseSeverity(sig.Severity),
			confidence:  sig.Confidence,
			category:    sig.Category,
			mitre:       sig.MITRE,
			frameworks:  sig.Frameworks,
			remediation: sig.Remediation,
		})
	}
	return cp
}

func fallbackRuntimePack() *compiledRuntimePack {
	cp := &compiledRuntimePack{
		riskyPorts: map[int]string{
			3333: "Mining pool / stratum port", 4444: "Metasploit / reverse shell default port",
			5555: "Common backdoor / mining port", 6666: "Common IRC / C2 port",
			6667: "IRC C2 port", 7777: "Common C2 / mining port",
			9001: "Tor / common reverse shell port", 14433: "Mining pool TLS port",
			14444: "Mining pool stratum port", 45700: "Mining pool port",
		},
		imdsIPs:       map[string]bool{"169.254.169.254": true, "100.100.100.200": true, "fd00:ec2::254": true},
		webParents:    map[string]bool{"nginx": true, "apache2": true, "httpd": true, "java": true, "node": true, "python": true, "python3": true, "php-fpm": true},
		shellChildren: map[string]bool{"sh": true, "bash": true, "dash": true, "curl": true, "wget": true, "nc": true, "socat": true},
		benignDeleted: []string{"/usr/bin/", "/usr/sbin/", "/usr/lib/", "/lib/", "/bin/", "/sbin/"},
		highRiskCaps:  map[string]bool{"CAP_SYS_ADMIN": true, "CAP_SYS_PTRACE": true, "CAP_SYS_MODULE": true, "CAP_DAC_READ_SEARCH": true},
		fakeKernelRe:  regexp.MustCompile(`^\[k(worker|softirqd|swapd|thread|devtmpfs)`),
	}
	for _, pat := range suspiciousCmdPatterns {
		cp.cmdSignatures = append(cp.cmdSignatures, compiledRuntimeSig{
			title: pat.label, re: pat.pattern, sev: pat.sev, category: "Runtime", mitre: pat.mitre,
		})
	}
	return cp
}

// LoadIOCFile reads an offline YAML or JSON IOC threat intelligence file.
// Supports both flat IOCQuery YAML/JSON and wrapped `{spec: {ips, cidrs, domains, ports, keywords, paths, sha256s}}`.
func LoadIOCFile(path string) (*IOCQuery, error) {
	path = expandHomePath(strings.TrimSpace(path))
	if path == "" {
		return nil, fmt.Errorf("empty IOC file path")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read IOC file %q: %w", path, err)
	}
	var wrapper struct {
		Spec *IOCQuery `json:"spec" yaml:"spec"`
	}
	if err := yaml.Unmarshal(data, &wrapper); err == nil && wrapper.Spec != nil && !wrapper.Spec.Empty() {
		wrapper.Spec.Compile()
		return wrapper.Spec, nil
	}
	var q IOCQuery
	if err := yaml.Unmarshal(data, &q); err != nil {
		return nil, fmt.Errorf("parse IOC file %q: %w", path, err)
	}
	q.Compile()
	return &q, nil
}

// MergeIOC combines two IOCQuery objects into a new compiled IOCQuery without mutating inputs.
func MergeIOC(a, b *IOCQuery) *IOCQuery {
	out := &IOCQuery{}
	add := func(src *IOCQuery) {
		if src == nil {
			return
		}
		out.IPs = append(out.IPs, src.IPs...)
		out.CIDRs = append(out.CIDRs, src.CIDRs...)
		out.Domains = append(out.Domains, src.Domains...)
		out.Keywords = append(out.Keywords, src.Keywords...)
		out.Ports = append(out.Ports, src.Ports...)
		out.Paths = append(out.Paths, src.Paths...)
		out.SHA256s = append(out.SHA256s, src.SHA256s...)
	}
	add(a)
	add(b)
	out.Compile()
	return out
}

// ParseCapEffHex decodes a Linux /proc/<pid>/status CapEff 64-bit hexadecimal bitmask into capability names.
func ParseCapEffHex(hexStr string) []string {
	s := strings.TrimSpace(strings.TrimPrefix(strings.ToLower(hexStr), "0x"))
	if s == "" {
		return nil
	}
	mask, err := strconv.ParseUint(s, 16, 64)
	if err != nil || mask == 0 {
		return nil
	}
	var caps []string
	for bit, name := range linuxCapabilityNames {
		if (mask & (uint64(1) << uint(bit))) != 0 {
			caps = append(caps, name)
		}
	}
	return caps
}

// ExtractContainerIDFromCgroup extracts a 64-character hex container ID from a /proc/<pid>/cgroup path.
func ExtractContainerIDFromCgroup(cgroup string) string {
	m := containerID64Re.FindStringSubmatch(strings.ToLower(cgroup))
	if len(m) >= 2 {
		return m[1]
	}
	return ""
}

// BuildProcessTree resolves ancestor chains (e.g. "nginx -> sh -> curl") for every ProcEntry in place.
func BuildProcessTree(procs []ProcEntry) map[string]*ProcEntry {
	byPID := make(map[string]*ProcEntry, len(procs))
	for i := range procs {
		byPID[procs[i].PID] = &procs[i]
	}
	for i := range procs {
		p := &procs[i]
		var chain []string
		visited := map[string]bool{p.PID: true}
		cur := p
		for depth := 0; depth < 8 && cur != nil; depth++ {
			chain = append(chain, procShortName(cur))
			if cur.PPID == "" || cur.PPID == "0" || visited[cur.PPID] {
				break
			}
			visited[cur.PPID] = true
			cur = byPID[cur.PPID]
		}
		// Reverse to root -> leaf order
		for l, r := 0, len(chain)-1; l < r; l, r = l+1, r-1 {
			chain[l], chain[r] = chain[r], chain[l]
		}
		p.AncestorChain = strings.Join(chain, " -> ")
	}
	return byPID
}

// CorrelateSocketsToProcs links NetConn socket inodes back to the owning ProcEntry.
func CorrelateSocketsToProcs(procs []ProcEntry, conns []NetConn) {
	inodeOwner := make(map[string]*ProcEntry)
	for i := range procs {
		p := &procs[i]
		for _, ino := range p.OpenSockets {
			ino = strings.TrimSpace(ino)
			if ino != "" && ino != "0" {
				inodeOwner[ino] = p
			}
		}
	}
	for i := range conns {
		if conns[i].Inode == "" || conns[i].Inode == "0" {
			continue
		}
		if owner, ok := inodeOwner[conns[i].Inode]; ok {
			conns[i].PID = owner.PID
			conns[i].Process = procShortName(owner)
			if owner.PodRef != "" {
				conns[i].PodRef = owner.PodRef
			}
		}
	}
}

func procShortName(p *ProcEntry) string {
	if p == nil {
		return ""
	}
	if p.Exe != "" {
		clean := strings.TrimSpace(strings.TrimSuffix(p.Exe, " (deleted)"))
		if base := filepath.Base(clean); base != "" && base != "." && base != "/" {
			return base
		}
	}
	fields := strings.Fields(p.Cmdline)
	if len(fields) > 0 {
		first := strings.TrimPrefix(fields[0], "-")
		if base := filepath.Base(first); base != "" && base != "." && base != "/" {
			return base
		}
		return first
	}
	return "pid:" + p.PID
}

// ParseProcNetTCP parses Linux /proc/net/tcp or /proc/net/tcp6 content in pure Go, including socket inode.
func ParseProcNetTCP(raw string, isV6 bool) []NetConn {
	proto := "tcp"
	if isV6 {
		proto = "tcp6"
	}
	return parseProcNetTable(raw, proto, isV6)
}

// ParseProcNetUDP parses Linux /proc/net/udp or /proc/net/udp6 content in pure Go.
func ParseProcNetUDP(raw string, isV6 bool) []NetConn {
	proto := "udp"
	if isV6 {
		proto = "udp6"
	}
	return parseProcNetTable(raw, proto, isV6)
}

// ParseProcNetRaw parses Linux /proc/net/raw content in pure Go.
func ParseProcNetRaw(raw string) []NetConn {
	return parseProcNetTable(raw, "raw", false)
}

func parseProcNetTable(raw, proto string, isV6 bool) []NetConn {
	var out []NetConn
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
		inode := ""
		if len(fields) >= 10 {
			inode = fields[9]
		}
		ext := false
		if strings.HasPrefix(proto, "tcp") {
			if stName == "ESTABLISHED" || stName == "SYN_SENT" {
				ext = isExternalIP(rip)
			}
		} else if strings.HasPrefix(proto, "udp") || proto == "raw" {
			if rport > 0 || (rip != "0.0.0.0" && rip != "::") {
				ext = isExternalIP(rip)
			}
		}
		out = append(out, NetConn{
			Proto:      proto,
			LocalIP:    lip,
			LocalPort:  lport,
			RemoteIP:   rip,
			RemotePort: rport,
			State:      stName,
			External:   ext,
			Inode:      inode,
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
	full := ParseCollectorOutputFull(raw)
	return full.Processes, full.Connections, full.Files, full.Persistence
}

// ParseCollectorOutputFull parses all runtime forensic sections including CapEff, FDs, cgroups,
// UDP/RAW sockets, socket-to-PID correlation, process trees, file hashes, and kernel modules.
func ParseCollectorOutputFull(raw string) ParsedCollectorData {
	var data ParsedCollectorData
	section := ""
	var tcp4Lines, tcp6Lines, udp4Lines, udp6Lines, raw4Lines []string
	procIdxByPID := make(map[string]int)

	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimRight(line, "\r")
		switch trimmed {
		case markerProcs, markerProcMeta, markerTCP4, markerTCP6, markerUDP4, markerUDP6, markerRAW4,
			markerFiles, markerFileHashes, markerPersistence, markerModules, markerCustomPaths, markerEphemeralErr:
			section = trimmed
			continue
		}
		if strings.TrimSpace(trimmed) == "" {
			continue
		}
		switch section {
		case markerEphemeralErr:
			data.CollectorErrors = append(data.CollectorErrors, strings.TrimSpace(trimmed))
		case markerProcs:
			// Format: pid|ppid|uid|exe|cmdline
			parts := strings.SplitN(trimmed, "|", 5)
			if len(parts) < 5 {
				continue
			}
			pid := strings.TrimSpace(parts[0])
			exe := strings.TrimSpace(parts[3])
			cmd := strings.TrimSpace(parts[4])
			// Note: collector shell PID is filtered by $$ inside the shell script itself;
			// NEVER filter by cmdline substring (e.g. "K666S_PROCS") because attackers can spoof argv!
			memfd := isMemFDPath(exe)
			deleted := strings.Contains(exe, "(deleted)")
			procIdxByPID[pid] = len(data.Processes)
			data.Processes = append(data.Processes, ProcEntry{
				PID:     pid,
				PPID:    strings.TrimSpace(parts[1]),
				UID:     strings.TrimSpace(parts[2]),
				Exe:     exe,
				Cmdline: cmd,
				Deleted: deleted,
				MemFD:   memfd,
			})
		case markerProcMeta:
			// Format: pid|capEff|noNewPrivs|seccomp|cgroup|socketsCSV|sensFilesCSV|suspEnvCSV
			parts := strings.SplitN(trimmed, "|", 8)
			if len(parts) < 8 {
				continue
			}
			pid := strings.TrimSpace(parts[0])
			idx, ok := procIdxByPID[pid]
			if !ok {
				continue
			}
			p := &data.Processes[idx]
			p.CapEff = strings.TrimSpace(parts[1])
			p.CapEffNames = ParseCapEffHex(p.CapEff)
			p.NoNewPrivs = strings.TrimSpace(parts[2])
			p.Seccomp = strings.TrimSpace(parts[3])
			p.Cgroup = strings.TrimSpace(parts[4])
			if cid := ExtractContainerIDFromCgroup(p.Cgroup); cid != "" {
				p.ContainerID = cid
			}
			p.OpenSockets = splitNonEmptyCSV(parts[5])
			p.OpenSensitiveFiles = splitNonEmptyCSV(parts[6])
			for _, sf := range p.OpenSensitiveFiles {
				if isMemFDPath(sf) {
					p.MemFD = true
				}
			}
			p.SuspiciousEnv = splitNonEmptyCSV(parts[7])
		case markerTCP4:
			tcp4Lines = append(tcp4Lines, trimmed)
		case markerTCP6:
			tcp6Lines = append(tcp6Lines, trimmed)
		case markerUDP4:
			udp4Lines = append(udp4Lines, trimmed)
		case markerUDP6:
			udp6Lines = append(udp6Lines, trimmed)
		case markerRAW4:
			raw4Lines = append(raw4Lines, trimmed)
		case markerFiles, markerCustomPaths:
			data.Files = append(data.Files, strings.TrimSpace(trimmed))
		case markerFileHashes:
			// Standard sha256sum output: "<64hex>  <path>"
			fields := strings.Fields(trimmed)
			if len(fields) >= 2 && len(fields[0]) == 64 {
				if data.FileHashes == nil {
					data.FileHashes = make(map[string]string)
				}
				data.FileHashes[strings.TrimSpace(fields[1])] = strings.ToLower(fields[0])
			}
		case markerPersistence:
			data.Persistence = append(data.Persistence, strings.TrimSpace(trimmed))
		case markerModules:
			fields := strings.Fields(trimmed)
			if len(fields) > 0 {
				data.KernelModules = append(data.KernelModules, fields[0])
			}
		}
	}

	if len(tcp4Lines) > 0 {
		data.Connections = append(data.Connections, ParseProcNetTCP(strings.Join(tcp4Lines, "\n"), false)...)
	}
	if len(tcp6Lines) > 0 {
		data.Connections = append(data.Connections, ParseProcNetTCP(strings.Join(tcp6Lines, "\n"), true)...)
	}
	if len(udp4Lines) > 0 {
		data.Connections = append(data.Connections, ParseProcNetUDP(strings.Join(udp4Lines, "\n"), false)...)
	}
	if len(udp6Lines) > 0 {
		data.Connections = append(data.Connections, ParseProcNetUDP(strings.Join(udp6Lines, "\n"), true)...)
	}
	if len(raw4Lines) > 0 {
		data.Connections = append(data.Connections, ParseProcNetRaw(strings.Join(raw4Lines, "\n"))...)
	}

	BuildProcessTree(data.Processes)
	CorrelateSocketsToProcs(data.Processes, data.Connections)
	return data
}

func isMemFDPath(p string) bool {
	lower := strings.ToLower(p)
	return strings.Contains(lower, "memfd:") || strings.Contains(lower, "/proc/self/fd/") || strings.Contains(lower, "/proc/thread-self/fd/")
}

func splitNonEmptyCSV(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var out []string
	for _, tok := range strings.Split(raw, ",") {
		if t := strings.TrimSpace(tok); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// EvaluateRuntimeArtifacts runs Falco/Tracee-inspired 6-class intrusion detection and
// 6-dimensional IOC matching on collected runtime data using the built-in RuntimeSignaturePack.
func EvaluateRuntimeArtifacts(res *RuntimeTargetResult, ioc *IOCQuery) []IRFinding {
	return EvaluateRuntimeArtifactsWithPack(res, ioc, nil)
}

// EvaluateRuntimeArtifactsWithPack runs runtime intrusion detection using an optional custom
// RuntimeSignaturePack loaded from --policy-dir (falling back to the built-in pack when nil).
func EvaluateRuntimeArtifactsWithPack(res *RuntimeTargetResult, ioc *IOCQuery, customPack *policy.RuntimeSignaturePack) []IRFinding {
	if res == nil {
		return nil
	}
	if ioc != nil {
		ioc.Compile()
	}

	pack := getRuntimeSignaturePack()
	if customPack != nil {
		pack = compileRuntimePack(customPack)
	}
	// Work on shallow local copies so EvaluateRuntimeArtifacts never mutates caller's slices
	// and remains 100% safe for concurrent evaluation on a shared RuntimeTargetResult.
	procs := make([]ProcEntry, len(res.Processes))
	copy(procs, res.Processes)
	conns := make([]NetConn, len(res.Connections))
	copy(conns, res.Connections)

	procByPID := BuildProcessTree(procs)
	CorrelateSocketsToProcs(procs, conns)

	kind := k8s.KindPods
	if res.TargetType == "Node" {
		kind = k8s.KindNodes
	}
	now := time.Now()
	var alerts []IRFinding

	targetWithPod := func(podRef string) string {
		if podRef != "" {
			return res.TargetLabel() + " " + podRef
		}
		return res.TargetLabel()
	}

	// 1. Process analysis (RT-001..RT-006 + IOC keywords/domains)
	for _, p := range procs {
		shortName := strings.ToLower(procShortName(&p))
		tgt := targetWithPod(p.PodRef)

		// RT-001: Fileless memory execution (memfd) vs deleted binary noise reduction
		if p.MemFD {
			alerts = append(alerts, IRFinding{
				RuleID:      "K6S-RT-001",
				Cluster:     res.Cluster,
				Severity:    SeverityCritical,
				Confidence:  "HIGH",
				Category:    "Runtime",
				MITRE:       "T1620 Fileless Memory Execution (memfd)",
				Frameworks:  map[string][]string{"mitre": {"T1620"}},
				Kind:        kind,
				Namespace:   res.Namespace,
				Name:        res.Name,
				NodeName:    res.NodeName,
				ContainerName: res.Container,
				PID:         p.PID,
				ProcessTree: p.AncestorChain,
				Title:       fmt.Sprintf("Fileless in-memory execution via memfd (PID %s)", p.PID),
				Evidence:    fmt.Sprintf("target=%s pid=%s uid=%s exe=%s tree=%s cmd=%s", tgt, p.PID, p.UID, p.Exe, p.AncestorChain, truncateEvidence(p.Cmdline, 120)),
				Remediation: "Collect evidence ('B') and quarantine Pod ('Q') immediately; dump /proc/" + p.PID + "/exe before termination",
				Timestamp:   now,
			})
		} else if p.Deleted {
			sev := SeverityCritical
			conf := "HIGH"
			title := fmt.Sprintf("Running process backed by deleted binary (PID %s)", p.PID)
			rem := "Collect evidence ('B') and quarantine Pod ('Q') immediately; inspect /proc/" + p.PID + "/exe before termination"
			if isBenignPackageDeletedPath(p.Exe, pack.benignDeleted) {
				sev = SeverityMedium
				conf = "LOW"
				title = fmt.Sprintf("Deleted binary in system package path (PID %s — verify upgrade)", p.PID)
				rem = "Likely benign package update; confirm recent container/host upgrade or inspect /proc/" + p.PID + "/exe"
			}
			alerts = append(alerts, IRFinding{
				RuleID:        "K6S-RT-001",
				Cluster:       res.Cluster,
				Severity:      sev,
				Confidence:    conf,
				Category:      "Runtime",
				MITRE:         "T1620 Fileless / Deleted Binary Execution",
				Frameworks:    map[string][]string{"mitre": {"T1620"}},
				Kind:          kind,
				Namespace:     res.Namespace,
				Name:          res.Name,
				NodeName:      res.NodeName,
				ContainerName: res.Container,
				PID:           p.PID,
				ProcessTree:   p.AncestorChain,
				Title:         title,
				Evidence:      fmt.Sprintf("target=%s pid=%s uid=%s exe=%s cmd=%s", tgt, p.PID, p.UID, p.Exe, truncateEvidence(p.Cmdline, 120)),
				Remediation:   rem,
				Timestamp:     now,
			})
		}

		// RT-002: Fake kernel thread masquerading (userspace process with real Exe and PPID != 2 named [kworker/...])
		if pack.fakeKernelRe != nil && p.PID != "2" && p.PPID != "2" && p.Exe != "" && pack.fakeKernelRe.MatchString(strings.TrimSpace(p.Cmdline)) {
			alerts = append(alerts, IRFinding{
				RuleID:        "K6S-RT-002",
				Cluster:       res.Cluster,
				Severity:      SeverityCritical,
				Confidence:    "HIGH",
				Category:      "Runtime",
				MITRE:         "T1036.004 Masquerading: Fake Kernel Thread",
				Frameworks:    map[string][]string{"mitre": {"T1036.004"}},
				Kind:          kind,
				Namespace:     res.Namespace,
				Name:          res.Name,
				NodeName:      res.NodeName,
				ContainerName: res.Container,
				PID:           p.PID,
				ProcessTree:   p.AncestorChain,
				Title:         fmt.Sprintf("Userspace process masquerading as kernel thread (PID %s)", p.PID),
				Evidence:      fmt.Sprintf("target=%s pid=%s ppid=%s exe=%s cmd=%s", tgt, p.PID, p.PPID, p.Exe, truncateEvidence(p.Cmdline, 120)),
				Remediation:   "High-confidence malware masquerading — collect evidence ('B') and quarantine immediately ('Q')",
				Timestamp:     now,
			})
		}

		// RT-003: Process tree RCE (Web/App parent -> shell or network downloader child)
		if parent, ok := procByPID[p.PPID]; ok {
			parentShort := strings.ToLower(procShortName(parent))
			if pack.webParents[parentShort] && pack.shellChildren[shortName] {
				sev := SeverityHigh
				if shortName == "curl" || shortName == "wget" || shortName == "nc" || shortName == "ncat" || shortName == "socat" {
					sev = SeverityCritical
				}
				alerts = append(alerts, IRFinding{
					RuleID:        "K6S-RT-003",
					Cluster:       res.Cluster,
					Severity:      sev,
					Confidence:    "HIGH",
					Category:      "Runtime",
					MITRE:         "T1190 / T1059.004 Web/App RCE Shell Spawn",
					Frameworks:    map[string][]string{"mitre": {"T1190", "T1059.004"}},
					Kind:          kind,
					Namespace:     res.Namespace,
					Name:          res.Name,
					NodeName:      res.NodeName,
					ContainerName: res.Container,
					PID:           p.PID,
					ProcessTree:   p.AncestorChain,
					Title:         fmt.Sprintf("Suspicious process spawn: %s -> %s (PID %s)", parentShort, shortName, p.PID),
					Evidence:      fmt.Sprintf("target=%s tree=%s pid=%s uid=%s cmd=%s", tgt, p.AncestorChain, p.PID, p.UID, truncateEvidence(p.Cmdline, 140)),
					Remediation:   "Potential RCE in application container — collect evidence ('B') and isolate workload ('Q')",
					Timestamp:     now,
				})
			}
		}

		// RT-004A: High-risk effective Linux capabilities held at runtime (container processes)
		if res.TargetType == "Pod" || strings.HasPrefix(p.PodRef, "[Pod:") {
			var riskyCaps []string
			for _, capName := range p.CapEffNames {
				if pack.highRiskCaps[capName] {
					riskyCaps = append(riskyCaps, capName)
				}
			}
			if len(riskyCaps) > 0 {
				alerts = append(alerts, IRFinding{
					RuleID:        "K6S-RT-004",
					Cluster:       res.Cluster,
					Severity:      SeverityHigh,
					Confidence:    "HIGH",
					Category:      "Escape",
					MITRE:         "T1611 Runtime Effective Capabilities",
					Frameworks:    map[string][]string{"mitre": {"T1611"}},
					Kind:          kind,
					Namespace:     res.Namespace,
					Name:          res.Name,
					NodeName:      res.NodeName,
					ContainerName: res.Container,
					PID:           p.PID,
					ProcessTree:   p.AncestorChain,
					Title:         fmt.Sprintf("Container process holds high-risk CapEff [%s] (PID %s)", strings.Join(riskyCaps, ","), p.PID),
					Evidence:      fmt.Sprintf("target=%s pid=%s capEff=%s (%s) cmd=%s", tgt, p.PID, p.CapEff, strings.Join(riskyCaps, ", "), truncateEvidence(p.Cmdline, 100)),
					Remediation:   "Verify container privileges; drop unnecessary Linux capabilities and audit for escape activity",
					Timestamp:     now,
				})
			}
		}

		// RT-004B: Runtime hijack environment variables (e.g. LD_PRELOAD, BASH_ENV)
		if len(p.SuspiciousEnv) > 0 {
			alerts = append(alerts, IRFinding{
				RuleID:        "K6S-RT-004",
				Cluster:       res.Cluster,
				Severity:      SeverityCritical,
				Confidence:    "HIGH",
				Category:      "Runtime",
				MITRE:         "T1574.006 Dynamic Linker / Env Hijacking",
				Frameworks:    map[string][]string{"mitre": {"T1574.006"}},
				Kind:          kind,
				Namespace:     res.Namespace,
				Name:          res.Name,
				NodeName:      res.NodeName,
				ContainerName: res.Container,
				PID:           p.PID,
				ProcessTree:   p.AncestorChain,
				Title:         fmt.Sprintf("Suspicious hijack env on live process (PID %s)", p.PID),
				Evidence:      fmt.Sprintf("target=%s pid=%s env=[%s] cmd=%s", tgt, p.PID, strings.Join(p.SuspiciousEnv, ", "), truncateEvidence(p.Cmdline, 100)),
				Remediation:   "Inspect injected shared library or shell startup script; preserve evidence ('B') and quarantine ('Q')",
				Timestamp:     now,
			})
		}

		// RT-005A: Unexpected shell/downloader reading ServiceAccount token via open FD
		for _, sf := range p.OpenSensitiveFiles {
			if strings.Contains(sf, "serviceaccount/token") && (pack.shellChildren[shortName] || shortName == "python" || shortName == "python3") {
				alerts = append(alerts, IRFinding{
					RuleID:        "K6S-RT-005",
					Cluster:       res.Cluster,
					Severity:      SeverityHigh,
					Confidence:    "HIGH",
					Category:      "Runtime",
					MITRE:         "T1528 Steal Application Access Token",
					Frameworks:    map[string][]string{"mitre": {"T1528"}},
					Kind:          kind,
					Namespace:     res.Namespace,
					Name:          res.Name,
					NodeName:      res.NodeName,
					ContainerName: res.Container,
					PID:           p.PID,
					ProcessTree:   p.AncestorChain,
					Title:         fmt.Sprintf("Shell/tool reading ServiceAccount token (PID %s)", p.PID),
					Evidence:      fmt.Sprintf("target=%s pid=%s proc=%s fd=%s cmd=%s", tgt, p.PID, shortName, sf, truncateEvidence(p.Cmdline, 110)),
					Remediation:   "Audit ServiceAccount RBAC permissions and rotate token; check Audit Log for API calls from this Pod",
					Timestamp:     now,
				})
				break
			}
		}

		// RT-006 / Command signatures from runtime_signatures.yaml
		combined := p.Exe + " " + p.Cmdline
		for _, sig := range pack.cmdSignatures {
			if sig.re.MatchString(combined) {
				rem := sig.remediation
				if rem == "" {
					rem = "Preserve volatile evidence ('B'), isolate workload ('Q'), and hunt peer pods/nodes"
				}
				alerts = append(alerts, IRFinding{
					RuleID:        sig.id,
					Cluster:       res.Cluster,
					Severity:      sig.sev,
					Confidence:    sig.confidence,
					Category:      sig.category,
					MITRE:         sig.mitre,
					Frameworks:    sig.frameworks,
					Kind:          kind,
					Namespace:     res.Namespace,
					Name:          res.Name,
					NodeName:      res.NodeName,
					ContainerName: res.Container,
					PID:           p.PID,
					ProcessTree:   p.AncestorChain,
					Title:         fmt.Sprintf("Suspicious live process: %s (PID %s)", sig.title, p.PID),
					Evidence:      fmt.Sprintf("target=%s pid=%s uid=%s tree=%s cmd=%s", tgt, p.PID, p.UID, p.AncestorChain, truncateEvidence(p.Cmdline, 140)),
					Remediation:   rem,
					Timestamp:     now,
				})
				break
			}
		}

		// Custom IOC keywords & domains in process command line
		if ioc != nil && !ioc.Empty() {
			for _, ck := range ioc.parsedRegex {
				if ck.re.MatchString(combined) {
					alerts = append(alerts, IRFinding{
						RuleID:        "K6S-IOC-KW",
						Cluster:       res.Cluster,
						Severity:      SeverityCritical,
						Confidence:    "HIGH",
						Category:      "IOC",
						MITRE:         "IOC Process Match",
						Kind:          kind,
						Namespace:     res.Namespace,
						Name:          res.Name,
						NodeName:      res.NodeName,
						ContainerName: res.Container,
						PID:           p.PID,
						ProcessTree:   p.AncestorChain,
						Title:         fmt.Sprintf("IOC keyword match %q in process PID %s", ck.raw, p.PID),
						Evidence:      fmt.Sprintf("target=%s pid=%s exe=%s cmd=%s", tgt, p.PID, p.Exe, truncateEvidence(p.Cmdline, 140)),
						Remediation:   "Confirmed IOC hit — preserve evidence ('B') and quarantine affected target ('Q')",
						Timestamp:     now,
					})
					break
				}
			}
			if dom := matchIOCDomain(ioc, combined); dom != "" {
				alerts = append(alerts, IRFinding{
					RuleID:        "K6S-IOC-DOM",
					Cluster:       res.Cluster,
					Severity:      SeverityCritical,
					Confidence:    "HIGH",
					Category:      "IOC",
					MITRE:         "IOC Domain Match",
					Kind:          kind,
					Namespace:     res.Namespace,
					Name:          res.Name,
					NodeName:      res.NodeName,
					ContainerName: res.Container,
					PID:           p.PID,
					ProcessTree:   p.AncestorChain,
					Title:         fmt.Sprintf("IOC domain %q referenced in process PID %s", dom, p.PID),
					Evidence:      fmt.Sprintf("target=%s pid=%s cmd=%s", tgt, p.PID, truncateEvidence(p.Cmdline, 140)),
					Remediation:   "Confirmed IOC domain hit — preserve evidence ('B') and isolate workload ('Q')",
					Timestamp:     now,
				})
			}
		}
	}

	// 2. Network connection analysis (IMDS, RAW sockets, C2/mining ports, correlated PID/PodRef, IOC IPs/ports)
	for _, c := range conns {
		tgt := targetWithPod(c.PodRef)
		procTag := ""
		if c.PID != "" {
			procTag = fmt.Sprintf(" pid=%s(%s)", c.PID, c.Process)
		}

		// RT-005B: Cloud Instance Metadata Service (IMDS) access
		if pack.imdsIPs[strings.ToLower(c.RemoteIP)] && (c.State == "ESTABLISHED" || c.State == "SYN_SENT" || strings.HasPrefix(c.Proto, "udp")) {
			alerts = append(alerts, IRFinding{
				RuleID:        "K6S-RT-005",
				Cluster:       res.Cluster,
				Severity:      SeverityCritical,
				Confidence:    "HIGH",
				Category:      "Runtime",
				MITRE:         "T1552.005 Cloud Instance Metadata API",
				Frameworks:    map[string][]string{"mitre": {"T1552.005"}},
				Kind:          kind,
				Namespace:     res.Namespace,
				Name:          res.Name,
				NodeName:      res.NodeName,
				ContainerName: res.Container,
				PID:           c.PID,
				Title:         fmt.Sprintf("Connection to cloud metadata service %s:%d", c.RemoteIP, c.RemotePort),
				Evidence:      fmt.Sprintf("target=%s%s %s %s:%d -> %s:%d [%s]", tgt, procTag, c.Proto, c.LocalIP, c.LocalPort, c.RemoteIP, c.RemotePort, c.State),
				Remediation:   "Potential IAM/cloud credential theft — enforce IMDSv2 hop-limit=1 and quarantine Pod ('Q')",
				Timestamp:     now,
			})
		}

		// Raw socket inside container
		if c.Proto == "raw" && res.TargetType == "Pod" {
			alerts = append(alerts, IRFinding{
				RuleID:        "K6S-RT-005",
				Cluster:       res.Cluster,
				Severity:      SeverityHigh,
				Confidence:    "HIGH",
				Category:      "Runtime",
				MITRE:         "T1040 Network Sniffing / Raw Socket",
				Frameworks:    map[string][]string{"mitre": {"T1040"}},
				Kind:          kind,
				Namespace:     res.Namespace,
				Name:          res.Name,
				NodeName:      res.NodeName,
				ContainerName: res.Container,
				PID:           c.PID,
				Title:         "Active RAW network socket inside container",
				Evidence:      fmt.Sprintf("target=%s%s raw %s:%d -> %s:%d inode=%s", tgt, procTag, c.LocalIP, c.LocalPort, c.RemoteIP, c.RemotePort, c.Inode),
				Remediation:   "Drop NET_RAW capability and inspect process holding raw socket",
				Timestamp:     now,
			})
		}

		// Risky remote C2 / mining port
		if reason, risky := pack.riskyPorts[c.RemotePort]; risky && (c.State == "ESTABLISHED" || c.State == "SYN_SENT" || (strings.HasPrefix(c.Proto, "udp") && c.RemotePort > 0)) {
			alerts = append(alerts, IRFinding{
				RuleID:        "K6S-RT-006",
				Cluster:       res.Cluster,
				Severity:      SeverityCritical,
				Confidence:    "HIGH",
				Category:      "Runtime",
				MITRE:         "T1071 Suspicious C2 / Mining Port",
				Frameworks:    map[string][]string{"mitre": {"T1071"}},
				Kind:          kind,
				Namespace:     res.Namespace,
				Name:          res.Name,
				NodeName:      res.NodeName,
				ContainerName: res.Container,
				PID:           c.PID,
				Title:         fmt.Sprintf("Outbound connection to risky port %d (%s)", c.RemotePort, c.RemoteIP),
				Evidence:      fmt.Sprintf("target=%s%s %s %s:%d -> %s:%d [%s] (%s)", tgt, procTag, c.Proto, c.LocalIP, c.LocalPort, c.RemoteIP, c.RemotePort, c.State, reason),
				Remediation:   "Quarantine Pod ('Q') and block remote IP " + c.RemoteIP + " at egress firewall",
				Timestamp:     now,
			})
		}

		if ioc != nil && !ioc.Empty() {
			if matchIOCIP(ioc, c.RemoteIP) || matchIOCIP(ioc, c.LocalIP) {
				alerts = append(alerts, IRFinding{
					RuleID:        "K6S-IOC-IP",
					Cluster:       res.Cluster,
					Severity:      SeverityCritical,
					Confidence:    "HIGH",
					Category:      "IOC",
					MITRE:         "IOC Network IP Match",
					Kind:          kind,
					Namespace:     res.Namespace,
					Name:          res.Name,
					NodeName:      res.NodeName,
					ContainerName: res.Container,
					PID:           c.PID,
					Title:         fmt.Sprintf("IOC IP hit: %s:%d -> %s:%d [%s]", c.LocalIP, c.LocalPort, c.RemoteIP, c.RemotePort, c.State),
					Evidence:      fmt.Sprintf("target=%s%s matched IOC IP on socket %s %s:%d -> %s:%d [%s]", tgt, procTag, c.Proto, c.LocalIP, c.LocalPort, c.RemoteIP, c.RemotePort, c.State),
					Remediation:   "Confirmed C2/IOC network hit — preserve evidence ('B') and isolate immediately ('Q')",
					Timestamp:     now,
				})
			}
			for _, port := range ioc.Ports {
				if port > 0 && (c.RemotePort == port || c.LocalPort == port) {
					alerts = append(alerts, IRFinding{
						RuleID:        "K6S-IOC-PORT",
						Cluster:       res.Cluster,
						Severity:      SeverityHigh,
						Confidence:    "HIGH",
						Category:      "IOC",
						MITRE:         "IOC Network Port Match",
						Kind:          kind,
						Namespace:     res.Namespace,
						Name:          res.Name,
						NodeName:      res.NodeName,
						ContainerName: res.Container,
						PID:           c.PID,
						Title:         fmt.Sprintf("IOC port %d hit (%s:%d -> %s:%d)", port, c.LocalIP, c.LocalPort, c.RemoteIP, c.RemotePort),
						Evidence:      fmt.Sprintf("target=%s%s proto=%s state=%s", tgt, procTag, c.Proto, c.State),
						Remediation:   "Inspect process holding this socket and isolate if unauthorized",
						Timestamp:     now,
					})
					break
				}
			}
		}
	}

	// 3. DNS queries IOC domain match (populated by eBPF collector or DNS artifacts)
	if ioc != nil && len(ioc.parsedDomains) > 0 {
		for _, q := range res.DNSQueries {
			if dom := matchIOCDomain(ioc, q); dom != "" {
				alerts = append(alerts, IRFinding{
					RuleID:      "K6S-IOC-DNS",
					Cluster:     res.Cluster,
					Severity:    SeverityCritical,
					Confidence:  "HIGH",
					Category:    "IOC",
					MITRE:       "T1071.004 DNS C2 / IOC Domain Match",
					Kind:        kind,
					Namespace:   res.Namespace,
					Name:        res.Name,
					NodeName:    res.NodeName,
					Title:       fmt.Sprintf("IOC domain %q resolved via DNS", dom),
					Evidence:    fmt.Sprintf("target=%s dns=%s", res.TargetLabel(), q),
					Remediation: "Confirmed C2 DNS query — isolate workload ('Q') and block domain at DNS resolver",
					Timestamp:   now,
				})
			}
		}
	}

	// 4. Persistence & staged file indicators (/etc/ld.so.preload, suspicious systemd/cron/profile/ssh, IOC hashes/paths/keywords)
	for _, entry := range res.Persistence {
		if strings.Contains(entry, "ld.so.preload:") {
			alerts = append(alerts, IRFinding{
				RuleID:      "K6S-RT-006",
				Cluster:     res.Cluster,
				Severity:    SeverityCritical,
				Confidence:  "HIGH",
				Category:    "Persistence",
				MITRE:       "T1574.006 LD_PRELOAD Hijacking",
				Frameworks:  map[string][]string{"mitre": {"T1574.006"}},
				Kind:        kind,
				Namespace:   res.Namespace,
				Name:        res.Name,
				NodeName:    res.NodeName,
				Title:       "Non-empty /etc/ld.so.preload detected",
				Evidence:    fmt.Sprintf("target=%s %s", res.TargetLabel(), truncateEvidence(entry, 160)),
				Remediation: "Classic userland rootkit persistence (e.g. libprocesshider) — isolate immediately and inspect shared library",
				Timestamp:   now,
			})
		} else if (strings.HasPrefix(entry, "systemd-unit:") || strings.HasPrefix(entry, "cron-d:") || strings.HasPrefix(entry, "profile-d:")) && suspiciousSystemdRe.MatchString(entry) {
			alerts = append(alerts, IRFinding{
				RuleID:      "K6S-RT-006",
				Cluster:     res.Cluster,
				Severity:    SeverityHigh,
				Confidence:  "HIGH",
				Category:    "Persistence",
				MITRE:       "T1543.002 / T1053 Host Persistence Entry",
				Frameworks:  map[string][]string{"mitre": {"T1543.002", "T1053.003"}},
				Kind:        kind,
				Namespace:   res.Namespace,
				Name:        res.Name,
				NodeName:    res.NodeName,
				Title:       "Suspicious host persistence command in systemd/cron/profile",
				Evidence:    fmt.Sprintf("target=%s %s", res.TargetLabel(), truncateEvidence(entry, 180)),
				Remediation: "Inspect host unit/cron file, cordon node, and collect forensic bundle before remediation",
				Timestamp:   now,
			})
		}
		if ioc != nil && !ioc.Empty() {
			if dom := matchIOCDomain(ioc, entry); dom != "" {
				alerts = append(alerts, IRFinding{
					RuleID:      "K6S-IOC-DOM",
					Cluster:     res.Cluster,
					Severity:    SeverityHigh,
					Confidence:  "HIGH",
					Category:    "IOC",
					MITRE:       "IOC Persistence Domain Match",
					Kind:        kind,
					Namespace:   res.Namespace,
					Name:        res.Name,
					NodeName:    res.NodeName,
					Title:       fmt.Sprintf("IOC domain %q found in persistence artifact", dom),
					Evidence:    fmt.Sprintf("target=%s %s", res.TargetLabel(), truncateEvidence(entry, 160)),
					Remediation: "Confirmed persistence IOC — cordon node/isolate pod and collect artifacts",
					Timestamp:   now,
				})
			}
		}
	}

	// File SHA256 IOC matching
	if ioc != nil && len(ioc.parsedSHA256) > 0 {
		for fpath, sum := range res.FileHashes {
			if ioc.parsedSHA256[strings.ToLower(sum)] {
				alerts = append(alerts, IRFinding{
					RuleID:      "K6S-IOC-SHA256",
					Cluster:     res.Cluster,
					Severity:    SeverityCritical,
					Confidence:  "HIGH",
					Category:    "IOC",
					MITRE:       "IOC File SHA256 Match",
					Kind:        kind,
					Namespace:   res.Namespace,
					Name:        res.Name,
					NodeName:    res.NodeName,
					Title:       "IOC SHA256 hash match: " + fpath,
					Evidence:    fmt.Sprintf("target=%s path=%s sha256=%s", res.TargetLabel(), fpath, sum),
					Remediation: "Exact malware hash match — preserve evidence ('B') and quarantine immediately ('Q')",
					Timestamp:   now,
				})
			}
		}
	}

	for _, f := range res.Files {
		if ioc != nil && !ioc.Empty() {
			for _, ck := range ioc.parsedRegex {
				if ck.re.MatchString(f) {
					alerts = append(alerts, IRFinding{
						RuleID:      "K6S-IOC-FILE",
						Cluster:     res.Cluster,
						Severity:    SeverityHigh,
						Confidence:  "HIGH",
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
				RuleID:      "K6S-IOC-PATH",
				Cluster:     res.Cluster,
				Severity:    SeverityHigh,
				Confidence:  "HIGH",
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

func isBenignPackageDeletedPath(exe string, benignPrefixes []string) bool {
	clean := strings.TrimSpace(strings.TrimSuffix(exe, " (deleted)"))
	for _, pref := range benignPrefixes {
		if strings.HasPrefix(clean, pref) {
			return true
		}
	}
	return false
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

func matchIOCDomain(ioc *IOCQuery, text string) string {
	if ioc == nil || len(ioc.parsedDomains) == 0 || text == "" {
		return ""
	}
	lower := strings.ToLower(text)
	for _, dom := range ioc.parsedDomains {
		if strings.Contains(lower, dom) {
			return dom
		}
	}
	return ""
}
