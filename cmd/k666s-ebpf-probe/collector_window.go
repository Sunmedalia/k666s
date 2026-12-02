//go:build !ebpf_core

package main

import (
	"context"
	"encoding/hex"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// runCollector runs a timed short-window telemetry capture.
// First performs CO-RE BTF preflight: when BTF is missing and allowNoBTFFallback is false,
// emits a structured status event so k666s gracefully degrades to Tier 2A static /proc probing.
func runCollector(ctx context.Context, cfg probeConfig, out io.Writer) error {
	if !cfg.AllowNoBTFFallback {
		ok, reason := checkBTFAvailable(cfg.BTFPath)
		if !ok {
			btfFalse := false
			return emitEvent(out, Event{
				Type:         "status",
				Mode:         "proc-poll-fallback",
				BTFAvailable: &btfFalse,
				Error:        reason,
			})
		}
	}

	// Explicitly disclose non-eBPF build mode so k666s never misreports /proc polling as kernel CO-RE eBPF.
	btfOK, _ := checkBTFAvailable(cfg.BTFPath)
	_ = emitEvent(out, Event{
		Type:         "status",
		Mode:         "proc-poll-fallback",
		BTFAvailable: &btfOK,
		Warning:      "collector binary built without -tags ebpf_core; running /proc polling fallback (no DNS or sub-150ms exec capture)",
	})

	selfPID := strconv.Itoa(os.Getpid())
	seenPIDs := make(map[string]bool)
	seenSockets := make(map[string]bool)
	seenOpens := make(map[string]bool)

	ticker := time.NewTicker(150 * time.Millisecond)
	defer ticker.Stop()

	sampleOnce := func() {
		entries, err := os.ReadDir("/proc")
		if err != nil {
			return
		}
		for _, de := range entries {
			if !de.IsDir() || de.Name() == selfPID {
				continue
			}
			pidNum, perr := strconv.ParseUint(de.Name(), 10, 32)
			if perr != nil {
				continue
			}
			pdir := filepath.Join("/proc", de.Name())
			cgBytes, _ := os.ReadFile(filepath.Join(pdir, "cgroup"))
			cg := strings.TrimSpace(strings.ReplaceAll(string(cgBytes), "\n", ";"))
			cid := extractContainerID(cg)

			if cfg.WantExec && !seenPIDs[de.Name()] {
				seenPIDs[de.Name()] = true
				commB, _ := os.ReadFile(filepath.Join(pdir, "comm"))
				cmdB, _ := os.ReadFile(filepath.Join(pdir, "cmdline"))
				exe, _ := os.Readlink(filepath.Join(pdir, "exe"))
				ppid, uid := readPPIDUID(filepath.Join(pdir, "status"))
				cmd := strings.TrimSpace(strings.ReplaceAll(string(cmdB), "\x00", " "))
				comm := strings.TrimSpace(string(commB))
				if cmd == "" {
					cmd = comm
				}
				_ = emitEvent(out, Event{
					Type:        "exec",
					PID:         uint32(pidNum),
					PPID:        ppid,
					UID:         uid,
					Comm:        comm,
					Exe:         exe,
					Cmdline:     cmd,
					Cgroup:      cg,
					ContainerID: cid,
				})
			}

			if cfg.WantOpen {
				fdEntries, ferr := os.ReadDir(filepath.Join(pdir, "fd"))
				if ferr == nil {
					for i, fe := range fdEntries {
						if i >= 64 {
							break
						}
						tgt, rerr := os.Readlink(filepath.Join(pdir, "fd", fe.Name()))
						if rerr != nil || !isSensitiveOpenPath(tgt) {
							continue
						}
						key := de.Name() + "|" + tgt
						if !seenOpens[key] {
							seenOpens[key] = true
							commB, _ := os.ReadFile(filepath.Join(pdir, "comm"))
							_ = emitEvent(out, Event{
								Type:        "open",
								PID:         uint32(pidNum),
								Comm:        strings.TrimSpace(string(commB)),
								Path:        tgt,
								Cgroup:      cg,
								ContainerID: cid,
							})
						}
					}
				}
			}
		}

		if cfg.WantTCP {
			sampleProcNetTCP("/proc/net/tcp", seenSockets, out)
		}
	}

	sampleOnce()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			sampleOnce()
		}
	}
}

func readPPIDUID(statusPath string) (uint32, uint32) {
	raw, err := os.ReadFile(statusPath)
	if err != nil {
		return 0, 0
	}
	var ppid, uid uint32
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "PPid:") {
			if v, err := strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(line, "PPid:")), 10, 32); err == nil {
				ppid = uint32(v)
			}
		} else if strings.HasPrefix(line, "Uid:") {
			fields := strings.Fields(strings.TrimPrefix(line, "Uid:"))
			if len(fields) > 0 {
				if v, err := strconv.ParseUint(fields[0], 10, 32); err == nil {
					uid = uint32(v)
				}
			}
		}
	}
	return ppid, uid
}

func sampleProcNetTCP(path string, seen map[string]bool, out io.Writer) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 4 || fields[0] == "sl" {
			continue
		}
		if fields[3] != "01" && fields[3] != "02" {
			continue
		}
		key := fields[1] + "->" + fields[2]
		if seen[key] {
			continue
		}
		seen[key] = true
		sip, sport := parseHexIPv4(fields[1])
		dip, dport := parseHexIPv4(fields[2])
		if dip == "" || dport == 0 {
			continue
		}
		_ = emitEvent(out, Event{
			Type:    "tcp",
			Proto:   "tcp",
			SrcIP:   sip,
			SrcPort: sport,
			DstIP:   dip,
			DstPort: dport,
		})
	}
}

func parseHexIPv4(tok string) (string, int) {
	parts := strings.Split(tok, ":")
	if len(parts) != 2 || len(parts[0]) != 8 {
		return "", 0
	}
	b, err := hex.DecodeString(parts[0])
	if err != nil || len(b) != 4 {
		return "", 0
	}
	p, err := strconv.ParseInt(parts[1], 16, 32)
	if err != nil {
		return "", 0
	}
	return net.IPv4(b[3], b[2], b[1], b[0]).String(), int(p)
}
