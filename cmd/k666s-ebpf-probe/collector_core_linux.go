//go:build linux && ebpf_core

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall" -target amd64,arm64 probe ./bpf/probe.bpf.c

const (
	bpfEventExec = 1
	bpfEventTCP  = 2
	bpfEventDNS  = 3
	bpfEventOpen = 4
)

type rawBPFEvent struct {
	EventType uint32
	PID       uint32
	PPID      uint32
	UID       uint32
	SrcIP4    uint32
	DstIP4    uint32
	SrcPort   uint16
	DstPort   uint16
	Comm      [16]byte
	Data      [256]byte
}

// runCollector loads the CO-RE eBPF programs (generated via bpf2go from bpf/probe.bpf.c),
// attaches tracepoints/kprobes for exec/tcp/dns/open, consumes ringbuf events for cfg.Duration,
// enriches each event with /proc/<pid>/cgroup ContainerID, and writes NDJSON to stdout.
func runCollector(ctx context.Context, cfg probeConfig, out io.Writer) error {
	if ok, reason := checkBTFAvailable(cfg.BTFPath); !ok {
		btfFalse := false
		return emitEvent(out, Event{
			Type:         "status",
			BTFAvailable: &btfFalse,
			Error:        reason,
		})
	}

	if err := rlimit.RemoveMemlock(); err != nil {
		btfFalse := false
		return emitEvent(out, Event{
			Type:         "status",
			BTFAvailable: &btfFalse,
			Error:        fmt.Sprintf("rlimit memlock failed (requires CAP_SYS_RESOURCE): %v", err),
		})
	}

	var objs probeObjects
	if err := loadProbeObjects(&objs, nil); err != nil {
		btfFalse := false
		return emitEvent(out, Event{
			Type:         "status",
			BTFAvailable: &btfFalse,
			Error:        fmt.Sprintf("load CO-RE eBPF objects failed: %v", err),
		})
	}
	defer objs.Close()

	// Register probe's own PID in kernel probe_cfg map so tracepoints/kprobes skip self-events.
	selfPID := uint32(os.Getpid())
	if objs.ProbeCfg != nil {
		_ = objs.ProbeCfg.Put(uint32(0), selfPID)
	}

	var links []link.Link
	var attachErrs []string
	defer func() {
		for _, l := range links {
			_ = l.Close()
		}
	}()

	if cfg.WantExec {
		if l, err := link.Tracepoint("sched", "sched_process_exec", objs.HandleExec, nil); err == nil {
			links = append(links, l)
		} else {
			attachErrs = append(attachErrs, fmt.Sprintf("sched_process_exec: %v", err))
		}
	}
	if cfg.WantTCP {
		if l, err := link.Kprobe("tcp_v4_connect", objs.HandleTcpV4Connect, nil); err == nil {
			links = append(links, l)
		} else {
			attachErrs = append(attachErrs, fmt.Sprintf("tcp_v4_connect: %v", err))
		}
	}
	if cfg.WantDNS {
		if l, err := link.Kprobe("udp_sendmsg", objs.HandleUdpSendmsg, nil); err == nil {
			links = append(links, l)
		} else {
			attachErrs = append(attachErrs, fmt.Sprintf("udp_sendmsg: %v", err))
		}
	}
	if cfg.WantOpen {
		if l, err := link.Tracepoint("syscalls", "sys_enter_openat", objs.HandleOpenat, nil); err == nil {
			links = append(links, l)
		} else {
			attachErrs = append(attachErrs, fmt.Sprintf("sys_enter_openat: %v", err))
		}
	}

	if len(links) == 0 {
		btfFalse := false
		errDetail := "no eBPF hooks selected"
		if len(attachErrs) > 0 {
			errDetail = "failed to attach CO-RE eBPF probes: " + strings.Join(attachErrs, "; ")
		}
		return emitEvent(out, Event{
			Type:         "status",
			Mode:         "ebpf-core",
			BTFAvailable: &btfFalse,
			Error:        errDetail,
		})
	}
	if len(attachErrs) > 0 {
		btfTrue := true
		_ = emitEvent(out, Event{
			Type:         "status",
			Mode:         "ebpf-partial",
			BTFAvailable: &btfTrue,
			Warning:      "some CO-RE eBPF probes failed to attach: " + strings.Join(attachErrs, "; "),
		})
	}

	rd, err := ringbuf.NewReader(objs.Events)
	if err != nil {
		btfFalse := false
		return emitEvent(out, Event{
			Type:         "status",
			BTFAvailable: &btfFalse,
			Error:        fmt.Sprintf("open BPF ringbuf reader failed: %v", err),
		})
	}
	defer rd.Close()

	go func() {
		<-ctx.Done()
		_ = rd.Close()
	}()

	for {
		rec, err := rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) || ctx.Err() != nil {
				return nil
			}
			continue
		}
		var raw rawBPFEvent
		if err := binary.Read(bytes.NewReader(rec.RawSample), binary.LittleEndian, &raw); err != nil {
			continue
		}
		// Defense-in-depth: skip any event originating from the probe process itself.
		if raw.PID == selfPID {
			continue
		}
		comm := cStr(raw.Comm[:])
		dataStr := cStr(raw.Data[:])

		switch raw.EventType {
		case bpfEventExec:
			cg := readCgroup(raw.PID)
			cid := extractContainerID(cg)
			cmd := readCmdline(raw.PID)
			if cmd == "" {
				cmd = dataStr
			}
			_ = emitEvent(out, Event{
				Type:        "exec",
				PID:         raw.PID,
				PPID:        raw.PPID,
				UID:         raw.UID,
				Comm:        comm,
				Exe:         dataStr,
				Cmdline:     cmd,
				Cgroup:      cg,
				ContainerID: cid,
			})
		case bpfEventTCP:
			cg := readCgroup(raw.PID)
			cid := extractContainerID(cg)
			_ = emitEvent(out, Event{
				Type:        "tcp",
				Proto:       "tcp",
				PID:         raw.PID,
				UID:         raw.UID,
				Comm:        comm,
				SrcIP:       uint32ToIPv4(raw.SrcIP4),
				SrcPort:     int(raw.SrcPort),
				DstIP:       uint32ToIPv4(raw.DstIP4),
				DstPort:     int(raw.DstPort),
				Cgroup:      cg,
				ContainerID: cid,
			})
		case bpfEventDNS:
			dom, qtype := parseDNSQueryName(raw.Data[:])
			if dom != "" {
				cg := readCgroup(raw.PID)
				cid := extractContainerID(cg)
				_ = emitEvent(out, Event{
					Type:        "dns",
					PID:         raw.PID,
					Comm:        comm,
					Domain:      dom,
					QType:       qtype,
					DstIP:       uint32ToIPv4(raw.DstIP4),
					Cgroup:      cg,
					ContainerID: cid,
				})
			}
		case bpfEventOpen:
			// Filter BEFORE reading /proc/<pid>/cgroup so openat never triggers a self-feedback loop.
			if !isSensitiveOpenPath(dataStr) {
				continue
			}
			cg := readCgroup(raw.PID)
			cid := extractContainerID(cg)
			_ = emitEvent(out, Event{
				Type:        "open",
				PID:         raw.PID,
				UID:         raw.UID,
				Comm:        comm,
				Path:        dataStr,
				Cgroup:      cg,
				ContainerID: cid,
			})
		}
	}
}

func cStr(b []byte) string {
	if idx := bytes.IndexByte(b, 0); idx >= 0 {
		b = b[:idx]
	}
	return strings.TrimSpace(string(b))
}

func uint32ToIPv4(v uint32) string {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	return net.IPv4(b[0], b[1], b[2], b[3]).String()
}

func readCgroup(pid uint32) string {
	b, err := os.ReadFile(filepath.Join("/proc", fmt.Sprintf("%d", pid), "cgroup"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(strings.ReplaceAll(string(b), "\n", ";"))
}

func readCmdline(pid uint32) string {
	b, err := os.ReadFile(filepath.Join("/proc", fmt.Sprintf("%d", pid), "cmdline"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(strings.ReplaceAll(string(b), "\x00", " "))
}
