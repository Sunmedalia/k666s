package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBTFPreflightEmitsStructuredDegradationStatus(t *testing.T) {
	var buf bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	err := runCollector(ctx, probeConfig{
		Duration:           200 * time.Millisecond,
		BTFPath:            "/nonexistent/path/to/vmlinux",
		AllowNoBTFFallback: false,
		WantExec:           true,
	}, &buf)
	if err != nil {
		t.Fatalf("runCollector returned unexpected error on missing BTF: %v", err)
	}
	line := strings.TrimSpace(buf.String())
	var ev Event
	if err := json.Unmarshal([]byte(line), &ev); err != nil {
		t.Fatalf("expected valid NDJSON status line, got %q: %v", line, err)
	}
	if ev.Type != "status" || ev.BTFAvailable == nil || *ev.BTFAvailable || !strings.Contains(ev.Error, "BTF unavailable") {
		t.Fatalf("unexpected BTF status event: %+v", ev)
	}
}

func TestDNSWireDecoderAndContainerIDExtraction(t *testing.T) {
	// Standard DNS query packet for "c2.evil.test" (QTYPE=A=1)
	pkt := []byte{
		0x12, 0x34, // ID
		0x01, 0x00, // Standard query flags (QR=0)
		0x00, 0x01, // QDCOUNT=1
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		2, 'c', '2',
		4, 'e', 'v', 'i', 'l',
		4, 't', 'e', 's', 't',
		0,          // end of QNAME
		0x00, 0x01, // QTYPE = A
		0x00, 0x01, // QCLASS = IN
	}
	dom, qt := parseDNSQueryName(pkt)
	if dom != "c2.evil.test" || qt != "A" {
		t.Fatalf("parseDNSQueryName got (%q, %q), want (c2.evil.test, A)", dom, qt)
	}

	cid := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	cg := "0::/kubepods.slice/kubepods-burstable.slice/cri-containerd-" + cid + ".scope"
	if got := extractContainerID(cg); got != cid {
		t.Fatalf("extractContainerID got %q, want %q", got, cid)
	}
}

func TestProcPollFallbackEmitsExplicitModeDisclosureStatus(t *testing.T) {
	tmp := t.TempDir()
	fakeBTF := filepath.Join(tmp, "vmlinux")
	if err := os.WriteFile(fakeBTF, []byte("btf"), 0o600); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	if err := runCollector(ctx, probeConfig{
		Duration: 50 * time.Millisecond,
		BTFPath:  fakeBTF,
		WantExec: false,
		WantTCP:  false,
		WantOpen: false,
	}, &buf); err != nil {
		t.Fatalf("runCollector returned error: %v", err)
	}
	firstLine := strings.Split(strings.TrimSpace(buf.String()), "\n")[0]
	var ev Event
	if err := json.Unmarshal([]byte(firstLine), &ev); err != nil {
		t.Fatalf("expected valid NDJSON status line, got %q: %v", firstLine, err)
	}
	if ev.Type != "status" || ev.Mode != "proc-poll-fallback" || !strings.Contains(ev.Warning, "without -tags ebpf_core") {
		t.Fatalf("expected explicit proc-poll-fallback mode disclosure status event, got %+v", ev)
	}
}
