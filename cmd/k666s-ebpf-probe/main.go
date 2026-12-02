package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

type probeConfig struct {
	Duration           time.Duration
	BTFPath            string
	AllowNoBTFFallback bool
	WantExec           bool
	WantTCP            bool
	WantDNS            bool
	WantOpen           bool
}

func parseEventFilter(raw string) (exec, tcp, dns, open bool) {
	if strings.TrimSpace(raw) == "" {
		return true, true, true, true
	}
	for _, tok := range strings.Split(strings.ToLower(raw), ",") {
		switch strings.TrimSpace(tok) {
		case "exec":
			exec = true
		case "tcp":
			tcp = true
		case "dns":
			dns = true
		case "open":
			open = true
		}
	}
	return
}

func main() {
	var (
		duration       time.Duration
		btfPath        string
		eventsCSV      string
		allowNoBTFFall bool
	)
	flag.DurationVar(&duration, "duration", 20*time.Second, "Short-lived observation window duration before automatic exit")
	flag.StringVar(&btfPath, "btf-path", "/sys/kernel/btf/vmlinux", "Host BTF vmlinux path for CO-RE preflight")
	flag.StringVar(&eventsCSV, "events", "exec,tcp,dns,open", "Comma-separated event classes: exec,tcp,dns,open")
	flag.BoolVar(&allowNoBTFFall, "allow-no-btf-fallback", false, "Allow timed /proc sampler when BTF is absent (default false so k666s handles degradation)")
	flag.Parse()

	if duration <= 0 {
		duration = 20 * time.Second
	}
	if duration > 5*time.Minute {
		duration = 5 * time.Minute
	}

	wantExec, wantTCP, wantDNS, wantOpen := parseEventFilter(eventsCSV)
	cfg := probeConfig{
		Duration:           duration,
		BTFPath:            btfPath,
		AllowNoBTFFallback: allowNoBTFFall,
		WantExec:           wantExec,
		WantTCP:            wantTCP,
		WantDNS:            wantDNS,
		WantOpen:           wantOpen,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	wctx, cancel := context.WithTimeout(ctx, duration)
	defer cancel()

	if err := runCollector(wctx, cfg, os.Stdout); err != nil {
		fmt.Fprintf(os.Stderr, "k666s-ebpf-probe error: %v\n", err)
		os.Exit(1)
	}
}
