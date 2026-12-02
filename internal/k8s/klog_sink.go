package k8s

import (
	"bytes"
	"flag"
	"strings"
	"sync"

	"k8s.io/klog/v2"
)

const defaultKlogRingCap = 200

type klogRingSink struct {
	mu    sync.Mutex
	lines []string
	cap   int
	buf   bytes.Buffer
}

func newKlogRingSink(capacity int) *klogRingSink {
	if capacity <= 0 {
		capacity = defaultKlogRingCap
	}
	return &klogRingSink{
		lines: make([]string, 0, capacity),
		cap:   capacity,
	}
}

const maxKlogLineBufSize = 64 * 1024

func (s *klogRingSink) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.buf.Len()+len(p) > maxKlogLineBufSize {
		s.buf.Reset()
	}
	s.buf.Write(p)
	for {
		raw := s.buf.Bytes()
		idx := bytes.IndexByte(raw, '\n')
		if idx < 0 {
			break
		}
		line := string(raw[:idx])
		s.buf.Next(idx + 1)
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "" {
			continue
		}
		if len(s.lines) >= s.cap {
			copy(s.lines, s.lines[1:])
			s.lines[len(s.lines)-1] = trimmed
		} else {
			s.lines = append(s.lines, trimmed)
		}
	}
	return len(p), nil
}

func (s *klogRingSink) Recent(n int) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n <= 0 || n > len(s.lines) {
		n = len(s.lines)
	}
	out := make([]string, n)
	copy(out, s.lines[len(s.lines)-n:])
	return out
}

func (s *klogRingSink) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lines = s.lines[:0]
	s.buf.Reset()
}

var (
	klogOnce sync.Once
	klogSink = newKlogRingSink(defaultKlogRingCap)
)

// SilenceKlog redirects k8s.io/klog/v2 away from stderr into an in-memory ring buffer
// so client-go Reflector/Watch warnings never corrupt Bubble Tea's AltScreen terminal.
func SilenceKlog() {
	klogOnce.Do(func() {
		fs := flag.NewFlagSet("k666s-klog", flag.ContinueOnError)
		klog.InitFlags(fs)
		_ = fs.Set("logtostderr", "false")
		_ = fs.Set("alsologtostderr", "false")
		_ = fs.Set("stderrthreshold", "FATAL")
		_ = fs.Set("v", "0")
		klog.SetOutput(klogSink)
	})
}

// RecentKlogLines returns up to n recent silenced klog lines for internal diagnostics.
func RecentKlogLines(n int) []string {
	return klogSink.Recent(n)
}
