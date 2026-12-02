package logstream

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"k666s/internal/k8s"
)

const DefaultRingCapacity = 20000

// LogEntry extends k8s.LogLine with structured pod/container routing & lazy JSON fields.
type LogEntry struct {
	Namespace     string
	PodName       string
	ContainerName string
	Source        string
	Timestamp     time.Time
	TimestampStr  string
	RawText       string
	IsSystem      bool
	SystemEvent   string // "+", "-", "err", "cap"
}

// ToLogLine converts LogEntry to a backward-compatible k8s.LogLine.
func (e LogEntry) ToLogLine() k8s.LogLine {
	src := e.Source
	if src == "" {
		if e.PodName != "" && e.ContainerName != "" {
			src = e.PodName + "/" + e.ContainerName
		} else if e.PodName != "" {
			src = e.PodName
		} else if e.ContainerName != "" {
			src = e.ContainerName
		}
	}
	return k8s.LogLine{
		Source:        src,
		Namespace:     e.Namespace,
		PodName:       e.PodName,
		ContainerName: e.ContainerName,
		Timestamp:     e.TimestampStr,
		Text:          e.RawText,
		IsSystem:      e.IsSystem,
		SystemEvent:   e.SystemEvent,
	}
}

// EntryFromLogLine upgrades a legacy k8s.LogLine into a LogEntry.
func EntryFromLogLine(l k8s.LogLine) LogEntry {
	pod, cont := l.PodName, l.ContainerName
	if pod == "" && cont == "" && l.Source != "" {
		if parts := strings.SplitN(l.Source, "/", 2); len(parts) == 2 {
			pod, cont = parts[0], parts[1]
		} else {
			cont = l.Source
		}
	}
	return LogEntry{
		Namespace:     l.Namespace,
		PodName:       pod,
		ContainerName: cont,
		Source:        l.Source,
		TimestampStr:  l.Timestamp,
		RawText:       l.Text,
		IsSystem:      l.IsSystem,
		SystemEvent:   l.SystemEvent,
	}
}

// RingBuffer is a fixed-capacity O(1) circular buffer for high-throughput log lines.
// Eviction overwrites the oldest slot with zero slice shifting or reallocation.
type RingBuffer struct {
	buf   []LogEntry
	cap   int
	head  int // index of oldest element
	count int
	seq   uint64 // monotonic total items pushed (for cache invalidation)
}

// NewRingBuffer creates a RingBuffer with capacity (defaulting to DefaultRingCapacity).
func NewRingBuffer(capacity int) *RingBuffer {
	if capacity <= 0 {
		capacity = DefaultRingCapacity
	}
	return &RingBuffer{
		buf: make([]LogEntry, capacity),
		cap: capacity,
	}
}

func (rb *RingBuffer) Len() int    { return rb.count }
func (rb *RingBuffer) Cap() int    { return rb.cap }
func (rb *RingBuffer) Seq() uint64 { return rb.seq }

// Push appends an entry in O(1), evicting the oldest entry if full.
func (rb *RingBuffer) Push(e LogEntry) {
	if rb.cap <= 0 {
		return
	}
	if rb.count < rb.cap {
		idx := (rb.head + rb.count) % rb.cap
		rb.buf[idx] = e
		rb.count++
	} else {
		rb.buf[rb.head] = e
		rb.head = (rb.head + 1) % rb.cap
	}
	rb.seq++
}

// PushBatch appends multiple entries in O(len(entries)).
func (rb *RingBuffer) PushBatch(entries []LogEntry) {
	for _, e := range entries {
		rb.Push(e)
	}
}

// At returns the logical i-th entry (0 = oldest, Len()-1 = newest).
func (rb *RingBuffer) At(i int) LogEntry {
	if i < 0 || i >= rb.count {
		return LogEntry{}
	}
	return rb.buf[(rb.head+i)%rb.cap]
}

// Clear resets the buffer in O(1) while releasing string references for GC.
func (rb *RingBuffer) Clear() {
	for i := range rb.buf {
		rb.buf[i] = LogEntry{}
	}
	rb.head = 0
	rb.count = 0
	rb.seq++
}

// Resize adjusts buffer capacity, preserving the most recent entries up to newCap.
func (rb *RingBuffer) Resize(newCap int) {
	if newCap <= 0 || newCap == rb.cap {
		return
	}
	next := make([]LogEntry, newCap)
	keep := rb.count
	start := 0
	if keep > newCap {
		start = keep - newCap
		keep = newCap
	}
	for i := 0; i < keep; i++ {
		next[i] = rb.At(start + i)
	}
	rb.buf = next
	rb.cap = newCap
	rb.head = 0
	rb.count = keep
	rb.seq++
}

// Snapshot returns an ordered copy of all entries from oldest to newest.
func (rb *RingBuffer) Snapshot() []LogEntry {
	out := make([]LogEntry, rb.count)
	for i := 0; i < rb.count; i++ {
		out[i] = rb.At(i)
	}
	return out
}

// ---- Lightweight JSON Field Extraction & Projection ----

var defaultCompactJSONKeys = []string{
	"level", "lvl", "severity",
	"msg", "message",
	"err", "error",
	"trace_id", "traceId", "request_id", "req_id",
	"status", "http_status", "latency_ms", "duration",
}

// ParseJSONObject parses raw if it looks like a JSON object.
func ParseJSONObject(raw string) (map[string]any, bool) {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) < 2 || trimmed[0] != '{' || trimmed[len(trimmed)-1] != '}' {
		return nil, false
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(trimmed), &m); err != nil || len(m) == 0 {
		return nil, false
	}
	return m, true
}

// LookupDottedField traverses a nested JSON map using dotted path notation (e.g. "http.status").
func LookupDottedField(obj map[string]any, path string) (any, bool) {
	if obj == nil || path == "" {
		return nil, false
	}
	// Direct exact key match takes priority (e.g. keys literally containing dots).
	if v, ok := obj[path]; ok {
		return v, true
	}
	parts := strings.Split(path, ".")
	var cur any = obj
	for _, p := range parts {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		next, exists := m[p]
		if !exists {
			return nil, false
		}
		cur = next
	}
	return cur, true
}

// FormatCompactJSON builds a concise high-density single-line projection of a JSON log object.
// When customFields is non-empty, only those dotted fields are projected in order;
// otherwise well-known structured log fields (level/msg/err/trace_id + top extras) are selected.
func FormatCompactJSON(raw string, customFields []string) (string, string, bool) {
	obj, ok := ParseJSONObject(raw)
	if !ok {
		return "", "", false
	}
	levelVal := ""
	for _, lk := range []string{"level", "lvl", "severity"} {
		if v, exists := obj[lk]; exists {
			levelVal = formatScalar(v)
			break
		}
	}

	var parts []string
	if len(customFields) > 0 {
		for _, f := range customFields {
			f = strings.TrimSpace(f)
			if f == "" {
				continue
			}
			if v, found := LookupDottedField(obj, f); found {
				parts = append(parts, fmt.Sprintf("%s=%s", f, formatScalar(v)))
			}
		}
		if len(parts) == 0 {
			return "(no matching JSON fields)", levelVal, true
		}
		return strings.Join(parts, " "), levelVal, true
	}

	used := map[string]bool{"ts": true, "time": true, "timestamp": true}
	for _, k := range defaultCompactJSONKeys {
		if v, exists := obj[k]; exists {
			used[k] = true
			sv := formatScalar(v)
			if k == "level" || k == "lvl" || k == "severity" {
				parts = append(parts, strings.ToUpper(sv))
			} else if k == "msg" || k == "message" {
				parts = append(parts, sv)
			} else {
				parts = append(parts, fmt.Sprintf("%s=%s", k, sv))
			}
		}
	}
	// Include up to 3 remaining sorted fields for context without cluttering the single line.
	var extra []string
	for k := range obj {
		if !used[k] {
			extra = append(extra, k)
		}
	}
	sort.Strings(extra)
	for i, k := range extra {
		if i >= 3 {
			break
		}
		parts = append(parts, fmt.Sprintf("%s=%s", k, formatScalar(obj[k])))
	}
	if len(parts) == 0 {
		return raw, levelVal, true
	}
	return strings.Join(parts, " "), levelVal, true
}

func formatScalar(v any) string {
	switch tv := v.(type) {
	case nil:
		return "null"
	case string:
		return tv
	case bool, float64, int, int64:
		return fmt.Sprintf("%v", tv)
	default:
		b, err := json.Marshal(tv)
		if err != nil {
			return fmt.Sprintf("%v", tv)
		}
		return string(b)
	}
}
