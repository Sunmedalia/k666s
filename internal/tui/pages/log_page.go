package pages

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
	"k666s/internal/format"
	"k666s/internal/k8s"
	"k666s/internal/k8s/logstream"
	"k666s/internal/tui/appctx"
	"k666s/internal/tui/keys"
	"k666s/internal/tui/styles"
)

var (
	tailPresets  = []int64{200, 500, 2000, 0} // 0 means all
	sincePresets = []struct {
		label string
		dur   time.Duration
	}{
		{"ALL", 0},
		{"5m", 5 * time.Minute},
		{"15m", 15 * time.Minute},
		{"1h", time.Hour},
	}
)

type logInputMode int

const (
	logInputNone logInputMode = iota
	logInputSearch
	logInputFilter
	logInputJSONFields
)

// LogPage is a Stern-grade virtual-viewport log viewer backed by an O(1) fixed-capacity
// RingBuffer, supporting dynamic multi-Pod streams, 3-state JSON projection, Include/Exclude
// regex filtering, highlight-only search, and --since time windows.
type LogPage struct {
	ctx           *appctx.Context
	cluster       string
	client        *k8s.Client
	mode          logstream.TargetMode
	kind          k8s.ResourceKind
	namespace     string
	name          string
	selectorQuery string
	containers    []string
	containerIdx  int
	allContainers bool

	follow     bool
	previous   bool
	jsonMode   format.JSONViewMode
	jsonFields []string
	jsonRaw    string
	wrap       bool
	showTS     bool
	tailIdx    int
	sinceIdx   int

	inputMode  logInputMode
	search     string
	filterRaw  string
	includeRe  []*regexp.Regexp
	excludeRe  []*regexp.Regexp
	filterErr  string

	ring        *logstream.RingBuffer
	maxLines    int
	maxStreams   int
	filteredIdx []int // ring indices passing Include/Exclude filter (nil when filter is empty)
	matchIdxList []int // visible-entry indices matching highlight search
	matchIdx    int

	scrollEntry int
	autoScroll  bool
	vpWidth     int
	vpHeight    int
	width       int
	height      int

	cancel     context.CancelFunc
	streamCh   <-chan k8s.LogLine
	entryCh    <-chan logstream.LogEntry
	aggregator logstream.Aggregator
	streamID   int
}

func NewLogPage(ctx *appctx.Context) *LogPage {
	return &LogPage{
		ctx:        ctx,
		follow:     true,
		showTS:     true,
		wrap:       true,
		autoScroll: true,
		maxLines:   logstream.DefaultRingCapacity,
		maxStreams: logstream.DefaultMaxStreams,
		ring:       logstream.NewRingBuffer(logstream.DefaultRingCapacity),
		matchIdx:   -1,
		vpWidth:    116,
		vpHeight:   27,
		width:      120,
		height:     33,
	}
}

func (lp *LogPage) Init() tea.Cmd             { return nil }
func (lp *LogPage) ID() string                { return "logs" }
func (lp *LogPage) Title() string             { return "Logs" }
func (lp *LogPage) Breadcrumb() string        { return "Logs:" + lp.displayTarget() }
func (lp *LogPage) CapturingInput() bool      { return lp.inputMode != logInputNone }
func (lp *LogPage) OnEnter(ctx *appctx.Context) tea.Cmd { lp.ctx = ctx; return nil }
func (lp *LogPage) OnLeave() tea.Cmd          { lp.Stop(); return nil }

func (lp *LogPage) displayTarget() string {
	if lp.selectorQuery != "" {
		return lp.selectorQuery
	}
	return lp.name
}

func (lp *LogPage) SetSize(w, h int) {
	lp.width = w
	lp.height = h
	lp.Resize(w, h)
}

func (lp *LogPage) SetStreamTarget(cluster string, cl *k8s.Client) {
	lp.cluster = cluster
	lp.client = cl
}
func (lp *LogPage) StreamClient() *k8s.Client            { return lp.client }
func (lp *LogPage) StreamID() int                        { return lp.streamID }
func (lp *LogPage) SetStreamID(id int)                   { lp.streamID = id }
func (lp *LogPage) StreamChan() <-chan k8s.LogLine       { return lp.streamCh }
func (lp *LogPage) EntryChan() <-chan logstream.LogEntry { return lp.entryCh }
func (lp *LogPage) JSONMode() format.JSONViewMode        { return lp.jsonMode }
func (lp *LogPage) JSONFields() []string                 { return lp.jsonFields }
func (lp *LogPage) FilterRaw() string                    { return lp.filterRaw }
func (lp *LogPage) SinceDuration() time.Duration         { return sincePresets[lp.sinceIdx%len(sincePresets)].dur }
func (lp *LogPage) SinceLabel() string                   { return sincePresets[lp.sinceIdx%len(sincePresets)].label }

func (lp *LogPage) SetMaxLines(n int) {
	if n <= 0 {
		n = logstream.DefaultRingCapacity
	}
	lp.maxLines = n
	lp.ring.Resize(n)
	lp.rebuildIndices()
}

func (lp *LogPage) SetMaxStreams(n int) {
	if n > 0 {
		lp.maxStreams = n
	}
}

func (lp *LogPage) SetDefaultJSONFields(fields []string) {
	if len(fields) > 0 {
		lp.jsonFields = append([]string(nil), fields...)
		lp.jsonRaw = strings.Join(fields, ",")
	}
}

// RawLines returns a snapshot slice of buffered LogLines (for export and tests).
func (lp *LogPage) RawLines() []k8s.LogLine {
	snaps := lp.ring.Snapshot()
	out := make([]k8s.LogLine, len(snaps))
	for i, e := range snaps {
		out[i] = e.ToLogLine()
	}
	return out
}

// VisibleLineCount returns the number of entries currently visible after Include/Exclude filtering.
func (lp *LogPage) VisibleLineCount() int {
	if lp.filterActive() {
		return len(lp.filteredIdx)
	}
	return lp.ring.Len()
}

// RenderedLines returns visible lines count for legacy tests without forcing eager 20K formatting.
func (lp *LogPage) RenderedLines() []string {
	n := lp.VisibleLineCount()
	out := make([]string, n)
	for i := 0; i < n; i++ {
		out[i] = lp.visibleEntryAt(i).RawText
	}
	return out
}

func (lp *LogPage) MatchLines() []int { return lp.matchIdxList }
func (lp *LogPage) MatchIdx() int     { return lp.matchIdx }

func (lp *LogPage) AttachStream(cancel context.CancelFunc, ch <-chan k8s.LogLine) int {
	lp.Stop()
	lp.ring.Clear()
	lp.filteredIdx = nil
	lp.matchIdxList = nil
	lp.matchIdx = -1
	lp.scrollEntry = 0
	lp.cancel = cancel
	lp.streamCh = ch
	lp.entryCh = nil
	lp.aggregator = nil
	lp.streamID++
	return lp.streamID
}

func (lp *LogPage) BeginPendingStream() int {
	lp.Stop()
	lp.ring.Clear()
	lp.filteredIdx = nil
	lp.matchIdxList = nil
	lp.matchIdx = -1
	lp.scrollEntry = 0
	lp.streamID++
	return lp.streamID
}

func (lp *LogPage) BindAggregatorStream(streamID int, cancel context.CancelFunc, ch <-chan logstream.LogEntry, agg logstream.Aggregator) bool {
	if lp.streamID != streamID {
		return false
	}
	lp.cancel = cancel
	lp.streamCh = nil
	lp.entryCh = ch
	lp.aggregator = agg
	return true
}

func (lp *LogPage) AttachAggregatorStream(cancel context.CancelFunc, ch <-chan logstream.LogEntry, agg logstream.Aggregator) int {
	lp.Stop()
	lp.ring.Clear()
	lp.filteredIdx = nil
	lp.matchIdxList = nil
	lp.matchIdx = -1
	lp.scrollEntry = 0
	lp.cancel = cancel
	lp.streamCh = nil
	lp.entryCh = ch
	lp.aggregator = agg
	lp.streamID++
	return lp.streamID
}

func (lp *LogPage) Open(kind k8s.ResourceKind, namespace, name string, containers []string) {
	lp.OpenWithContainer(kind, namespace, name, containers, "")
}

func (lp *LogPage) OpenWithContainer(kind k8s.ResourceKind, namespace, name string, containers []string, preferred string) {
	lp.Stop()
	lp.cluster = ""
	lp.client = nil
	lp.kind = kind
	if kind == k8s.KindPods || kind == "" {
		lp.mode = logstream.TargetPod
	} else {
		lp.mode = logstream.TargetWorkload
	}
	lp.namespace = namespace
	lp.name = name
	lp.selectorQuery = ""
	lp.containers = containers
	lp.containerIdx = 0
	lp.allContainers = len(containers) > 1 || kind != k8s.KindPods
	if preferred != "" {
		for i, c := range containers {
			if c == preferred {
				lp.containerIdx = i
				lp.allContainers = false
				break
			}
		}
	}
	lp.previous = false
	lp.resetFiltersAndBuffer()
}

// OpenSelector initializes LogPage for multi-Pod label selector or pod-regex aggregation
// (triggered via ':logs app=payments' or ':logs payments-.*').
func (lp *LogPage) OpenSelector(namespace, query string) {
	lp.Stop()
	lp.cluster = ""
	lp.client = nil
	lp.kind = k8s.KindPods
	lp.namespace = namespace
	lp.name = query
	lp.selectorQuery = strings.TrimSpace(query)
	if strings.Contains(lp.selectorQuery, "=") {
		lp.mode = logstream.TargetSelector
	} else {
		lp.mode = logstream.TargetPodRegex
	}
	lp.containers = nil
	lp.containerIdx = 0
	lp.allContainers = true
	lp.previous = false
	lp.resetFiltersAndBuffer()
}

func (lp *LogPage) resetFiltersAndBuffer() {
	lp.search = ""
	lp.filterRaw = ""
	lp.includeRe = nil
	lp.excludeRe = nil
	lp.filterErr = ""
	lp.inputMode = logInputNone
	lp.ring.Clear()
	lp.filteredIdx = nil
	lp.matchIdxList = nil
	lp.matchIdx = -1
	lp.scrollEntry = 0
	lp.autoScroll = true
}

func (lp *LogPage) Stop() {
	if lp.cancel != nil {
		lp.cancel()
		lp.cancel = nil
	}
	lp.streamCh = nil
	lp.entryCh = nil
	lp.aggregator = nil
}

func (lp *LogPage) CurrentContainer() string {
	if lp.allContainers || len(lp.containers) == 0 {
		return "all"
	}
	if lp.containerIdx >= 0 && lp.containerIdx < len(lp.containers) {
		return lp.containers[lp.containerIdx]
	}
	return lp.containers[0]
}

func (lp *LogPage) CycleContainer() {
	if len(lp.containers) <= 1 {
		return
	}
	if lp.allContainers {
		lp.allContainers = false
		lp.containerIdx = 0
		return
	}
	lp.containerIdx++
	if lp.containerIdx >= len(lp.containers) {
		lp.allContainers = true
		lp.containerIdx = 0
	}
}

func (lp *LogPage) CurrentTail() int64 {
	return tailPresets[lp.tailIdx%len(tailPresets)]
}

func (lp *LogPage) CycleTail() {
	lp.tailIdx = (lp.tailIdx + 1) % len(tailPresets)
}

func (lp *LogPage) CycleSince() {
	lp.sinceIdx = (lp.sinceIdx + 1) % len(sincePresets)
}

func (lp *LogPage) CycleJSONMode() {
	lp.jsonMode = format.JSONViewMode((int(lp.jsonMode) + 1) % 3)
}

func (lp *LogPage) LogOptions() k8s.LogOptions {
	return k8s.LogOptions{
		Kind:          lp.kind,
		Namespace:     lp.namespace,
		Name:          lp.name,
		Container:     lp.CurrentContainer(),
		AllContainers: lp.allContainers,
		Follow:        lp.follow && !lp.previous,
		Previous:      lp.previous,
		TailLines:     lp.CurrentTail(),
		Timestamps:    lp.showTS,
	}
}

// StreamQuery builds a logstream.Query for the dynamic Stern-grade multi-Pod Aggregator.
func (lp *LogPage) StreamQuery() logstream.Query {
	q := logstream.Query{
		Mode:          lp.mode,
		Kind:          lp.kind,
		Namespace:     lp.namespace,
		Name:          lp.name,
		ContainerName: lp.CurrentContainer(),
		Follow:        lp.follow && !lp.previous,
		Previous:      lp.previous,
		TailLines:     lp.CurrentTail(),
		Since:         lp.SinceDuration(),
		Timestamps:    lp.showTS,
		MaxStreams:    lp.maxStreams,
	}
	if lp.mode == logstream.TargetSelector {
		q.LabelSelector = lp.selectorQuery
	} else if lp.mode == logstream.TargetPodRegex && lp.selectorQuery != "" {
		if re, err := regexp.Compile(lp.selectorQuery); err == nil {
			q.PodRegex = re
		} else {
			q.PodRegex = regexp.MustCompile(regexp.QuoteMeta(lp.selectorQuery))
		}
	}
	return q
}

func (lp *LogPage) Resize(width, height int) {
	lp.width = width
	lp.height = height
	lp.vpWidth = styles.MaxInt(width-4, 20)
	lp.vpHeight = styles.MaxInt(height-6, 4)
	lp.clampScroll()
}

func (lp *LogPage) AppendLine(line k8s.LogLine) {
	lp.AppendLines([]k8s.LogLine{line})
}

func (lp *LogPage) AppendLines(lines []k8s.LogLine) {
	if len(lines) == 0 {
		return
	}
	entries := make([]logstream.LogEntry, len(lines))
	for i, l := range lines {
		entries[i] = logstream.EntryFromLogLine(l)
	}
	lp.AppendEntries(entries)
}

// AppendEntries pushes a batch of LogEntries into the O(1) RingBuffer and incrementally updates
// filter/match indices (zero full-buffer string concatenation!).
func (lp *LogPage) AppendEntries(entries []logstream.LogEntry) {
	if len(entries) == 0 {
		return
	}
	prevLen := lp.ring.Len()
	willEvict := prevLen+len(entries) > lp.ring.Cap()
	lp.ring.PushBatch(entries)

	if willEvict {
		lp.rebuildIndices()
	} else {
		for i, e := range entries {
			ringIdx := prevLen + i
			if lp.filterActive() {
				if !lp.matchesFilter(e) {
					continue
				}
				visIdx := len(lp.filteredIdx)
				lp.filteredIdx = append(lp.filteredIdx, ringIdx)
				if lp.search != "" && format.MatchesLogSearch(e.ToLogLine(), lp.search) {
					lp.matchIdxList = append(lp.matchIdxList, visIdx)
				}
			} else if lp.search != "" && format.MatchesLogSearch(e.ToLogLine(), lp.search) {
				lp.matchIdxList = append(lp.matchIdxList, ringIdx)
			}
		}
	}

	if lp.autoScroll {
		lp.scrollToBottom()
	} else {
		lp.clampScroll()
	}
}

func (lp *LogPage) filterActive() bool {
	return len(lp.includeRe) > 0 || len(lp.excludeRe) > 0
}

func (lp *LogPage) compileFilter(raw string) {
	lp.filterRaw = raw
	lp.includeRe = nil
	lp.excludeRe = nil
	lp.filterErr = ""
	for _, tok := range strings.Fields(strings.TrimSpace(raw)) {
		neg := strings.HasPrefix(tok, "!") && len(tok) > 1
		pat := tok
		if neg {
			pat = tok[1:]
		}
		re, err := regexp.Compile("(?i)" + pat)
		if err != nil {
			lp.filterErr = "invalid regex: " + pat
			continue
		}
		if neg {
			lp.excludeRe = append(lp.excludeRe, re)
		} else {
			lp.includeRe = append(lp.includeRe, re)
		}
	}
	lp.rebuildIndices()
}

func (lp *LogPage) matchesFilter(e logstream.LogEntry) bool {
	if e.IsSystem {
		return true
	}
	haystack := e.Source + " " + e.PodName + " " + e.ContainerName + " " + e.RawText
	for _, ex := range lp.excludeRe {
		if ex.MatchString(haystack) {
			return false
		}
	}
	for _, inc := range lp.includeRe {
		if !inc.MatchString(haystack) {
			return false
		}
	}
	return true
}

func (lp *LogPage) visibleEntryAt(visIdx int) logstream.LogEntry {
	if lp.filterActive() {
		if visIdx < 0 || visIdx >= len(lp.filteredIdx) {
			return logstream.LogEntry{}
		}
		return lp.ring.At(lp.filteredIdx[visIdx])
	}
	return lp.ring.At(visIdx)
}

func (lp *LogPage) rebuildIndices() {
	n := lp.ring.Len()
	if lp.filterActive() {
		lp.filteredIdx = lp.filteredIdx[:0]
		for i := 0; i < n; i++ {
			if lp.matchesFilter(lp.ring.At(i)) {
				lp.filteredIdx = append(lp.filteredIdx, i)
			}
		}
	} else {
		lp.filteredIdx = nil
	}

	lp.matchIdxList = lp.matchIdxList[:0]
	if lp.search != "" {
		visN := lp.VisibleLineCount()
		for i := 0; i < visN; i++ {
			if format.MatchesLogSearch(lp.visibleEntryAt(i).ToLogLine(), lp.search) {
				lp.matchIdxList = append(lp.matchIdxList, i)
			}
		}
	}
	if len(lp.matchIdxList) == 0 {
		lp.matchIdx = -1
	} else if lp.matchIdx >= len(lp.matchIdxList) {
		lp.matchIdx = len(lp.matchIdxList) - 1
	}
	if lp.autoScroll {
		lp.scrollToBottom()
	} else {
		lp.clampScroll()
	}
}

func (lp *LogPage) maxScrollOffset() int {
	return styles.MaxInt(0, lp.VisibleLineCount()-styles.MaxInt(lp.vpHeight, 1))
}

func (lp *LogPage) clampScroll() {
	if lp.scrollEntry < 0 {
		lp.scrollEntry = 0
	}
	maxOff := lp.maxScrollOffset()
	if lp.scrollEntry > maxOff {
		lp.scrollEntry = maxOff
	}
}

func (lp *LogPage) scrollToBottom() {
	lp.scrollEntry = lp.maxScrollOffset()
}

func (lp *LogPage) PageInfo() (curPage, totalPages, startLine, endLine, totalLines int) {
	totalLines = lp.VisibleLineCount()
	pageH := styles.MaxInt(lp.vpHeight, 1)
	if totalLines == 0 {
		return 1, 1, 0, 0, 0
	}
	totalPages = (totalLines + pageH - 1) / pageH
	curPage = (lp.scrollEntry / pageH) + 1
	if curPage < 1 {
		curPage = 1
	}
	if curPage > totalPages {
		curPage = totalPages
	}
	startLine = styles.MinInt(lp.scrollEntry+1, totalLines)
	endLine = styles.MinInt(lp.scrollEntry+pageH, totalLines)
	return
}

func (lp *LogPage) PrevPage() {
	lp.autoScroll = false
	step := styles.MaxInt(lp.vpHeight, 1)
	lp.scrollEntry = styles.MaxInt(0, lp.scrollEntry-step)
}

func (lp *LogPage) NextPage() {
	step := styles.MaxInt(lp.vpHeight, 1)
	maxOff := lp.maxScrollOffset()
	lp.scrollEntry = styles.MinInt(maxOff, lp.scrollEntry+step)
	if lp.scrollEntry >= maxOff && lp.follow {
		lp.autoScroll = true
	}
}

func (lp *LogPage) FirstPage() {
	lp.autoScroll = false
	lp.scrollEntry = 0
}

func (lp *LogPage) LastPage() {
	lp.autoScroll = true
	lp.scrollToBottom()
}

func (lp *LogPage) JumpMatch(delta int) {
	if len(lp.matchIdxList) == 0 {
		return
	}
	lp.autoScroll = false
	if lp.matchIdx < 0 {
		if delta >= 0 {
			lp.matchIdx = 0
		} else {
			lp.matchIdx = len(lp.matchIdxList) - 1
		}
	} else {
		lp.matchIdx = (lp.matchIdx + delta + len(lp.matchIdxList)) % len(lp.matchIdxList)
	}
	target := lp.matchIdxList[lp.matchIdx]
	lp.scrollEntry = styles.MaxInt(0, target-lp.vpHeight/3)
	lp.clampScroll()
}

func (lp *LogPage) ExportToFile() (string, error) {
	safeName := strings.ReplaceAll(lp.displayTarget(), "/", "_")
	safeName = strings.ReplaceAll(safeName, "=", "_")
	fname := fmt.Sprintf("k666s-logs-%s-%s.log", safeName, time.Now().Format("20060102-150405"))
	var b strings.Builder
	visN := lp.VisibleLineCount()
	for i := 0; i < visN; i++ {
		l := lp.visibleEntryAt(i).ToLogLine()
		if l.Timestamp != "" {
			b.WriteString(l.Timestamp + " ")
		}
		if l.Source != "" {
			b.WriteString("[" + l.Source + "] ")
		}
		b.WriteString(l.Text + "\n")
	}
	if err := os.WriteFile(fname, []byte(b.String()), 0644); err != nil {
		return "", err
	}
	return fname, nil
}

func (lp *LogPage) HelpBindings(_ bool) []key.Binding {
	return []key.Binding{
		keys.Hint("h/l", "Page"),
		keys.Hint("g/G", "First/Last"),
		keys.Hint("f", "Follow"),
		keys.Hint("p", "Prev"),
		keys.Hint("C", "Container"),
		keys.Hint("J", "JSON"),
		keys.Hint("K", "Fields"),
		keys.Hint("F", "Filter"),
		keys.Hint("T", "Since"),
		keys.Hint("w", "Wrap"),
		keys.Hint("t", "Tail"),
		keys.Hint("/", "Highlight"),
		keys.Hint("n/N", "Match"),
		keys.Hint("S", "Save"),
		keys.Hint("Esc", "Back"),
	}
}

func (lp *LogPage) handleInlineInput(msg tea.KeyMsg) tea.Cmd {
	switch lp.inputMode {
	case logInputSearch:
		switch msg.Type {
		case tea.KeyEnter:
			lp.inputMode = logInputNone
			lp.matchIdx = -1
			if len(lp.matchIdxList) > 0 {
				lp.JumpMatch(1)
			}
		case tea.KeyEsc:
			lp.inputMode = logInputNone
			lp.search = ""
			lp.rebuildIndices()
		case tea.KeyBackspace:
			if len(lp.search) > 0 {
				rs := []rune(lp.search)
				lp.search = string(rs[:len(rs)-1])
				lp.rebuildIndices()
			}
		case tea.KeyRunes, tea.KeySpace:
			lp.search += msg.String()
			lp.rebuildIndices()
		}
	case logInputFilter:
		switch msg.Type {
		case tea.KeyEnter:
			lp.inputMode = logInputNone
		case tea.KeyEsc:
			lp.inputMode = logInputNone
			lp.compileFilter("")
		case tea.KeyBackspace:
			if len(lp.filterRaw) > 0 {
				rs := []rune(lp.filterRaw)
				lp.compileFilter(string(rs[:len(rs)-1]))
			}
		case tea.KeyRunes, tea.KeySpace:
			lp.compileFilter(lp.filterRaw + msg.String())
		}
	case logInputJSONFields:
		switch msg.Type {
		case tea.KeyEnter:
			lp.inputMode = logInputNone
			lp.applyJSONFields(lp.jsonRaw)
		case tea.KeyEsc:
			lp.inputMode = logInputNone
			lp.applyJSONFields("")
		case tea.KeyBackspace:
			if len(lp.jsonRaw) > 0 {
				rs := []rune(lp.jsonRaw)
				lp.jsonRaw = string(rs[:len(rs)-1])
			}
		case tea.KeyRunes, tea.KeySpace:
			lp.jsonRaw += msg.String()
		}
	}
	return nil
}

func (lp *LogPage) applyJSONFields(raw string) {
	lp.jsonRaw = strings.TrimSpace(raw)
	lp.jsonFields = nil
	if lp.jsonRaw == "" {
		return
	}
	for _, f := range strings.Split(lp.jsonRaw, ",") {
		f = strings.TrimSpace(f)
		if f != "" {
			lp.jsonFields = append(lp.jsonFields, f)
		}
	}
	if len(lp.jsonFields) > 0 && lp.jsonMode == format.JSONModeRaw {
		lp.jsonMode = format.JSONModeCompact
	}
}

func (lp *LogPage) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	km, ok := msg.(tea.KeyMsg)
	if !ok {
		return lp, nil
	}
	if lp.inputMode != logInputNone {
		return lp, lp.handleInlineInput(km)
	}

	k := km.String()
	switch k {
	case "esc":
		if lp.search != "" || lp.filterRaw != "" {
			lp.search = ""
			lp.compileFilter("")
			return lp, nil
		}
		return lp, appctx.EmitCmd(lp.ctx, appctx.PopPageMsg{})
	case "left", "h", "pgup", "[", "b":
		lp.PrevPage()
		return lp, nil
	case "right", "l", "pgdown", "]", " ":
		lp.NextPage()
		return lp, nil
	case "up", "k":
		lp.autoScroll = false
		if lp.scrollEntry > 0 {
			lp.scrollEntry--
		}
		return lp, nil
	case "down", "j":
		maxOff := lp.maxScrollOffset()
		if lp.scrollEntry < maxOff {
			lp.scrollEntry++
		}
		if lp.scrollEntry >= maxOff && lp.follow {
			lp.autoScroll = true
		}
		return lp, nil
	case "g":
		lp.FirstPage()
		return lp, nil
	case "G":
		lp.LastPage()
		return lp, nil
	case "/":
		lp.inputMode = logInputSearch
		return lp, nil
	case "F":
		lp.inputMode = logInputFilter
		return lp, nil
	case "K":
		lp.inputMode = logInputJSONFields
		return lp, nil
	case "n":
		lp.JumpMatch(1)
		return lp, nil
	case "N":
		lp.JumpMatch(-1)
		return lp, nil
	case "f":
		lp.follow = !lp.follow
		lp.autoScroll = lp.follow
		return lp, appctx.EmitCmd(lp.ctx, appctx.RestartLogStreamMsg{})
	case "p":
		lp.previous = !lp.previous
		return lp, appctx.EmitCmd(lp.ctx, appctx.RestartLogStreamMsg{})
	case "C":
		lp.CycleContainer()
		return lp, appctx.EmitCmd(lp.ctx, appctx.RestartLogStreamMsg{})
	case "t":
		lp.CycleTail()
		return lp, appctx.EmitCmd(lp.ctx, appctx.RestartLogStreamMsg{})
	case "T":
		lp.CycleSince()
		return lp, appctx.EmitCmd(lp.ctx, appctx.RestartLogStreamMsg{})
	case "J":
		lp.CycleJSONMode()
		return lp, nil
	case "w":
		lp.wrap = !lp.wrap
		return lp, nil
	case "S":
		fname, err := lp.ExportToFile()
		if err != nil {
			return lp, toastCmd(lp.ctx, "Export failed: "+err.Error(), true)
		}
		return lp, toastCmd(lp.ctx, "Saved logs to ./"+fname, false)
	}
	return lp, nil
}

// renderVirtualViewport formats ONLY the entries visible inside the current screen window (O(vpHeight)).
func (lp *LogPage) renderVirtualViewport(w, h int) string {
	total := lp.VisibleLineCount()
	if total == 0 {
		msg := "  Waiting for log stream... (press 'p' to check previous crashed container logs)"
		if lp.filterActive() && lp.ring.Len() > 0 {
			msg = fmt.Sprintf("  0/%d lines match filter %q (press Esc to clear filter)", lp.ring.Len(), lp.filterRaw)
		}
		lines := make([]string, h)
		lines[0] = styles.Muted.Render(msg)
		return strings.Join(lines, "\n")
	}

	opts := format.LogFormatOpts{
		ShowTimestamp: lp.showTS,
		JSONMode:      lp.jsonMode,
		JSONFields:    lp.jsonFields,
		Search:        lp.search,
	}

	out := make([]string, 0, h)
	for i := lp.scrollEntry; i < total && len(out) < h; i++ {
		line := lp.visibleEntryAt(i).ToLogLine()
		formatted := format.FormatLogLine(line, opts)
		for _, fl := range formatted {
			if len(out) >= h {
				break
			}
			if lp.wrap && w > 10 {
				wrapped := ansi.Hardwrap(fl, w, true)
				for _, wl := range strings.Split(wrapped, "\n") {
					if len(out) >= h {
						break
					}
					out = append(out, wl)
				}
			} else {
				out = append(out, fl)
			}
		}
	}
	for len(out) < h {
		out = append(out, "")
	}
	return strings.Join(out[:h], "\n")
}

func (lp *LogPage) View() string {
	innerW := lp.width - 2
	innerH := lp.height - 2
	if innerW < 24 || innerH < 6 {
		return ""
	}
	lp.vpWidth = styles.MaxInt(innerW-2, 20)
	lp.vpHeight = styles.MaxInt(innerH-4, 4)
	lp.clampScroll()

	target := fmt.Sprintf(" Logs %s/%s", lp.namespace, lp.displayTarget())
	if lp.mode == logstream.TargetSelector {
		target = fmt.Sprintf(" Logs [selector:%s] %s", lp.namespace, lp.selectorQuery)
	} else if lp.mode == logstream.TargetPodRegex {
		target = fmt.Sprintf(" Logs [regex:%s] %s", lp.namespace, lp.selectorQuery)
	} else if lp.kind != k8s.KindPods {
		target = fmt.Sprintf(" Logs [%s] %s/%s", lp.kind, lp.namespace, lp.name)
	}
	title := styles.Title.Render(target) + "  " + styles.Muted.Render("container:"+lp.CurrentContainer())

	var pillList []string
	if lp.aggregator != nil {
		activeCnt := len(lp.aggregator.ActiveTargets())
		capped := lp.aggregator.CappedCount()
		if capped > 0 {
			pillList = append(pillList, styles.PillWarn.Render(fmt.Sprintf("STREAMS:%d (+%d CAP)", activeCnt, capped)))
		} else {
			pillList = append(pillList, styles.PillOff.Render(fmt.Sprintf("STREAMS:%d", activeCnt)))
		}
	}

	followPill := styles.PillOff.Render("FOLLOW:OFF")
	if lp.follow && !lp.previous {
		if lp.autoScroll {
			followPill = styles.PillOn.Render("FOLLOW:ON")
		} else {
			followPill = styles.PillWarn.Render("FOLLOW:PAUSED")
		}
	}
	prevPill := styles.PillOff.Render("PREV:OFF")
	if lp.previous {
		prevPill = styles.PillWarn.Render("PREV:ON")
	}
	jsonPill := styles.PillOff.Render("JSON:" + lp.jsonMode.Label())
	if lp.jsonMode != format.JSONModeRaw {
		jsonPill = styles.PillOn.Render("JSON:" + lp.jsonMode.Label())
	}
	wrapPill := styles.PillOff.Render("WRAP:OFF")
	if lp.wrap {
		wrapPill = styles.PillOn.Render("WRAP:ON")
	}
	tailStr := "ALL"
	if lp.CurrentTail() > 0 {
		tailStr = fmt.Sprintf("%d", lp.CurrentTail())
	}
	tailPill := styles.PillOff.Render("TAIL:" + tailStr)
	sincePill := styles.PillOff.Render("SINCE:" + lp.SinceLabel())
	if lp.SinceDuration() > 0 {
		sincePill = styles.PillOn.Render("SINCE:" + lp.SinceLabel())
	}

	pillList = append(pillList, followPill, prevPill, jsonPill, wrapPill, tailPill, sincePill)
	topLine := styles.JoinLeftRight(title, strings.Join(pillList, " "), innerW)

	// Toolbar line 2: interactive search / filter / JSON fields / status + page indicator
	var barLeft string
	switch lp.inputMode {
	case logInputSearch:
		barLeft = " " + styles.TabActive.Render("Search: "+lp.search+"_") + " " + styles.Muted.Render("(Enter: highlight | Esc: clear)")
	case logInputFilter:
		barLeft = " " + styles.TabActive.Render("Filter (regex / !exclude): "+lp.filterRaw+"_")
		if lp.filterErr != "" {
			barLeft += " " + styles.Err.Render(lp.filterErr)
		} else {
			barLeft += " " + styles.Muted.Render("(Enter: apply | Esc: clear)")
		}
	case logInputJSONFields:
		barLeft = " " + styles.TabActive.Render("JSON Fields (comma-sep): "+lp.jsonRaw+"_") + " " + styles.Muted.Render("(e.g. level,msg,http.status | Esc: reset)")
	default:
		var tags []string
		if lp.search != "" {
			hitInfo := fmt.Sprintf("%d hits", len(lp.matchIdxList))
			if len(lp.matchIdxList) > 0 && lp.matchIdx >= 0 {
				hitInfo = fmt.Sprintf("%d/%d", lp.matchIdx+1, len(lp.matchIdxList))
			}
			tags = append(tags, styles.PillOn.Render(fmt.Sprintf("HIGHLIGHT: %s (%s)", lp.search, hitInfo)))
		}
		if lp.filterRaw != "" {
			tags = append(tags, styles.PillWarn.Render("FILTER: "+lp.filterRaw))
		}
		if len(lp.jsonFields) > 0 {
			tags = append(tags, styles.PillOn.Render("FIELDS: "+strings.Join(lp.jsonFields, ",")))
		}
		if len(tags) > 0 {
			barLeft = " " + strings.Join(tags, " ") + " " + styles.Muted.Render("(n/N: match | Esc: clear)")
		} else {
			barLeft = " " + styles.Muted.Render("Keys: <-/-> Page | / Highlight | F Filter | J JSON(Raw/Compact/Pretty) | K Fields | T Since | S Save")
		}
	}

	curP, totP, startL, endL, totL := lp.PageInfo()
	pageBadge := styles.TabInactive.Render(fmt.Sprintf("PAGE %d/%d", curP, totP)) + " " +
		styles.Muted.Render(fmt.Sprintf("(%d-%d/%d)", startL, endL, totL))
	subLine := styles.JoinLeftRight(barLeft, pageBadge, innerW)

	vpView := lp.renderVirtualViewport(lp.vpWidth, lp.vpHeight)
	body := topLine + "\n" + subLine + "\n" + styles.Muted.Render(strings.Repeat("─", innerW)) + "\n" + vpView
	return styles.PanelFocus.Width(innerW).Height(innerH).Render(body)
}
