package pages

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/key"
	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
	"k666s/internal/format"
	"k666s/internal/k8s"
	"k666s/internal/tui/appctx"
	"k666s/internal/tui/keys"
	"k666s/internal/tui/styles"
)

var tailPresets = []int64{200, 500, 2000, 0} // 0 means all

// LogPage is the interactive log viewer router.Page sub-model.
type LogPage struct {
	ctx           *appctx.Context
	cluster       string
	client        *k8s.Client
	kind          k8s.ResourceKind
	namespace     string
	name          string
	containers    []string
	containerIdx  int
	allContainers bool

	follow     bool
	previous   bool
	prettyJSON bool
	wrap       bool
	showTS     bool
	tailIdx    int
	search     string
	searching  bool

	rawLines      []k8s.LogLine
	maxLines      int
	renderedLines []string
	matchLines    []int
	matchIdx      int

	vp         viewport.Model
	ready      bool
	autoScroll bool
	cancel     context.CancelFunc
	streamCh   <-chan k8s.LogLine
	streamID   int

	width  int
	height int
}

func NewLogPage(ctx *appctx.Context) *LogPage {
	return &LogPage{
		ctx:        ctx,
		follow:     true,
		showTS:     true,
		wrap:       true,
		autoScroll: true,
		maxLines:   8000,
		width:      120,
		height:     33,
	}
}

func (lp *LogPage) Init() tea.Cmd             { return nil }
func (lp *LogPage) ID() string                { return "logs" }
func (lp *LogPage) Title() string             { return "Logs" }
func (lp *LogPage) Breadcrumb() string        { return "Logs:" + lp.name }
func (lp *LogPage) CapturingInput() bool      { return lp.searching }
func (lp *LogPage) OnEnter(ctx *appctx.Context) tea.Cmd { lp.ctx = ctx; return nil }
func (lp *LogPage) OnLeave() tea.Cmd          { lp.Stop(); return nil }

func (lp *LogPage) SetSize(w, h int) {
	lp.width = w
	lp.height = h
	lp.Resize(w, h)
}

// Stream accessors for RootModel / tests.
func (lp *LogPage) SetStreamTarget(cluster string, cl *k8s.Client) {
	lp.cluster = cluster
	lp.client = cl
}
func (lp *LogPage) StreamClient() *k8s.Client       { return lp.client }
func (lp *LogPage) StreamID() int                   { return lp.streamID }
func (lp *LogPage) SetStreamID(id int)              { lp.streamID = id }
func (lp *LogPage) StreamChan() <-chan k8s.LogLine  { return lp.streamCh }
func (lp *LogPage) SetMaxLines(n int)               { lp.maxLines = n }
func (lp *LogPage) RawLines() []k8s.LogLine         { return lp.rawLines }
func (lp *LogPage) RenderedLines() []string         { return lp.renderedLines }
func (lp *LogPage) MatchLines() []int               { return lp.matchLines }
func (lp *LogPage) MatchIdx() int                   { return lp.matchIdx }

func (lp *LogPage) AttachStream(cancel context.CancelFunc, ch <-chan k8s.LogLine) int {
	lp.Stop()
	lp.rawLines = nil
	lp.RebuildContent()
	lp.cancel = cancel
	lp.streamCh = ch
	lp.streamID++
	return lp.streamID
}

func (lp *LogPage) Open(kind k8s.ResourceKind, namespace, name string, containers []string) {
	lp.Stop()
	lp.cluster = ""
	lp.client = nil
	lp.kind = kind
	lp.namespace = namespace
	lp.name = name
	lp.containers = containers
	lp.containerIdx = 0
	lp.allContainers = len(containers) > 1 || kind != k8s.KindPods
	lp.previous = false
	lp.search = ""
	lp.searching = false
	lp.rawLines = nil
	lp.renderedLines = nil
	lp.matchLines = nil
	lp.matchIdx = -1
	lp.autoScroll = true
	lp.vp.GotoTop()
}

func (lp *LogPage) Stop() {
	if lp.cancel != nil {
		lp.cancel()
		lp.cancel = nil
	}
	lp.streamCh = nil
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

func (lp *LogPage) Resize(width, height int) {
	lp.width = width
	lp.height = height
	vpW := styles.MaxInt(width-4, 20)
	vpH := styles.MaxInt(height-6, 4)
	if !lp.ready {
		lp.vp = viewport.New(vpW, vpH)
		lp.ready = true
	} else {
		lp.vp.Width = vpW
		lp.vp.Height = vpH
	}
	lp.RebuildContent()
}

func (lp *LogPage) AppendLine(line k8s.LogLine) {
	lp.AppendLines([]k8s.LogLine{line})
}

func (lp *LogPage) AppendLines(lines []k8s.LogLine) {
	if len(lines) == 0 {
		return
	}
	lp.rawLines = append(lp.rawLines, lines...)
	if len(lp.rawLines) > lp.maxLines {
		trimmed := make([]k8s.LogLine, lp.maxLines)
		copy(trimmed, lp.rawLines[len(lp.rawLines)-lp.maxLines:])
		lp.rawLines = trimmed
		lp.RebuildContent()
		return
	}
	if !lp.ready {
		return
	}

	wasAtBottom := lp.vp.AtBottom()
	opts := format.LogFormatOpts{
		ShowTimestamp: lp.showTS,
		PrettyJSON:    lp.prettyJSON,
		Search:        lp.search,
	}
	for _, rl := range lines {
		matched := lp.search != "" && format.MatchesLogSearch(rl, lp.search)
		formatted := format.FormatLogLine(rl, opts)
		firstRenderedIdx := len(lp.renderedLines)
		for _, fl := range formatted {
			if lp.wrap && lp.vp.Width > 10 {
				wrapped := ansi.Hardwrap(fl, lp.vp.Width, true)
				lp.renderedLines = append(lp.renderedLines, strings.Split(wrapped, "\n")...)
			} else {
				lp.renderedLines = append(lp.renderedLines, fl)
			}
		}
		if matched {
			lp.matchLines = append(lp.matchLines, firstRenderedIdx)
		}
	}
	lp.vp.SetContent(strings.Join(lp.renderedLines, "\n"))
	if lp.autoScroll && (wasAtBottom || lp.follow) {
		lp.vp.GotoBottom()
	}
}

func (lp *LogPage) PageInfo() (curPage, totalPages, startLine, endLine, totalLines int) {
	totalLines = len(lp.renderedLines)
	pageH := styles.MaxInt(lp.vp.Height, 1)
	if totalLines == 0 {
		return 1, 1, 0, 0, 0
	}
	totalPages = (totalLines + pageH - 1) / pageH
	curPage = (lp.vp.YOffset / pageH) + 1
	if curPage < 1 {
		curPage = 1
	}
	if curPage > totalPages {
		curPage = totalPages
	}
	startLine = styles.MinInt(lp.vp.YOffset+1, totalLines)
	endLine = styles.MinInt(lp.vp.YOffset+pageH, totalLines)
	return
}

func (lp *LogPage) PrevPage() {
	if !lp.ready {
		return
	}
	lp.autoScroll = false
	step := styles.MaxInt(lp.vp.Height, 1)
	lp.vp.SetYOffset(styles.MaxInt(0, lp.vp.YOffset-step))
}

func (lp *LogPage) NextPage() {
	if !lp.ready {
		return
	}
	step := styles.MaxInt(lp.vp.Height, 1)
	maxOff := styles.MaxInt(0, len(lp.renderedLines)-lp.vp.Height)
	nextOff := styles.MinInt(maxOff, lp.vp.YOffset+step)
	lp.vp.SetYOffset(nextOff)
	if lp.vp.AtBottom() && lp.follow {
		lp.autoScroll = true
	}
}

func (lp *LogPage) FirstPage() {
	if !lp.ready {
		return
	}
	lp.autoScroll = false
	lp.vp.GotoTop()
}

func (lp *LogPage) LastPage() {
	if !lp.ready {
		return
	}
	lp.autoScroll = true
	lp.vp.GotoBottom()
}

func (lp *LogPage) JumpMatch(delta int) {
	if !lp.ready || len(lp.matchLines) == 0 {
		return
	}
	lp.autoScroll = false
	if lp.matchIdx < 0 {
		if delta >= 0 {
			lp.matchIdx = 0
		} else {
			lp.matchIdx = len(lp.matchLines) - 1
		}
	} else {
		lp.matchIdx = (lp.matchIdx + delta + len(lp.matchLines)) % len(lp.matchLines)
	}
	targetLine := lp.matchLines[lp.matchIdx]
	offset := styles.MaxInt(0, targetLine-lp.vp.Height/3)
	lp.vp.SetYOffset(offset)
}

func (lp *LogPage) RebuildContent() {
	if !lp.ready {
		return
	}
	wasAtBottom := lp.vp.AtBottom()
	opts := format.LogFormatOpts{
		ShowTimestamp: lp.showTS,
		PrettyJSON:    lp.prettyJSON,
		Search:        lp.search,
	}

	var out []string
	var matches []int
	for _, rl := range lp.rawLines {
		matched := lp.search != "" && format.MatchesLogSearch(rl, lp.search)
		formatted := format.FormatLogLine(rl, opts)
		firstRenderedIdx := len(out)
		for _, fl := range formatted {
			if lp.wrap && lp.vp.Width > 10 {
				wrapped := ansi.Hardwrap(fl, lp.vp.Width, true)
				out = append(out, strings.Split(wrapped, "\n")...)
			} else {
				out = append(out, fl)
			}
		}
		if matched {
			matches = append(matches, firstRenderedIdx)
		}
	}

	lp.renderedLines = out
	lp.matchLines = matches
	if len(matches) == 0 {
		lp.matchIdx = -1
	} else if lp.matchIdx >= len(matches) {
		lp.matchIdx = len(matches) - 1
	}

	if len(out) == 0 {
		lp.vp.SetContent(styles.Muted.Render("  Waiting for log stream... (press 'p' to check previous crashed container logs)"))
	} else {
		lp.vp.SetContent(strings.Join(out, "\n"))
	}
	if lp.autoScroll && (wasAtBottom || lp.follow) {
		lp.vp.GotoBottom()
	}
}

func (lp *LogPage) ExportToFile() (string, error) {
	safeName := strings.ReplaceAll(lp.name, "/", "_")
	fname := fmt.Sprintf("k666s-logs-%s-%s.log", safeName, time.Now().Format("20060102-150405"))
	var b strings.Builder
	for _, l := range lp.rawLines {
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
		keys.Hint("w", "Wrap"),
		keys.Hint("t", "Tail"),
		keys.Hint("/", "Highlight"),
		keys.Hint("n/N", "Match"),
		keys.Hint("S", "Save"),
		keys.Hint("Esc", "Back"),
	}
}

func (lp *LogPage) handleSearchKey(msg tea.KeyMsg) tea.Cmd {
	switch msg.Type {
	case tea.KeyEnter:
		lp.searching = false
		lp.matchIdx = -1
		if len(lp.matchLines) > 0 {
			lp.JumpMatch(1)
		}
	case tea.KeyEsc:
		lp.searching = false
		lp.search = ""
		lp.RebuildContent()
	case tea.KeyBackspace:
		if len(lp.search) > 0 {
			rs := []rune(lp.search)
			lp.search = string(rs[:len(rs)-1])
			lp.RebuildContent()
		}
	case tea.KeyRunes, tea.KeySpace:
		lp.search += msg.String()
		lp.RebuildContent()
	}
	return nil
}

func (lp *LogPage) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	km, ok := msg.(tea.KeyMsg)
	if !ok {
		return lp, nil
	}
	if lp.searching {
		return lp, lp.handleSearchKey(km)
	}

	k := km.String()
	switch k {
	case "esc":
		if lp.search != "" {
			lp.search = ""
			lp.RebuildContent()
			return lp, nil
		}
		return lp, appctx.EmitCmd(lp.ctx, appctx.PopPageMsg{})
	case "left", "h", "pgup", "[", "b":
		lp.PrevPage()
		return lp, nil
	case "right", "l", "pgdown", "]", " ":
		lp.NextPage()
		return lp, nil
	case "g":
		lp.FirstPage()
		return lp, nil
	case "G":
		lp.LastPage()
		return lp, nil
	case "/":
		lp.searching = true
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
	case "J":
		lp.prettyJSON = !lp.prettyJSON
		lp.RebuildContent()
		return lp, nil
	case "w":
		lp.wrap = !lp.wrap
		lp.RebuildContent()
		return lp, nil
	case "S":
		fname, err := lp.ExportToFile()
		if err != nil {
			return lp, toastCmd(lp.ctx, "Export failed: "+err.Error(), true)
		}
		return lp, toastCmd(lp.ctx, "Saved logs to ./"+fname, false)
	default:
		if k == "up" || k == "k" {
			lp.autoScroll = false
		}
		var cmd tea.Cmd
		lp.vp, cmd = lp.vp.Update(msg)
		if lp.vp.AtBottom() && lp.follow {
			lp.autoScroll = true
		}
		return lp, cmd
	}
}

func (lp *LogPage) View() string {
	innerW := lp.width - 2
	innerH := lp.height - 2
	if innerW < 24 || innerH < 6 {
		return ""
	}
	if !lp.ready || lp.vp.Width != innerW-2 || lp.vp.Height != innerH-4 {
		lp.Resize(lp.width, lp.height)
	}

	target := fmt.Sprintf(" Logs %s/%s", lp.namespace, lp.name)
	if lp.kind != k8s.KindPods {
		target = fmt.Sprintf(" Logs [%s] %s/%s", lp.kind, lp.namespace, lp.name)
	}
	title := styles.Title.Render(target) + "  " + styles.Muted.Render("container:"+lp.CurrentContainer())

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
	jsonPill := styles.PillOff.Render("JSON:OFF")
	if lp.prettyJSON {
		jsonPill = styles.PillOn.Render("JSON:ON")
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

	pills := strings.Join([]string{followPill, prevPill, jsonPill, wrapPill, tailPill}, " ")
	topLine := styles.JoinLeftRight(title, pills, innerW)

	var searchBar string
	if lp.searching {
		searchBar = " " + styles.TabActive.Render("Search: "+lp.search+"_") + " " + styles.Muted.Render("(Enter: highlight | Esc: clear)")
	} else if lp.search != "" {
		hitInfo := fmt.Sprintf("%d hits", len(lp.matchLines))
		if len(lp.matchLines) > 0 && lp.matchIdx >= 0 {
			hitInfo = fmt.Sprintf("%d/%d", lp.matchIdx+1, len(lp.matchLines))
		}
		searchBar = " " + styles.PillOn.Render(fmt.Sprintf("HIGHLIGHT: %s (%s)", lp.search, hitInfo)) + " " + styles.Muted.Render("(n/N: next/prev match | Esc: clear)")
	} else {
		searchBar = " " + styles.Muted.Render("Keys: <-/-> or PgUp/PgDn Page | g/G First/Last | / Highlight Search | J Pretty JSON | S Save")
	}

	curP, totP, startL, endL, totL := lp.PageInfo()
	pageBadge := styles.TabInactive.Render(fmt.Sprintf("PAGE %d/%d", curP, totP)) + " " +
		styles.Muted.Render(fmt.Sprintf("(%d-%d/%d)", startL, endL, totL))
	subLine := styles.JoinLeftRight(searchBar, pageBadge, innerW)

	body := topLine + "\n" + subLine + "\n" + styles.Muted.Render(strings.Repeat("─", innerW)) + "\n" + lp.vp.View()
	return styles.PanelFocus.Width(innerW).Height(innerH).Render(body)
}
