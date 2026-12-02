package tui

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/viewport"
	"github.com/charmbracelet/x/ansi"
	"k666s/internal/format"
	"k666s/internal/k8s"
)

var tailPresets = []int64{200, 500, 2000, 0} // 0 means all

type logView struct {
	cluster       string // optional target context when opened from multi-cluster IR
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
}

func newLogView() logView {
	return logView{
		follow:     true,
		showTS:     true,
		wrap:       true,
		autoScroll: true,
		maxLines:   8000,
	}
}

func (lv *logView) open(kind k8s.ResourceKind, namespace, name string, containers []string) {
	lv.openWithContainer(kind, namespace, name, containers, "")
}

func (lv *logView) openWithContainer(kind k8s.ResourceKind, namespace, name string, containers []string, preferred string) {
	lv.stop()
	lv.cluster = ""
	lv.client = nil
	lv.kind = kind
	lv.namespace = namespace
	lv.name = name
	lv.containers = containers
	lv.containerIdx = 0
	lv.allContainers = len(containers) > 1 || kind != k8s.KindPods
	if preferred != "" {
		for i, c := range containers {
			if c == preferred {
				lv.containerIdx = i
				lv.allContainers = false
				break
			}
		}
	}
	lv.previous = false
	lv.search = ""
	lv.searching = false
	lv.rawLines = nil
	lv.renderedLines = nil
	lv.matchLines = nil
	lv.matchIdx = -1
	lv.autoScroll = true
	lv.vp.GotoTop()
}

func (lv *logView) stop() {
	if lv.cancel != nil {
		lv.cancel()
		lv.cancel = nil
	}
	lv.streamCh = nil
}

func (lv *logView) currentContainer() string {
	if lv.allContainers || len(lv.containers) == 0 {
		return "all"
	}
	if lv.containerIdx >= 0 && lv.containerIdx < len(lv.containers) {
		return lv.containers[lv.containerIdx]
	}
	return lv.containers[0]
}

func (lv *logView) cycleContainer() {
	if len(lv.containers) <= 1 {
		return
	}
	if lv.allContainers {
		lv.allContainers = false
		lv.containerIdx = 0
		return
	}
	lv.containerIdx++
	if lv.containerIdx >= len(lv.containers) {
		lv.allContainers = true
		lv.containerIdx = 0
	}
}

func (lv *logView) currentTail() int64 {
	return tailPresets[lv.tailIdx%len(tailPresets)]
}

func (lv *logView) cycleTail() {
	lv.tailIdx = (lv.tailIdx + 1) % len(tailPresets)
}

func (lv *logView) logOptions() k8s.LogOptions {
	return k8s.LogOptions{
		Kind:          lv.kind,
		Namespace:     lv.namespace,
		Name:          lv.name,
		Container:     lv.currentContainer(),
		AllContainers: lv.allContainers,
		Follow:        lv.follow && !lv.previous,
		Previous:      lv.previous,
		TailLines:     lv.currentTail(),
		Timestamps:    lv.showTS,
	}
}

func (lv *logView) resize(width, height int) {
	vpW := maxInt(width-4, 20)
	vpH := maxInt(height-6, 4)
	if !lv.ready {
		lv.vp = viewport.New(vpW, vpH)
		lv.ready = true
	} else {
		lv.vp.Width = vpW
		lv.vp.Height = vpH
	}
	lv.rebuildContent()
}

func (lv *logView) appendLine(line k8s.LogLine) {
	lv.appendLines([]k8s.LogLine{line})
}

func (lv *logView) appendLines(lines []k8s.LogLine) {
	if len(lines) == 0 {
		return
	}
	lv.rawLines = append(lv.rawLines, lines...)
	if len(lv.rawLines) > lv.maxLines {
		// Copy into a fresh slice so evicted LogLines can be garbage-collected.
		trimmed := make([]k8s.LogLine, lv.maxLines)
		copy(trimmed, lv.rawLines[len(lv.rawLines)-lv.maxLines:])
		lv.rawLines = trimmed
		lv.rebuildContent()
		return
	}
	if !lv.ready {
		return
	}

	wasAtBottom := lv.vp.AtBottom()
	opts := format.LogFormatOpts{
		ShowTimestamp: lv.showTS,
		PrettyJSON:    lv.prettyJSON,
		Search:        lv.search,
	}
	for _, rl := range lines {
		matched := lv.search != "" && format.MatchesLogSearch(rl, lv.search)
		formatted := format.FormatLogLine(rl, opts)
		firstRenderedIdx := len(lv.renderedLines)
		for _, fl := range formatted {
			if lv.wrap && lv.vp.Width > 10 {
				wrapped := ansi.Hardwrap(fl, lv.vp.Width, true)
				lv.renderedLines = append(lv.renderedLines, strings.Split(wrapped, "\n")...)
			} else {
				lv.renderedLines = append(lv.renderedLines, fl)
			}
		}
		if matched {
			lv.matchLines = append(lv.matchLines, firstRenderedIdx)
		}
	}
	lv.vp.SetContent(strings.Join(lv.renderedLines, "\n"))
	if lv.autoScroll && (wasAtBottom || lv.follow) {
		lv.vp.GotoBottom()
	}
}

func (lv *logView) pageInfo() (curPage, totalPages, startLine, endLine, totalLines int) {
	totalLines = len(lv.renderedLines)
	pageH := maxInt(lv.vp.Height, 1)
	if totalLines == 0 {
		return 1, 1, 0, 0, 0
	}
	totalPages = (totalLines + pageH - 1) / pageH
	curPage = (lv.vp.YOffset / pageH) + 1
	if curPage < 1 {
		curPage = 1
	}
	if curPage > totalPages {
		curPage = totalPages
	}
	startLine = minInt(lv.vp.YOffset+1, totalLines)
	endLine = minInt(lv.vp.YOffset+pageH, totalLines)
	return
}

func (lv *logView) prevPage() {
	if !lv.ready {
		return
	}
	lv.autoScroll = false
	step := maxInt(lv.vp.Height, 1)
	lv.vp.SetYOffset(maxInt(0, lv.vp.YOffset-step))
}

func (lv *logView) nextPage() {
	if !lv.ready {
		return
	}
	step := maxInt(lv.vp.Height, 1)
	maxOff := maxInt(0, len(lv.renderedLines)-lv.vp.Height)
	nextOff := minInt(maxOff, lv.vp.YOffset+step)
	lv.vp.SetYOffset(nextOff)
	if lv.vp.AtBottom() && lv.follow {
		lv.autoScroll = true
	}
}

func (lv *logView) firstPage() {
	if !lv.ready {
		return
	}
	lv.autoScroll = false
	lv.vp.GotoTop()
}

func (lv *logView) lastPage() {
	if !lv.ready {
		return
	}
	lv.autoScroll = true
	lv.vp.GotoBottom()
}

func (lv *logView) jumpMatch(delta int) {
	if !lv.ready || len(lv.matchLines) == 0 {
		return
	}
	lv.autoScroll = false
	if lv.matchIdx < 0 {
		if delta >= 0 {
			lv.matchIdx = 0
		} else {
			lv.matchIdx = len(lv.matchLines) - 1
		}
	} else {
		lv.matchIdx = (lv.matchIdx + delta + len(lv.matchLines)) % len(lv.matchLines)
	}
	targetLine := lv.matchLines[lv.matchIdx]
	offset := maxInt(0, targetLine-lv.vp.Height/3)
	lv.vp.SetYOffset(offset)
}

func (lv *logView) rebuildContent() {
	if !lv.ready {
		return
	}
	wasAtBottom := lv.vp.AtBottom()
	opts := format.LogFormatOpts{
		ShowTimestamp: lv.showTS,
		PrettyJSON:    lv.prettyJSON,
		Search:        lv.search,
	}

	var out []string
	var matches []int
	for _, rl := range lv.rawLines {
		matched := lv.search != "" && format.MatchesLogSearch(rl, lv.search)
		formatted := format.FormatLogLine(rl, opts)
		firstRenderedIdx := len(out)
		for _, fl := range formatted {
			if lv.wrap && lv.vp.Width > 10 {
				wrapped := ansi.Hardwrap(fl, lv.vp.Width, true)
				out = append(out, strings.Split(wrapped, "\n")...)
			} else {
				out = append(out, fl)
			}
		}
		if matched {
			matches = append(matches, firstRenderedIdx)
		}
	}

	lv.renderedLines = out
	lv.matchLines = matches
	if len(matches) == 0 {
		lv.matchIdx = -1
	} else if lv.matchIdx >= len(matches) {
		lv.matchIdx = len(matches) - 1
	}

	if len(out) == 0 {
		lv.vp.SetContent(styleMuted.Render("  Waiting for log stream... (press 'p' to check previous crashed container logs)"))
	} else {
		lv.vp.SetContent(strings.Join(out, "\n"))
	}
	if lv.autoScroll && (wasAtBottom || lv.follow) {
		lv.vp.GotoBottom()
	}
}

func (lv *logView) exportToFile() (string, error) {
	safeName := strings.ReplaceAll(lv.name, "/", "_")
	fname := fmt.Sprintf("k666s-logs-%s-%s.log", safeName, time.Now().Format("20060102-150405"))
	var b strings.Builder
	for _, l := range lv.rawLines {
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

func (lv *logView) render(width, height int) string {
	innerW := width - 2
	innerH := height - 2
	if innerW < 24 || innerH < 6 {
		return ""
	}
	if !lv.ready || lv.vp.Width != innerW-2 || lv.vp.Height != innerH-4 {
		lv.resize(width, height)
	}

	target := fmt.Sprintf(" Logs %s/%s", lv.namespace, lv.name)
	if lv.kind != k8s.KindPods {
		target = fmt.Sprintf(" Logs [%s] %s/%s", lv.kind, lv.namespace, lv.name)
	}
	title := styleTitle.Render(target) + "  " + styleMuted.Render("container:"+lv.currentContainer())

	followPill := stylePillOff.Render("FOLLOW:OFF")
	if lv.follow && !lv.previous {
		if lv.autoScroll {
			followPill = stylePillOn.Render("FOLLOW:ON")
		} else {
			followPill = stylePillWarn.Render("FOLLOW:PAUSED")
		}
	}
	prevPill := stylePillOff.Render("PREV:OFF")
	if lv.previous {
		prevPill = stylePillWarn.Render("PREV:ON")
	}
	jsonPill := stylePillOff.Render("JSON:OFF")
	if lv.prettyJSON {
		jsonPill = stylePillOn.Render("JSON:ON")
	}
	wrapPill := stylePillOff.Render("WRAP:OFF")
	if lv.wrap {
		wrapPill = stylePillOn.Render("WRAP:ON")
	}
	tailStr := "ALL"
	if lv.currentTail() > 0 {
		tailStr = fmt.Sprintf("%d", lv.currentTail())
	}
	tailPill := stylePillOff.Render("TAIL:" + tailStr)

	pills := strings.Join([]string{followPill, prevPill, jsonPill, wrapPill, tailPill}, " ")
	topLine := joinLeftRight(title, pills, innerW)

	// Toolbar line 2: search highlight bar + page indicator
	var searchBar string
	if lv.searching {
		searchBar = " " + styleTabActive.Render("Search: "+lv.search+"_") + " " + styleMuted.Render("(Enter: highlight | Esc: clear)")
	} else if lv.search != "" {
		hitInfo := fmt.Sprintf("%d hits", len(lv.matchLines))
		if len(lv.matchLines) > 0 && lv.matchIdx >= 0 {
			hitInfo = fmt.Sprintf("%d/%d", lv.matchIdx+1, len(lv.matchLines))
		}
		searchBar = " " + stylePillOn.Render(fmt.Sprintf("HIGHLIGHT: %s (%s)", lv.search, hitInfo)) + " " + styleMuted.Render("(n/N: next/prev match | Esc: clear)")
	} else {
		searchBar = " " + styleMuted.Render("Keys: <-/-> or PgUp/PgDn Page | g/G First/Last | / Highlight Search | J Pretty JSON | S Save")
	}

	curP, totP, startL, endL, totL := lv.pageInfo()
	pageBadge := styleTabInactive.Render(fmt.Sprintf("PAGE %d/%d", curP, totP)) + " " +
		styleMuted.Render(fmt.Sprintf("(%d-%d/%d)", startL, endL, totL))
	subLine := joinLeftRight(searchBar, pageBadge, innerW)

	body := topLine + "\n" + subLine + "\n" + styleMuted.Render(strings.Repeat("─", innerW)) + "\n" + lv.vp.View()
	return stylePanelFocus.Width(innerW).Height(innerH).Render(body)
}
