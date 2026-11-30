package tui

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/viewport"
	"k666s/internal/format"
	"k666s/internal/k8s"
)

var tailPresets = []int64{200, 500, 2000, 0} // 0 means all

type logView struct {
	kind          k8s.ResourceKind
	namespace     string
	name          string
	containers    []string
	containerIdx  int // 0 = all (if multi-container), otherwise specific
	allContainers bool

	follow        bool
	previous      bool
	prettyJSON    bool
	wrap          bool
	showTS        bool
	filterOnly    bool
	tailIdx       int
	search        string
	searching     bool

	rawLines      []k8s.LogLine
	maxLines      int
	renderedCount int
	matchCount    int

	vp            viewport.Model
	ready         bool
	autoScroll    bool
	cancel        context.CancelFunc
	streamCh      <-chan k8s.LogLine
	streamID      int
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
	lv.stop()
	lv.kind = kind
	lv.namespace = namespace
	lv.name = name
	lv.containers = containers
	lv.containerIdx = 0
	lv.allContainers = len(containers) > 1 || kind != k8s.KindPods
	lv.previous = false
	lv.search = ""
	lv.searching = false
	lv.rawLines = nil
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
	lv.rawLines = append(lv.rawLines, line)
	if len(lv.rawLines) > lv.maxLines {
		lv.rawLines = lv.rawLines[len(lv.rawLines)-lv.maxLines:]
	}
	lv.rebuildContent()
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
	matches := 0
	for _, rl := range lv.rawLines {
		matched := format.MatchesLogSearch(rl, lv.search)
		if lv.search != "" && matched {
			matches++
		}
		if lv.filterOnly && lv.search != "" && !matched {
			continue
		}
		formatted := format.FormatLogLine(rl, opts)
		for _, fl := range formatted {
			if lv.wrap && lv.vp.Width > 10 {
				out = append(out, softWrapLine(fl, lv.vp.Width)...)
			} else {
				out = append(out, fl)
			}
		}
	}

	lv.matchCount = matches
	lv.renderedCount = len(out)
	if len(out) == 0 {
		if len(lv.rawLines) == 0 {
			lv.vp.SetContent(styleMuted.Render("  暂无日志输出（正在等待容器日志流，或按 p 尝试查看崩溃前日志）"))
		} else {
			lv.vp.SetContent(styleMuted.Render(fmt.Sprintf("  没有匹配 %q 的日志行（按 F 显示全部或 Esc 清空搜索）", lv.search)))
		}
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

	// Toolbar line 1: target + status pills
	target := fmt.Sprintf(" 日志 %s/%s", lv.namespace, lv.name)
	if lv.kind != k8s.KindPods {
		target = fmt.Sprintf(" 聚合日志 [%s] %s/%s", lv.kind, lv.namespace, lv.name)
	}
	title := styleTitle.Render(target) + "  " + styleMuted.Render("容器:"+lv.currentContainer())

	followPill := stylePillOff.Render("FOLLOW:OFF")
	if lv.follow && !lv.previous {
		followPill = stylePillOn.Render("FOLLOW:ON")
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

	// Toolbar line 2: search bar + scroll stats
	var searchBar string
	if lv.searching {
		searchBar = " " + styleTabActive.Render("搜索: "+lv.search+"█") + " " + styleMuted.Render("(Enter 确认 · Esc 取消)")
	} else if lv.search != "" {
		modeTag := "高亮"
		if lv.filterOnly {
			modeTag = "仅匹配"
		}
		searchBar = " " + stylePillOn.Render(fmt.Sprintf("搜索[%s]: %s (%d行)", modeTag, lv.search, lv.matchCount))
	} else {
		searchBar = " " + styleMuted.Render(fmt.Sprintf("共 %d 行日志 · 按 / 搜索 · 按 p 查崩溃前日志 · 按 j 美化JSON · 按 S 导出", len(lv.rawLines)))
	}
	pct := styleMuted.Render(fmt.Sprintf("%3.0f%%", lv.vp.ScrollPercent()*100))
	subLine := joinLeftRight(searchBar, pct, innerW)

	body := topLine + "\n" + subLine + "\n" + styleMuted.Render(strings.Repeat("─", innerW)) + "\n" + lv.vp.View()
	return stylePanelFocus.Width(innerW).Height(innerH).Render(body)
}

func softWrapLine(s string, maxW int) []string {
	if maxW <= 8 || len(s) <= maxW {
		return []string{s}
	}
	// Preserve ANSI escape sequences simply when line is very long without cutting escape codes
	// If line contains ANSI escapes and visible width fits, return as-is.
	if strings.Contains(s, "\x1b[") {
		return []string{s}
	}
	var out []string
	for len(s) > maxW {
		out = append(out, s[:maxW])
		s = "  " + s[maxW:]
	}
	if len(s) > 0 {
		out = append(out, s)
	}
	return out
}
