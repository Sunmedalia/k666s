package tui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/bubbles/viewport"
	"k666s/internal/format"
	"k666s/internal/k8s"
)

type yamlView struct {
	kind       k8s.ResourceKind
	namespace  string
	name       string
	rawObj     any
	rawYAML    string
	compact    bool
	search     string
	searching  bool
	matchCount int
	vp         viewport.Model
	ready      bool
}

func newYAMLView() yamlView {
	return yamlView{compact: true}
}

func (yv *yamlView) setObject(kind k8s.ResourceKind, namespace, name string, rawObj any) {
	yv.kind = kind
	yv.namespace = namespace
	yv.name = name
	yv.rawObj = rawObj
	yv.search = ""
	yv.searching = false
	yv.regenerate()
	if yv.ready {
		yv.vp.GotoTop()
	}
}

func (yv *yamlView) toggleCompact() {
	yv.compact = !yv.compact
	yv.regenerate()
}

func (yv *yamlView) regenerate() {
	s, err := format.RenderObjectYAML(yv.rawObj, yv.compact)
	if err != nil {
		yv.rawYAML = fmt.Sprintf("# YAML 序列化失败: %v", err)
	} else {
		yv.rawYAML = s
	}
	yv.refreshContent()
}

func (yv *yamlView) refreshContent() {
	if !yv.ready {
		return
	}
	if yv.search != "" {
		yv.matchCount = strings.Count(strings.ToLower(yv.rawYAML), strings.ToLower(yv.search))
	} else {
		yv.matchCount = 0
	}
	yv.vp.SetContent(format.HighlightYAML(yv.rawYAML, yv.search, true))
}

func (yv *yamlView) resize(width, height int) {
	vpW := maxInt(width-4, 20)
	vpH := maxInt(height-6, 4)
	if !yv.ready {
		yv.vp = viewport.New(vpW, vpH)
		yv.ready = true
	} else {
		yv.vp.Width = vpW
		yv.vp.Height = vpH
	}
	yv.refreshContent()
}

func (yv *yamlView) render(width, height int, standalone bool, readOnly bool) string {
	innerW := width - 2
	innerH := height - 2
	if innerW < 24 || innerH < 6 {
		return ""
	}
	headerLines := 3
	if !standalone {
		headerLines = 2
	}
	targetH := maxInt(innerH-headerLines-1, 3)
	if !yv.ready || yv.vp.Width != innerW-2 || yv.vp.Height != targetH {
		yv.vp = viewport.New(maxInt(innerW-2, 20), targetH)
		yv.ready = true
		yv.refreshContent()
	}

	modePill := stylePillOn.Render("精简 YAML (已隐藏 managedFields/status)")
	if !yv.compact {
		modePill = stylePillWarn.Render("完整 YAML (含 status/managedFields)")
	}
	editHint := ""
	if !readOnly {
		editHint = "  " + styleKeyHint.Render("E") + styleKeyDesc.Render(" 编辑")
	}

	var top string
	if standalone {
		id := yv.name
		if yv.namespace != "" {
			id = yv.namespace + "/" + yv.name
		}
		top = joinLeftRight(styleTitle.Render(fmt.Sprintf(" 配置 YAML [%s] %s", yv.kind, id)), modePill+editHint, innerW) + "\n"
	} else {
		top = ""
	}

	var barLeft string
	if yv.searching {
		barLeft = " " + styleTabActive.Render("/ "+yv.search+"█")
	} else if yv.search != "" {
		barLeft = " " + stylePillOn.Render(fmt.Sprintf("搜索: %s (%d 处匹配)", yv.search, yv.matchCount))
	} else {
		if standalone {
			barLeft = " " + styleMuted.Render("按 m 切换精简/完整 · 按 / 搜索 · ↑/↓/PgUp/PgDn 滚动")
		} else {
			barLeft = " " + modePill + editHint + "  " + styleMuted.Render("(m 切换精简 · / 搜索)")
		}
	}
	pct := styleMuted.Render(fmt.Sprintf("%3.0f%%", yv.vp.ScrollPercent()*100))
	sub := joinLeftRight(barLeft, pct, innerW)

	content := top + sub + "\n" + styleMuted.Render(strings.Repeat("─", innerW)) + "\n" + yv.vp.View()
	if standalone {
		return stylePanelFocus.Width(innerW).Height(innerH).Render(content)
	}
	return content
}
