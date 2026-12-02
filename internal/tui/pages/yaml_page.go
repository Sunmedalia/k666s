package pages

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/bubbles/key"
	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k666s/internal/format"
	"k666s/internal/k8s"
	"k666s/internal/tui/appctx"
	"k666s/internal/tui/keys"
	"k666s/internal/tui/styles"
)

// YAMLPage displays syntax-highlighted Kubernetes YAML with compact/full toggle and search.
// It is used both as a standalone router.Page and embedded inside DetailPage's YAML tab.
type YAMLPage struct {
	ctx        *appctx.Context
	kind       k8s.ResourceKind
	gvr        schema.GroupVersionResource
	namespaced bool
	isCRD      bool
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
	standalone bool
	width      int
	height     int
}

func NewYAMLPage(ctx *appctx.Context, standalone bool) *YAMLPage {
	return &YAMLPage{
		ctx:        ctx,
		compact:    true,
		standalone: standalone,
		width:      120,
		height:     33,
	}
}

func (yp *YAMLPage) Init() tea.Cmd             { return nil }
func (yp *YAMLPage) ID() string                { return "yaml" }
func (yp *YAMLPage) Title() string             { return "YAML" }
func (yp *YAMLPage) Breadcrumb() string        { return "YAML" }
func (yp *YAMLPage) CapturingInput() bool      { return yp.searching }
func (yp *YAMLPage) Searching() bool           { return yp.searching }
func (yp *YAMLPage) SetSearching(v bool)       { yp.searching = v }
func (yp *YAMLPage) RawYAML() string           { return yp.rawYAML }
func (yp *YAMLPage) OnEnter(ctx *appctx.Context) tea.Cmd { yp.ctx = ctx; return nil }
func (yp *YAMLPage) OnLeave() tea.Cmd          { return nil }

func (yp *YAMLPage) SetSize(w, h int) {
	yp.width = w
	yp.height = h
	yp.Resize(w, h)
}

func (yp *YAMLPage) SetObject(kind k8s.ResourceKind, namespace, name string, rawObj any) {
	yp.kind = kind
	yp.gvr = schema.GroupVersionResource{}
	yp.namespaced = namespace != ""
	yp.isCRD = false
	yp.namespace = namespace
	yp.name = name
	yp.rawObj = rawObj
	yp.search = ""
	yp.searching = false
	yp.Regenerate()
	if yp.ready {
		yp.vp.GotoTop()
	}
}

func (yp *YAMLPage) SetResourceMeta(gvr schema.GroupVersionResource, namespaced, isCRD bool) {
	yp.gvr = gvr
	yp.namespaced = namespaced
	yp.isCRD = isCRD
}

func (yp *YAMLPage) ToggleCompact() {
	yp.compact = !yp.compact
	yp.Regenerate()
}

func (yp *YAMLPage) Regenerate() {
	s, err := format.RenderObjectYAML(yp.rawObj, yp.compact)
	if err != nil {
		yp.rawYAML = fmt.Sprintf("# YAML marshal error: %v", err)
	} else {
		yp.rawYAML = s
	}
	yp.RefreshContent()
}

func (yp *YAMLPage) RefreshContent() {
	if !yp.ready {
		return
	}
	if yp.search != "" {
		yp.matchCount = strings.Count(strings.ToLower(yp.rawYAML), strings.ToLower(yp.search))
	} else {
		yp.matchCount = 0
	}
	yp.vp.SetContent(format.HighlightYAML(yp.rawYAML, yp.search, true))
}

func (yp *YAMLPage) Resize(width, height int) {
	yp.width = width
	yp.height = height
	vpW := styles.MaxInt(width-4, 20)
	vpH := styles.MaxInt(height-6, 4)
	if !yp.ready {
		yp.vp = viewport.New(vpW, vpH)
		yp.ready = true
	} else {
		yp.vp.Width = vpW
		yp.vp.Height = vpH
	}
	yp.RefreshContent()
}

func (yp *YAMLPage) HelpBindings(readOnly bool) []key.Binding {
	h := []key.Binding{
		keys.Hint("m", "Compact/Full"),
		keys.Hint("/", "Search"),
	}
	if !readOnly {
		h = append(h, keys.Hint("E", "Edit"))
	}
	h = append(h, keys.Hint("Esc", "Back"))
	return h
}

func (yp *YAMLPage) HandleSearchKey(msg tea.KeyMsg) tea.Cmd {
	switch msg.Type {
	case tea.KeyEnter:
		yp.searching = false
	case tea.KeyEsc:
		yp.searching = false
		yp.search = ""
		yp.RefreshContent()
	case tea.KeyBackspace:
		if len(yp.search) > 0 {
			rs := []rune(yp.search)
			yp.search = string(rs[:len(rs)-1])
			yp.RefreshContent()
		}
	case tea.KeyRunes, tea.KeySpace:
		yp.search += msg.String()
		yp.RefreshContent()
	}
	return nil
}

func (yp *YAMLPage) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	km, ok := msg.(tea.KeyMsg)
	if !ok {
		return yp, nil
	}
	if yp.searching {
		return yp, yp.HandleSearchKey(km)
	}
	switch km.String() {
	case "esc":
		if yp.search != "" {
			yp.search = ""
			yp.RefreshContent()
			return yp, nil
		}
		if yp.standalone {
			return yp, appctx.EmitCmd(yp.ctx, appctx.PopPageMsg{})
		}
		return yp, nil
	case "m":
		yp.ToggleCompact()
		return yp, nil
	case "/":
		yp.searching = true
		return yp, nil
	case "E":
		if yp.ctx != nil && yp.ctx.IsReadOnly() {
			return yp, toastCmd(yp.ctx, k8s.ErrReadOnly.Error(), true)
		}
		return yp, appctx.EmitCmd(yp.ctx, appctx.LaunchEditorMsg{
			Kind:        yp.kind,
			GVR:         yp.gvr,
			Namespaced:  yp.namespaced,
			IsCRD:       yp.isCRD,
			Namespace:   yp.namespace,
			Name:        yp.name,
			YAMLContent: yp.rawYAML,
			FallbackObj: yp.rawObj,
		})
	case "g":
		yp.vp.GotoTop()
		return yp, nil
	case "G":
		yp.vp.GotoBottom()
		return yp, nil
	default:
		var cmd tea.Cmd
		yp.vp, cmd = yp.vp.Update(msg)
		return yp, cmd
	}
}

func (yp *YAMLPage) View() string {
	readOnly := yp.ctx != nil && yp.ctx.IsReadOnly()
	return yp.RenderEmbedded(yp.width, yp.height, yp.standalone, readOnly)
}

func (yp *YAMLPage) RenderEmbedded(width, height int, standalone bool, readOnly bool) string {
	innerW := width - 2
	innerH := height - 2
	if innerW < 24 || innerH < 6 {
		return ""
	}
	headerLines := 3
	if !standalone {
		headerLines = 2
	}
	targetW := styles.MaxInt(innerW-2, 20)
	targetH := styles.MaxInt(innerH-headerLines-1, 3)
	if !yp.ready {
		yp.vp = viewport.New(targetW, targetH)
		yp.ready = true
		yp.RefreshContent()
	} else if yp.vp.Width != targetW || yp.vp.Height != targetH {
		yp.vp.Width = targetW
		yp.vp.Height = targetH
	}

	modePill := styles.PillOn.Render("COMPACT YAML (no managedFields/status)")
	if !yp.compact {
		modePill = styles.PillWarn.Render("FULL YAML (with status/managedFields)")
	}
	editHint := ""
	if !readOnly {
		editHint = "  " + styles.KeyHint.Render("E") + styles.KeyDesc.Render(" Edit")
	}

	var top string
	if standalone {
		id := yp.name
		if yp.namespace != "" {
			id = yp.namespace + "/" + yp.name
		}
		top = styles.JoinLeftRight(styles.Title.Render(fmt.Sprintf(" YAML [%s] %s", yp.kind, id)), modePill+editHint, innerW) + "\n"
	}

	var barLeft string
	if yp.searching {
		barLeft = " " + styles.TabActive.Render("/ "+yp.search+"_")
	} else if yp.search != "" {
		barLeft = " " + styles.PillOn.Render(fmt.Sprintf("SEARCH: %s (%d matches)", yp.search, yp.matchCount))
	} else {
		if standalone {
			barLeft = " " + styles.Muted.Render("m: Toggle Compact/Full | /: Search | Up/Down/PgUp/PgDn: Scroll")
		} else {
			barLeft = " " + modePill + editHint + "  " + styles.Muted.Render("(m: Compact | /: Search)")
		}
	}
	pct := styles.Muted.Render(fmt.Sprintf("%3.0f%%", yp.vp.ScrollPercent()*100))
	sub := styles.JoinLeftRight(barLeft, pct, innerW)

	content := top + sub + "\n" + styles.Muted.Render(strings.Repeat("─", innerW)) + "\n" + yp.vp.View()
	if standalone {
		return styles.PanelFocus.Width(innerW).Height(innerH).Render(content)
	}
	return content
}
