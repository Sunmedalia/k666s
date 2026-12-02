package components

import (
	"fmt"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"k666s/internal/config"
	"k666s/internal/k8s"
	"k666s/internal/k8s/discovery"
	"k666s/internal/tui/appctx"
	"k666s/internal/tui/styles"
)

type paletteSuggestion struct {
	label   string
	command string
	desc    string
	isCRD   bool
	meta    *discovery.ResourceMeta
}

// CommandPalette is a k9s-inspired ':' fuzzy command box supporting built-in resources,
// CRDs (via Discovery Registry), :ns, :ctx, :skin, :logs, and view jumps.
type CommandPalette struct {
	ctx         *appctx.Context
	open        bool
	input       string
	cursor      int
	suggestions []paletteSuggestion
	width       int
	height      int
}

func NewCommandPalette(ctx *appctx.Context) *CommandPalette {
	return &CommandPalette{ctx: ctx, width: 120, height: 36}
}

func (p *CommandPalette) Init() tea.Cmd       { return nil }
func (p *CommandPalette) IsOpen() bool        { return p.open }
func (p *CommandPalette) Input() string       { return p.input }
func (p *CommandPalette) SetSize(w, h int)    { p.width = w; p.height = h }

func (p *CommandPalette) Open() {
	p.open = true
	p.input = ""
	p.cursor = 0
	p.refreshSuggestions()
}

func (p *CommandPalette) Close() {
	p.open = false
	p.input = ""
	p.cursor = 0
	p.suggestions = nil
}

func (p *CommandPalette) refreshSuggestions() {
	raw := strings.TrimSpace(p.input)
	fields := strings.Fields(raw)
	prefix := ""
	if len(fields) > 0 {
		prefix = strings.ToLower(fields[0])
	}

	var out []paletteSuggestion

	// Contextual completion when typing ':skin <name>' or ':theme <name>'
	if prefix == "skin" || prefix == "theme" {
		arg := ""
		if len(fields) > 1 {
			arg = strings.ToLower(strings.TrimSpace(strings.Join(fields[1:], " ")))
		}
		cfgDir := ""
		curSkin := ""
		if p.ctx != nil && p.ctx.Config != nil {
			cfgDir = p.ctx.Config.ConfigDir
		}
		if p.ctx != nil && p.ctx.Theme != nil {
			curSkin = p.ctx.Theme.Name
		}
		for _, sk := range config.AvailableSkins(cfgDir) {
			if arg == "" || strings.Contains(strings.ToLower(sk), arg) {
				desc := "Color skin"
				if sk == curSkin {
					desc = "Color skin (active)"
				}
				out = append(out, paletteSuggestion{
					label:   "skin " + sk,
					command: "skin " + sk,
					desc:    desc,
				})
			}
		}
		p.suggestions = out
		if p.cursor >= len(p.suggestions) {
			p.cursor = styles.MaxInt(0, len(p.suggestions)-1)
		}
		return
	}

	// Built-in slash/colon commands
	builtins := []paletteSuggestion{
		{label: "overview", command: "overview", desc: "Cluster Overview [1]"},
		{label: "health", command: "health", desc: "Health Diagnostics [2]"},
		{label: "ir", command: "ir", desc: "IR Threat Hunt [0]"},
		{label: "rbac", command: "rbac", desc: "RBAC Governance & Attack Paths"},
		{label: "ns <name>", command: "ns ", desc: "Switch namespace (or pick)"},
		{label: "ctx <name>", command: "ctx ", desc: "Switch Kubernetes context"},
		{label: "logs <selector>", command: "logs ", desc: "Multi-Pod live logs (label/regex)"},
		{label: "skin <name>", command: "skin ", desc: "Switch color theme skin"},
	}
	for _, b := range builtins {
		if prefix == "" || strings.HasPrefix(b.label, prefix) || strings.HasPrefix(strings.TrimSpace(b.command), prefix) {
			out = append(out, b)
		}
	}

	// Discovered built-in resources & CRDs
	if p.ctx != nil && p.ctx.Registry != nil {
		for _, m := range p.ctx.Registry.FuzzyMatch(prefix) {
			shortHint := ""
			if len(m.ShortNames) > 0 {
				shortHint = " [" + strings.Join(m.ShortNames, ",") + "]"
			}
			grp := m.GVR.Group
			if grp == "" {
				grp = "core"
			}
			desc := fmt.Sprintf("%s (%s/%s)", m.Kind, grp, m.GVR.Version)
			if m.IsCRD {
				desc = "[CRD] " + desc
			}
			out = append(out, paletteSuggestion{
				label:   m.Plural + shortHint,
				command: m.Plural,
				desc:    desc,
				isCRD:   m.IsCRD,
				meta:    m,
			})
		}
	}

	p.suggestions = out
	if p.cursor >= len(p.suggestions) {
		p.cursor = styles.MaxInt(0, len(p.suggestions)-1)
	}
}

func (p *CommandPalette) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	km, ok := msg.(tea.KeyMsg)
	if !ok || !p.open {
		return p, nil
	}

	switch km.Type {
	case tea.KeyEsc:
		p.Close()
		return p, appctx.EmitCmd(p.ctx, appctx.ClosePaletteMsg{})
	case tea.KeyUp, tea.KeyCtrlP:
		if len(p.suggestions) > 0 {
			p.cursor = (p.cursor - 1 + len(p.suggestions)) % len(p.suggestions)
		}
		return p, nil
	case tea.KeyDown, tea.KeyCtrlN:
		if len(p.suggestions) > 0 {
			p.cursor = (p.cursor + 1) % len(p.suggestions)
		}
		return p, nil
	case tea.KeyTab:
		if p.cursor >= 0 && p.cursor < len(p.suggestions) {
			p.input = p.suggestions[p.cursor].command
			p.refreshSuggestions()
		}
		return p, nil
	case tea.KeyBackspace:
		if len(p.input) > 0 {
			rs := []rune(p.input)
			p.input = string(rs[:len(rs)-1])
			p.cursor = 0
			p.refreshSuggestions()
		}
		return p, nil
	case tea.KeyEnter:
		return p, p.execute()
	case tea.KeyRunes, tea.KeySpace:
		p.input += km.String()
		p.cursor = 0
		p.refreshSuggestions()
		return p, nil
	}
	return p, nil
}

func (p *CommandPalette) execute() tea.Cmd {
	raw := strings.TrimSpace(p.input)
	selectedIdx := p.cursor
	suggestions := p.suggestions
	p.Close()

	closeCmd := appctx.EmitCmd(p.ctx, appctx.ClosePaletteMsg{})
	if raw == "" {
		if selectedIdx >= 0 && selectedIdx < len(suggestions) {
			raw = strings.TrimSpace(suggestions[selectedIdx].command)
		}
	}
	if raw == "" {
		return closeCmd
	}

	fields := strings.Fields(raw)
	cmd := strings.ToLower(fields[0])
	arg := ""
	if len(fields) > 1 {
		arg = strings.TrimSpace(strings.Join(fields[1:], " "))
	}

	switch cmd {
	case "q", "quit":
		return tea.Batch(closeCmd, appctx.EmitCmd(p.ctx, appctx.QuitAppMsg{}))
	case "overview", "ov":
		return tea.Batch(closeCmd, appctx.EmitCmd(p.ctx, appctx.NavigateKindMsg{Kind: k8s.KindOverview}))
	case "health", "diag", "doctor":
		return tea.Batch(closeCmd, appctx.EmitCmd(p.ctx, appctx.NavigateKindMsg{Kind: k8s.KindHealth}))
	case "ir", "hunt":
		return tea.Batch(closeCmd, appctx.EmitCmd(p.ctx, appctx.NavigateKindMsg{Kind: k8s.KindIR}))
	case "rbac", "audit", "rbac-audit":
		return tea.Batch(closeCmd, appctx.EmitCmd(p.ctx, appctx.NavigateKindMsg{Kind: k8s.KindRBACAudit}))
	case "ns", "namespace":
		if arg == "" {
			return tea.Batch(closeCmd, appctx.EmitCmd(p.ctx, appctx.OpenNamespacePickerMsg{}))
		}
		return tea.Batch(closeCmd, appctx.EmitCmd(p.ctx, appctx.SwitchNamespaceMsg{Namespace: arg}))
	case "ctx", "context":
		if arg == "" {
			return tea.Batch(closeCmd, appctx.EmitCmd(p.ctx, appctx.OpenContextPickerMsg{}))
		}
		return tea.Batch(closeCmd, appctx.EmitCmd(p.ctx, appctx.SwitchContextMsg{ContextName: arg}))
	case "skin", "theme":
		return tea.Batch(closeCmd, appctx.EmitCmd(p.ctx, appctx.SwitchSkinMsg{SkinName: arg}))
	case "logs", "log":
		return tea.Batch(closeCmd, appctx.EmitCmd(p.ctx, appctx.OpenSelectorLogsMsg{Query: arg}))
	}

	// Resolve exact alias/shortName/plural/kind/GVR via Registry first.
	if p.ctx != nil && p.ctx.Registry != nil {
		if meta, ok := p.ctx.Registry.Resolve(cmd); ok {
			return tea.Batch(closeCmd, appctx.EmitCmd(p.ctx, appctx.NavigateResourceMsg{Meta: meta}))
		}
	}

	// Otherwise execute highlighted fuzzy suggestion if available.
	if selectedIdx >= 0 && selectedIdx < len(suggestions) {
		sug := suggestions[selectedIdx]
		if sug.meta != nil {
			return tea.Batch(closeCmd, appctx.EmitCmd(p.ctx, appctx.NavigateResourceMsg{Meta: sug.meta}))
		}
		switch strings.TrimSpace(sug.command) {
		case "overview":
			return tea.Batch(closeCmd, appctx.EmitCmd(p.ctx, appctx.NavigateKindMsg{Kind: k8s.KindOverview}))
		case "health":
			return tea.Batch(closeCmd, appctx.EmitCmd(p.ctx, appctx.NavigateKindMsg{Kind: k8s.KindHealth}))
		case "ir":
			return tea.Batch(closeCmd, appctx.EmitCmd(p.ctx, appctx.NavigateKindMsg{Kind: k8s.KindIR}))
		case "rbac":
			return tea.Batch(closeCmd, appctx.EmitCmd(p.ctx, appctx.NavigateKindMsg{Kind: k8s.KindRBACAudit}))
		}
	}

	return tea.Batch(closeCmd, appctx.EmitCmd(p.ctx, appctx.ToastMsg{
		Text:  fmt.Sprintf("Unknown command or resource: :%s", raw),
		IsErr: true,
	}))
}

func (p *CommandPalette) View() string {
	if !p.open {
		return ""
	}
	boxW := styles.MinInt(styles.MaxInt(p.width*60/100, 54), 84)
	innerW := boxW - 6

	var b strings.Builder
	b.WriteString(styles.Title.Render("Command Palette") + "  " + styles.Muted.Render("(Tab: Complete | Enter: Go | Esc: Close)") + "\n")
	b.WriteString(styles.KeyHint.Render(": ") + styles.TabActive.Render(p.input+"_") + "\n")
	b.WriteString(styles.Muted.Render(strings.Repeat("─", innerW)) + "\n")

	maxShow := styles.MinInt(styles.MaxInt(p.height-14, 5), 12)
	start := 0
	if p.cursor >= maxShow {
		start = p.cursor - maxShow + 1
	}
	end := styles.MinInt(len(p.suggestions), start+maxShow)
	if len(p.suggestions) == 0 {
		b.WriteString(styles.Muted.Render("  No matching commands or Kubernetes resources\n"))
	} else {
		leftW := styles.MinInt(innerW*45/100, 32)
		rightW := styles.MaxInt(innerW-leftW-4, 16)
		for i := start; i < end; i++ {
			s := p.suggestions[i]
			row := fmt.Sprintf("  %s  %s", styles.PadTrunc(s.label, leftW), styles.PadTrunc(s.desc, rightW))
			if i == p.cursor {
				b.WriteString(styles.SelectedRow.Render(styles.PadTrunc(row, innerW)) + "\n")
			} else if s.isCRD {
				b.WriteString(lipgloss.NewStyle().Foreground(styles.ColorAccent).Render(styles.PadTrunc(row, innerW)) + "\n")
			} else {
				b.WriteString(styles.Text.Render(styles.PadTrunc(row, innerW)) + "\n")
			}
		}
	}
	b.WriteString("\n" + styles.Muted.Render("Examples: :po  :deploy  :cert  :crd  :ns prod  :ctx  :logs app=api  :skin nord"))

	box := styles.ModalBox.Width(boxW).Render(b.String())
	return lipgloss.Place(p.width, p.height, lipgloss.Center, lipgloss.Center, box,
		lipgloss.WithWhitespaceChars(" "),
		lipgloss.WithWhitespaceForeground(styles.ColorWhitespace))
}
