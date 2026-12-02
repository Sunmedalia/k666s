package modals

import (
	"sort"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"k666s/internal/k8s"
	"k666s/internal/tui/appctx"
	"k666s/internal/tui/styles"
)

func (h *Host) handleIRHuntKey(msg tea.KeyMsg) tea.Cmd {
	switch msg.String() {
	case "ctrl+e":
		if h.irHuntMode != 2 {
			h.irEphemeralFallback = !h.irEphemeralFallback
			if !h.irEphemeralFallback {
				h.irHuntFocus = 0
			}
			h.inputErr = ""
		}
		return nil
	case "ctrl+b":
		if h.irHuntMode == 2 {
			h.irNodeEBPF = !h.irNodeEBPF
			h.inputErr = ""
		}
		return nil
	}
	switch msg.Type {
	case tea.KeyEsc:
		h.Close()
		return h.closeModalCmd()
	case tea.KeyDown:
		h.irHuntMode = (h.irHuntMode + 1) % 3
		if h.irHuntMode != 2 && !h.irEphemeralFallback {
			h.irHuntFocus = 0
		}
		h.inputErr = ""
	case tea.KeyUp:
		h.irHuntMode = (h.irHuntMode + 2) % 3
		if h.irHuntMode != 2 && !h.irEphemeralFallback {
			h.irHuntFocus = 0
		}
		h.inputErr = ""
	case tea.KeyTab, tea.KeyShiftTab:
		if h.irHuntMode == 2 || h.irEphemeralFallback {
			h.irHuntFocus = (h.irHuntFocus + 1) % 2
		} else {
			h.irHuntMode = (h.irHuntMode + 1) % 3
		}
		h.inputErr = ""
	case tea.KeyBackspace:
		if (h.irHuntMode == 2 || h.irEphemeralFallback) && h.irHuntFocus == 1 {
			if len(h.irProbeImage) > 0 {
				rs := []rune(h.irProbeImage)
				h.irProbeImage = string(rs[:len(rs)-1])
			}
		} else if len(h.input) > 0 {
			rs := []rune(h.input)
			h.input = string(rs[:len(rs)-1])
		}
	case tea.KeyEnter:
		mode := h.irHuntMode
		iocRaw := h.input
		probeImg := strings.TrimSpace(h.irProbeImage)
		ephFallback := h.irEphemeralFallback
		nodeEBPF := h.irNodeEBPF
		ebpfDur := h.irEBPFDuration
		if (mode == 2 || ephFallback) && h.ctx != nil && h.ctx.IsReadOnly() {
			h.inputErr = k8s.ErrReadOnly.Error()
			return nil
		}
		if (mode == 2 || ephFallback) && probeImg == "" {
			h.inputErr = "Trusted probe/debug image cannot be empty (e.g. busybox:1.36)"
			return nil
		}
		h.Close()
		return tea.Batch(
			h.closeModalCmd(),
			h.emit(appctx.RunIRHuntMsg{
				Mode:              mode,
				IOCRaw:            iocRaw,
				ProbeImage:        probeImg,
				EphemeralFallback: ephFallback,
				NodeEBPF:          nodeEBPF,
				EBPFDuration:      ebpfDur,
			}),
		)
	case tea.KeyRunes, tea.KeySpace:
		if (h.irHuntMode == 2 || h.irEphemeralFallback) && h.irHuntFocus == 1 {
			if msg.Type == tea.KeyRunes {
				h.irProbeImage += msg.String()
			}
		} else {
			h.input += msg.String()
		}
	}
	return nil
}

func (h *Host) renderIRHunt() (int, string) {
	boxW := 78
	modes := []string{
		"1. Multi-Pod Runtime Sweep (All Running Pods in scope)",
		"2. Multi-Pod Runtime Sweep (Suspicious / Flagged Pods only)",
		"3. Multi-Node Deep Host Probe (Ephemeral RO /host or CO-RE eBPF)",
	}
	var b strings.Builder
	b.WriteString(styles.Title.Render(h.title) + "\n\n")
	b.WriteString(styles.SubTitle.Render("Target Scope (Up/Down to switch):") + "\n")
	for i, lbl := range modes {
		prefix := "  [ ] "
		rowStyle := styles.Text
		if i == h.irHuntMode {
			prefix = "  [x] "
			rowStyle = styles.SelectedRow
		}
		b.WriteString(rowStyle.Render(styles.PadTrunc(prefix+lbl, boxW-6)) + "\n")
	}
	iocVal := h.input
	if (h.irHuntMode != 2 && !h.irEphemeralFallback) || h.irHuntFocus == 0 {
		iocVal = styles.TabActive.Render(h.input + "_")
	} else {
		iocVal = styles.Text.Render(h.input)
	}
	b.WriteString("\n" + styles.Text.Render("Optional IOCs (comma-separated): ") + iocVal + "\n")
	b.WriteString(styles.Muted.Render("Auto-detects IPs/CIDRs, Ports, /Paths, and Process/File keywords") + "\n")
	b.WriteString(styles.Muted.Render("Example: 45.33.32.0/24, 3333, xmrig, /tmp/.kworker") + "\n")
	if h.irHuntMode == 2 {
		imgVal := styles.Text.Render(h.irProbeImage)
		if h.irHuntFocus == 1 {
			imgVal = styles.TabActive.Render(h.irProbeImage + "_")
		}
		ebpfMark := "[ ]"
		if h.irNodeEBPF {
			ebpfMark = "[x]"
		}
		b.WriteString("\n" + styles.Text.Render("Trusted Probe Image (Tab to edit): ") + imgVal + "\n")
		b.WriteString(styles.Text.Render("  "+ebpfMark+" (Ctrl+B) Opt-in CO-RE eBPF short window ("+h.irEBPFDuration+", least-privilege)") + "\n")
		b.WriteString(styles.Warn.Render("Note: Launches RO /host probe pod using this explicit image (auto-deleted on exit).") + "\n")
	} else {
		ephMark := "[ ]"
		if h.irEphemeralFallback {
			ephMark = "[x]"
		}
		b.WriteString("\n" + styles.Text.Render("  "+ephMark+" (Ctrl+E) Opt-in Ephemeral Fallback for distroless/scratch pods (mutates pod.spec)") + "\n")
		if h.irEphemeralFallback {
			imgVal := styles.Text.Render(h.irProbeImage)
			if h.irHuntFocus == 1 {
				imgVal = styles.TabActive.Render(h.irProbeImage + "_")
			}
			b.WriteString(styles.Text.Render("  Trusted Debug Image (Tab to edit): ") + imgVal + "\n")
			b.WriteString(styles.Warn.Render("  Note: Blocked in --readonly; ephemeralContainers remain permanently in pod.spec.") + "\n")
		}
	}
	if h.inputErr != "" {
		b.WriteString("\n" + styles.Err.Render(h.inputErr) + "\n")
	}
	hint := "Enter: Start Hunt  |  Up/Down: Mode  |  Ctrl+E: Distroless Fallback  |  Esc: Cancel"
	if h.irHuntMode == 2 {
		hint = "Enter: Start Hunt  |  Up/Down: Mode  |  Tab: IOC/Image  |  Ctrl+B: eBPF  |  Esc: Cancel"
	}
	b.WriteString("\n" + styles.Muted.Render(hint))
	return boxW, b.String()
}

func (h *Host) handleIRClustersKey(msg tea.KeyMsg) tea.Cmd {
	switch msg.String() {
	case "esc":
		h.Close()
		return h.closeModalCmd()
	case "up", "k":
		if len(h.options) > 0 {
			h.cursor = (h.cursor - 1 + len(h.options)) % len(h.options)
		}
	case "down", "j":
		if len(h.options) > 0 {
			h.cursor = (h.cursor + 1) % len(h.options)
		}
	case " ":
		if h.cursor >= 0 && h.cursor < len(h.options) {
			opt := h.options[h.cursor]
			h.irSelectedCtxs[opt] = !h.irSelectedCtxs[opt]
		}
	case "a", "A":
		allOn := true
		for _, o := range h.options {
			if !h.irSelectedCtxs[o] {
				allOn = false
				break
			}
		}
		for _, o := range h.options {
			h.irSelectedCtxs[o] = !allOn
		}
	case "enter":
		var chosen []string
		for _, o := range h.options {
			if h.irSelectedCtxs[o] {
				chosen = append(chosen, o)
			}
		}
		sort.Strings(chosen)
		h.Close()
		return tea.Batch(
			h.closeModalCmd(),
			h.emit(appctx.IRClustersSelectedMsg{Contexts: chosen}),
		)
	}
	return nil
}

func (h *Host) renderIRClusters(termW, termH int) (int, string) {
	boxW := styles.MinInt(styles.MaxInt(termW/2, 46), 68)
	var b strings.Builder
	b.WriteString(styles.Title.Render(h.title) + "\n")
	b.WriteString(styles.Muted.Render(strings.Repeat("─", boxW-6)) + "\n")
	maxItems := styles.MinInt(styles.MaxInt(termH-14, 6), 16)
	start := 0
	if h.cursor >= maxItems {
		start = h.cursor - maxItems + 1
	}
	end := styles.MinInt(len(h.options), start+maxItems)
	for i := start; i < end; i++ {
		opt := h.options[i]
		mark := "[ ] "
		if h.irSelectedCtxs[opt] {
			mark = "[x] "
		}
		row := styles.PadTrunc("  "+mark+opt, boxW-6)
		if i == h.cursor {
			b.WriteString(styles.SelectedRow.Render(row) + "\n")
		} else if h.irSelectedCtxs[opt] {
			b.WriteString(styles.OK.Render(row) + "\n")
		} else {
			b.WriteString(styles.Text.Render(row) + "\n")
		}
	}
	b.WriteString("\n" + styles.Muted.Render("Space: Toggle  |  a: Toggle All  |  Enter: Scan Selected  |  Esc: Cancel"))
	return boxW, b.String()
}
