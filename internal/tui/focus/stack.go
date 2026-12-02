package focus

// Area represents an interactive input focus layer in the TUI.
// Higher enum values have stricter overlay priority when stacked.
type Area int

const (
	AreaMain Area = iota
	AreaSidebar
	AreaQuick
	AreaInput
	AreaPalette
	AreaModal
)

// String returns an English label for debugging/breadcrumbs.
func (a Area) String() string {
	switch a {
	case AreaMain:
		return "main"
	case AreaSidebar:
		return "sidebar"
	case AreaQuick:
		return "quick"
	case AreaInput:
		return "input"
	case AreaPalette:
		return "palette"
	case AreaModal:
		return "modal"
	default:
		return "unknown"
	}
}

func isOverlay(a Area) bool {
	return a >= AreaInput
}

// Stack maintains layered focus so overlays (Modal > Palette > InlineInput)
// strictly capture keyboard events before underlying panes (Quick / Sidebar / Main).
type Stack struct {
	base     Area
	overlays []Area
}

// New creates a focus stack rooted on AreaMain.
func New() *Stack {
	return &Stack{base: AreaMain}
}

// Top returns the highest-priority active focus area.
func (s *Stack) Top() Area {
	if len(s.overlays) > 0 {
		return s.overlays[len(s.overlays)-1]
	}
	return s.base
}

// Base returns the non-overlay pane focus (Main, Sidebar, or Quick).
func (s *Stack) Base() Area {
	return s.base
}

// SetBase sets the underlying pane focus without disturbing active overlays.
func (s *Stack) SetBase(a Area) {
	if isOverlay(a) {
		s.Push(a)
		return
	}
	s.base = a
}

// Push activates a focus area. Base areas update base; overlays push onto the overlay stack
// maintaining priority ordering (Modal > Palette > Input).
func (s *Stack) Push(a Area) {
	if !isOverlay(a) {
		s.base = a
		return
	}
	// Avoid duplicates; keep highest-priority overlays at the top.
	s.Remove(a)
	inserted := false
	for i, existing := range s.overlays {
		if a < existing {
			s.overlays = append(s.overlays[:i], append([]Area{a}, s.overlays[i:]...)...)
			inserted = true
			break
		}
	}
	if !inserted {
		s.overlays = append(s.overlays, a)
	}
}

// Pop removes and returns the top overlay if present; otherwise resets base to AreaMain.
func (s *Stack) Pop() Area {
	if len(s.overlays) > 0 {
		top := s.overlays[len(s.overlays)-1]
		s.overlays = s.overlays[:len(s.overlays)-1]
		return top
	}
	prev := s.base
	s.base = AreaMain
	return prev
}

// Remove clears a specific area from overlays (or resets base to AreaMain if matching base).
func (s *Stack) Remove(a Area) {
	if !isOverlay(a) {
		if s.base == a {
			s.base = AreaMain
		}
		return
	}
	out := s.overlays[:0]
	for _, existing := range s.overlays {
		if existing != a {
			out = append(out, existing)
		}
	}
	s.overlays = out
}

// Has reports whether the area is currently active on the stack.
func (s *Stack) Has(a Area) bool {
	if !isOverlay(a) {
		return s.base == a
	}
	for _, existing := range s.overlays {
		if existing == a {
			return true
		}
	}
	return false
}

// ResetToMain clears all overlays and restores focus to AreaMain.
func (s *Stack) ResetToMain() {
	s.base = AreaMain
	s.overlays = s.overlays[:0]
}

// Depth returns total active focus layers (1 base + len(overlays)).
func (s *Stack) Depth() int {
	return 1 + len(s.overlays)
}
