package router

import (
	"strings"

	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"
	"k666s/internal/tui/appctx"
)

// Page is a self-contained TUI view model managed by the navigation Stack.
type Page interface {
	tea.Model
	ID() string
	Title() string
	Breadcrumb() string
	SetSize(width, height int)
	HelpBindings(readOnly bool) []key.Binding
	CapturingInput() bool
	OnEnter(ctx *appctx.Context) tea.Cmd
	OnLeave() tea.Cmd
}

// Stack maintains arbitrary-depth page navigation history with breadcrumbs
// and clean OnLeave / OnEnter lifecycle hooks.
type Stack struct {
	pages []Page
}

// New creates a Stack initialized with an optional root page.
func New(root Page) *Stack {
	s := &Stack{}
	if root != nil {
		s.pages = append(s.pages, root)
	}
	return s
}

// Current returns the active top page, or nil if the stack is empty.
func (s *Stack) Current() Page {
	if len(s.pages) == 0 {
		return nil
	}
	return s.pages[len(s.pages)-1]
}

// Root returns the bottom-most main page.
func (s *Stack) Root() Page {
	if len(s.pages) == 0 {
		return nil
	}
	return s.pages[0]
}

// Depth returns the number of pages currently on the stack.
func (s *Stack) Depth() int {
	return len(s.pages)
}

// Push places a new page on top of the stack (e.g., Pods -> Detail -> YAML).
func (s *Stack) Push(p Page, ctx *appctx.Context) tea.Cmd {
	if p == nil {
		return nil
	}
	var cmds []tea.Cmd
	if cur := s.Current(); cur != nil {
		if cmd := cur.OnLeave(); cmd != nil {
			cmds = append(cmds, cmd)
		}
	}
	s.pages = append(s.pages, p)
	if cmd := p.OnEnter(ctx); cmd != nil {
		cmds = append(cmds, cmd)
	}
	return batchNonNil(cmds)
}

// Pop removes the top page (preserving at least the root page) and re-enters the previous page.
func (s *Stack) Pop(ctx *appctx.Context) (Page, tea.Cmd) {
	if len(s.pages) <= 1 {
		return nil, nil
	}
	top := s.pages[len(s.pages)-1]
	s.pages = s.pages[:len(s.pages)-1]
	var cmds []tea.Cmd
	if cmd := top.OnLeave(); cmd != nil {
		cmds = append(cmds, cmd)
	}
	if cur := s.Current(); cur != nil {
		if cmd := cur.OnEnter(ctx); cmd != nil {
			cmds = append(cmds, cmd)
		}
	}
	return top, batchNonNil(cmds)
}

// Replace swaps the top page in place.
func (s *Stack) Replace(p Page, ctx *appctx.Context) tea.Cmd {
	if p == nil {
		return nil
	}
	var cmds []tea.Cmd
	if len(s.pages) > 0 {
		if cmd := s.pages[len(s.pages)-1].OnLeave(); cmd != nil {
			cmds = append(cmds, cmd)
		}
		s.pages[len(s.pages)-1] = p
	} else {
		s.pages = append(s.pages, p)
	}
	if cmd := p.OnEnter(ctx); cmd != nil {
		cmds = append(cmds, cmd)
	}
	return batchNonNil(cmds)
}

// Reset clears the stack down to a single new root page, invoking OnLeave on active pages.
func (s *Stack) Reset(root Page, ctx *appctx.Context) tea.Cmd {
	var cmds []tea.Cmd
	if cur := s.Current(); cur != nil {
		if cmd := cur.OnLeave(); cmd != nil {
			cmds = append(cmds, cmd)
		}
	}
	s.pages = s.pages[:0]
	if root != nil {
		s.pages = append(s.pages, root)
		if cmd := root.OnEnter(ctx); cmd != nil {
			cmds = append(cmds, cmd)
		}
	}
	return batchNonNil(cmds)
}

// UpdateCurrent routes a tea.Msg to the active top page and stores the updated tea.Model back.
func (s *Stack) UpdateCurrent(msg tea.Msg) tea.Cmd {
	if len(s.pages) == 0 {
		return nil
	}
	idx := len(s.pages) - 1
	m, cmd := s.pages[idx].Update(msg)
	if p, ok := m.(Page); ok {
		s.pages[idx] = p
	}
	return cmd
}

// Breadcrumbs returns the English breadcrumb trail from root to top page.
func (s *Stack) Breadcrumbs() []string {
	out := make([]string, 0, len(s.pages))
	for _, p := range s.pages {
		if b := strings.TrimSpace(p.Breadcrumb()); b != "" {
			out = append(out, b)
		}
	}
	return out
}

// BreadcrumbString formats the stack trail as "Pods > prod/api-0 > YAML".
func (s *Stack) BreadcrumbString() string {
	return strings.Join(s.Breadcrumbs(), " > ")
}

func batchNonNil(cmds []tea.Cmd) tea.Cmd {
	if len(cmds) == 0 {
		return nil
	}
	if len(cmds) == 1 {
		return cmds[0]
	}
	return tea.Batch(cmds...)
}
