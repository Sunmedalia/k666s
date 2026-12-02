package router

import (
	"testing"

	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"
	"k666s/internal/tui/appctx"
)

type stubPage struct {
	id         string
	crumb      string
	enterCount int
	leaveCount int
}

func (p *stubPage) Init() tea.Cmd                               { return nil }
func (p *stubPage) Update(msg tea.Msg) (tea.Model, tea.Cmd)     { return p, nil }
func (p *stubPage) View() string                                { return p.id }
func (p *stubPage) ID() string                                  { return p.id }
func (p *stubPage) Title() string                               { return p.id }
func (p *stubPage) Breadcrumb() string                          { return p.crumb }
func (p *stubPage) SetSize(width, height int)                   {}
func (p *stubPage) HelpBindings(readOnly bool) []key.Binding    { return nil }
func (p *stubPage) CapturingInput() bool                        { return false }
func (p *stubPage) OnEnter(ctx *appctx.Context) tea.Cmd         { p.enterCount++; return nil }
func (p *stubPage) OnLeave() tea.Cmd                            { p.leaveCount++; return nil }

func TestRouterStackDeepPushPopBreadcrumbs(t *testing.T) {
	ctx := &appctx.Context{}
	root := &stubPage{id: "table", crumb: "Pods"}
	det := &stubPage{id: "detail", crumb: "prod/api-0"}
	yml := &stubPage{id: "yaml", crumb: "YAML"}

	st := New(root)
	if st.Depth() != 1 || st.BreadcrumbString() != "Pods" {
		t.Fatalf("unexpected initial stack: depth=%d crumb=%q", st.Depth(), st.BreadcrumbString())
	}

	st.Push(det, ctx)
	st.Push(yml, ctx)
	if st.Depth() != 3 {
		t.Fatalf("expected depth 3, got %d", st.Depth())
	}
	if got := st.BreadcrumbString(); got != "Pods > prod/api-0 > YAML" {
		t.Fatalf("unexpected breadcrumb: %q", got)
	}
	if root.leaveCount != 1 || det.enterCount != 1 || det.leaveCount != 1 || yml.enterCount != 1 {
		t.Fatalf("lifecycle hooks mismatch: root=%+v det=%+v yml=%+v", root, det, yml)
	}

	popped, _ := st.Pop(ctx)
	if popped.ID() != "yaml" || st.Current().ID() != "detail" {
		t.Fatalf("expected pop yaml -> detail, got popped=%v cur=%v", popped, st.Current())
	}
	if got := st.BreadcrumbString(); got != "Pods > prod/api-0" {
		t.Fatalf("unexpected breadcrumb after first pop: %q", got)
	}

	popped, _ = st.Pop(ctx)
	if popped.ID() != "detail" || st.Current().ID() != "table" {
		t.Fatalf("expected pop detail -> table")
	}

	// Popping at depth 1 is a safe no-op.
	popped, _ = st.Pop(ctx)
	if popped != nil || st.Depth() != 1 {
		t.Fatalf("expected root page preserved on extra Pop")
	}

	// Reset replaces entire multi-level stack cleanly.
	st.Push(det, ctx)
	st.Push(yml, ctx)
	newRoot := &stubPage{id: "deploy", crumb: "Deployments"}
	st.Reset(newRoot, ctx)
	if st.Depth() != 1 || st.Current().ID() != "deploy" {
		t.Fatalf("expected reset to deploy root, depth=%d cur=%v", st.Depth(), st.Current())
	}
}
