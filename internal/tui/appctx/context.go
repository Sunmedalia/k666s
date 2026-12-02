package appctx

import (
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"k666s/internal/config"
	"k666s/internal/diag"
	"k666s/internal/k8s"
	"k666s/internal/k8s/discovery"
	"k666s/internal/k8s/store"
	"k666s/internal/rbac"
	"k666s/internal/tui/task"
)

// Context holds shared runtime dependencies and read-mostly cluster state
// injected across RootModel, Pages, Components, and Modals.
type Context struct {
	Client      *k8s.Client
	Store       store.ClusterStore
	Registry    discovery.Registry
	Config      *config.Config
	Theme       *config.Theme
	Plugins     *config.PluginRegistry
	Namespace   string
	ReadOnly    bool
	ScopeGen    uint64
	Width       int
	Height      int
	Tasks       *task.Manager
	Snapshot    *k8s.ClusterSnapshot
	Report      *diag.Report
	RBACReport  *rbac.RBACReport
	Namespaces  []string
	LastRefresh time.Time
	Loading     bool
	DataMode    string // "POLL", "LIVE", "DEGRADED"
	Warnings    []string

	intents []tea.Msg
}

// Emit queues a synchronous child-to-root UI intent to be processed within the
// current Bubble Tea Update turn (preventing single-frame flicker and keeping
// unit tests 100% synchronous without a tea.Program loop).
func (c *Context) Emit(msg tea.Msg) {
	if c == nil || msg == nil {
		return
	}
	c.intents = append(c.intents, msg)
}

// DrainIntents removes and returns all queued UI intents in FIFO order.
func (c *Context) DrainIntents() []tea.Msg {
	if c == nil || len(c.intents) == 0 {
		return nil
	}
	out := make([]tea.Msg, len(c.intents))
	copy(out, c.intents)
	c.intents = c.intents[:0]
	return out
}

// EmitCmd queues msg onto ctx when present (returning nil so RootModel processes
// it immediately in the same frame), or falls back to an async tea.Cmd when ctx is nil.
func EmitCmd(c *Context, msg tea.Msg) tea.Cmd {
	if msg == nil {
		return nil
	}
	if c != nil {
		c.Emit(msg)
		return nil
	}
	return func() tea.Msg { return msg }
}

// CurrentContextName safely returns the active kubeconfig context name or "offline".
func (c *Context) CurrentContextName() string {
	if c == nil || c.Client == nil {
		return "offline"
	}
	return c.Client.CurrentContext()
}

// ServerVersion safely returns the server git version.
func (c *Context) ServerVersion() string {
	if c == nil || c.Client == nil {
		return ""
	}
	return c.Client.ServerVersion()
}

// IsReadOnly returns true when mutating operations must be blocked.
func (c *Context) IsReadOnly() bool {
	if c == nil {
		return false
	}
	if c.Client != nil && c.Client.ReadOnly() {
		return true
	}
	return c.ReadOnly
}

// BumpScope increments the generation counter used to discard stale async results.
func (c *Context) BumpScope() uint64 {
	c.ScopeGen++
	return c.ScopeGen
}

// StaleScope reports whether seq came from an earlier context/namespace generation.
func (c *Context) StaleScope(seq uint64) bool {
	return seq != 0 && seq != c.ScopeGen
}
