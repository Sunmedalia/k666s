package task

import (
	"context"
	"sync"
	"time"

	tea "github.com/charmbracelet/bubbletea"
)

type entry struct {
	id     uint64
	cancel context.CancelFunc
}

// Manager coordinates cancellable async tasks keyed by logical purpose
// (e.g. "quick-inspect", "detail", "ir-scan", "list"). Starting a new task
// for an existing key immediately cancels the superseded in-flight context
// and allocates a monotonically increasing reqID to discard stale responses.
type Manager struct {
	mu       sync.Mutex
	seq      uint64
	latestID map[string]uint64
	active   map[string]entry
}

// NewManager initializes an empty async task manager.
func NewManager() *Manager {
	return &Manager{
		latestID: make(map[string]uint64),
		active:   make(map[string]entry),
	}
}

// Run cancels any previous task sharing key, registers a new cancellable context
// with timeout (0 means no deadline), and returns a tea.Cmd executing fn.
func (m *Manager) Run(key string, timeout time.Duration, fn func(ctx context.Context, reqID uint64) tea.Msg) tea.Cmd {
	m.mu.Lock()
	if prev, ok := m.active[key]; ok {
		prev.cancel()
		delete(m.active, key)
	}
	m.seq++
	reqID := m.seq
	m.latestID[key] = reqID

	var ctx context.Context
	var cancel context.CancelFunc
	if timeout > 0 {
		ctx, cancel = context.WithTimeout(context.Background(), timeout)
	} else {
		ctx, cancel = context.WithCancel(context.Background())
	}
	m.active[key] = entry{id: reqID, cancel: cancel}
	m.mu.Unlock()

	return func() tea.Msg {
		defer func() {
			cancel()
			m.mu.Lock()
			if cur, ok := m.active[key]; ok && cur.id == reqID {
				delete(m.active, key)
			}
			m.mu.Unlock()
		}()
		return fn(ctx, reqID)
	}
}

// IsCurrent returns true if reqID is still the most recent task issued for key
// (or if reqID == 0 for synthetic/test messages).
func (m *Manager) IsCurrent(key string, reqID uint64) bool {
	if reqID == 0 {
		return true
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.latestID[key] == reqID
}

// LatestID returns the last allocated request ID for key.
func (m *Manager) LatestID(key string) uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.latestID[key]
}

// Cancel aborts any active task under key and invalidates its reqID.
func (m *Manager) Cancel(key string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if cur, ok := m.active[key]; ok {
		cur.cancel()
		delete(m.active, key)
	}
	m.seq++
	m.latestID[key] = m.seq
}

// CancelAll aborts every in-flight task and invalidates all outstanding keys.
func (m *Manager) CancelAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, cur := range m.active {
		cur.cancel()
		delete(m.active, k)
	}
	for k := range m.latestID {
		m.seq++
		m.latestID[k] = m.seq
	}
}

// InFlightCount returns the number of currently executing tasks.
func (m *Manager) InFlightCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.active)
}
