package store

import (
	"fmt"
	"sort"
	"sync"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// AccessState tracks per-GVR RBAC and watch stream health to avoid 403 retry storms.
type AccessState int

const (
	AccessUnknown AccessState = iota
	AccessSynced
	AccessDenied   // 403 Forbidden -> informer halted immediately, surfaced as UI warning
	AccessDegraded // transient watch/network error, backing off
)

// String returns a concise English status name.
func (s AccessState) String() string {
	switch s {
	case AccessSynced:
		return "Synced"
	case AccessDenied:
		return "Denied"
	case AccessDegraded:
		return "Degraded"
	default:
		return "Unknown"
	}
}

// RBACWatchGuard tracks per-GVR access state and deduplicated RBAC warnings,
// tripping circuit breakers immediately on 403 Forbidden responses.
type RBACWatchGuard struct {
	mu       sync.RWMutex
	states   map[schema.GroupVersionResource]AccessState
	warnings map[schema.GroupVersionResource]string
}

func NewRBACWatchGuard() *RBACWatchGuard {
	return &RBACWatchGuard{
		states:   make(map[schema.GroupVersionResource]AccessState),
		warnings: make(map[schema.GroupVersionResource]string),
	}
}

func (g *RBACWatchGuard) Reset() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.states = make(map[schema.GroupVersionResource]AccessState)
	g.warnings = make(map[schema.GroupVersionResource]string)
}

func (g *RBACWatchGuard) MarkSynced(gvr schema.GroupVersionResource) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.states[gvr] != AccessDenied {
		g.states[gvr] = AccessSynced
		delete(g.warnings, gvr)
	}
}

func (g *RBACWatchGuard) MarkDenied(gvr schema.GroupVersionResource, scopeNote string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.states[gvr] = AccessDenied
	if scopeNote != "" {
		g.warnings[gvr] = fmt.Sprintf("%s (%s): skipped (RBAC forbidden)", gvr.Resource, scopeNote)
	} else {
		g.warnings[gvr] = fmt.Sprintf("%s: skipped (RBAC forbidden)", gvr.Resource)
	}
}

func (g *RBACWatchGuard) MarkDegraded(gvr schema.GroupVersionResource, err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.states[gvr] == AccessDenied {
		return
	}
	g.states[gvr] = AccessDegraded
	if err != nil {
		g.warnings[gvr] = fmt.Sprintf("%s: watch degraded (%v)", gvr.Resource, err)
	}
}

func (g *RBACWatchGuard) State(gvr schema.GroupVersionResource) AccessState {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.states[gvr]
}

func (g *RBACWatchGuard) Warnings() []string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if len(g.warnings) == 0 {
		return nil
	}
	out := make([]string, 0, len(g.warnings))
	for _, w := range g.warnings {
		out = append(out, w)
	}
	sort.Strings(out)
	return out
}

func (g *RBACWatchGuard) HasDegradedOrDenied() bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	for _, st := range g.states {
		if st == AccessDenied || st == AccessDegraded {
			return true
		}
	}
	return false
}

// IsForbiddenError checks whether an API error represents RBAC 403 Forbidden.
func IsForbiddenError(err error) bool {
	return err != nil && apierrors.IsForbidden(err)
}
