package store

import (
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/runtime/schema"
)

// WatchBatch is delivered to Bubble Tea via tea.Cmd after debounced event coalescing.
type WatchBatch struct {
	Generation uint64
	DirtyGVRs  map[schema.GroupVersionResource]struct{}
	Warnings   []string
	SyncedAt   time.Time
	DataMode   string // "LIVE" or "DEGRADED"
}

// WatchCoalescer folds bursty Informer add/update/delete events into bounded batches
// (100ms sliding debounce window, 300ms max latency cap) tagged with the active scope Generation.
type WatchCoalescer struct {
	debounce time.Duration
	maxWait  time.Duration

	mu         sync.Mutex
	generation uint64
	dirty      map[schema.GroupVersionResource]struct{}
	warningsFn func() []string
	dataModeFn func() string
	firstDirty time.Time
	closed     bool

	notifyCh chan struct{}
	flushCh  chan struct{}
	outCh    chan WatchBatch
	stopCh   chan struct{}
	wg       sync.WaitGroup
}

// NewWatchCoalescer creates and starts a coalescer goroutine. Call Close() to stop cleanly.
func NewWatchCoalescer(gen uint64, debounce, maxWait time.Duration, warningsFn func() []string, dataModeFn func() string) *WatchCoalescer {
	if debounce <= 0 {
		debounce = 100 * time.Millisecond
	}
	if maxWait <= 0 {
		maxWait = 300 * time.Millisecond
	}
	c := &WatchCoalescer{
		debounce:   debounce,
		maxWait:    maxWait,
		generation: gen,
		dirty:      make(map[schema.GroupVersionResource]struct{}),
		warningsFn: warningsFn,
		dataModeFn: dataModeFn,
		notifyCh:   make(chan struct{}, 1),
		flushCh:    make(chan struct{}, 1),
		outCh:      make(chan WatchBatch, 16),
		stopCh:     make(chan struct{}),
	}
	c.wg.Add(1)
	go c.loop()
	return c
}

// Channel returns the read-only batch channel consumed by Bubble Tea via tea.Cmd.
func (c *WatchCoalescer) Channel() <-chan WatchBatch {
	return c.outCh
}

// SetGeneration updates the scope generation tag (e.g. on instant local namespace switch).
func (c *WatchCoalescer) SetGeneration(gen uint64) {
	c.mu.Lock()
	c.generation = gen
	c.mu.Unlock()
}

// MarkDirty records a GVR change and schedules coalesced delivery.
func (c *WatchCoalescer) MarkDirty(gvr schema.GroupVersionResource) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	if len(c.dirty) == 0 {
		c.firstDirty = time.Now()
	}
	c.dirty[gvr] = struct{}{}
	c.mu.Unlock()

	select {
	case c.notifyCh <- struct{}{}:
	default:
	}
}

// FlushNow immediately schedules an immediate batch flush via the sole loop() writer
// (safe against concurrent Close() with zero risk of sending on a closed channel).
func (c *WatchCoalescer) FlushNow(gvrs []schema.GroupVersionResource) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	for _, g := range gvrs {
		c.dirty[g] = struct{}{}
	}
	hasDirty := len(c.dirty) > 0
	c.mu.Unlock()
	if hasDirty {
		select {
		case c.flushCh <- struct{}{}:
		default:
		}
	}
}

// Close stops the coalescer goroutine, waits for exit, and closes the output channel.
func (c *WatchCoalescer) Close() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	close(c.stopCh)
	c.mu.Unlock()
	c.wg.Wait()
	close(c.outCh)
}

func (c *WatchCoalescer) takeBatchLocked() (WatchBatch, bool) {
	if len(c.dirty) == 0 {
		return WatchBatch{}, false
	}
	dirtyCopy := make(map[schema.GroupVersionResource]struct{}, len(c.dirty))
	for g := range c.dirty {
		dirtyCopy[g] = struct{}{}
	}
	c.dirty = make(map[schema.GroupVersionResource]struct{})
	c.firstDirty = time.Time{}

	var warns []string
	if c.warningsFn != nil {
		warns = c.warningsFn()
	}
	mode := "LIVE"
	if c.dataModeFn != nil {
		mode = c.dataModeFn()
	}
	return WatchBatch{
		Generation: c.generation,
		DirtyGVRs:  dirtyCopy,
		Warnings:   warns,
		SyncedAt:   time.Now(),
		DataMode:   mode,
	}, true
}

func (c *WatchCoalescer) deliver(batch WatchBatch) {
	select {
	case c.outCh <- batch:
		return
	default:
	}
	// Channel full: merge with oldest queued batch to avoid dropping dirty GVRs or blocking informers.
	select {
	case prev := <-c.outCh:
		if prev.Generation == batch.Generation {
			for g := range prev.DirtyGVRs {
				batch.DirtyGVRs[g] = struct{}{}
			}
		}
	default:
	}
	select {
	case c.outCh <- batch:
	case <-c.stopCh:
	}
}

func (c *WatchCoalescer) loop() {
	defer c.wg.Done()

	var debounceTimer *time.Timer
	var debounceC <-chan time.Time
	var maxTimer *time.Timer
	var maxC <-chan time.Time

	stopTimer := func(t *time.Timer) {
		if t == nil {
			return
		}
		if !t.Stop() {
			select {
			case <-t.C:
			default:
			}
		}
	}

	flush := func() {
		stopTimer(debounceTimer)
		debounceTimer = nil
		debounceC = nil
		stopTimer(maxTimer)
		maxTimer = nil
		maxC = nil

		c.mu.Lock()
		batch, ok := c.takeBatchLocked()
		c.mu.Unlock()
		if ok {
			c.deliver(batch)
		}
	}

	defer func() {
		stopTimer(debounceTimer)
		stopTimer(maxTimer)
	}()

	for {
		select {
		case <-c.stopCh:
			return
		case <-c.notifyCh:
			stopTimer(debounceTimer)
			debounceTimer = time.NewTimer(c.debounce)
			debounceC = debounceTimer.C
			if maxTimer == nil {
				maxTimer = time.NewTimer(c.maxWait)
				maxC = maxTimer.C
			}
		case <-c.flushCh:
			flush()
		case <-debounceC:
			flush()
		case <-maxC:
			flush()
		}
	}
}
