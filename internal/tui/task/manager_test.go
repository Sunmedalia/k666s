package task

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
)

type testTaskMsg struct {
	reqID    uint64
	canceled bool
}

func TestManagerCancelsSupersededTaskAndTracksReqID(t *testing.T) {
	mgr := NewManager()

	started1 := make(chan struct{})
	done1 := make(chan testTaskMsg, 1)

	cmd1 := mgr.Run("quick-inspect", 5*time.Second, func(ctx context.Context, reqID uint64) tea.Msg {
		close(started1)
		<-ctx.Done()
		return testTaskMsg{reqID: reqID, canceled: true}
	})
	go func() {
		done1 <- cmd1().(testTaskMsg)
	}()

	<-started1
	if mgr.InFlightCount() != 1 {
		t.Fatalf("expected 1 in-flight task, got %d", mgr.InFlightCount())
	}

	// Issuing a second task under the same key must cancel task 1 immediately.
	cmd2 := mgr.Run("quick-inspect", 5*time.Second, func(ctx context.Context, reqID uint64) tea.Msg {
		return testTaskMsg{reqID: reqID, canceled: ctx.Err() != nil}
	})

	res1 := <-done1
	if !res1.canceled {
		t.Fatalf("expected first task to be canceled when superseded")
	}
	if mgr.IsCurrent("quick-inspect", res1.reqID) {
		t.Fatalf("expected superseded reqID %d not to be current", res1.reqID)
	}

	res2 := cmd2().(testTaskMsg)
	if res2.canceled {
		t.Fatalf("expected second task not to be canceled")
	}
	if !mgr.IsCurrent("quick-inspect", res2.reqID) {
		t.Fatalf("expected second reqID %d to be current", res2.reqID)
	}
	if mgr.InFlightCount() != 0 {
		t.Fatalf("expected 0 in-flight tasks after completion, got %d", mgr.InFlightCount())
	}
}

func TestManagerConcurrentCancelAllRaceFree(t *testing.T) {
	mgr := NewManager()
	var canceledCount atomic.Int32
	var wg sync.WaitGroup

	for i := 0; i < 20; i++ {
		key := "worker"
		if i%2 == 0 {
			key = "detail"
		}
		cmd := mgr.Run(key, 5*time.Second, func(ctx context.Context, reqID uint64) tea.Msg {
			select {
			case <-ctx.Done():
				canceledCount.Add(1)
			case <-time.After(2 * time.Second):
			}
			return reqID
		})
		wg.Add(1)
		go func(c tea.Cmd) {
			defer wg.Done()
			c()
		}(cmd)
	}

	time.Sleep(15 * time.Millisecond)
	mgr.CancelAll()
	wg.Wait()

	if mgr.InFlightCount() != 0 {
		t.Fatalf("expected 0 in-flight tasks after CancelAll, got %d", mgr.InFlightCount())
	}
	if canceledCount.Load() == 0 {
		t.Fatalf("expected canceled tasks > 0")
	}
}
