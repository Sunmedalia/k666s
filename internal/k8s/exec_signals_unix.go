//go:build !windows

package k8s

import (
	"os"
	"os/signal"
	"syscall"
)

func watchTermResize(pushSize func(), done <-chan struct{}) {
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGWINCH)
	go func() {
		defer signal.Stop(sigCh)
		for {
			select {
			case <-sigCh:
				pushSize()
			case <-done:
				return
			}
		}
	}()
}
