//go:build windows

package k8s

func watchTermResize(pushSize func(), done <-chan struct{}) {
	// Windows does not deliver POSIX SIGWINCH; initial terminal size is pushed by caller.
	_ = pushSize
	_ = done
}
