//go:build windows

package core

import "fmt"

func sendUSR1(pid int) error {
	return fmt.Errorf("SIGUSR1 is not supported on Windows (pid=%d); configure tasks.reload_cmd if needed", pid)
}
