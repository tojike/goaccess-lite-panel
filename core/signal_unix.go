//go:build !windows

package core

import "syscall"

func sendUSR1(pid int) error {
	return syscall.Kill(pid, syscall.SIGUSR1)
}
