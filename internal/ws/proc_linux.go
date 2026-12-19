package ws

import "syscall"

// The child dies with us, so a crashed daemon never leaves a stray proxy
// holding the port.
func sysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
}
