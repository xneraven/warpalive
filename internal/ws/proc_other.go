//go:build !linux

package ws

import "syscall"

func sysProcAttr() *syscall.SysProcAttr { return nil }
