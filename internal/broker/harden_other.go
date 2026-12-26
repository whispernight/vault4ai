//go:build unix && !linux && !darwin

package broker

import "golang.org/x/sys/unix"

func harden() { unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{}) }
