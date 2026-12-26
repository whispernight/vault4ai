package broker

import "golang.org/x/sys/unix"

// harden refuses debuggers and turns off core dumps.
func harden() {
	unix.PtraceDenyAttach()
	unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{})
}
