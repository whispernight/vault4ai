package broker

import "golang.org/x/sys/unix"

// harden stops other programs of the same user from attaching a debugger or
// reading this process's memory, and turns off core dumps.
func harden() {
	unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
	unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{})
}
