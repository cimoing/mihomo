package platform

import "syscall"

var (
	nullFd     int
	maxFdCount int
)

func init() {
	fd, err := syscall.Open("/dev/null", syscall.O_WRONLY, 0o644)
	if err != nil {
		maxFdCount = 1 << 30
		return
	}
	nullFd = fd

	var limit syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &limit); err != nil || limit.Cur == 0 {
		maxFdCount = 1024
	} else {
		maxFdCount = int(limit.Cur)
	}
	maxFdCount = maxFdCount / 4 * 3
}

// ShouldBlockConnection 在文件描述符快用尽时拒绝新连接，避免把进程打满。
func ShouldBlockConnection() bool {
	if nullFd == 0 {
		return false
	}
	fd, err := syscall.Dup(nullFd)
	if err != nil {
		return true
	}
	_ = syscall.Close(fd)
	return fd > maxFdCount
}
