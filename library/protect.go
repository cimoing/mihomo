package main

import (
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"core/platform"

	"github.com/metacubex/mihomo/component/dialer"
	"github.com/metacubex/mihomo/component/process"
	"github.com/metacubex/mihomo/constant"
)

var (
	syncProtect  func(fd int) int
	asyncProtect func(fd Fd)
	protectAsync bool
	protectMu    sync.RWMutex

	fdMap     fdSet
	fdCounter int64
	procSeq   int64
	procMap   sync.Map
)

type fdSet struct {
	m sync.Map
}

func (s *fdSet) Store(key int64) {
	s.m.Store(key, struct{}{})
}

func (s *fdSet) Load(key int64) bool {
	_, ok := s.m.Load(key)
	return ok
}

func useSyncProtect(fn func(fd int) int) {
	protectMu.Lock()
	syncProtect = fn
	protectAsync = false
	protectMu.Unlock()
	installProtectHook()
}

func useAsyncProtect(fn func(fd Fd)) {
	protectMu.Lock()
	asyncProtect = fn
	protectAsync = fn != nil
	protectMu.Unlock()
	installProtectHook()
}

func installProtectHook() {
	dialer.DefaultSocketHook = func(network, address string, conn syscall.RawConn) error {
		if platform.ShouldBlockConnection() {
			return errBlocked
		}
		return conn.Control(func(fd uintptr) {
			protectMu.RLock()
			async := protectAsync
			syncFn := syncProtect
			asyncFn := asyncProtect
			protectMu.RUnlock()
			if async && asyncFn != nil {
				id := atomic.AddInt64(&fdCounter, 1)
				asyncFn(Fd{Id: id, Value: int64(fd)})
				deadline := time.Now().Add(500 * time.Millisecond)
				for time.Now().Before(deadline) {
					if fdMap.Load(id) {
						return
					}
					time.Sleep(20 * time.Millisecond)
				}
				return
			}
			if syncFn != nil {
				_ = syncFn(int(fd))
			}
		})
	}
}

func removeProtectHook() {
	dialer.DefaultSocketHook = nil
}

func init() {
	process.DefaultPackageNameResolver = func(metadata *constant.Metadata) (string, error) {
		if metadata == nil {
			return "", process.ErrInvalidNetwork
		}
		id := atomic.AddInt64(&procSeq, 1)
		deadline := time.Now().Add(200 * time.Millisecond)
		for time.Now().Before(deadline) {
			if value, ok := procMap.Load(id); ok {
				return value.(string), nil
			}
			time.Sleep(20 * time.Millisecond)
		}
		return "", errorsNew("package resolver timeout")
	}
}

func errorsNew(message string) error {
	return &plainError{message}
}

type plainError struct{ message string }

func (e *plainError) Error() string { return e.message }
