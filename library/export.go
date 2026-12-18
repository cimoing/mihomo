package main

/*
#include <stdlib.h>

typedef void (*mihomo_log_fn)(int level, const char *message, void *user);
typedef int (*mihomo_protect_fn)(int fd, void *user);

typedef struct mihomo_callbacks {
	mihomo_log_fn log;
	mihomo_protect_fn protect;
	void *user;
} mihomo_callbacks;

static void call_log(mihomo_log_fn fn, int level, const char *message, void *user) {
	if (fn != 0 && message != 0) {
		fn(level, message, user);
	}
}

static int call_protect(mihomo_protect_fn fn, int fd, void *user) {
	if (fn == 0) {
		return 0;
	}
	return fn(fd, user);
}

typedef void (*flclash_mark_fn)(int id, int fd);

static void call_flclash_mark(void *fn, int id, int fd) {
	if (fn == 0) {
		return;
	}
	((flclash_mark_fn)fn)(id, fd);
}
*/
import "C"

import (
	"sync"
	"unsafe"

	"github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
)

var (
	versionC *C.char
	logFn    C.mihomo_log_fn
	logUser  unsafe.Pointer
	logMu    sync.RWMutex
)

func init() {
	versionC = C.CString("mihomo " + constant.Version)
	sub := log.Subscribe()
	go func() {
		for event := range sub {
			logMu.RLock()
			fn := logFn
			user := logUser
			logMu.RUnlock()
			if fn == nil {
				continue
			}
			message := C.CString(event.Payload)
			C.call_log(fn, C.int(event.LogLevel), message, user)
			C.free(unsafe.Pointer(message))
		}
	}()
}

func cString(value string) *C.char {
	return C.CString(value)
}

func fail(err error, code C.int) C.int {
	if err == nil {
		return 0
	}
	setError(err)
	return code
}

//export mihomo_version
func mihomo_version() *C.char {
	return versionC
}

//export mihomo_init
func mihomo_init(home *C.char, callbacks *C.mihomo_callbacks) C.int {
	if home == nil {
		setError(errNotInit)
		return 1
	}
	err := guard(func() error {
		if err := ensureHome(C.GoString(home)); err != nil {
			return err
		}
		if callbacks != nil {
			logMu.Lock()
			logFn = callbacks.log
			logUser = unsafe.Pointer(callbacks.user)
			logMu.Unlock()
			if callbacks.protect != nil {
				protect := callbacks.protect
				user := unsafe.Pointer(callbacks.user)
				useSyncProtect(func(fd int) int {
					return int(C.call_protect(protect, C.int(fd), user))
				})
			}
		}
		initialized = true
		return nil
	})
	return fail(err, 2)
}

//export mihomo_load_config
func mihomo_load_config(text *C.char) C.int {
	if text == nil {
		setError(errNoConfig)
		return 1
	}
	err := guard(func() error {
		return applyText(C.GoString(text))
	})
	return fail(err, 4)
}

//export mihomo_start
func mihomo_start() C.int {
	err := guard(func() error {
		if !initialized {
			return errNotInit
		}
		return startInbound()
	})
	return fail(err, 5)
}

//export mihomo_stop
func mihomo_stop() C.int {
	err := guard(func() error {
		stopTun()
		stopInbound()
		return nil
	})
	return fail(err, 5)
}

//export mihomo_start_tun
func mihomo_start_tun(fd C.int, mtu C.int) C.int {
	err := guard(func() error {
		return startTun(int(fd), uint32(mtu))
	})
	return fail(err, 5)
}

//export mihomo_stop_tun
func mihomo_stop_tun() C.int {
	err := guard(stopTunOK)
	return fail(err, 5)
}

func stopTunOK() error {
	stopTun()
	return nil
}

//export mihomo_set_mode
func mihomo_set_mode(mode *C.char) C.int {
	if mode == nil {
		setError(errNoConfig)
		return 1
	}
	err := guard(func() error {
		return setMode(C.GoString(mode))
	})
	return fail(err, 4)
}

//export mihomo_select_proxy
func mihomo_select_proxy(group *C.char, name *C.char) C.int {
	if group == nil || name == nil {
		setError(errNoConfig)
		return 1
	}
	err := guard(func() error {
		return selectProxy(C.GoString(group), C.GoString(name))
	})
	return fail(err, 4)
}

//export mihomo_proxies_json
func mihomo_proxies_json() *C.char {
	payload, err := proxiesJSON()
	if err != nil {
		setError(err)
		return nil
	}
	return cString(payload)
}

//export mihomo_last_error
func mihomo_last_error() *C.char {
	return cString(lastError)
}

//export mihomo_string_free
func mihomo_string_free(value *C.char) {
	if value != nil {
		C.free(unsafe.Pointer(value))
	}
}

//export mihomo_set_state
func mihomo_set_state(payload *C.char) C.int {
	if payload == nil {
		setError(errNoConfig)
		return 1
	}
	err := guard(func() error {
		return setStateJSON(C.GoString(payload))
	})
	return fail(err, 4)
}

//export mihomo_notify_protected
func mihomo_notify_protected(id C.longlong) {
	markProtected(int64(id))
}

//export mihomo_vpn_options
func mihomo_vpn_options() *C.char {
	return cString(vpnOptionsJSON())
}

//export startFlTun
func startFlTun(fd C.longlong, callback unsafe.Pointer) {
	if callback != nil {
		useAsyncProtect(func(item Fd) {
			C.call_flclash_mark(callback, C.int(item.Id), C.int(item.Value))
		})
	}
	_ = guard(func() error {
		return startTunOrMark(int(fd), 0)
	})
}
