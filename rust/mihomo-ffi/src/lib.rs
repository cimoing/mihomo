use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int, c_void};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use std::sync::OnceLock;

use mihomo_core::{Callbacks, Core};
use parking_lot::Mutex;

static CORE: OnceLock<Mutex<Core>> = OnceLock::new();

fn core() -> &'static Mutex<Core> {
    CORE.get_or_init(|| Mutex::new(Core::new()))
}

fn set_error(message: impl Into<String>) {
    core().lock().set_last_error(message.into());
}

fn cstr<'a>(ptr: *const c_char) -> Result<&'a str, String> {
    if ptr.is_null() {
        return Err("null string".into());
    }
    unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .map_err(|_| "string is not valid utf-8".into())
}

fn dup_string(value: String) -> *mut c_char {
    CString::new(value)
        .map(CString::into_raw)
        .unwrap_or(ptr::null_mut())
}

fn guard(f: impl FnOnce() -> i32) -> i32 {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(code) => code,
        Err(_) => {
            set_error("panic in mihomo ffi");
            5
        }
    }
}

fn finish(result: Result<(), mihomo_core::CoreError>, code: i32) -> i32 {
    match result {
        Ok(()) => 0,
        Err(err) => {
            set_error(err.to_string());
            code
        }
    }
}

#[no_mangle]
pub extern "C" fn mihomo_version() -> *const c_char {
    static VERSION: OnceLock<CString> = OnceLock::new();
    VERSION
        .get_or_init(|| CString::new(mihomo_core::VERSION).expect("version"))
        .as_ptr()
}

#[no_mangle]
pub extern "C" fn mihomo_init(home_dir: *const c_char, callbacks: *const MihomoCallbacks) -> c_int {
    guard(|| {
        let home = match cstr(home_dir) {
            Ok(value) => value.to_string(),
            Err(err) => {
                set_error(err);
                return 1;
            }
        };
        let callbacks = if callbacks.is_null() {
            Callbacks::default()
        } else {
            let raw = unsafe { &*callbacks };
            Callbacks {
                log: raw.log.map(|func| {
                    let user = raw.user as usize;
                    std::sync::Arc::new(move |level: i32, message: &str| {
                        if let Ok(text) = CString::new(message) {
                            unsafe { func(level, text.as_ptr(), user as *mut c_void) };
                        }
                    }) as std::sync::Arc<dyn Fn(i32, &str) + Send + Sync>
                }),
                protect: raw.protect.map(|func| {
                    let user = raw.user as usize;
                    std::sync::Arc::new(move |fd: i32| unsafe { func(fd, user as *mut c_void) })
                        as std::sync::Arc<dyn Fn(i32) -> i32 + Send + Sync>
                }),
            }
        };
        let result = core().lock().init(home, callbacks);
        finish(result, 2)
    })
}

#[no_mangle]
pub extern "C" fn mihomo_load_config(yaml: *const c_char) -> c_int {
    guard(|| {
        let yaml = match cstr(yaml) {
            Ok(value) => value,
            Err(err) => {
                set_error(err);
                return 1;
            }
        };
        let result = core().lock().load_config(yaml);
        finish(result, 4)
    })
}

#[no_mangle]
pub extern "C" fn mihomo_start() -> c_int {
    guard(|| {
        let result = core().lock().start();
        finish(result, 5)
    })
}

#[no_mangle]
pub extern "C" fn mihomo_stop() -> c_int {
    guard(|| {
        let result = core().lock().stop();
        finish(result, 5)
    })
}

#[no_mangle]
pub extern "C" fn mihomo_start_tun(fd: c_int, mtu: c_int) -> c_int {
    guard(|| {
        let result = core().lock().start_tun(fd, mtu);
        finish(result, 5)
    })
}

#[no_mangle]
pub extern "C" fn mihomo_stop_tun() -> c_int {
    guard(|| {
        let result = core().lock().stop_tun();
        finish(result, 5)
    })
}

#[no_mangle]
pub extern "C" fn mihomo_set_mode(mode: *const c_char) -> c_int {
    guard(|| {
        let mode = match cstr(mode) {
            Ok(value) => value,
            Err(err) => {
                set_error(err);
                return 1;
            }
        };
        let result = core().lock().set_mode(mode);
        finish(result, 4)
    })
}

#[no_mangle]
pub extern "C" fn mihomo_select_proxy(group: *const c_char, name: *const c_char) -> c_int {
    guard(|| {
        let group = match cstr(group) {
            Ok(value) => value,
            Err(err) => {
                set_error(err);
                return 1;
            }
        };
        let name = match cstr(name) {
            Ok(value) => value,
            Err(err) => {
                set_error(err);
                return 1;
            }
        };
        let result = core().lock().select_proxy(group, name);
        finish(result, 4)
    })
}

#[no_mangle]
pub extern "C" fn mihomo_proxies_json() -> *mut c_char {
    let result = catch_unwind(AssertUnwindSafe(|| {
        let json = core().lock().proxies_json();
        json
    }));
    match result {
        Ok(Ok(json)) => dup_string(json),
        Ok(Err(err)) => {
            set_error(err.to_string());
            ptr::null_mut()
        }
        Err(_) => {
            set_error("panic in mihomo ffi");
            ptr::null_mut()
        }
    }
}

#[no_mangle]
pub extern "C" fn mihomo_last_error() -> *mut c_char {
    match catch_unwind(AssertUnwindSafe(|| core().lock().last_error())) {
        Ok(message) => dup_string(message),
        Err(_) => ptr::null_mut(),
    }
}

#[no_mangle]
pub extern "C" fn mihomo_string_free(value: *mut c_char) {
    if value.is_null() {
        return;
    }
    unsafe {
        drop(CString::from_raw(value));
    }
}

#[repr(C)]
pub struct MihomoCallbacks {
    pub log: Option<unsafe extern "C" fn(c_int, *const c_char, *mut c_void)>,
    pub protect: Option<unsafe extern "C" fn(c_int, *mut c_void) -> c_int>,
    pub user: *mut c_void,
}
