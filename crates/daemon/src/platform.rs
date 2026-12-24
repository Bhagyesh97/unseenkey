//! OS hooks that lock the vault (session lock and suspend), and sealing a
//! small secret to the signed-in user. The only place in this crate where
//! `unsafe` is permitted; keep it small and reviewed.
//!
//! Two mechanisms, both best effort:
//! - [`watch_system`] subscribes to the OS (Windows: `WM_WTSSESSION_CHANGE`
//!   through a message-only window and `PBT_APMSUSPEND` through a power
//!   notification callback). Other platforms are a no-op for now.
//! - [`watch_resume`] is portable: a thread sleeps in short steps and treats a
//!   wall-clock jump as "the machine was asleep", so a sleep that the OS hook
//!   missed still ends with a locked vault when the machine wakes.

use std::time::{Duration, SystemTime};

/// Reason strings passed to the callbacks (and written to the audit log).
pub const REASON_SLEEP: &str = "sleep";
/// The interactive session was locked (Win+L, lock screen).
pub const REASON_SESSION_LOCK: &str = "session_lock";

/// How often the resume detector samples the clock.
const RESUME_INTERVAL: Duration = Duration::from_secs(5);
/// A gap this much beyond the interval counts as a suspend.
const RESUME_SLACK: Duration = Duration::from_secs(90);

/// True when the wall clock advanced far more than `interval` between two
/// samples. A clock set backwards is ignored.
pub fn resumed(last: SystemTime, now: SystemTime, interval: Duration) -> bool {
    match now.duration_since(last) {
        Ok(gap) => gap > interval + RESUME_SLACK,
        Err(_) => false,
    }
}

/// Spawn the resume detector; `on_resume` runs on its thread after a wake.
pub fn watch_resume(on_resume: impl Fn() + Send + 'static) {
    std::thread::Builder::new()
        .name("usk-resume-watch".into())
        .spawn(move || {
            let mut last = SystemTime::now();
            loop {
                std::thread::sleep(RESUME_INTERVAL);
                let now = SystemTime::now();
                if resumed(last, now, RESUME_INTERVAL) {
                    on_resume();
                }
                last = now;
            }
        })
        .expect("spawn resume watcher");
}

/// Subscribe to OS session-lock and suspend notifications. `on_event` receives
/// [`REASON_SLEEP`] or [`REASON_SESSION_LOCK`] on a watcher thread. Returns an
/// error only when the subscription could not be set up; callers log and go on.
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn watch_system(
    on_event: impl Fn(&'static str) + Send + Sync + 'static,
) -> std::io::Result<()> {
    use std::sync::OnceLock;
    use windows_sys::core::BOOL;
    use windows_sys::Win32::Foundation::{HANDLE, HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::Power::{
        RegisterSuspendResumeNotification, DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS,
    };
    use windows_sys::Win32::System::RemoteDesktop::{
        WTSRegisterSessionNotification, NOTIFY_FOR_THIS_SESSION,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, RegisterClassW,
        TranslateMessage, DEVICE_NOTIFY_CALLBACK, HWND_MESSAGE, MSG, PBT_APMSUSPEND,
        WM_WTSSESSION_CHANGE, WNDCLASSW, WTS_SESSION_LOCK,
    };

    type Hook = Box<dyn Fn(&'static str) + Send + Sync>;
    static HOOK: OnceLock<Hook> = OnceLock::new();
    if HOOK.set(Box::new(on_event)).is_err() {
        return Err(std::io::Error::other("system watcher already installed"));
    }
    fn fire(reason: &'static str) {
        if let Some(h) = HOOK.get() {
            h(reason);
        }
    }

    unsafe extern "system" fn wndproc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        if msg == WM_WTSSESSION_CHANGE && wparam as u32 == WTS_SESSION_LOCK {
            fire(REASON_SESSION_LOCK);
            return 0;
        }
        // SAFETY: forwarding the message we were given to the default handler.
        unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
    }

    unsafe extern "system" fn power_cb(
        _context: *const core::ffi::c_void,
        kind: u32,
        _setting: *const core::ffi::c_void,
    ) -> u32 {
        if kind == PBT_APMSUSPEND {
            fire(REASON_SLEEP);
        }
        0
    }

    let (tx, rx) = std::sync::mpsc::channel::<std::io::Result<()>>();
    std::thread::Builder::new()
        .name("usk-session-watch".into())
        .spawn(move || {
            let class: Vec<u16> = "UnseenkeySessionWatch\0".encode_utf16().collect();
            // SAFETY: plain Win32 calls with valid, owned arguments; the window
            // class name outlives the window because this thread never returns
            // while the message loop runs.
            let result = unsafe {
                let hinstance = GetModuleHandleW(core::ptr::null());
                let mut wc: WNDCLASSW = core::mem::zeroed();
                wc.lpfnWndProc = Some(wndproc);
                wc.hInstance = hinstance;
                wc.lpszClassName = class.as_ptr();
                if RegisterClassW(&wc) == 0 {
                    Err(std::io::Error::last_os_error())
                } else {
                    let hwnd = CreateWindowExW(
                        0,
                        class.as_ptr(),
                        class.as_ptr(),
                        0,
                        0,
                        0,
                        0,
                        0,
                        HWND_MESSAGE,
                        core::ptr::null_mut(),
                        hinstance,
                        core::ptr::null(),
                    );
                    if hwnd.is_null() {
                        Err(std::io::Error::last_os_error())
                    } else {
                        let ok: BOOL =
                            WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION);
                        if ok == 0 {
                            Err(std::io::Error::last_os_error())
                        } else {
                            // The parameter block must outlive the registration: leak it.
                            let params = Box::leak(Box::new(DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS {
                                Callback: Some(power_cb),
                                Context: core::ptr::null_mut(),
                            }));
                            let _ = RegisterSuspendResumeNotification(
                                params as *mut DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS as HANDLE,
                                DEVICE_NOTIFY_CALLBACK,
                            );
                            Ok(())
                        }
                    }
                }
            };
            let failed = result.is_err();
            let _ = tx.send(result);
            if failed {
                return;
            }
            // SAFETY: standard message loop on this thread's own window.
            unsafe {
                let mut msg: MSG = core::mem::zeroed();
                while GetMessageW(&mut msg, core::ptr::null_mut(), 0, 0) > 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
        })?;
    rx.recv()
        .unwrap_or_else(|_| Err(std::io::Error::other("session watcher thread died")))
}

/// No OS hooks on this platform yet; the resume detector still applies.
#[cfg(not(windows))]
pub fn watch_system(
    _on_event: impl Fn(&'static str) + Send + Sync + 'static,
) -> std::io::Result<()> {
    Ok(())
}

/// Whether this platform can seal a small secret to the signed-in user (see
/// [`seal_for_user`]). Windows only for now.
pub const USER_SEAL_AVAILABLE: bool = cfg!(windows);

/// Seal `data` so that only this user account on this machine can open it
/// again, with no prompt: the Windows data protection API (DPAPI), whose key
/// derives from the user's sign-in credential. `context` is bound in and must
/// be given again to open; it is not secret.
///
/// What this does and does not give: the sealed bytes are useless on another
/// machine, to another account, and to someone holding only the disk. Any
/// program running as this user can open them. Used for the stay-ready
/// unlock, where that is the stated trade-off.
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn seal_for_user(data: &[u8], context: &[u8]) -> std::io::Result<Vec<u8>> {
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    let input = CRYPT_INTEGER_BLOB {
        cbData: blob_len(data)?,
        pbData: data.as_ptr() as *mut u8,
    };
    let entropy = CRYPT_INTEGER_BLOB {
        cbData: blob_len(context)?,
        pbData: context.as_ptr() as *mut u8,
    };
    let mut out = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: core::ptr::null_mut(),
    };
    // SAFETY: both input blobs point at live slices for the length given and
    // are only read; `out` is filled by the call with memory we free below.
    let ok = unsafe {
        CryptProtectData(
            &input,
            core::ptr::null(),
            &entropy,
            core::ptr::null(),
            core::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out,
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(take_blob(out, false))
}

/// Open what [`seal_for_user`] sealed, with the same `context`. Fails for
/// another account, another machine, another context or changed bytes.
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn open_for_user(
    sealed: &[u8],
    context: &[u8],
) -> std::io::Result<zeroize::Zeroizing<Vec<u8>>> {
    use windows_sys::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    let input = CRYPT_INTEGER_BLOB {
        cbData: blob_len(sealed)?,
        pbData: sealed.as_ptr() as *mut u8,
    };
    let entropy = CRYPT_INTEGER_BLOB {
        cbData: blob_len(context)?,
        pbData: context.as_ptr() as *mut u8,
    };
    let mut out = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: core::ptr::null_mut(),
    };
    // SAFETY: as in `seal_for_user`.
    let ok = unsafe {
        CryptUnprotectData(
            &input,
            core::ptr::null_mut(),
            &entropy,
            core::ptr::null(),
            core::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out,
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(zeroize::Zeroizing::new(take_blob(out, true)))
}

#[cfg(windows)]
fn blob_len(b: &[u8]) -> std::io::Result<u32> {
    u32::try_from(b.len()).map_err(|_| std::io::Error::other("too large to seal"))
}

/// Copy a blob the system allocated, wipe it if it held a secret, free it.
#[cfg(windows)]
#[allow(unsafe_code)]
fn take_blob(
    blob: windows_sys::Win32::Security::Cryptography::CRYPT_INTEGER_BLOB,
    secret: bool,
) -> Vec<u8> {
    use windows_sys::Win32::Foundation::LocalFree;
    if blob.pbData.is_null() {
        return Vec::new();
    }
    // SAFETY: the call that filled `blob` succeeded, so `pbData` points at
    // `cbData` bytes allocated with LocalAlloc, which we own until freed here.
    unsafe {
        let bytes = core::slice::from_raw_parts_mut(blob.pbData, blob.cbData as usize);
        let copy = bytes.to_vec();
        if secret {
            zeroize::Zeroize::zeroize(bytes);
        }
        LocalFree(blob.pbData.cast());
        copy
    }
}

/// Not available on this platform yet.
#[cfg(not(windows))]
pub fn seal_for_user(_data: &[u8], _context: &[u8]) -> std::io::Result<Vec<u8>> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "sealing to the signed-in user is not available on this platform yet",
    ))
}

/// Not available on this platform yet.
#[cfg(not(windows))]
pub fn open_for_user(
    _sealed: &[u8],
    _context: &[u8],
) -> std::io::Result<zeroize::Zeroizing<Vec<u8>>> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "sealing to the signed-in user is not available on this platform yet",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resume_detection_needs_a_real_gap() {
        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let iv = Duration::from_secs(5);
        assert!(!resumed(t0, t0 + iv, iv));
        assert!(!resumed(t0, t0 + iv + Duration::from_secs(60), iv));
        assert!(resumed(t0, t0 + iv + Duration::from_secs(91), iv));
        assert!(resumed(t0, t0 + Duration::from_secs(3600), iv));
        // Clock stepped backwards: not a resume.
        assert!(!resumed(t0 + Duration::from_secs(500), t0, iv));
    }

    #[cfg(windows)]
    #[test]
    fn a_user_seal_opens_only_with_its_context_and_its_bytes() {
        let secret = [7u8; 32];
        let sealed = seal_for_user(&secret, b"ctx-a").unwrap();
        assert_ne!(sealed.as_slice(), secret.as_slice());
        assert!(!sealed.windows(32).any(|w| w == secret));
        assert_eq!(open_for_user(&sealed, b"ctx-a").unwrap().as_slice(), secret);
        assert!(open_for_user(&sealed, b"ctx-b").is_err());
        let mut changed = sealed.clone();
        let last = changed.len() - 1;
        changed[last] ^= 1;
        assert!(open_for_user(&changed, b"ctx-a").is_err());
    }
}
