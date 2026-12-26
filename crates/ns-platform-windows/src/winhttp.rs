use std::ffi::c_void;
use std::net::IpAddr;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ns_model::{
    HostName, OsError, OsErrorKind, ProxyConnectKind, SensitiveIp, TlsErrorKind, UrlValue,
};
use ns_platform::{HttpOutcome, HttpRequest, OpCtx, ProxyChoice, ProxyConfig};
use windows::Win32::Foundation::{ERROR_IO_PENDING, GetLastError, GlobalFree, HGLOBAL};
use windows::Win32::Networking::WinHttp::{
    WINHTTP_ACCESS_TYPE_NAMED_PROXY, WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_AUTO_DETECT_TYPE_DHCP,
    WINHTTP_AUTO_DETECT_TYPE_DNS_A, WINHTTP_AUTOLOGON_SECURITY_LEVEL_HIGH,
    WINHTTP_AUTOPROXY_AUTO_DETECT, WINHTTP_AUTOPROXY_CONFIG_URL, WINHTTP_AUTOPROXY_OPTIONS,
    WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS, WINHTTP_CALLBACK_STATUS_DATA_AVAILABLE,
    WINHTTP_CALLBACK_STATUS_FLAG_CERT_CN_INVALID, WINHTTP_CALLBACK_STATUS_FLAG_CERT_DATE_INVALID,
    WINHTTP_CALLBACK_STATUS_FLAG_CERT_REVOKED, WINHTTP_CALLBACK_STATUS_FLAG_INVALID_CA,
    WINHTTP_CALLBACK_STATUS_GETPROXYFORURL_COMPLETE, WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING,
    WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE, WINHTTP_CALLBACK_STATUS_READ_COMPLETE,
    WINHTTP_CALLBACK_STATUS_REQUEST_ERROR, WINHTTP_CALLBACK_STATUS_SECURE_FAILURE,
    WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE, WINHTTP_CONNECTION_INFO,
    WINHTTP_CURRENT_USER_IE_PROXY_CONFIG, WINHTTP_DISABLE_AUTHENTICATION, WINHTTP_DISABLE_COOKIES,
    WINHTTP_DISABLE_REDIRECTS, WINHTTP_FLAG_ASYNC, WINHTTP_FLAG_SECURE, WINHTTP_OPEN_REQUEST_FLAGS,
    WINHTTP_OPTION_AUTOLOGON_POLICY, WINHTTP_OPTION_CONNECTION_INFO, WINHTTP_OPTION_CONTEXT_VALUE,
    WINHTTP_OPTION_DISABLE_FEATURE, WINHTTP_PROXY_INFO, WINHTTP_PROXY_RESULT, WINHTTP_QUERY_DATE,
    WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_LOCATION, WINHTTP_QUERY_STATUS_CODE,
    WinHttpCloseHandle, WinHttpConnect, WinHttpCreateProxyResolver, WinHttpFreeProxyResult,
    WinHttpGetDefaultProxyConfiguration, WinHttpGetIEProxyConfigForCurrentUser,
    WinHttpGetProxyForUrlEx, WinHttpGetProxyResult, WinHttpOpen, WinHttpOpenRequest,
    WinHttpQueryDataAvailable, WinHttpQueryHeaders, WinHttpQueryOption, WinHttpReadData,
    WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetOption, WinHttpSetStatusCallback,
    WinHttpSetTimeouts,
};
use windows::Win32::Networking::WinSock::{SOCKADDR, SOCKADDR_STORAGE};
use windows::core::PCWSTR;

use crate::helpers::{
    ip_and_scope_to_luid, sockaddr_to_ip_and_scope, to_wide_null, utf16_slice_to_string,
    wide_ptr_to_string,
};
use crate::inventory::collect_adapters;

fn parse_proxy_host_port(raw: &str) -> (Option<HostName>, Option<u16>) {
    // WinHTTP/IE может хранить "http=host:port;https=host:port" или просто "host:port".
    let candidate = raw
        .split(';')
        .find_map(|part| {
            let p = part.trim();
            p.strip_prefix("http=").or_else(|| p.strip_prefix("https="))
        })
        .unwrap_or(raw)
        .trim();
    let cleaned = candidate
        .strip_prefix("http://")
        .or_else(|| candidate.strip_prefix("https://"))
        .unwrap_or(candidate);
    if cleaned.is_empty() {
        return (None, None);
    }
    if let Some(idx) = cleaned.rfind(':')
        && let Ok(port) = cleaned[idx + 1..].parse::<u16>()
    {
        return (Some(HostName(cleaned[..idx].to_owned())), Some(port));
    }
    (Some(HostName(cleaned.to_owned())), Some(8080))
}

pub fn read_proxy_config() -> Result<ProxyConfig, OsError> {
    let mut cfg = ProxyConfig::default();

    let mut ie = WINHTTP_CURRENT_USER_IE_PROXY_CONFIG {
        fAutoDetect: Default::default(),
        lpszAutoConfigUrl: windows::core::PWSTR::null(),
        lpszProxy: windows::core::PWSTR::null(),
        lpszProxyBypass: windows::core::PWSTR::null(),
    };
    if unsafe { WinHttpGetIEProxyConfigForCurrentUser(&mut ie) }.is_ok() {
        cfg.auto_detect = ie.fAutoDetect.as_bool();
        if let Some(pac) = wide_ptr_to_string(ie.lpszAutoConfigUrl) {
            cfg.pac_url = Some(UrlValue(pac));
        }
        if let Some(proxy) = wide_ptr_to_string(ie.lpszProxy) {
            let (host, port) = parse_proxy_host_port(&proxy);
            cfg.proxy = host;
            cfg.proxy_port = port;
        }
        if let Some(bypass) = wide_ptr_to_string(ie.lpszProxyBypass) {
            cfg.proxy_bypass = bypass
                .split(';')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
        }
        if !ie.lpszAutoConfigUrl.is_null() {
            let _ = unsafe { GlobalFree(Some(HGLOBAL(ie.lpszAutoConfigUrl.0.cast()))) };
        }
        if !ie.lpszProxy.is_null() {
            let _ = unsafe { GlobalFree(Some(HGLOBAL(ie.lpszProxy.0.cast()))) };
        }
        if !ie.lpszProxyBypass.is_null() {
            let _ = unsafe { GlobalFree(Some(HGLOBAL(ie.lpszProxyBypass.0.cast()))) };
        }
    }

    let mut def = WINHTTP_PROXY_INFO {
        dwAccessType: Default::default(),
        lpszProxy: windows::core::PWSTR::null(),
        lpszProxyBypass: windows::core::PWSTR::null(),
    };
    if unsafe { WinHttpGetDefaultProxyConfiguration(&mut def) }.is_ok() {
        if let Some(proxy) = wide_ptr_to_string(def.lpszProxy) {
            let (host, _) = parse_proxy_host_port(&proxy);
            cfg.winhttp_proxy = host;
        }
        if !def.lpszProxy.is_null() {
            let _ = unsafe { GlobalFree(Some(HGLOBAL(def.lpszProxy.0.cast()))) };
        }
        if !def.lpszProxyBypass.is_null() {
            let _ = unsafe { GlobalFree(Some(HGLOBAL(def.lpszProxyBypass.0.cast()))) };
        }
    }

    Ok(cfg)
}

pub fn proxy_for_url(url: &UrlValue, cx: &OpCtx) -> Result<ProxyChoice, OsError> {
    if cx.is_cancelled() {
        return Err(OsError::cancelled("proxy_for_url"));
    }
    let cfg = read_proxy_config()?;
    if !cfg.auto_detect && cfg.pac_url.is_none() {
        if ns_platform::proxy_bypass_matches(&url.0, &cfg.proxy_bypass) {
            return Ok(ProxyChoice {
                applies: false,
                ..Default::default()
            });
        }
        let applies = cfg.proxy.is_some();
        return Ok(ProxyChoice {
            applies,
            proxy_url: cfg
                .proxy
                .as_ref()
                .map(|h| UrlValue(format!("http://{}:{}", h.0, cfg.proxy_port.unwrap_or(8080)))),
            proxy_host: cfg.proxy,
            proxy_port: cfg.proxy_port,
            pac_error: false,
        });
    }

    struct PacState {
        completed: bool,
        closed: bool,
        failed: bool,
    }
    struct PacCtx {
        lock: Mutex<PacState>,
        cv: Condvar,
    }
    unsafe extern "system" fn pac_cb(
        _hinternet: *mut c_void,
        dwcontext: usize,
        dwinternetstatus: u32,
        _lpvinfo: *mut c_void,
        _dwlen: u32,
    ) {
        if dwcontext == 0 {
            return;
        }
        let ctx = unsafe { &*(dwcontext as *const PacCtx) };
        let mut st = ctx.lock.lock().unwrap_or_else(|e| e.into_inner());
        if dwinternetstatus == WINHTTP_CALLBACK_STATUS_GETPROXYFORURL_COMPLETE {
            st.completed = true;
            ctx.cv.notify_all();
        } else if dwinternetstatus == WINHTTP_CALLBACK_STATUS_REQUEST_ERROR {
            st.completed = true;
            st.failed = true;
            ctx.cv.notify_all();
        } else if dwinternetstatus == WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING {
            st.closed = true;
            ctx.cv.notify_all();
            drop(st);
            unsafe { drop(Arc::from_raw(dwcontext as *const PacCtx)) };
        }
    }

    let agent = to_wide_null("NetSense/0.1");
    let hsession = unsafe {
        WinHttpOpen(
            PCWSTR(agent.as_ptr()),
            WINHTTP_ACCESS_TYPE_NO_PROXY,
            PCWSTR::null(),
            PCWSTR::null(),
            WINHTTP_FLAG_ASYNC,
        )
    };
    if hsession.is_null() {
        return Err(OsError::new(
            "WinHttpOpen",
            unsafe { GetLastError().0 as i32 },
            OsErrorKind::Other,
        ));
    }

    let mut hresolver: *mut c_void = std::ptr::null_mut();
    let rc = unsafe { WinHttpCreateProxyResolver(hsession, &mut hresolver) };
    if rc != 0 || hresolver.is_null() {
        let _ = unsafe { WinHttpCloseHandle(hsession) };
        return Err(OsError::new(
            "WinHttpCreateProxyResolver",
            rc as i32,
            OsErrorKind::Other,
        ));
    }

    let _ = unsafe {
        WinHttpSetStatusCallback(
            hresolver,
            Some(pac_cb),
            WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS,
            0,
        )
    };
    let ctx = Arc::new(PacCtx {
        lock: Mutex::new(PacState {
            completed: false,
            closed: false,
            failed: false,
        }),
        cv: Condvar::new(),
    });
    let ctx_raw = Arc::into_raw(Arc::clone(&ctx)) as usize;

    let url_w = to_wide_null(&url.0);
    let pac_w = cfg.pac_url.as_ref().map(|u| to_wide_null(&u.0));
    let mut dw_flags = 0u32;
    let mut dw_auto = 0u32;
    if cfg.auto_detect {
        dw_flags |= WINHTTP_AUTOPROXY_AUTO_DETECT;
        dw_auto = WINHTTP_AUTO_DETECT_TYPE_DHCP | WINHTTP_AUTO_DETECT_TYPE_DNS_A;
    }
    if pac_w.is_some() {
        dw_flags |= WINHTTP_AUTOPROXY_CONFIG_URL;
    }
    let opts = WINHTTP_AUTOPROXY_OPTIONS {
        dwFlags: dw_flags,
        dwAutoDetectFlags: dw_auto,
        lpszAutoConfigUrl: pac_w
            .as_ref()
            .map(|v| PCWSTR(v.as_ptr()))
            .unwrap_or(PCWSTR::null()),
        lpvReserved: std::ptr::null_mut(),
        dwReserved: 0,
        fAutoLogonIfChallenged: Default::default(),
    };

    let start_rc =
        unsafe { WinHttpGetProxyForUrlEx(hresolver, PCWSTR(url_w.as_ptr()), &opts, Some(ctx_raw)) };

    let mut choice = ProxyChoice::default();
    if start_rc == ERROR_IO_PENDING.0 {
        let deadline = cx.deadline;
        let completed = loop {
            if cx.is_cancelled() {
                break false;
            }
            let now = Instant::now();
            if now >= deadline {
                break false;
            }
            let wait = deadline
                .saturating_duration_since(now)
                .min(Duration::from_millis(50));
            let guard = ctx.lock.lock().unwrap_or_else(|e| e.into_inner());
            let (g, _) = ctx
                .cv
                .wait_timeout_while(guard, wait, |s| !s.completed)
                .unwrap_or_else(|e| e.into_inner());
            if g.completed {
                choice.pac_error = g.failed;
                break !g.failed;
            }
        };
        if completed {
            let mut pr = WINHTTP_PROXY_RESULT::default();
            if unsafe { WinHttpGetProxyResult(hresolver, &mut pr) } == 0 {
                if pr.cEntries > 0 {
                    let e = unsafe { &*pr.pEntries };
                    if e.fProxy.as_bool()
                        && !e.fBypass.as_bool()
                        && let Some(host) = wide_ptr_to_string(e.pwszProxy)
                    {
                        let port = if e.ProxyPort > 0 { e.ProxyPort } else { 8080 };
                        choice.applies = true;
                        choice.proxy_url = Some(UrlValue(format!("http://{host}:{port}")));
                        choice.proxy_host = Some(HostName(host));
                        choice.proxy_port = Some(port);
                    }
                }
                unsafe { WinHttpFreeProxyResult(&mut pr) };
            }
        } else if !choice.pac_error {
            let _ = unsafe { WinHttpCloseHandle(hresolver) };
            let guard = ctx.lock.lock().unwrap_or_else(|e| e.into_inner());
            let _ = ctx
                .cv
                .wait_timeout_while(guard, Duration::from_millis(500), |s| !s.closed);
            let _ = unsafe { WinHttpCloseHandle(hsession) };
            return Err(if cx.is_cancelled() {
                OsError::cancelled("proxy_for_url")
            } else {
                OsError::timeout("proxy_for_url")
            });
        }
    } else {
        unsafe { drop(Arc::from_raw(ctx_raw as *const PacCtx)) };
        choice.pac_error = start_rc != 0;
    }

    let _ = unsafe { WinHttpCloseHandle(hresolver) };
    if start_rc == ERROR_IO_PENDING.0 {
        let guard = ctx.lock.lock().unwrap_or_else(|e| e.into_inner());
        let _ = ctx
            .cv
            .wait_timeout_while(guard, Duration::from_millis(500), |s| !s.closed);
    }
    let _ = unsafe { WinHttpCloseHandle(hsession) };
    Ok(choice)
}

fn split_url(url: &str) -> Option<(bool, String, u16, String)> {
    let (is_https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else {
        (false, url.strip_prefix("http://")?)
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_owned()),
        None => (rest, "/".to_owned()),
    };
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let default_port = if is_https { 443 } else { 80 };
    let (host, port) = if let Some(b) = authority.strip_prefix('[') {
        let end = b.find(']')?;
        let ip = &b[..end];
        let after = &b[end + 1..];
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse().ok()?
        } else {
            default_port
        };
        (ip.to_owned(), port)
    } else if let Some(idx) = authority.rfind(':') {
        if let Ok(p) = authority[idx + 1..].parse::<u16>() {
            (authority[..idx].to_owned(), p)
        } else {
            (authority.to_owned(), default_port)
        }
    } else {
        (authority.to_owned(), default_port)
    };
    Some((is_https, host, port, path))
}

fn map_tls_flags(flags: u32) -> TlsErrorKind {
    if flags == 0 {
        return TlsErrorKind::None;
    }
    if (flags & WINHTTP_CALLBACK_STATUS_FLAG_CERT_DATE_INVALID) != 0 {
        TlsErrorKind::Date
    } else if (flags & WINHTTP_CALLBACK_STATUS_FLAG_CERT_CN_INVALID) != 0 {
        TlsErrorKind::Name
    } else if (flags & WINHTTP_CALLBACK_STATUS_FLAG_INVALID_CA) != 0 {
        TlsErrorKind::Ca
    } else if (flags & WINHTTP_CALLBACK_STATUS_FLAG_CERT_REVOKED) != 0 {
        TlsErrorKind::Revoked
    } else {
        TlsErrorKind::Other
    }
}

/// Парсинг заголовка HTTP `Date` (IMF-fixdate: `"Thu, 24 Dec 2026 13:48:55 GMT"`).
pub fn parse_http_date_skew_s(date_header: &str, now_unix_s: i64) -> Option<i64> {
    let parts: Vec<&str> = date_header.split_whitespace().collect();
    if parts.len() < 5 {
        return None;
    }
    // Формат: [Thu,] 24 Dec 2026 13:48:55 GMT
    let offset = usize::from(parts[0].ends_with(','));
    let day: i64 = parts.get(offset)?.parse().ok()?;
    let month: i64 = match *parts.get(offset + 1)? {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year: i64 = parts.get(offset + 2)?.parse().ok()?;
    let hms: Vec<&str> = parts.get(offset + 3)?.split(':').collect();
    if hms.len() != 3 {
        return None;
    }
    let hour: i64 = hms[0].parse().ok()?;
    let min: i64 = hms[1].parse().ok()?;
    let sec: i64 = hms[2].parse().ok()?;

    // Алгоритм Говарда Хиннанта (days from civil) — без внешних крейтов.
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let server_unix_s = days * 86_400 + hour * 3_600 + min * 60 + sec;
    Some(server_unix_s - now_unix_s)
}

struct InFlightReadBuf {
    // Stored as NonNull<[u8]> (not Box<[u8]>) so forming &HttpState / &mut HttpState in
    // wait_cond or http_cb never asserts aliasing uniqueness over the heap buffer while
    // WinHTTP concurrently writes to it.
    buf: Option<std::ptr::NonNull<[u8]>>,
    #[cfg(test)]
    drop_flag: Option<Arc<std::sync::atomic::AtomicBool>>,
}

// SAFETY: InFlightReadBuf uniquely owns the heap slice behind `buf`. It is only accessed
// under `Mutex<HttpState>` inside `Arc<HttpCtx>`, and its allocation is only converted back
// via `Box::from_raw` either after `READ_COMPLETE` synchronizes completion under `ctx.lock`
// (in `take_completed`) or in `Drop` (after synchronous WinHttpReadData failure, confirmed
// completion, or `HANDLE_CLOSING` when WinHTTP has stopped referencing the pointer).
unsafe impl Send for InFlightReadBuf {}

impl InFlightReadBuf {
    fn new(len: usize) -> Self {
        let raw = Box::into_raw(vec![0u8; len].into_boxed_slice());
        Self {
            buf: std::ptr::NonNull::new(raw),
            #[cfg(test)]
            drop_flag: None,
        }
    }

    #[cfg(test)]
    fn new_for_test(len: usize, flag: Arc<std::sync::atomic::AtomicBool>) -> Self {
        let raw = Box::into_raw(vec![0u8; len].into_boxed_slice());
        Self {
            buf: std::ptr::NonNull::new(raw),
            drop_flag: Some(flag),
        }
    }

    fn begin_read(&mut self) -> *mut u8 {
        self.buf
            .map_or(std::ptr::null_mut(), |nn| nn.as_ptr().cast::<u8>())
    }

    fn take_completed(&mut self, bytes_read: Option<u32>) -> Option<Vec<u8>> {
        let count = bytes_read? as usize;
        let nn = self.buf.take()?;
        // SAFETY: `nn` came from `Box::into_raw` on a `Box<[u8]>`, `take` prevents
        // double-free, and callers only pass `Some(_)` after `READ_COMPLETE` confirms
        // WinHTTP is done writing to the buffer.
        let buf = unsafe { Box::from_raw(nn.as_ptr()) };
        let take_len = count.min(buf.len());
        let mut data = Vec::from(buf);
        data.truncate(take_len);
        Some(data)
    }
}

impl Drop for InFlightReadBuf {
    fn drop(&mut self) {
        if let Some(nn) = self.buf.take() {
            // SAFETY: `nn` came from `Box::into_raw` on a `Box<[u8]>`, and `Drop` only runs
            // once the owning slot is cleared after a non-pending synchronous error or when
            // `HANDLE_CLOSING` drops the final `Arc<HttpCtx>`.
            unsafe { drop(Box::from_raw(nn.as_ptr())) };
        }
        #[cfg(test)]
        if let Some(flag) = self.drop_flag.take() {
            flag.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }
}

fn u32_as_aligned_bytes(val: &u32) -> &[u8] {
    // SAFETY: `u32` has no padding or uninitialized bytes and is aligned to
    // `align_of::<u32>()`, satisfying WinHTTP's `DWORD*` option buffer alignment.
    unsafe {
        std::slice::from_raw_parts((val as *const u32).cast::<u8>(), std::mem::size_of::<u32>())
    }
}

fn usize_as_aligned_bytes(val: &usize) -> &[u8] {
    // SAFETY: `usize` has no padding or uninitialized bytes and is aligned to
    // `align_of::<usize>()`, satisfying WinHTTP's `DWORD_PTR*` option buffer alignment.
    unsafe {
        std::slice::from_raw_parts(
            (val as *const usize).cast::<u8>(),
            std::mem::size_of::<usize>(),
        )
    }
}

fn attach_context_or_cleanup<E>(
    ctx_raw: usize,
    set_option: impl FnOnce(&[u8]) -> Result<(), E>,
    clear_callback: impl FnOnce(),
    reclaim_ctx: impl FnOnce(usize),
) -> Result<(), E> {
    if let Err(err) = set_option(usize_as_aligned_bytes(&ctx_raw)) {
        // Detach callback first so no notification (including HANDLE_CLOSING)
        // can run against ctx_raw while we reclaim it.
        clear_callback();
        reclaim_ctx(ctx_raw);
        return Err(err);
    }
    Ok(())
}

pub fn http_get(req: HttpRequest, cx: &OpCtx) -> Result<HttpOutcome, OsError> {
    if cx.is_cancelled() {
        return Err(OsError::cancelled("http_get"));
    }
    let remaining = cx.remaining();
    if remaining.is_zero() {
        return Err(OsError::timeout("http_get"));
    }
    let timeout = Duration::from_millis(req.timeout_ms as u64).min(remaining);
    let Some((is_https, host, port, path)) = split_url(&req.url.0) else {
        return Err(OsError::invalid_param("http_get_url"));
    };

    #[derive(Default)]
    struct HttpState {
        send_done: bool,
        headers_done: bool,
        data_avail: Option<u32>,
        bytes_read: Option<u32>,
        read_buf: Option<InFlightReadBuf>,
        req_error: Option<u32>,
        sec_flags: u32,
        closed: bool,
    }
    struct HttpCtx {
        lock: Mutex<HttpState>,
        cv: Condvar,
    }

    unsafe extern "system" fn http_cb(
        _hinternet: *mut c_void,
        dwcontext: usize,
        dwinternetstatus: u32,
        lpvinfo: *mut c_void,
        dwlen: u32,
    ) {
        if dwcontext == 0 {
            return;
        }
        let ctx = unsafe { &*(dwcontext as *const HttpCtx) };
        let mut st = ctx.lock.lock().unwrap_or_else(|e| e.into_inner());
        match dwinternetstatus {
            WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE => {
                st.send_done = true;
                ctx.cv.notify_all();
            }
            WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE => {
                st.headers_done = true;
                ctx.cv.notify_all();
            }
            WINHTTP_CALLBACK_STATUS_DATA_AVAILABLE => {
                if !lpvinfo.is_null() && dwlen >= 4 {
                    st.data_avail = Some(unsafe { *(lpvinfo.cast::<u32>()) });
                } else {
                    st.data_avail = Some(0);
                }
                ctx.cv.notify_all();
            }
            WINHTTP_CALLBACK_STATUS_READ_COMPLETE => {
                st.bytes_read = Some(dwlen);
                ctx.cv.notify_all();
            }
            WINHTTP_CALLBACK_STATUS_SECURE_FAILURE => {
                if !lpvinfo.is_null() && dwlen >= 4 {
                    st.sec_flags |= unsafe { *(lpvinfo.cast::<u32>()) };
                }
            }
            WINHTTP_CALLBACK_STATUS_REQUEST_ERROR => {
                if !lpvinfo.is_null()
                    && dwlen
                        >= std::mem::size_of::<
                            windows::Win32::Networking::WinHttp::WINHTTP_ASYNC_RESULT,
                        >() as u32
                {
                    let ar = unsafe {
                        &*(lpvinfo
                            .cast::<windows::Win32::Networking::WinHttp::WINHTTP_ASYNC_RESULT>())
                    };
                    st.req_error = Some(ar.dwError);
                } else {
                    st.req_error = Some(12000);
                }
                ctx.cv.notify_all();
            }
            WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING => {
                st.closed = true;
                ctx.cv.notify_all();
                drop(st);
                unsafe { drop(Arc::from_raw(dwcontext as *const HttpCtx)) };
            }
            _ => {}
        }
    }

    let agent = to_wide_null("NetSense/0.1");
    let (access_type, proxy_w) = match &req.via_proxy {
        Some(p) => {
            let cleaned =
                p.0.strip_prefix("http://")
                    .or_else(|| p.0.strip_prefix("https://"))
                    .unwrap_or(&p.0);
            (WINHTTP_ACCESS_TYPE_NAMED_PROXY, Some(to_wide_null(cleaned)))
        }
        None => (WINHTTP_ACCESS_TYPE_NO_PROXY, None),
    };

    let hsession = unsafe {
        WinHttpOpen(
            PCWSTR(agent.as_ptr()),
            access_type,
            proxy_w
                .as_ref()
                .map(|v| PCWSTR(v.as_ptr()))
                .unwrap_or(PCWSTR::null()),
            PCWSTR::null(),
            WINHTTP_FLAG_ASYNC,
        )
    };
    if hsession.is_null() {
        return Err(OsError::new(
            "WinHttpOpen",
            unsafe { GetLastError().0 as i32 },
            OsErrorKind::Other,
        ));
    }

    let host_w = to_wide_null(&host);
    let hconnect = unsafe { WinHttpConnect(hsession, PCWSTR(host_w.as_ptr()), port, 0) };
    if hconnect.is_null() {
        let code = unsafe { GetLastError().0 as i32 };
        let _ = unsafe { WinHttpCloseHandle(hsession) };
        return Err(OsError::new("WinHttpConnect", code, OsErrorKind::Other));
    }

    let verb = to_wide_null("GET");
    let path_w = to_wide_null(&path);
    let req_flags = if is_https {
        WINHTTP_FLAG_SECURE
    } else {
        WINHTTP_OPEN_REQUEST_FLAGS(0)
    };
    let hrequest = unsafe {
        WinHttpOpenRequest(
            hconnect,
            PCWSTR(verb.as_ptr()),
            PCWSTR(path_w.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            std::ptr::null(),
            req_flags,
        )
    };
    if hrequest.is_null() {
        let code = unsafe { GetLastError().0 as i32 };
        let _ = unsafe { WinHttpCloseHandle(hconnect) };
        let _ = unsafe { WinHttpCloseHandle(hsession) };
        return Err(OsError::new("WinHttpOpenRequest", code, OsErrorKind::Other));
    }

    let t_ms = timeout.as_millis().min(i32::MAX as u128) as i32;
    let _ = unsafe { WinHttpSetTimeouts(hrequest, t_ms, t_ms, t_ms, t_ms) };
    let disable_mask: u32 =
        WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_AUTHENTICATION;
    let _ = unsafe {
        WinHttpSetOption(
            Some(hrequest),
            WINHTTP_OPTION_DISABLE_FEATURE,
            Some(u32_as_aligned_bytes(&disable_mask)),
        )
    };
    let autologon: u32 = WINHTTP_AUTOLOGON_SECURITY_LEVEL_HIGH;
    let _ = unsafe {
        WinHttpSetOption(
            Some(hrequest),
            WINHTTP_OPTION_AUTOLOGON_POLICY,
            Some(u32_as_aligned_bytes(&autologon)),
        )
    };

    let ctx = Arc::new(HttpCtx {
        lock: Mutex::new(HttpState::default()),
        cv: Condvar::new(),
    });
    let cb_prev = unsafe {
        WinHttpSetStatusCallback(
            hrequest,
            Some(http_cb),
            WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS,
            0,
        )
    };
    if cb_prev.is_some_and(|f| f as usize == usize::MAX) {
        let code = unsafe { GetLastError().0 as i32 };
        let _ = unsafe { WinHttpCloseHandle(hrequest) };
        let _ = unsafe { WinHttpCloseHandle(hconnect) };
        let _ = unsafe { WinHttpCloseHandle(hsession) };
        return Err(OsError::new(
            "WinHttpSetStatusCallback",
            code,
            OsErrorKind::Other,
        ));
    }
    let ctx_raw = Arc::into_raw(Arc::clone(&ctx)) as usize;
    if let Err(code) = attach_context_or_cleanup(
        ctx_raw,
        |buf| {
            unsafe { WinHttpSetOption(Some(hrequest), WINHTTP_OPTION_CONTEXT_VALUE, Some(buf)) }
                .map_err(|_| unsafe { GetLastError().0 as i32 })
        },
        || {
            let _ = unsafe { WinHttpSetStatusCallback(hrequest, None, 0, 0) };
        },
        |raw| {
            unsafe { drop(Arc::from_raw(raw as *const HttpCtx)) };
        },
    ) {
        let _ = unsafe { WinHttpCloseHandle(hrequest) };
        let _ = unsafe { WinHttpCloseHandle(hconnect) };
        let _ = unsafe { WinHttpCloseHandle(hsession) };
        return Err(OsError::new("WinHttpSetOption", code, OsErrorKind::Other));
    }
    let deadline = Instant::now() + timeout;

    let wait_cond = |pred: &dyn Fn(&HttpState) -> bool| -> bool {
        loop {
            if cx.is_cancelled() || Instant::now() >= deadline {
                return false;
            }
            let wait = deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(50));
            let guard = ctx.lock.lock().unwrap_or_else(|e| e.into_inner());
            let (g, _) = ctx
                .cv
                .wait_timeout_while(guard, wait, |s| !pred(s) && s.req_error.is_none())
                .unwrap_or_else(|e| e.into_inner());
            if pred(&g) || g.req_error.is_some() {
                return g.req_error.is_none();
            }
        }
    };

    let mut out = HttpOutcome {
        status_code: None,
        body: None,
        redirect: false,
        location_header: None,
        date_skew_s: None,
        tls_error: TlsErrorKind::None,
        proxy_connect: ProxyConnectKind::None,
        path_iface: None,
        local_ip: None,
        remote_ip: None,
    };

    let mut sent_ok = unsafe { WinHttpSendRequest(hrequest, None, None, 0, 0, ctx_raw) }.is_ok();
    if sent_ok {
        sent_ok = wait_cond(&|s| s.send_done);
    }
    if sent_ok {
        if unsafe { WinHttpReceiveResponse(hrequest, std::ptr::null_mut()) }.is_ok() {
            sent_ok = wait_cond(&|s| s.headers_done);
        } else {
            sent_ok = false;
        }
    }

    // Читаем CONNECTION_INFO (фактический путь WinHTTP).
    let mut cinfo = WINHTTP_CONNECTION_INFO {
        cbSize: std::mem::size_of::<WINHTTP_CONNECTION_INFO>() as u32,
        ..Default::default()
    };
    let mut csize = std::mem::size_of::<WINHTTP_CONNECTION_INFO>() as u32;
    if unsafe {
        WinHttpQueryOption(
            hrequest,
            WINHTTP_OPTION_CONNECTION_INFO,
            Some((&mut cinfo as *mut WINHTTP_CONNECTION_INFO).cast()),
            &mut csize,
        )
    }
    .is_ok()
    {
        let lip = sockaddr_to_ip_and_scope(
            &cinfo.LocalAddress as *const _ as *const SOCKADDR,
            std::mem::size_of::<SOCKADDR_STORAGE>() as i32,
        );
        let rip = sockaddr_to_ip_and_scope(
            &cinfo.RemoteAddress as *const _ as *const SOCKADDR,
            std::mem::size_of::<SOCKADDR_STORAGE>() as i32,
        )
        .map(|(ip, _)| ip);
        if let Some((ip, scope_id)) = lip
            && !ip.is_unspecified()
        {
            out.local_ip = Some(SensitiveIp(ip));
            if let Ok(adapters) = collect_adapters() {
                out.path_iface = ip_and_scope_to_luid(ip, scope_id, &adapters);
            }
        }
        if let Some(ip) = rip
            && !ip.is_unspecified()
        {
            out.remote_ip = Some(SensitiveIp(ip));
        }
    }

    if sent_ok {
        let mut status: u32 = 0;
        let mut slen = std::mem::size_of::<u32>() as u32;
        let mut idx = 0u32;
        if unsafe {
            WinHttpQueryHeaders(
                hrequest,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                PCWSTR::null(),
                Some((&mut status as *mut u32).cast()),
                &mut slen,
                &mut idx,
            )
        }
        .is_ok()
        {
            out.status_code = Some(status as u16);
            out.redirect = (300..400).contains(&status);
            if req.via_proxy.is_some() {
                out.proxy_connect = ProxyConnectKind::Ok;
            }
        }

        if out.redirect {
            let mut lbuf = vec![0u16; 1024];
            let mut llen = (lbuf.len() * 2) as u32;
            let mut lidx = 0u32;
            if unsafe {
                WinHttpQueryHeaders(
                    hrequest,
                    WINHTTP_QUERY_LOCATION,
                    PCWSTR::null(),
                    Some(lbuf.as_mut_ptr().cast()),
                    &mut llen,
                    &mut lidx,
                )
            }
            .is_ok()
            {
                let loc = utf16_slice_to_string(&lbuf);
                if !loc.is_empty() {
                    out.location_header = Some(UrlValue(loc));
                }
            }
        }

        let mut dbuf = vec![0u16; 256];
        let mut dlen = (dbuf.len() * 2) as u32;
        let mut didx = 0u32;
        if unsafe {
            WinHttpQueryHeaders(
                hrequest,
                WINHTTP_QUERY_DATE,
                PCWSTR::null(),
                Some(dbuf.as_mut_ptr().cast()),
                &mut dlen,
                &mut didx,
            )
        }
        .is_ok()
        {
            let date_str = utf16_slice_to_string(&dbuf);
            let now_s = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            out.date_skew_s = parse_http_date_skew_s(&date_str, now_s);
        }

        // Читаем тело до 4 КБ (для проверки контрольного HTTP connecttest.txt).
        if !is_https && out.status_code == Some(200) {
            let mut body_bytes = Vec::new();
            for _ in 0..4 {
                {
                    let mut st = ctx.lock.lock().unwrap_or_else(|e| e.into_inner());
                    st.data_avail = None;
                }
                if unsafe { WinHttpQueryDataAvailable(hrequest, std::ptr::null_mut()) }.is_err() {
                    break;
                }
                if !wait_cond(&|s| s.data_avail.is_some()) {
                    break;
                }
                let avail = ctx
                    .lock
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .data_avail
                    .unwrap_or(0);
                if avail == 0 {
                    break;
                }
                let to_read = avail.min(4096);
                let ptr = {
                    let mut st = ctx.lock.lock().unwrap_or_else(|e| e.into_inner());
                    st.bytes_read = None;
                    let slot = st.read_buf.insert(InFlightReadBuf::new(to_read as usize));
                    slot.begin_read()
                };
                if let Err(err) =
                    unsafe { WinHttpReadData(hrequest, ptr.cast(), to_read, std::ptr::null_mut()) }
                {
                    if err.code() != ERROR_IO_PENDING.to_hresult() {
                        let mut st = ctx.lock.lock().unwrap_or_else(|e| e.into_inner());
                        st.read_buf = None;
                    }
                    break;
                }
                if !wait_cond(&|s| s.bytes_read.is_some()) {
                    // Timeout, cancel, or REQUEST_ERROR: leave st.read_buf intact inside
                    // HttpCtx so the heap buffer remains valid until HANDLE_CLOSING drops
                    // Arc<HttpCtx>.
                    break;
                }
                let data = {
                    let mut st = ctx.lock.lock().unwrap_or_else(|e| e.into_inner());
                    let read = st.bytes_read;
                    let taken = st.read_buf.as_mut().and_then(|b| b.take_completed(read));
                    st.read_buf = None;
                    taken
                };
                let Some(data) = data else {
                    break;
                };
                if data.is_empty() {
                    break;
                }
                body_bytes.extend_from_slice(&data);
                if body_bytes.len() >= 4096 {
                    break;
                }
            }
            if !body_bytes.is_empty() {
                out.body = Some(String::from_utf8_lossy(&body_bytes).trim().to_owned());
            }
        }
    }

    let (sec_flags, req_err) = {
        let st = ctx.lock.lock().unwrap_or_else(|e| e.into_inner());
        (st.sec_flags, st.req_error)
    };
    out.tls_error = map_tls_flags(sec_flags);
    if !sent_ok && req.via_proxy.is_some() && out.tls_error == TlsErrorKind::None {
        out.proxy_connect = match req_err {
            Some(12007) => ProxyConnectKind::Dns,
            Some(12029) => ProxyConnectKind::Refused,
            Some(12002) => ProxyConnectKind::Timeout,
            _ => ProxyConnectKind::Timeout,
        };
    }

    let _ = unsafe { WinHttpCloseHandle(hrequest) };
    {
        let guard = ctx.lock.lock().unwrap_or_else(|e| e.into_inner());
        let _ = ctx
            .cv
            .wait_timeout_while(guard, Duration::from_millis(500), |s| !s.closed);
    }
    let _ = unsafe { WinHttpCloseHandle(hconnect) };
    let _ = unsafe { WinHttpCloseHandle(hsession) };

    if cx.is_cancelled() && out.status_code.is_none() && out.tls_error == TlsErrorKind::None {
        return Err(OsError::cancelled("http_get"));
    }
    Ok(out)
}

pub fn _unused_ip_check(_: IpAddr) {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn read_buf_stays_alive_across_timeout_until_handle_closing() {
        let dropped = Arc::new(AtomicBool::new(false));
        let mut slot = InFlightReadBuf::new_for_test(64, Arc::clone(&dropped));
        let ptr = slot.begin_read();
        assert!(!ptr.is_null());
        // Simulate timeout/cancel: caller stops waiting without READ_COMPLETE.
        assert!(slot.take_completed(None).is_none());
        // Buffer MUST still be alive for WinHTTP until slot (owned by HttpCtx) drops at HANDLE_CLOSING.
        assert!(slot.buf.is_some());
        assert!(!dropped.load(Ordering::SeqCst));
        drop(slot);
        assert!(dropped.load(Ordering::SeqCst));
    }

    #[test]
    fn read_buf_returns_written_bytes_only_after_confirmed_completion() {
        let mut slot = InFlightReadBuf::new(16);
        let ptr = slot.begin_read();
        unsafe {
            std::ptr::copy_nonoverlapping(b"OK!".as_ptr(), ptr, 3);
        }
        let data = slot.take_completed(Some(3)).expect("completed bytes");
        assert_eq!(data, b"OK!");
        // Buffer is released after confirmed completion.
        assert!(slot.take_completed(Some(3)).is_none());
        assert!(slot.begin_read().is_null());
    }

    #[test]
    fn read_buf_clamps_oversized_completion_len() {
        let mut slot = InFlightReadBuf::new(4);
        let ptr = slot.begin_read();
        unsafe {
            std::ptr::copy_nonoverlapping(b"ABCD".as_ptr(), ptr, 4);
        }
        let data = slot.take_completed(Some(99)).expect("completed bytes");
        assert_eq!(data, b"ABCD");
    }

    #[test]
    fn read_buf_pointer_remains_stable_across_move() {
        let mut slot = InFlightReadBuf::new(16);
        let ptr = slot.begin_read();
        assert!(!ptr.is_null());
        unsafe {
            std::ptr::copy_nonoverlapping(b"PIN".as_ptr(), ptr, 3);
        }
        let mut moved = slot;
        let ptr_after = moved.buf.expect("buf present").as_ptr().cast::<u8>();
        assert_eq!(ptr as *const u8, ptr_after);
        assert_eq!(moved.take_completed(Some(3)).as_deref(), Some(&b"PIN"[..]));
    }

    #[test]
    fn attach_context_clears_callback_before_reclaiming_and_uses_aligned_buffer() {
        let ctx_raw: usize = 0x1234_5678usize;
        let events = std::cell::RefCell::new(Vec::new());
        let reclaimed = std::cell::Cell::new(None);

        let res = attach_context_or_cleanup(
            ctx_raw,
            |buf| {
                events.borrow_mut().push("set_option");
                assert_eq!(buf.len(), std::mem::size_of::<usize>());
                assert_eq!(
                    (buf.as_ptr() as usize) % std::mem::align_of::<usize>(),
                    0,
                    "WINHTTP_OPTION_CONTEXT_VALUE buffer must be aligned to usize"
                );
                assert_eq!(buf, ctx_raw.to_ne_bytes());
                Err(87i32)
            },
            || events.borrow_mut().push("clear_callback"),
            |raw| {
                events.borrow_mut().push("reclaim_ctx");
                reclaimed.set(Some(raw));
            },
        );

        assert_eq!(res, Err(87));
        assert_eq!(reclaimed.get(), Some(ctx_raw));
        assert_eq!(
            events.into_inner(),
            vec!["set_option", "clear_callback", "reclaim_ctx"]
        );
    }

    #[test]
    fn attach_context_success_does_not_clear_callback_or_reclaim() {
        let ctx_raw: usize = 0xDEAD_BEEFusize;
        let events = std::cell::RefCell::new(Vec::new());

        let res: Result<(), i32> = attach_context_or_cleanup(
            ctx_raw,
            |buf| {
                events.borrow_mut().push("set_option");
                assert_eq!((buf.as_ptr() as usize) % std::mem::align_of::<usize>(), 0);
                assert_eq!(buf, ctx_raw.to_ne_bytes());
                Ok(())
            },
            || events.borrow_mut().push("clear_callback"),
            |_| events.borrow_mut().push("reclaim_ctx"),
        );

        assert_eq!(res, Ok(()));
        assert_eq!(events.into_inner(), vec!["set_option"]);
    }
}
