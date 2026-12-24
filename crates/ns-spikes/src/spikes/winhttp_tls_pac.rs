use serde::Serialize;

use crate::report::{SpikeReport, SubCheck};

#[derive(Debug, Clone)]
pub struct WinHttpOptions {
    pub url: String,
    pub pac_url: Option<String>,
    pub no_external: bool,
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct CertInfo {
    pub subject: String,
    pub issuer: String,
    pub not_before_filetime: u64,
    pub not_after_filetime: u64,
}

#[derive(Debug, Clone, Default)]
pub struct HttpProbeOutcome {
    pub status_code: Option<u32>,
    pub date_header: Option<String>,
    pub body_preview: String,
    pub local_ip: Option<String>,
    pub remote_ip: Option<String>,
    pub secure_failure_flags: u32,
    pub secure_failure_names: Vec<String>,
    pub cert_info: Option<CertInfo>,
    pub cert_read_error: Option<u32>,
    pub error_code: Option<u32>,
    pub error_msg: Option<String>,
    pub elapsed_ms: u64,
}

pub fn decode_secure_failure_flags(flags: u32) -> Vec<String> {
    let table: &[(u32, &str)] = &[
        (0x0000_0001, "CERT_REV_FAILED"),
        (0x0000_0002, "INVALID_CERT"),
        (0x0000_0004, "CERT_REVOKED"),
        (0x0000_0008, "INVALID_CA"),
        (0x0000_0010, "CERT_CN_INVALID"),
        (0x0000_0020, "CERT_DATE_INVALID"),
        (0x0000_0040, "CERT_WRONG_USAGE"),
        (0x8000_0000, "SECURITY_CHANNEL_ERROR"),
    ];
    let mut names = Vec::new();
    for &(mask, label) in table {
        if (flags & mask) != 0 {
            names.push(label.to_owned());
        }
    }
    names
}

pub fn split_http_url(url: &str) -> Option<(bool, String, u16, String)> {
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
    let (host, port) = if let Some(idx) = authority.rfind(':') {
        let port_str = &authority[idx + 1..];
        if let Ok(p) = port_str.parse::<u16>() {
            (authority[..idx].to_owned(), p)
        } else {
            (authority.to_owned(), default_port)
        }
    } else {
        (authority.to_owned(), default_port)
    };
    Some((is_https, host, port, path))
}

#[cfg(windows)]
fn read_cert_context(hrequest: *mut core::ffi::c_void) -> (Option<CertInfo>, Option<u32>) {
    use windows::Win32::Networking::WinHttp::{
        WINHTTP_OPTION_SERVER_CERT_CONTEXT, WinHttpQueryOption,
    };
    use windows::Win32::Security::Cryptography::{
        CERT_CONTEXT, CERT_NAME_ISSUER_FLAG, CERT_NAME_SIMPLE_DISPLAY_TYPE,
        CertFreeCertificateContext, CertGetNameStringW,
    };

    let mut cert_ptr: *const CERT_CONTEXT = std::ptr::null();
    let mut size = std::mem::size_of::<*const CERT_CONTEXT>() as u32;
    let res = unsafe {
        WinHttpQueryOption(
            hrequest,
            WINHTTP_OPTION_SERVER_CERT_CONTEXT,
            Some((&mut cert_ptr as *mut *const CERT_CONTEXT).cast()),
            &mut size,
        )
    };
    if let Err(e) = res {
        return (None, Some(e.code().0 as u32));
    }
    if cert_ptr.is_null() {
        return (None, Some(0));
    }

    let get_name = |flags: u32| -> String {
        let mut buf = vec![0u16; 512];
        let n = unsafe {
            CertGetNameStringW(
                cert_ptr,
                CERT_NAME_SIMPLE_DISPLAY_TYPE,
                flags,
                None,
                Some(&mut buf),
            )
        };
        if n > 1 {
            crate::net_helpers::utf16_slice_to_string(&buf[..(n as usize)])
        } else {
            String::new()
        }
    };

    let subject = get_name(0);
    let issuer = get_name(CERT_NAME_ISSUER_FLAG);
    let (not_before_filetime, not_after_filetime) = unsafe {
        let cert_info = (*cert_ptr).pCertInfo;
        if cert_info.is_null() {
            (0, 0)
        } else {
            let nb = &(*cert_info).NotBefore;
            let na = &(*cert_info).NotAfter;
            (
                ((nb.dwHighDateTime as u64) << 32) | (nb.dwLowDateTime as u64),
                ((na.dwHighDateTime as u64) << 32) | (na.dwLowDateTime as u64),
            )
        }
    };

    let _ = unsafe { CertFreeCertificateContext(Some(cert_ptr)) };
    (
        Some(CertInfo {
            subject,
            issuer,
            not_before_filetime,
            not_after_filetime,
        }),
        None,
    )
}

#[cfg(windows)]
fn read_connection_info(hrequest: *mut core::ffi::c_void) -> (Option<String>, Option<String>) {
    use windows::Win32::Networking::WinHttp::{
        WINHTTP_CONNECTION_INFO, WINHTTP_OPTION_CONNECTION_INFO, WinHttpQueryOption,
    };
    use windows::Win32::Networking::WinSock::{SOCKADDR, SOCKADDR_STORAGE};

    let mut info = WINHTTP_CONNECTION_INFO {
        cbSize: std::mem::size_of::<WINHTTP_CONNECTION_INFO>() as u32,
        ..Default::default()
    };
    let mut size = std::mem::size_of::<WINHTTP_CONNECTION_INFO>() as u32;
    if unsafe {
        WinHttpQueryOption(
            hrequest,
            WINHTTP_OPTION_CONNECTION_INFO,
            Some((&mut info as *mut WINHTTP_CONNECTION_INFO).cast()),
            &mut size,
        )
    }
    .is_err()
    {
        return (None, None);
    }

    let storage_to_ip = |s: &SOCKADDR_STORAGE| -> Option<String> {
        crate::net_helpers::sockaddr_to_ip(
            (s as *const SOCKADDR_STORAGE).cast::<SOCKADDR>(),
            std::mem::size_of::<SOCKADDR_STORAGE>() as i32,
        )
        .map(|ip| ip.to_string())
    };
    (
        storage_to_ip(&info.LocalAddress),
        storage_to_ip(&info.RemoteAddress),
    )
}

#[cfg(windows)]
pub fn perform_http_get(url: &str, timeout_ms: u64, read_body: bool) -> HttpProbeOutcome {
    use std::ffi::c_void;
    use std::sync::{Arc, Mutex};
    use std::time::Instant;

    use windows::Win32::Foundation::GlobalFree;
    use windows::Win32::Networking::WinHttp::{
        WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_AUTOLOGON_SECURITY_LEVEL_HIGH,
        WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS, WINHTTP_CALLBACK_STATUS_SECURE_FAILURE,
        WINHTTP_DISABLE_AUTHENTICATION, WINHTTP_DISABLE_COOKIES, WINHTTP_DISABLE_REDIRECTS,
        WINHTTP_FLAG_SECURE, WINHTTP_OPEN_REQUEST_FLAGS, WINHTTP_OPTION_AUTOLOGON_POLICY,
        WINHTTP_OPTION_DISABLE_FEATURE, WINHTTP_QUERY_DATE, WINHTTP_QUERY_FLAG_NUMBER,
        WINHTTP_QUERY_STATUS_CODE, WinHttpCloseHandle, WinHttpConnect, WinHttpOpen,
        WinHttpOpenRequest, WinHttpQueryDataAvailable, WinHttpQueryHeaders, WinHttpReadData,
        WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetOption, WinHttpSetStatusCallback,
        WinHttpSetTimeouts,
    };
    use windows::core::PCWSTR;

    use crate::net_helpers::to_wide_null;

    let _ = GlobalFree; // keep symmetry note explicit
    let t0 = Instant::now();
    let mut out = HttpProbeOutcome::default();

    let Some((is_https, host, port, path)) = split_http_url(url) else {
        out.error_msg = Some(format!("Invalid HTTP(S) URL: {url}"));
        return out;
    };

    let agent = to_wide_null("NetSense-M0-Spikes/0.1");
    let hsession = unsafe {
        WinHttpOpen(
            PCWSTR(agent.as_ptr()),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            PCWSTR::null(),
            PCWSTR::null(),
            0,
        )
    };
    if hsession.is_null() {
        out.error_code = Some(unsafe { windows::Win32::Foundation::GetLastError().0 });
        out.error_msg = Some("WinHttpOpen failed".to_owned());
        out.elapsed_ms = t0.elapsed().as_millis() as u64;
        return out;
    }

    let sec_flags = Arc::new(Mutex::new(0u32));
    unsafe extern "system" fn status_cb(
        _hinternet: *mut c_void,
        dwcontext: usize,
        dwinternetstatus: u32,
        lpvstatusinformation: *mut c_void,
        dwstatusinformationlength: u32,
    ) {
        if dwcontext == 0 {
            return;
        }
        if dwinternetstatus == WINHTTP_CALLBACK_STATUS_SECURE_FAILURE
            && !lpvstatusinformation.is_null()
            && dwstatusinformationlength >= 4
        {
            let flag = unsafe { *(lpvstatusinformation.cast::<u32>()) };
            let ptr = dwcontext as *const Mutex<u32>;
            if let Ok(mut g) = unsafe { (*ptr).lock() } {
                *g |= flag;
            }
        }
    }

    let host_w = to_wide_null(&host);
    let hconnect = unsafe { WinHttpConnect(hsession, PCWSTR(host_w.as_ptr()), port, 0) };
    if hconnect.is_null() {
        out.error_code = Some(unsafe { windows::Win32::Foundation::GetLastError().0 });
        out.error_msg = Some("WinHttpConnect failed".to_owned());
        let _ = unsafe { WinHttpCloseHandle(hsession) };
        out.elapsed_ms = t0.elapsed().as_millis() as u64;
        return out;
    }

    let verb = to_wide_null("GET");
    let path_w = to_wide_null(&path);
    let flags = if is_https {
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
            flags,
        )
    };
    if hrequest.is_null() {
        out.error_code = Some(unsafe { windows::Win32::Foundation::GetLastError().0 });
        out.error_msg = Some("WinHttpOpenRequest failed".to_owned());
        let _ = unsafe { WinHttpCloseHandle(hconnect) };
        let _ = unsafe { WinHttpCloseHandle(hsession) };
        out.elapsed_ms = t0.elapsed().as_millis() as u64;
        return out;
    }

    // Тайм-ауты на запрос (resolve, connect, send, receive)
    let t_ms = timeout_ms.min(i32::MAX as u64) as i32;
    let _ = unsafe { WinHttpSetTimeouts(hrequest, t_ms, t_ms, t_ms, t_ms) };
    let _ = unsafe {
        WinHttpSetStatusCallback(
            hrequest,
            Some(status_cb),
            WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS,
            0,
        )
    };

    // Запрещаем редиректы, cookies, аутентификацию и автологон (раздел 5 спецификации).
    let disable_mask: u32 =
        WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_AUTHENTICATION;
    let _ = unsafe {
        WinHttpSetOption(
            Some(hrequest),
            WINHTTP_OPTION_DISABLE_FEATURE,
            Some(&disable_mask.to_ne_bytes()),
        )
    };
    let autologon: u32 = WINHTTP_AUTOLOGON_SECURITY_LEVEL_HIGH;
    let _ = unsafe {
        WinHttpSetOption(
            Some(hrequest),
            WINHTTP_OPTION_AUTOLOGON_POLICY,
            Some(&autologon.to_ne_bytes()),
        )
    };

    // Устанавливаем context на время синхронного запроса; Arc живёт до конца функции (после закрытия handle).
    let ctx_ptr = Arc::as_ptr(&sec_flags) as usize;
    let send_res = unsafe { WinHttpSendRequest(hrequest, None, None, 0, 0, ctx_ptr) };
    let recv_res = if send_res.is_ok() {
        unsafe { WinHttpReceiveResponse(hrequest, std::ptr::null_mut()) }
    } else {
        send_res
    };
    let immediate_err = recv_res.as_ref().err().map(|e| {
        let gle = unsafe { windows::Win32::Foundation::GetLastError().0 };
        let code = if gle != 0 { gle } else { e.code().0 as u32 };
        (code, format!("0x{:08X}", e.code().0 as u32), e.to_string())
    });

    // Пробуем прочитать сертификат и connection info независимо от успеха (важно для проверки M0!).
    if is_https {
        let (ci, cerr) = read_cert_context(hrequest);
        out.cert_info = ci;
        out.cert_read_error = cerr;
    }
    let (lip, rip) = read_connection_info(hrequest);
    out.local_ip = lip;
    out.remote_ip = rip;

    if let Some((code, _hresult_hex, msg)) = immediate_err {
        out.error_code = Some(code);
        out.error_msg = Some(msg);
    } else {
        let mut status_code: u32 = 0;
        let mut len = std::mem::size_of::<u32>() as u32;
        let mut index = 0u32;
        if unsafe {
            WinHttpQueryHeaders(
                hrequest,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                PCWSTR::null(),
                Some((&mut status_code as *mut u32).cast()),
                &mut len,
                &mut index,
            )
        }
        .is_ok()
        {
            out.status_code = Some(status_code);
        }

        let mut date_buf = vec![0u16; 256];
        let mut date_len = (date_buf.len() * 2) as u32;
        let mut date_idx = 0u32;
        if unsafe {
            WinHttpQueryHeaders(
                hrequest,
                WINHTTP_QUERY_DATE,
                PCWSTR::null(),
                Some(date_buf.as_mut_ptr().cast()),
                &mut date_len,
                &mut date_idx,
            )
        }
        .is_ok()
        {
            let s = crate::net_helpers::utf16_slice_to_string(&date_buf);
            if !s.is_empty() {
                out.date_header = Some(s);
            }
        }

        if read_body {
            let mut body = Vec::new();
            for _ in 0..8 {
                let mut avail: u32 = 0;
                if unsafe { WinHttpQueryDataAvailable(hrequest, &mut avail) }.is_err() || avail == 0
                {
                    break;
                }
                let to_read = avail.min(4096);
                let mut chunk = vec![0u8; to_read as usize];
                let mut read = 0u32;
                if unsafe {
                    WinHttpReadData(hrequest, chunk.as_mut_ptr().cast(), to_read, &mut read)
                }
                .is_err()
                    || read == 0
                {
                    break;
                }
                body.extend_from_slice(&chunk[..read as usize]);
                if body.len() >= 4096 {
                    break;
                }
            }
            out.body_preview = String::from_utf8_lossy(&body).trim().to_owned();
        }
    }

    // Снимаем callback до закрытия handle и освобождения Arc.
    let _ = unsafe { WinHttpSetStatusCallback(hrequest, None, 0, 0) };
    let _ = unsafe { WinHttpCloseHandle(hrequest) };
    let _ = unsafe { WinHttpCloseHandle(hconnect) };
    let _ = unsafe { WinHttpCloseHandle(hsession) };

    let flags_val = *sec_flags.lock().unwrap_or_else(|e| e.into_inner());
    out.secure_failure_flags = flags_val;
    out.secure_failure_names = decode_secure_failure_flags(flags_val);
    out.elapsed_ms = t0.elapsed().as_millis() as u64;
    out
}

#[cfg(windows)]
pub fn read_proxy_configs() -> serde_json::Value {
    use windows::Win32::Foundation::{GlobalFree, HGLOBAL};
    use windows::Win32::Networking::WinHttp::{
        WINHTTP_CURRENT_USER_IE_PROXY_CONFIG, WINHTTP_PROXY_INFO,
        WinHttpGetDefaultProxyConfiguration, WinHttpGetIEProxyConfigForCurrentUser,
    };

    let mut ie = WINHTTP_CURRENT_USER_IE_PROXY_CONFIG {
        fAutoDetect: Default::default(),
        lpszAutoConfigUrl: windows::core::PWSTR::null(),
        lpszProxy: windows::core::PWSTR::null(),
        lpszProxyBypass: windows::core::PWSTR::null(),
    };
    let ie_json = match unsafe { WinHttpGetIEProxyConfigForCurrentUser(&mut ie) } {
        Ok(()) => {
            let auto_url = crate::net_helpers::wide_ptr_to_string(ie.lpszAutoConfigUrl);
            let proxy = crate::net_helpers::wide_ptr_to_string(ie.lpszProxy);
            let bypass = crate::net_helpers::wide_ptr_to_string(ie.lpszProxyBypass);
            if !ie.lpszAutoConfigUrl.is_null() {
                let _ = unsafe { GlobalFree(Some(HGLOBAL(ie.lpszAutoConfigUrl.0.cast()))) };
            }
            if !ie.lpszProxy.is_null() {
                let _ = unsafe { GlobalFree(Some(HGLOBAL(ie.lpszProxy.0.cast()))) };
            }
            if !ie.lpszProxyBypass.is_null() {
                let _ = unsafe { GlobalFree(Some(HGLOBAL(ie.lpszProxyBypass.0.cast()))) };
            }
            serde_json::json!({
                "ok": true,
                "auto_detect": ie.fAutoDetect.as_bool(),
                "auto_config_url": auto_url,
                "proxy": proxy,
                "proxy_bypass": bypass,
            })
        }
        Err(e) => serde_json::json!({ "ok": false, "error": e.to_string() }),
    };

    let mut def = WINHTTP_PROXY_INFO {
        dwAccessType: Default::default(),
        lpszProxy: windows::core::PWSTR::null(),
        lpszProxyBypass: windows::core::PWSTR::null(),
    };
    let def_json = match unsafe { WinHttpGetDefaultProxyConfiguration(&mut def) } {
        Ok(()) => {
            let proxy = crate::net_helpers::wide_ptr_to_string(def.lpszProxy);
            let bypass = crate::net_helpers::wide_ptr_to_string(def.lpszProxyBypass);
            if !def.lpszProxy.is_null() {
                let _ = unsafe { GlobalFree(Some(HGLOBAL(def.lpszProxy.0.cast()))) };
            }
            if !def.lpszProxyBypass.is_null() {
                let _ = unsafe { GlobalFree(Some(HGLOBAL(def.lpszProxyBypass.0.cast()))) };
            }
            serde_json::json!({
                "ok": true,
                "access_type": def.dwAccessType.0,
                "proxy": proxy,
                "proxy_bypass": bypass,
            })
        }
        Err(e) => serde_json::json!({ "ok": false, "error": e.to_string() }),
    };

    serde_json::json!({ "ie_user": ie_json, "winhttp_default": def_json })
}

#[cfg(windows)]
pub struct PacCancelReport {
    pub resolve_started: bool,
    pub start_error: Option<u32>,
    pub completed_before_cancel: bool,
    pub callback_status: Option<u32>,
    pub close_handle_ms: Option<u64>,
    pub close_to_closing_cb_ms: Option<u64>,
    pub entries: Vec<String>,
    pub elapsed_ms: u64,
    pub timed_out: bool,
}

#[cfg(windows)]
pub fn run_pac_async(
    target_url: &str,
    pac_url: Option<&str>,
    auto_detect: bool,
    cancel_after_ms: Option<u64>,
    wait_after_cancel_ms: u64,
) -> PacCancelReport {
    use std::ffi::c_void;
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::{Duration, Instant};

    use windows::Win32::Foundation::ERROR_IO_PENDING;
    use windows::Win32::Networking::WinHttp::{
        WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_AUTO_DETECT_TYPE_DHCP,
        WINHTTP_AUTO_DETECT_TYPE_DNS_A, WINHTTP_AUTOPROXY_AUTO_DETECT,
        WINHTTP_AUTOPROXY_CONFIG_URL, WINHTTP_AUTOPROXY_OPTIONS,
        WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS, WINHTTP_CALLBACK_STATUS_GETPROXYFORURL_COMPLETE,
        WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING, WINHTTP_CALLBACK_STATUS_REQUEST_ERROR,
        WINHTTP_FLAG_ASYNC, WINHTTP_PROXY_RESULT, WinHttpCloseHandle, WinHttpCreateProxyResolver,
        WinHttpFreeProxyResult, WinHttpGetProxyForUrlEx, WinHttpGetProxyResult, WinHttpOpen,
        WinHttpSetStatusCallback,
    };
    use windows::core::PCWSTR;

    use crate::net_helpers::to_wide_null;

    struct PacState {
        completed: bool,
        closed: bool,
        callback_status: Option<u32>,
        closed_at: Option<Instant>,
    }
    struct PacCtx {
        lock: Mutex<PacState>,
        cv: Condvar,
    }

    unsafe extern "system" fn pac_cb(
        _hinternet: *mut c_void,
        dwcontext: usize,
        dwinternetstatus: u32,
        _lpvstatusinformation: *mut c_void,
        _dwstatusinformationlength: u32,
    ) {
        if dwcontext == 0 {
            return;
        }
        let ctx = unsafe { &*(dwcontext as *const PacCtx) };
        let mut st = ctx.lock.lock().unwrap_or_else(|e| e.into_inner());
        if dwinternetstatus == WINHTTP_CALLBACK_STATUS_GETPROXYFORURL_COMPLETE
            || dwinternetstatus == WINHTTP_CALLBACK_STATUS_REQUEST_ERROR
        {
            st.completed = true;
            st.callback_status = Some(dwinternetstatus);
            ctx.cv.notify_all();
        } else if dwinternetstatus == WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING {
            st.closed = true;
            st.closed_at = Some(Instant::now());
            ctx.cv.notify_all();
            // Балансируем Arc::into_raw, переданный при создании контекста (выполняется ровно один раз на HANDLE_CLOSING).
            drop(st);
            unsafe { drop(Arc::from_raw(dwcontext as *const PacCtx)) };
        }
    }

    let t0 = Instant::now();
    let mut rep = PacCancelReport {
        resolve_started: false,
        start_error: None,
        completed_before_cancel: false,
        callback_status: None,
        close_handle_ms: None,
        close_to_closing_cb_ms: None,
        entries: Vec::new(),
        elapsed_ms: 0,
        timed_out: false,
    };

    let agent = to_wide_null("NetSense-M0-PAC/0.1");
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
        rep.start_error = Some(unsafe { windows::Win32::Foundation::GetLastError().0 });
        rep.elapsed_ms = t0.elapsed().as_millis() as u64;
        return rep;
    }

    let mut hresolver: *mut c_void = std::ptr::null_mut();
    let rc = unsafe { WinHttpCreateProxyResolver(hsession, &mut hresolver) };
    if rc != 0 || hresolver.is_null() {
        rep.start_error = Some(rc);
        let _ = unsafe { WinHttpCloseHandle(hsession) };
        rep.elapsed_ms = t0.elapsed().as_millis() as u64;
        return rep;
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
            callback_status: None,
            closed_at: None,
        }),
        cv: Condvar::new(),
    });
    let ctx_raw = Arc::into_raw(Arc::clone(&ctx)) as usize;

    let url_w = to_wide_null(target_url);
    let pac_w = pac_url.map(to_wide_null);
    let mut dw_flags = 0u32;
    let mut dw_auto = 0u32;
    if auto_detect {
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

    if start_rc == ERROR_IO_PENDING.0 {
        rep.resolve_started = true;
        let wait_ms = cancel_after_ms.unwrap_or(5000);
        let completed = {
            let guard = ctx.lock.lock().unwrap_or_else(|e| e.into_inner());
            let (g, _) = ctx
                .cv
                .wait_timeout_while(guard, Duration::from_millis(wait_ms), |s| !s.completed)
                .unwrap_or_else(|e| e.into_inner());
            rep.callback_status = g.callback_status;
            g.completed
        };
        rep.completed_before_cancel = completed;

        if completed {
            let mut pr = WINHTTP_PROXY_RESULT::default();
            if unsafe { WinHttpGetProxyResult(hresolver, &mut pr) } == 0 {
                for i in 0..pr.cEntries as usize {
                    let e = unsafe { &*pr.pEntries.add(i) };
                    let p = crate::net_helpers::wide_ptr_to_string(e.pwszProxy);
                    rep.entries.push(format!(
                        "fProxy={}, fBypass={}, proxy={:?}, port={}",
                        e.fProxy.as_bool(),
                        e.fBypass.as_bool(),
                        p,
                        e.ProxyPort
                    ));
                }
                unsafe { WinHttpFreeProxyResult(&mut pr) };
            }
        }
    } else if start_rc == 0 {
        rep.resolve_started = true;
        rep.completed_before_cancel = true;
    } else {
        rep.start_error = Some(start_rc);
    }

    let close_t0 = Instant::now();
    let _ = unsafe { WinHttpCloseHandle(hresolver) };
    rep.close_handle_ms = Some(close_t0.elapsed().as_millis() as u64);

    if start_rc == ERROR_IO_PENDING.0 {
        let guard = ctx.lock.lock().unwrap_or_else(|e| e.into_inner());
        let (g, _) = ctx
            .cv
            .wait_timeout_while(guard, Duration::from_millis(wait_after_cancel_ms), |s| {
                !s.closed
            })
            .unwrap_or_else(|e| e.into_inner());
        if g.closed {
            rep.close_to_closing_cb_ms = g
                .closed_at
                .map(|t| t.saturating_duration_since(close_t0).as_millis() as u64);
        } else {
            rep.timed_out = true;
        }
    } else {
        // Если WinHttpGetProxyForUrlEx не стартовал асинхронно, HANDLE_CLOSING может не прийти с этим контекстом.
        unsafe { drop(Arc::from_raw(ctx_raw as *const PacCtx)) };
    }

    let _ = unsafe { WinHttpCloseHandle(hsession) };
    rep.elapsed_ms = t0.elapsed().as_millis() as u64;
    rep
}

#[cfg(windows)]
pub fn run(opts: &WinHttpOptions) -> SpikeReport {
    let mut checks = Vec::new();

    // 1. Чтение настроек прокси (разрешено всегда, только чтение)
    let proxy_cfg = read_proxy_configs();
    let ie_ok = proxy_cfg["ie_user"]["ok"].as_bool().unwrap_or(false);
    let def_ok = proxy_cfg["winhttp_default"]["ok"]
        .as_bool()
        .unwrap_or(false);
    if ie_ok && def_ok {
        checks.push(SubCheck::pass(
            "winhttp.proxy_config",
            "Чтение настроек прокси (IE user + WinHTTP default)",
            0,
            format!(
                "auto_detect={}, pac={:?}, proxy={:?}",
                proxy_cfg["ie_user"]["auto_detect"],
                proxy_cfg["ie_user"]["auto_config_url"],
                proxy_cfg["ie_user"]["proxy"]
            ),
            proxy_cfg.clone(),
        ));
    } else {
        checks.push(SubCheck::fail(
            "winhttp.proxy_config",
            "Чтение настроек прокси (IE user + WinHTTP default)",
            0,
            "Не удалось прочитать настройки прокси через WinHTTP",
            proxy_cfg.clone(),
        ));
    }

    // 2. PAC/WPAD
    let sys_pac = proxy_cfg["ie_user"]["auto_config_url"]
        .as_str()
        .map(str::to_owned);
    let sys_auto = proxy_cfg["ie_user"]["auto_detect"]
        .as_bool()
        .unwrap_or(false);
    let chosen_pac = opts.pac_url.as_deref().or(sys_pac.as_deref());

    if opts.no_external {
        checks.push(SubCheck::not_verified(
            "winhttp.pac_resolve",
            "Выполнение PAC/WPAD через WinHttpGetProxyForUrlEx",
            0,
            "Пропущено из-за --no-external",
            "Запустите без --no-external с --pac-url URL или в сети с PAC/WPAD",
            serde_json::json!({}),
        ));
    } else if chosen_pac.is_none() && !sys_auto {
        checks.push(SubCheck::not_verified(
            "winhttp.pac_resolve",
            "Выполнение PAC/WPAD через WinHttpGetProxyForUrlEx",
            0,
            "В системе не настроен PAC/WPAD и не передан --pac-url",
            "Передайте --pac-url http://.../proxy.pac или проверьте в корпоративной сети с WPAD",
            serde_json::json!({ "proxy_cfg": proxy_cfg }),
        ));
    } else {
        let pr = run_pac_async(
            &opts.url,
            chosen_pac,
            sys_auto && chosen_pac.is_none(),
            Some(opts.timeout_ms),
            2000,
        );
        let details = serde_json::json!({
            "pac_url": chosen_pac,
            "auto_detect": sys_auto && chosen_pac.is_none(),
            "resolve_started": pr.resolve_started,
            "start_error": pr.start_error,
            "completed_before_cancel": pr.completed_before_cancel,
            "callback_status": pr.callback_status,
            "entries": pr.entries,
            "timed_out": pr.timed_out,
        });
        if pr.completed_before_cancel && !pr.timed_out {
            checks.push(SubCheck::pass(
                "winhttp.pac_resolve",
                "Выполнение PAC/WPAD через WinHttpGetProxyForUrlEx",
                pr.elapsed_ms,
                format!("PAC завершён, entries={:?}", pr.entries),
                details,
            ));
        } else {
            checks.push(SubCheck::not_verified(
                "winhttp.pac_resolve",
                "Выполнение PAC/WPAD через WinHttpGetProxyForUrlEx",
                pr.elapsed_ms,
                format!(
                    "PAC не завершился успешно (start_err={:?}, cb={:?}, timed_out={})",
                    pr.start_error, pr.callback_status, pr.timed_out
                ),
                "Проверьте доступность PAC/WPAD-сервера и повторите: ns-spikes.exe winhttp-tls-pac --pac-url URL",
                details,
            ));
        }
    }

    if opts.no_external {
        for (id, title) in [
            (
                "winhttp.control_http",
                "Контрольный HTTP msftconnecttest.com + Date",
            ),
            (
                "winhttp.tls_valid",
                "Валидный HTTPS и чтение SERVER_CERT_CONTEXT",
            ),
            ("winhttp.tls_expired", "TLS ошибка: expired.badssl.com"),
            (
                "winhttp.tls_wrong_host",
                "TLS ошибка: wrong.host.badssl.com",
            ),
            (
                "winhttp.tls_self_signed",
                "TLS ошибка: self-signed.badssl.com",
            ),
        ] {
            checks.push(SubCheck::not_verified(
                id,
                title,
                0,
                "Пропущено из-за --no-external",
                "Запустите без --no-external: ns-spikes.exe winhttp-tls-pac",
                serde_json::json!({}),
            ));
        }
        return SpikeReport::from_checks(
            "WINHTTP",
            "WinHTTP: прокси, PAC, HTTP и ошибки TLS",
            checks,
        );
    }

    // 3. Контрольный HTTP
    let ctl = perform_http_get(
        "http://www.msftconnecttest.com/connecttest.txt",
        opts.timeout_ms,
        true,
    );
    let ctl_ok = ctl.status_code == Some(200)
        && ctl.body_preview == "Microsoft Connect Test"
        && ctl.date_header.is_some();
    let ctl_details = serde_json::json!({
        "status_code": ctl.status_code,
        "body_preview": ctl.body_preview,
        "date_header": ctl.date_header,
        "local_ip": ctl.local_ip,
        "remote_ip": ctl.remote_ip,
        "error_code": ctl.error_code,
    });
    if ctl_ok {
        checks.push(SubCheck::pass(
            "winhttp.control_http",
            "Контрольный HTTP msftconnecttest.com + Date",
            ctl.elapsed_ms,
            format!(
                "200 OK, тело совпало, Date={:?}, local_ip={:?}",
                ctl.date_header, ctl.local_ip
            ),
            ctl_details,
        ));
    } else {
        checks.push(SubCheck::fail(
            "winhttp.control_http",
            "Контрольный HTTP msftconnecttest.com + Date",
            ctl.elapsed_ms,
            format!(
                "status={:?}, body={:?}, date={:?}, err={:?}",
                ctl.status_code, ctl.body_preview, ctl.date_header, ctl.error_code
            ),
            ctl_details,
        ));
    }

    // 4. Валидный HTTPS + SERVER_CERT_CONTEXT
    let valid = perform_http_get(&opts.url, opts.timeout_ms, false);
    let valid_details = serde_json::json!({
        "url": opts.url,
        "status_code": valid.status_code,
        "date_header": valid.date_header,
        "local_ip": valid.local_ip,
        "remote_ip": valid.remote_ip,
        "secure_failure_flags": format!("0x{:08X}", valid.secure_failure_flags),
        "secure_failure_names": valid.secure_failure_names,
        "cert_info": valid.cert_info,
        "cert_read_error": valid.cert_read_error,
        "error_code": valid.error_code,
    });
    if valid.status_code.is_some() && valid.secure_failure_flags == 0 && valid.cert_info.is_some() {
        checks.push(SubCheck::pass(
            "winhttp.tls_valid",
            "Валидный HTTPS и чтение SERVER_CERT_CONTEXT",
            valid.elapsed_ms,
            format!(
                "status={:?}, flags=0, cert={:?}",
                valid.status_code,
                valid.cert_info.as_ref().map(|c| &c.subject)
            ),
            valid_details,
        ));
    } else {
        checks.push(SubCheck::fail(
            "winhttp.tls_valid",
            "Валидный HTTPS и чтение SERVER_CERT_CONTEXT",
            valid.elapsed_ms,
            format!(
                "status={:?}, flags={:?}, cert_present={}, err={:?}",
                valid.status_code,
                valid.secure_failure_names,
                valid.cert_info.is_some(),
                valid.error_code
            ),
            valid_details,
        ));
    }

    // 5. Негативные TLS-сценарии badssl.com (без отключения проверки сертификатов!)
    let tls_cases = [
        (
            "winhttp.tls_expired",
            "TLS ошибка: expired.badssl.com",
            "https://expired.badssl.com/",
            "CERT_DATE_INVALID",
        ),
        (
            "winhttp.tls_wrong_host",
            "TLS ошибка: wrong.host.badssl.com",
            "https://wrong.host.badssl.com/",
            "CERT_CN_INVALID",
        ),
        (
            "winhttp.tls_self_signed",
            "TLS ошибка: self-signed.badssl.com",
            "https://self-signed.badssl.com/",
            "INVALID_CA",
        ),
    ];

    for (id, title, url, expected_flag) in tls_cases {
        let r = perform_http_get(url, opts.timeout_ms, false);
        let details = serde_json::json!({
            "url": url,
            "expected_flag": expected_flag,
            "status_code": r.status_code,
            "error_code": r.error_code,
            "secure_failure_flags": format!("0x{:08X}", r.secure_failure_flags),
            "secure_failure_names": r.secure_failure_names,
            "cert_available_on_failure": r.cert_info.is_some(),
            "cert_info": r.cert_info,
            "cert_read_error": r.cert_read_error,
        });

        let has_expected = r.secure_failure_names.iter().any(|n| n == expected_flag);
        if r.status_code.is_none() && has_expected {
            checks.push(SubCheck::pass(
                id,
                title,
                r.elapsed_ms,
                format!(
                    "Отклонено корректно: {:?}, err={:?}, cert_on_fail={}",
                    r.secure_failure_names,
                    r.error_code,
                    r.cert_info.is_some()
                ),
                details,
            ));
        } else if r.status_code.is_none() && r.secure_failure_flags == 0 {
            checks.push(SubCheck::not_verified(
                id,
                title,
                r.elapsed_ms,
                format!("Хост недоступен до этапа TLS (err={:?})", r.error_code),
                "Проверьте доступность badssl.com (сеть/прокси/фаервол) и повторите: ns-spikes.exe winhttp-tls-pac",
                details,
            ));
        } else {
            checks.push(SubCheck::fail(
                id,
                title,
                r.elapsed_ms,
                format!(
                    "Неожиданный результат: expected={expected_flag}, got={:?}, status={:?}, err={:?}",
                    r.secure_failure_names, r.status_code, r.error_code
                ),
                details,
            ));
        }
    }

    SpikeReport::from_checks("WINHTTP", "WinHTTP: прокси, PAC, HTTP и ошибки TLS", checks)
}

#[cfg(not(windows))]
pub fn run(_opts: &WinHttpOptions) -> SpikeReport {
    SpikeReport::from_checks(
        "WINHTTP",
        "WinHTTP: прокси, PAC, HTTP и ошибки TLS",
        vec![SubCheck::not_verified(
            "winhttp.proxy_config",
            "WinHTTP",
            0,
            "WinHTTP доступен только на Windows",
            "Запустите ns-spikes.exe winhttp-tls-pac на Windows 10/11 x64",
            serde_json::json!({}),
        )],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_winhttp_secure_failure_flags() {
        let flags = 0x0000_0020 | 0x0000_0008;
        let names = decode_secure_failure_flags(flags);
        assert_eq!(names, vec!["INVALID_CA", "CERT_DATE_INVALID"]);
    }

    #[test]
    fn splits_http_and_https_urls() {
        assert_eq!(
            split_http_url("http://www.msftconnecttest.com/connecttest.txt"),
            Some((
                false,
                "www.msftconnecttest.com".to_owned(),
                80,
                "/connecttest.txt".to_owned()
            ))
        );
        assert_eq!(
            split_http_url("https://example.com:8443/test"),
            Some((true, "example.com".to_owned(), 8443, "/test".to_owned()))
        );
        assert_eq!(split_http_url("https://user:pass@example.com/"), None);
    }
}
