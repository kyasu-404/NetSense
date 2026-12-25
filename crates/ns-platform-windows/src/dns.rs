use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use ns_model::{DnsOutcomeKind, Luid, OsError, SensitiveIp};
use ns_platform::{DnsOutcome, DnsRecordType, DnsRequest, OpCtx};
use windows::Win32::Foundation::{DNS_REQUEST_PENDING, ERROR_SUCCESS};
use windows::Win32::NetworkManagement::Dns::{
    DNS_ADDR, DNS_ADDR_ARRAY, DNS_QUERY_BYPASS_CACHE, DNS_QUERY_CANCEL, DNS_QUERY_REQUEST,
    DNS_QUERY_REQUEST_VERSION1, DNS_QUERY_RESULT, DNS_RECORDW, DNS_TYPE_A, DNS_TYPE_AAAA,
    DnsCancelQuery, DnsFree, DnsFreeRecordList, DnsQueryEx,
};
use windows::Win32::NetworkManagement::IpHelper::ConvertInterfaceIndexToLuid;
use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, IN_ADDR, IN_ADDR_0, IN6_ADDR, IN6_ADDR_0, SOCKADDR_IN, SOCKADDR_IN6,
};
use windows::core::PCWSTR;

use crate::helpers::to_wide_null;

struct DnsState {
    done: bool,
    result: DNS_QUERY_RESULT,
    _name_wide: Vec<u16>,
    _server_array: Option<Box<DNS_ADDR_ARRAY>>,
}

struct AsyncCtx {
    lock: Mutex<DnsState>,
    cv: Condvar,
}

unsafe impl Send for DnsState {}
unsafe impl Sync for DnsState {}

unsafe extern "system" fn completion_callback(
    p_query_context: *const c_void,
    p_query_results: *mut DNS_QUERY_RESULT,
) {
    if p_query_context.is_null() {
        return;
    }
    let ctx = unsafe { Arc::from_raw(p_query_context.cast::<AsyncCtx>()) };
    {
        let mut st = ctx.lock.lock().unwrap_or_else(|e| e.into_inner());
        if !p_query_results.is_null() {
            st.result = unsafe { *p_query_results };
        }
        st.done = true;
    }
    ctx.cv.notify_all();
}

fn extract_addrs(result: &mut DNS_QUERY_RESULT) -> Vec<SensitiveIp> {
    let mut addrs = Vec::new();
    let mut cur = result.pQueryRecords.cast::<DNS_RECORDW>();
    while !cur.is_null() {
        let rec = unsafe { &*cur };
        if rec.wType == DNS_TYPE_A.0 {
            let raw = unsafe { rec.Data.A.IpAddress };
            addrs.push(SensitiveIp(IpAddr::V4(Ipv4Addr::from(raw.to_ne_bytes()))));
        } else if rec.wType == DNS_TYPE_AAAA.0 {
            let bytes = unsafe { rec.Data.AAAA.Ip6Address.IP6Byte };
            addrs.push(SensitiveIp(IpAddr::V6(Ipv6Addr::from(bytes))));
        }
        cur = rec.pNext;
    }
    if !result.pQueryRecords.is_null() {
        unsafe { DnsFree(Some(result.pQueryRecords.cast()), DnsFreeRecordList) };
        result.pQueryRecords = std::ptr::null_mut();
    }
    addrs
}

fn build_server_array(ip: IpAddr) -> Box<DNS_ADDR_ARRAY> {
    let mut dns_addr = DNS_ADDR::default();
    let family = match ip {
        IpAddr::V4(v4) => {
            let sa = SOCKADDR_IN {
                sin_family: AF_INET,
                sin_port: 53u16.to_be(),
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(v4.octets()),
                    },
                },
                sin_zero: [0; 8],
            };
            unsafe {
                std::ptr::copy_nonoverlapping(
                    (&sa as *const SOCKADDR_IN).cast::<i8>(),
                    dns_addr.MaxSa.as_mut_ptr(),
                    std::mem::size_of::<SOCKADDR_IN>(),
                );
            }
            AF_INET.0
        }
        IpAddr::V6(v6) => {
            let sa = SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_port: 53u16.to_be(),
                sin6_flowinfo: 0,
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 { Byte: v6.octets() },
                },
                Anonymous: Default::default(),
            };
            unsafe {
                std::ptr::copy_nonoverlapping(
                    (&sa as *const SOCKADDR_IN6).cast::<i8>(),
                    dns_addr.MaxSa.as_mut_ptr(),
                    std::mem::size_of::<SOCKADDR_IN6>(),
                );
            }
            AF_INET6.0
        }
    };

    let mut arr = Box::new(DNS_ADDR_ARRAY {
        MaxCount: 1,
        AddrCount: 1,
        Family: family,
        ..Default::default()
    });
    arr.AddrArray[0] = dns_addr;
    arr
}

fn map_dns_status(status: i32) -> DnsOutcomeKind {
    match status {
        0 => DnsOutcomeKind::Resolved,
        9003 => DnsOutcomeKind::Nxdomain,
        9002 => DnsOutcomeKind::Servfail,
        9005 => DnsOutcomeKind::Refused,
        1460 => DnsOutcomeKind::Timeout,
        1223 => DnsOutcomeKind::Cancelled,
        9852 => DnsOutcomeKind::NoServer,
        _ => DnsOutcomeKind::Failed,
    }
}

pub fn dns_query(req: DnsRequest, cx: &OpCtx) -> Result<DnsOutcome, OsError> {
    req.validate()?;
    if cx.is_cancelled() {
        return Err(OsError::cancelled("dns_query"));
    }
    let remaining = cx.remaining();
    if remaining.is_zero() {
        return Err(OsError::timeout("dns_query"));
    }
    let timeout = Duration::from_millis(req.timeout_ms as u64).min(remaining);

    // Поправка v0.3.1 (решение M0):
    // Для C09 (server.is_some()) маршрут НЕ подтверждён → path_iface = None.
    // Для C08 (server.is_none()) при указанном iface_index переводим его в Luid.
    let path_iface = if req.server.is_some() {
        None
    } else {
        req.iface_index.and_then(|idx| {
            let mut luid = NET_LUID_LH::default();
            if unsafe { ConvertInterfaceIndexToLuid(idx, &mut luid) } == ERROR_SUCCESS {
                Some(Luid(unsafe { luid.Value }))
            } else {
                None
            }
        })
    };

    let qtype = match req.record_type {
        DnsRecordType::A => DNS_TYPE_A.0,
        DnsRecordType::Aaaa => DNS_TYPE_AAAA.0,
    };
    let name_wide = to_wide_null(&req.name.0);
    let server_array = req.server.map(|s| build_server_array(s.0));

    let ctx = Arc::new(AsyncCtx {
        lock: Mutex::new(DnsState {
            done: false,
            result: DNS_QUERY_RESULT {
                Version: DNS_QUERY_REQUEST_VERSION1.0,
                ..Default::default()
            },
            _name_wide: name_wide,
            _server_array: server_array,
        }),
        cv: Condvar::new(),
    });

    let (name_ptr, server_ptr) = {
        let mut st = ctx.lock.lock().unwrap_or_else(|e| e.into_inner());
        let name_ptr = PCWSTR(st._name_wide.as_ptr());
        let server_ptr = st
            ._server_array
            .as_mut()
            .map(|b| (&mut **b) as *mut DNS_ADDR_ARRAY)
            .unwrap_or(std::ptr::null_mut());
        (name_ptr, server_ptr)
    };

    let ctx_raw = Arc::into_raw(Arc::clone(&ctx));
    let mut query_result = Box::new(DNS_QUERY_RESULT {
        Version: DNS_QUERY_REQUEST_VERSION1.0,
        ..Default::default()
    });
    let mut cancel_handle = DNS_QUERY_CANCEL::default();

    let dns_req = DNS_QUERY_REQUEST {
        Version: DNS_QUERY_REQUEST_VERSION1.0,
        QueryName: name_ptr,
        QueryType: qtype,
        QueryOptions: if req.bypass_cache {
            DNS_QUERY_BYPASS_CACHE.0 as u64
        } else {
            0
        },
        pDnsServerList: server_ptr,
        InterfaceIndex: req.iface_index.unwrap_or(0),
        pQueryCompletionCallback: Some(completion_callback),
        pQueryContext: ctx_raw.cast_mut().cast(),
    };

    let status = unsafe { DnsQueryEx(&dns_req, &mut *query_result, Some(&mut cancel_handle)) };
    if status != DNS_REQUEST_PENDING {
        unsafe { drop(Arc::from_raw(ctx_raw)) };
        let addrs = extract_addrs(&mut query_result);
        return Ok(DnsOutcome {
            outcome: map_dns_status(status),
            rcode: Some(status as u32),
            addrs,
            path_iface,
        });
    }

    let deadline = Instant::now() + timeout;
    let mut need_cancel = false;
    loop {
        if cx.is_cancelled() {
            need_cancel = true;
            break;
        }
        let now = Instant::now();
        if now >= deadline {
            need_cancel = true;
            break;
        }
        let wait = deadline
            .saturating_duration_since(now)
            .min(Duration::from_millis(50));
        let guard = ctx.lock.lock().unwrap_or_else(|e| e.into_inner());
        let (g, _) = ctx
            .cv
            .wait_timeout_while(guard, wait, |s| !s.done)
            .unwrap_or_else(|e| e.into_inner());
        if g.done {
            break;
        }
    }

    if need_cancel {
        let _ = unsafe { DnsCancelQuery(&cancel_handle) };
        let guard = ctx.lock.lock().unwrap_or_else(|e| e.into_inner());
        let (g, _) = ctx
            .cv
            .wait_timeout_while(guard, Duration::from_millis(500), |s| !s.done)
            .unwrap_or_else(|e| e.into_inner());
        if !g.done {
            // Запрос завис — намеренно утекаем Box во избежание use-after-free.
            let _ = Box::into_raw(query_result);
            return Err(if cx.is_cancelled() {
                OsError::cancelled("dns_query")
            } else {
                OsError::timeout("dns_query")
            });
        }
    }

    let (final_status, addrs) = {
        let mut st = ctx.lock.lock().unwrap_or_else(|e| e.into_inner());
        let addrs = extract_addrs(&mut st.result);
        (st.result.QueryStatus, addrs)
    };
    let outcome = map_dns_status(final_status);
    if outcome == DnsOutcomeKind::Cancelled && !cx.is_cancelled() {
        return Ok(DnsOutcome {
            outcome: DnsOutcomeKind::Timeout,
            rcode: Some(1460),
            addrs: vec![],
            path_iface,
        });
    }
    Ok(DnsOutcome {
        outcome,
        rcode: Some(final_status as u32),
        addrs,
        path_iface,
    })
}
