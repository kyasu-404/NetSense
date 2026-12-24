use std::net::Ipv4Addr;

use crate::report::{SpikeReport, SubCheck};

#[derive(Debug, Clone)]
pub struct C09Options {
    pub host: String,
    pub nxdomain_host: String,
    pub server: Option<Ipv4Addr>,
    pub dead_server: Ipv4Addr,
    pub iface_index: Option<u32>,
    pub no_external: bool,
    pub timeout_ms: u64,
}

#[derive(Debug, Clone)]
pub struct DnsOutcome {
    pub status: i32,
    pub timed_out: bool,
    pub cancel_called: bool,
    pub cancel_return: Option<i32>,
    pub cancel_to_callback_ms: Option<u64>,
    pub elapsed_ms: u64,
    pub addrs: Vec<String>,
    pub async_pending: bool,
}

#[cfg(windows)]
pub fn run_dns_query_ex(
    name: &str,
    server: Option<Ipv4Addr>,
    iface_index: u32,
    timeout_ms: u64,
    cancel_after_ms: Option<u64>,
) -> DnsOutcome {
    use std::ffi::c_void;
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::{Duration, Instant};

    use windows::Win32::Foundation::DNS_REQUEST_PENDING;
    use windows::Win32::NetworkManagement::Dns::{
        DNS_ADDR, DNS_ADDR_ARRAY, DNS_QUERY_BYPASS_CACHE, DNS_QUERY_CANCEL, DNS_QUERY_REQUEST,
        DNS_QUERY_REQUEST_VERSION1, DNS_QUERY_RESULT, DNS_RECORDW, DNS_TYPE_A, DNS_TYPE_AAAA,
        DnsCancelQuery, DnsFree, DnsFreeRecordList, DnsQueryEx,
    };
    use windows::Win32::Networking::WinSock::{AF_INET, IN_ADDR, IN_ADDR_0, SOCKADDR_IN};
    use windows::core::PCWSTR;

    use crate::net_helpers::to_wide_null;

    struct DnsState {
        done: bool,
        callback_at: Option<Instant>,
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
            st.callback_at = Some(Instant::now());
        }
        ctx.cv.notify_all();
    }

    fn extract_addrs(result: &mut DNS_QUERY_RESULT) -> Vec<String> {
        let mut addrs = Vec::new();
        let mut cur = result.pQueryRecords.cast::<DNS_RECORDW>();
        while !cur.is_null() {
            let rec = unsafe { &*cur };
            if rec.wType == DNS_TYPE_A.0 {
                let raw = unsafe { rec.Data.A.IpAddress };
                addrs.push(Ipv4Addr::from(raw.to_ne_bytes()).to_string());
            } else if rec.wType == DNS_TYPE_AAAA.0 {
                let bytes = unsafe { rec.Data.AAAA.Ip6Address.IP6Byte };
                addrs.push(std::net::Ipv6Addr::from(bytes).to_string());
            }
            cur = rec.pNext;
        }
        if !result.pQueryRecords.is_null() {
            unsafe { DnsFree(Some(result.pQueryRecords.cast()), DnsFreeRecordList) };
            result.pQueryRecords = std::ptr::null_mut();
        }
        addrs
    }

    let name_wide = to_wide_null(name);
    let server_array = server.map(|ip| {
        let mut arr = Box::new(DNS_ADDR_ARRAY {
            MaxCount: 1,
            AddrCount: 1,
            Family: AF_INET.0,
            ..Default::default()
        });
        let sa = SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: 53u16.to_be(),
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes(ip.octets()),
                },
            },
            sin_zero: [0; 8],
        };
        let mut dns_addr = DNS_ADDR::default();
        unsafe {
            std::ptr::copy_nonoverlapping(
                (&sa as *const SOCKADDR_IN).cast::<i8>(),
                dns_addr.MaxSa.as_mut_ptr(),
                std::mem::size_of::<SOCKADDR_IN>(),
            );
        }
        arr.AddrArray[0] = dns_addr;
        arr
    });

    let ctx = Arc::new(AsyncCtx {
        lock: Mutex::new(DnsState {
            done: false,
            callback_at: None,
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

    let req = DNS_QUERY_REQUEST {
        Version: DNS_QUERY_REQUEST_VERSION1.0,
        QueryName: name_ptr,
        QueryType: DNS_TYPE_A.0,
        QueryOptions: DNS_QUERY_BYPASS_CACHE.0 as u64,
        pDnsServerList: server_ptr,
        InterfaceIndex: iface_index,
        pQueryCompletionCallback: Some(completion_callback),
        pQueryContext: ctx_raw.cast_mut().cast(),
    };

    let started = Instant::now();
    let status = unsafe { DnsQueryEx(&req, &mut *query_result, Some(&mut cancel_handle)) };

    if status != DNS_REQUEST_PENDING {
        // Синхронное завершение: callback не будет вызван.
        unsafe { drop(Arc::from_raw(ctx_raw)) };
        let addrs = extract_addrs(&mut query_result);
        return DnsOutcome {
            status,
            timed_out: false,
            cancel_called: false,
            cancel_return: None,
            cancel_to_callback_ms: None,
            elapsed_ms: started.elapsed().as_millis() as u64,
            addrs,
            async_pending: false,
        };
    }

    // Держим query_result живым на куче до тех пор, пока callback не отработает (или не выйдет жёсткое окно ожидания).
    // Чтобы избежать UB при выходе по жёсткому тайм-ауту, в таком случае намеренно не освобождаем Box (leak) —
    // в диагностике это явный сигнал к выносу операции в worker-процесс.
    let wait_budget = Duration::from_millis(cancel_after_ms.unwrap_or(timeout_ms));
    let (timed_out_initial, _) = {
        let guard = ctx.lock.lock().unwrap_or_else(|e| e.into_inner());
        let (g, _) = ctx
            .cv
            .wait_timeout_while(guard, wait_budget, |s| !s.done)
            .unwrap_or_else(|e| e.into_inner());
        (!g.done, g.done)
    };

    let mut cancel_called = false;
    let mut cancel_return = None;
    let mut cancel_to_callback_ms = None;

    if timed_out_initial {
        cancel_called = true;
        let cancel_started = Instant::now();
        let cret = unsafe { DnsCancelQuery(&cancel_handle) };
        cancel_return = Some(cret);

        let cancel_wait = Duration::from_millis(timeout_ms.max(1500));
        let guard = ctx.lock.lock().unwrap_or_else(|e| e.into_inner());
        let (g, _) = ctx
            .cv
            .wait_timeout_while(guard, cancel_wait, |s| !s.done)
            .unwrap_or_else(|e| e.into_inner());
        if g.done {
            cancel_to_callback_ms = g
                .callback_at
                .map(|t| t.saturating_duration_since(cancel_started).as_millis() as u64);
        } else {
            // Callback так и не пришёл — намеренно утекаем Box<DNS_QUERY_RESULT>, чтобы не было use-after-free.
            let _ = Box::into_raw(query_result);
            return DnsOutcome {
                status: DNS_REQUEST_PENDING,
                timed_out: true,
                cancel_called,
                cancel_return,
                cancel_to_callback_ms: None,
                elapsed_ms: started.elapsed().as_millis() as u64,
                addrs: Vec::new(),
                async_pending: true,
            };
        }
    }

    let (final_status, addrs) = {
        let mut st = ctx.lock.lock().unwrap_or_else(|e| e.into_inner());
        let addrs = extract_addrs(&mut st.result);
        (st.result.QueryStatus, addrs)
    };

    DnsOutcome {
        status: final_status,
        timed_out: false,
        cancel_called,
        cancel_return,
        cancel_to_callback_ms,
        elapsed_ms: started.elapsed().as_millis() as u64,
        addrs,
        async_pending: true,
    }
}

#[cfg(windows)]
pub fn run(opts: &C09Options) -> SpikeReport {
    use crate::net_helpers::list_adapters;

    let mut checks = Vec::new();

    let active_adapter = list_adapters().ok().and_then(|list| {
        list.into_iter()
            .find(|a| a.is_up && !a.is_loopback && a.first_ipv4().is_some())
    });

    let effective_iface = opts
        .iface_index
        .or_else(|| active_adapter.as_ref().map(|a| a.if_index))
        .unwrap_or(0);

    let effective_server = opts
        .server
        .or_else(|| {
            active_adapter
                .as_ref()
                .and_then(|a| a.dns_v4.iter().find_map(|s| s.parse().ok()))
        })
        .or_else(|| {
            if opts.no_external {
                None
            } else {
                Some(Ipv4Addr::new(1, 1, 1, 1))
            }
        });

    if opts.no_external {
        checks.push(SubCheck::not_verified(
            "c09.system_existing",
            "Системный DnsQueryEx для существующего имени",
            0,
            "Пропущено из-за --no-external",
            "Запустите без --no-external: ns-spikes.exe c09-dns",
            serde_json::json!({ "host": opts.host }),
        ));
        checks.push(SubCheck::not_verified(
            "c09.system_nxdomain",
            "Системный DnsQueryEx для несуществующего имени",
            0,
            "Пропущено из-за --no-external",
            "Запустите без --no-external: ns-spikes.exe c09-dns",
            serde_json::json!({ "host": opts.nxdomain_host }),
        ));
    } else {
        let r1 = run_dns_query_ex(&opts.host, None, 0, opts.timeout_ms, None);
        if r1.status == 0 && !r1.addrs.is_empty() {
            checks.push(SubCheck::pass(
                "c09.system_existing",
                "Системный DnsQueryEx для существующего имени",
                r1.elapsed_ms,
                format!("status=0, addrs={:?}, async={}", r1.addrs, r1.async_pending),
                serde_json::json!({
                    "host": opts.host,
                    "status": r1.status,
                    "addrs": r1.addrs,
                    "async_pending": r1.async_pending,
                }),
            ));
        } else {
            checks.push(SubCheck::fail(
                "c09.system_existing",
                "Системный DnsQueryEx для существующего имени",
                r1.elapsed_ms,
                format!(
                    "status={}, addrs={:?}, timed_out={}",
                    r1.status, r1.addrs, r1.timed_out
                ),
                serde_json::json!({
                    "host": opts.host,
                    "status": r1.status,
                    "addrs": r1.addrs,
                    "timed_out": r1.timed_out,
                    "async_pending": r1.async_pending,
                }),
            ));
        }

        let r2 = run_dns_query_ex(&opts.nxdomain_host, None, 0, opts.timeout_ms, None);
        if r2.status == 9003 {
            checks.push(SubCheck::pass(
                "c09.system_nxdomain",
                "Системный DnsQueryEx для несуществующего имени",
                r2.elapsed_ms,
                format!(
                    "status=9003 (DNS_ERROR_RCODE_NAME_ERROR), async={}",
                    r2.async_pending
                ),
                serde_json::json!({
                    "host": opts.nxdomain_host,
                    "status": r2.status,
                    "async_pending": r2.async_pending,
                }),
            ));
        } else {
            checks.push(SubCheck::fail(
                "c09.system_nxdomain",
                "Системный DnsQueryEx для несуществующего имени",
                r2.elapsed_ms,
                format!(
                    "Ожидался 9003 (NXDOMAIN), получен status={} (timed_out={})",
                    r2.status, r2.timed_out
                ),
                serde_json::json!({
                    "host": opts.nxdomain_host,
                    "status": r2.status,
                    "timed_out": r2.timed_out,
                    "async_pending": r2.async_pending,
                }),
            ));
        }
    }

    if let Some(srv) = effective_server {
        if opts.no_external {
            checks.push(SubCheck::not_verified(
                "c09.direct_existing",
                "Прямой DnsQueryEx через pDnsServerList (существующее имя)",
                0,
                "Пропущено из-за --no-external",
                "Запустите без --no-external или укажите локальное имя --host",
                serde_json::json!({ "server": srv.to_string(), "host": opts.host }),
            ));
            checks.push(SubCheck::not_verified(
                "c09.direct_nxdomain",
                "Прямой DnsQueryEx через pDnsServerList (NXDOMAIN)",
                0,
                "Пропущено из-за --no-external",
                "Запустите без --no-external: ns-spikes.exe c09-dns",
                serde_json::json!({ "server": srv.to_string(), "host": opts.nxdomain_host }),
            ));
            checks.push(SubCheck::not_verified(
                "c09.interface_index",
                "Прямой DnsQueryEx с InterfaceIndex",
                0,
                "Пропущено из-за --no-external",
                "Запустите без --no-external: ns-spikes.exe c09-dns",
                serde_json::json!({ "server": srv.to_string(), "iface_index": effective_iface }),
            ));
        } else {
            let r3 = run_dns_query_ex(&opts.host, Some(srv), 0, opts.timeout_ms, None);
            if r3.status == 0 && !r3.addrs.is_empty() {
                checks.push(SubCheck::pass(
                    "c09.direct_existing",
                    "Прямой DnsQueryEx через pDnsServerList (существующее имя)",
                    r3.elapsed_ms,
                    format!(
                        "server={srv}, status=0, addrs={:?}, async={}",
                        r3.addrs, r3.async_pending
                    ),
                    serde_json::json!({
                        "server": srv.to_string(),
                        "host": opts.host,
                        "status": r3.status,
                        "addrs": r3.addrs,
                        "async_pending": r3.async_pending,
                    }),
                ));
            } else {
                checks.push(SubCheck::fail(
                    "c09.direct_existing",
                    "Прямой DnsQueryEx через pDnsServerList (существующее имя)",
                    r3.elapsed_ms,
                    format!(
                        "server={srv}, status={}, timed_out={}",
                        r3.status, r3.timed_out
                    ),
                    serde_json::json!({
                        "server": srv.to_string(),
                        "host": opts.host,
                        "status": r3.status,
                        "addrs": r3.addrs,
                        "timed_out": r3.timed_out,
                        "async_pending": r3.async_pending,
                    }),
                ));
            }

            let r4 = run_dns_query_ex(&opts.nxdomain_host, Some(srv), 0, opts.timeout_ms, None);
            if r4.status == 9003 {
                checks.push(SubCheck::pass(
                    "c09.direct_nxdomain",
                    "Прямой DnsQueryEx через pDnsServerList (NXDOMAIN)",
                    r4.elapsed_ms,
                    format!(
                        "server={srv}, status=9003 (NXDOMAIN), async={}",
                        r4.async_pending
                    ),
                    serde_json::json!({
                        "server": srv.to_string(),
                        "host": opts.nxdomain_host,
                        "status": r4.status,
                        "async_pending": r4.async_pending,
                    }),
                ));
            } else {
                checks.push(SubCheck::fail(
                    "c09.direct_nxdomain",
                    "Прямой DnsQueryEx через pDnsServerList (NXDOMAIN)",
                    r4.elapsed_ms,
                    format!("server={srv}, ожидался 9003, получен status={}", r4.status),
                    serde_json::json!({
                        "server": srv.to_string(),
                        "host": opts.nxdomain_host,
                        "status": r4.status,
                        "timed_out": r4.timed_out,
                        "async_pending": r4.async_pending,
                    }),
                ));
            }

            if effective_iface > 0 {
                let r6 = run_dns_query_ex(
                    &opts.host,
                    Some(srv),
                    effective_iface,
                    opts.timeout_ms,
                    None,
                );
                if r6.status == 0 && !r6.addrs.is_empty() {
                    checks.push(SubCheck::pass(
                        "c09.interface_index_with_server",
                        "Прямой DnsQueryEx: pDnsServerList + InterfaceIndex одновременно",
                        r6.elapsed_ms,
                        format!(
                            "iface={effective_iface}, server={srv}, status=0, addrs={:?}",
                            r6.addrs
                        ),
                        serde_json::json!({
                            "iface_index": effective_iface,
                            "server": srv.to_string(),
                            "status": r6.status,
                            "addrs": r6.addrs,
                            "async_pending": r6.async_pending,
                        }),
                    ));
                } else {
                    checks.push(SubCheck::fail(
                        "c09.interface_index_with_server",
                        "Прямой DnsQueryEx: pDnsServerList + InterfaceIndex одновременно",
                        r6.elapsed_ms,
                        format!(
                            "iface={effective_iface}, server={srv}, status={}, timed_out={}",
                            r6.status, r6.timed_out
                        ),
                        serde_json::json!({
                            "iface_index": effective_iface,
                            "server": srv.to_string(),
                            "status": r6.status,
                            "timed_out": r6.timed_out,
                            "async_pending": r6.async_pending,
                        }),
                    ));
                }

                let r6_only =
                    run_dns_query_ex(&opts.host, None, effective_iface, opts.timeout_ms, None);
                if r6_only.status == 0 && !r6_only.addrs.is_empty() {
                    checks.push(SubCheck::pass(
                        "c09.interface_index_only",
                        "DnsQueryEx: только InterfaceIndex (pDnsServerList = NULL)",
                        r6_only.elapsed_ms,
                        format!(
                            "iface={effective_iface}, status=0, addrs={:?}, async={}",
                            r6_only.addrs, r6_only.async_pending
                        ),
                        serde_json::json!({
                            "iface_index": effective_iface,
                            "status": r6_only.status,
                            "addrs": r6_only.addrs,
                            "async_pending": r6_only.async_pending,
                        }),
                    ));
                } else {
                    checks.push(SubCheck::fail(
                        "c09.interface_index_only",
                        "DnsQueryEx: только InterfaceIndex (pDnsServerList = NULL)",
                        r6_only.elapsed_ms,
                        format!(
                            "iface={effective_iface}, status={}, timed_out={}",
                            r6_only.status, r6_only.timed_out
                        ),
                        serde_json::json!({
                            "iface_index": effective_iface,
                            "status": r6_only.status,
                            "timed_out": r6_only.timed_out,
                            "async_pending": r6_only.async_pending,
                        }),
                    ));
                }
            } else {
                checks.push(SubCheck::not_verified(
                    "c09.interface_index",
                    "Прямой DnsQueryEx с InterfaceIndex",
                    0,
                    "Не найден активный интерфейс с IfIndex > 0",
                    "Укажите --iface-index N вручную",
                    serde_json::json!({}),
                ));
            }
        }
    } else {
        checks.push(SubCheck::not_verified(
            "c09.direct_existing",
            "Прямой DnsQueryEx через pDnsServerList (существующее имя)",
            0,
            "Не найден IPv4 DNS-сервер активного адаптера",
            "Укажите --server IP вручную",
            serde_json::json!({}),
        ));
    }

    // Недоступный сервер 192.0.2.1 (TEST-NET-1) проверяется даже при --no-external? Нет, соблюдаем --no-external.
    if opts.no_external {
        checks.push(SubCheck::not_verified(
            "c09.direct_dead_server",
            "Прямой DnsQueryEx на недоступный DNS-сервер",
            0,
            "Пропущено из-за --no-external",
            "Запустите без --no-external: ns-spikes.exe c09-dns",
            serde_json::json!({ "dead_server": opts.dead_server.to_string() }),
        ));
    } else {
        let r5 = run_dns_query_ex(
            &opts.host,
            Some(opts.dead_server),
            0,
            2000,
            Some(opts.timeout_ms.min(2000)),
        );
        if !r5.timed_out && r5.status != 0 {
            checks.push(SubCheck::pass(
                "c09.direct_dead_server",
                "Прямой DnsQueryEx на недоступный DNS-сервер",
                r5.elapsed_ms,
                format!(
                    "dead={}, status={}, cancel_called={}, cancel_ret={:?}, cancel_to_cb_ms={:?}",
                    opts.dead_server,
                    r5.status,
                    r5.cancel_called,
                    r5.cancel_return,
                    r5.cancel_to_callback_ms
                ),
                serde_json::json!({
                    "dead_server": opts.dead_server.to_string(),
                    "status": r5.status,
                    "cancel_called": r5.cancel_called,
                    "cancel_return": r5.cancel_return,
                    "cancel_to_callback_ms": r5.cancel_to_callback_ms,
                    "async_pending": r5.async_pending,
                }),
            ));
        } else {
            checks.push(SubCheck::fail(
                "c09.direct_dead_server",
                "Прямой DnsQueryEx на недоступный DNS-сервер",
                r5.elapsed_ms,
                format!(
                    "dead={}, timed_out={}, status={}",
                    opts.dead_server, r5.timed_out, r5.status
                ),
                serde_json::json!({
                    "dead_server": opts.dead_server.to_string(),
                    "status": r5.status,
                    "timed_out": r5.timed_out,
                    "cancel_called": r5.cancel_called,
                    "cancel_return": r5.cancel_return,
                }),
            ));
        }
    }

    SpikeReport::from_checks("C09", "Прямой DNS-запрос (DnsQueryEx)", checks)
}

#[cfg(not(windows))]
pub fn run(_opts: &C09Options) -> SpikeReport {
    SpikeReport::from_checks(
        "C09",
        "Прямой DNS-запрос (DnsQueryEx)",
        vec![SubCheck::not_verified(
            "c09.system_existing",
            "DnsQueryEx",
            0,
            "DnsQueryEx доступен только на Windows",
            "Запустите ns-spikes.exe c09-dns на Windows 10/11 x64",
            serde_json::json!({}),
        )],
    )
}
