use std::net::Ipv4Addr;

use crate::report::{SpikeReport, SubCheck};

#[derive(Debug, Clone)]
pub struct HangCancelOptions {
    pub dead_dns: Ipv4Addr,
    pub cancel_after_ms: u64,
    pub hard_wait_ms: u64,
    pub no_external: bool,
}

#[cfg(windows)]
pub fn run(opts: &HangCancelOptions) -> SpikeReport {
    use std::io::Read;
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::Duration;

    use crate::spikes::c09_dns::run_dns_query_ex;
    use crate::spikes::winhttp_tls_pac::run_pac_async;

    let mut checks = Vec::new();

    // 1. Зависший прямой DNS-запрос + DnsCancelQuery
    if opts.no_external {
        checks.push(SubCheck::not_verified(
            "hang.dns_cancel",
            "Отмена зависшего DnsQueryEx через DnsCancelQuery",
            0,
            "Пропущено из-за --no-external",
            "Запустите без --no-external: ns-spikes.exe hang-cancel",
            serde_json::json!({ "dead_dns": opts.dead_dns.to_string() }),
        ));
    } else {
        let d = run_dns_query_ex(
            "netsense-hang-test.example",
            Some(opts.dead_dns),
            0,
            opts.hard_wait_ms,
            Some(opts.cancel_after_ms),
        );
        let cancel_ms = d.cancel_to_callback_ms.unwrap_or(u64::MAX);
        let ok = !d.timed_out && d.cancel_called && d.cancel_return == Some(0) && cancel_ms <= 1000;
        let details = serde_json::json!({
            "dead_dns": opts.dead_dns.to_string(),
            "status": d.status,
            "async_pending": d.async_pending,
            "cancel_called": d.cancel_called,
            "cancel_return": d.cancel_return,
            "cancel_to_callback_ms": d.cancel_to_callback_ms,
            "timed_out": d.timed_out,
        });
        if ok {
            checks.push(SubCheck::pass(
                "hang.dns_cancel",
                "Отмена зависшего DnsQueryEx через DnsCancelQuery",
                d.elapsed_ms,
                format!(
                    "DnsCancelQuery=0, callback через {cancel_ms} мс, status={}",
                    d.status
                ),
                details,
            ));
        } else if !d.cancel_called {
            checks.push(SubCheck::not_verified(
                "hang.dns_cancel",
                "Отмена зависшего DnsQueryEx через DnsCancelQuery",
                d.elapsed_ms,
                format!(
                    "Ответ получен раньше окна отмены ({} мс < {} мс), status={} — DnsCancelQuery не вызывался",
                    d.elapsed_ms, opts.cancel_after_ms, d.status
                ),
                format!(
                    "Активный DNS-перехватчик/VPN ответил на {} до истечения cancel_after_ms; отключите VPN или передайте недоступный IP через --dead-dns",
                    opts.dead_dns
                ),
                details,
            ));
        } else {
            checks.push(SubCheck::fail(
                "hang.dns_cancel",
                "Отмена зависшего DnsQueryEx через DnsCancelQuery",
                d.elapsed_ms,
                format!(
                    "status={}, cancel_ret={:?}, cancel_to_cb_ms={:?}, timed_out={}",
                    d.status, d.cancel_return, d.cancel_to_callback_ms, d.timed_out
                ),
                details,
            ));
        }
    }

    // 2. Локальный TCP-blackhole для PAC (работает офлайн!)
    let stop = Arc::new(AtomicBool::new(false));
    let listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(l) => l,
        Err(e) => {
            checks.push(SubCheck::fail(
                "hang.pac_stalled_local",
                "Отмена зависшего PAC на локальном blackhole-сокете",
                0,
                format!("Не удалось открыть локальный сокет: {e}"),
                serde_json::json!({ "error": e.to_string() }),
            ));
            return SpikeReport::from_checks("HANG", "Зависшие DNS и PAC, проверка отмены", checks);
        }
    };
    let port = listener.local_addr().unwrap().port();
    let _ = listener.set_nonblocking(true);
    let stop_srv = Arc::clone(&stop);
    let srv_thread = thread::spawn(move || {
        let mut held = Vec::new();
        while !stop_srv.load(Ordering::Relaxed) {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.set_nonblocking(true);
                let mut discard = [0u8; 256];
                let _ = stream.read(&mut discard);
                held.push(stream);
            }
            thread::sleep(Duration::from_millis(20));
        }
    });

    let local_pac_url = format!("http://127.0.0.1:{port}/hang.pac");
    let pac_local = run_pac_async(
        "https://example.com/",
        Some(&local_pac_url),
        false,
        Some(opts.cancel_after_ms),
        opts.hard_wait_ms,
    );
    stop.store(true, Ordering::Relaxed);
    let _ = srv_thread.join();

    let close_ms = pac_local.close_handle_ms.unwrap_or(u64::MAX);
    let cb_ms = pac_local.close_to_closing_cb_ms.unwrap_or(u64::MAX);
    let local_ok = !pac_local.timed_out && close_ms <= 1000 && cb_ms <= 1000;
    let local_details = serde_json::json!({
        "pac_url": local_pac_url,
        "resolve_started": pac_local.resolve_started,
        "start_error": pac_local.start_error,
        "completed_before_cancel": pac_local.completed_before_cancel,
        "callback_status": pac_local.callback_status,
        "close_handle_ms": pac_local.close_handle_ms,
        "close_to_closing_cb_ms": pac_local.close_to_closing_cb_ms,
        "timed_out": pac_local.timed_out,
    });
    if local_ok {
        checks.push(SubCheck::pass(
            "hang.pac_stalled_local",
            "Отмена зависшего PAC на локальном blackhole-сокете",
            pac_local.elapsed_ms,
            format!("WinHttpCloseHandle={close_ms} мс, HANDLE_CLOSING через {cb_ms} мс"),
            local_details,
        ));
    } else if !pac_local.resolve_started {
        checks.push(SubCheck::fail(
            "hang.pac_stalled_local",
            "Отмена зависшего PAC на локальном blackhole-сокете",
            pac_local.elapsed_ms,
            format!(
                "PAC resolver не стартовал (start_error={:?})",
                pac_local.start_error
            ),
            local_details,
        ));
    } else {
        checks.push(SubCheck::fail(
            "hang.pac_stalled_local",
            "Отмена зависшего PAC на локальном blackhole-сокете",
            pac_local.elapsed_ms,
            format!(
                "Превышен лимит 1000 мс: close={close_ms} мс, HANDLE_CLOSING={:?} мс, timed_out={}",
                pac_local.close_to_closing_cb_ms, pac_local.timed_out
            ),
            local_details,
        ));
    }

    // 3. PAC на blackhole IP (TCP SYN timeout)
    if opts.no_external {
        checks.push(SubCheck::not_verified(
            "hang.pac_blackhole_ip",
            "Отмена зависшего PAC на blackhole IP (192.0.2.1)",
            0,
            "Пропущено из-за --no-external",
            "Запустите без --no-external: ns-spikes.exe hang-cancel",
            serde_json::json!({ "dead_ip": opts.dead_dns.to_string() }),
        ));
    } else {
        let bh_url = format!("http://{}/hang.pac", opts.dead_dns);
        let pac_bh = run_pac_async(
            "https://example.com/",
            Some(&bh_url),
            false,
            Some(opts.cancel_after_ms),
            opts.hard_wait_ms,
        );
        let close_ms = pac_bh.close_handle_ms.unwrap_or(u64::MAX);
        let cb_ms = pac_bh.close_to_closing_cb_ms.unwrap_or(u64::MAX);
        let bh_ok = !pac_bh.timed_out && close_ms <= 1000 && cb_ms <= 1000;
        let bh_details = serde_json::json!({
            "pac_url": bh_url,
            "resolve_started": pac_bh.resolve_started,
            "start_error": pac_bh.start_error,
            "completed_before_cancel": pac_bh.completed_before_cancel,
            "callback_status": pac_bh.callback_status,
            "close_handle_ms": pac_bh.close_handle_ms,
            "close_to_closing_cb_ms": pac_bh.close_to_closing_cb_ms,
            "timed_out": pac_bh.timed_out,
        });
        if bh_ok {
            checks.push(SubCheck::pass(
                "hang.pac_blackhole_ip",
                "Отмена зависшего PAC на blackhole IP (192.0.2.1)",
                pac_bh.elapsed_ms,
                format!("WinHttpCloseHandle={close_ms} мс, HANDLE_CLOSING через {cb_ms} мс"),
                bh_details,
            ));
        } else {
            checks.push(SubCheck::fail(
                "hang.pac_blackhole_ip",
                "Отмена зависшего PAC на blackhole IP (192.0.2.1)",
                pac_bh.elapsed_ms,
                format!(
                    "Превышен лимит 1000 мс: close={close_ms} мс, HANDLE_CLOSING={:?} мс, timed_out={}",
                    pac_bh.close_to_closing_cb_ms, pac_bh.timed_out
                ),
                bh_details,
            ));
        }
    }

    SpikeReport::from_checks("HANG", "Зависшие DNS и PAC, проверка отмены", checks)
}

#[cfg(not(windows))]
pub fn run(_opts: &HangCancelOptions) -> SpikeReport {
    SpikeReport::from_checks(
        "HANG",
        "Зависшие DNS и PAC, проверка отмены",
        vec![SubCheck::not_verified(
            "hang.dns_cancel",
            "Отмена DNS/PAC",
            0,
            "Пробник доступен только на Windows",
            "Запустите ns-spikes.exe hang-cancel на Windows 10/11 x64",
            serde_json::json!({}),
        )],
    )
}
