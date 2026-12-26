# NetSense — P1/P2 Fixes Design

**Date:** 2026-12-26
**Status:** Approved

## Intent & Why

Fix 5 high-priority (P1) and 8 important (P2) correctness, memory-safety, privacy, IPv6, replay, GUI settings, and CI issues discovered during audit of NetSense v0.1.0, without breaking the portable crate architecture (`#![forbid(unsafe_code)]`), JSON `schema_version = 1` compatibility, or zero-admin/read-only Windows constraints.

## Goals

1. **P1.1 (WinHTTP async memory safety):** Eliminate use-after-free risk in `winhttp::http_get` when body read is cancelled or times out before `WINHTTP_CALLBACK_STATUS_READ_COMPLETE` / `WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING`.
2. **P1.2 (Selected adapter truth):** Separate PC-wide reachability (`reach`) from selected-adapter reachability (`adapter_reach`), stop fabricating `path.iface` in ICMP/TCP/checks, respect IPv6 family and `sin6_scope_id`, and never mark a selected adapter `Confirmed` (green) on unverified or cross-adapter paths.
3. **P1.3 (`no_external` & proxy/PAC):** Route all active C20 DNS/TCP probes through `Platform` + `EgressPolicy`, validate `HttpRequest.via_proxy` in `EgressPolicy::http_get`, evaluate PAC per URL, and honor `proxy_bypass` rules.
4. **P1.4 (Complete anonymization):** Anonymize `Scope::via` (and `ProxyConfig.proxy_bypass`, `DomainController.dc_address`), preserve verbatim only exact built-in control URLs (anonymizing custom paths/queries even on default control hosts), and verify zero canary leakage in JSON/HTML/TXT/recording.
5. **P1.5 (Hung DNS vs IP reachability):** Run DNS queries and independent numeric-IP TCP probes in parallel with separate budgets in P2 so hung DNS never starves numeric-IP TCP checks.
6. **P2.1 (Domain target route):** Query target route (`c04_target`) to resolved target IP(s) separately from control route (`c04_primary`) and use target route for target-scoped rules.
7. **P2.2 (IPv6 & multi-address):** Query `AAAA` alongside `A` in DNS checks, retain and probe multiple resolved addresses across IPv4/IPv6, and set HTTP connection family from actual connected IP rather than `"ipv6."` substring heuristic.
8. **P2.3 (Per-rule hypothesis justification):** Bind `evidence`, `contradictions`, and `missing` to the concrete predicates of each rule H01–H23 instead of sharing one global `evidence_ids` list.
9. **P2.4 (Mixed DNS):** Compute `all_dns_servers_external` as "every configured DNS server is outside private/local subnets" (with at least one server), preventing H08 from falsely suppressing H09 on mixed local+external DNS configs.
10. **P2.5 (Record/replay parity):** Preserve corporate NCSI override match semantics when anonymizing recordings, persist mid-run cancellation in `RecordingFile` and reproduce it on replay, and remove `!platform.is_replay()` divergence in C18 Path MTU (and C19 trace).
11. **P2.6 (Control HTTPS scheme):** Require `https://` strictly for control HTTPS URLs both in `ns-gui` settings and in `check_c11_http`.
12. **P2.7 (Persistent custom settings folder):** Keep portable `netsense.json` next to the EXE by default, persist a user-selected directory pointer in `%APPDATA%\NetSense\settings_location.txt` (with fallback `%APPDATA%\NetSense\netsense.json`), and restore it across restarts.
13. **P2.8 (CI CRT linkage check):** Check `$LASTEXITCODE` after each `ns-spikes.exe crt-static` invocation in `.github/workflows/ci.yml`.

## Non-Goals & Anti-Goals

- Do not bump `REPORT_SCHEMA_VERSION` or `RECORD_SCHEMA_VERSION` (all additions use `#[serde(default)]`).
- Do not write to the Windows Registry or modify Windows network settings.
- Do not add `unsafe` to portable crates (`ns-model`, `ns-platform`, `ns-checks`, `ns-runner`, `ns-analysis`, `ns-report`).
- Do not add new third-party dependencies.

## Approaches Considered

- **Chosen approach (in-place compatible evolution):** Keep `schema_version = 1` with additive `#[serde(default)]` fields (`adapter_reach`, `cancelled`, `dc_address`, `proxy_bypass`), split platform discovery from active probes for C20, store WinHTTP read buffers in `Arc<HttpCtx>`, persist custom GUI settings path via `%APPDATA%\NetSense\settings_location.txt`, and regenerate `fixtures/T01..T36` to include `AAAA`, target routes, and per-URL PAC.
- **Rejected alternatives:**
  - *Bumping schema_version = 2 / replacing `reach` with a struct:* breaks existing report/replay JSON consumers unnecessarily.
  - *Storing GUI settings path in Windows Registry:* conflicts with NetSense's portable, zero-registry philosophy.
  - *Keeping `!platform.is_replay()` workarounds in C18:* causes live and replayed diagnostics to produce different `max_ok` values.

## Key Design Decisions

- **WinHTTP buffer ownership:** `HttpCtx` holds the in-flight heap buffer (`Option<Box<[u8]>>`), only read/reclaimed after `READ_COMPLETE` sets `bytes_read`; on timeout/cancel, the buffer remains owned by `HttpCtx` until `WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING` drops `Arc::from_raw(dwcontext)`.
- **Reachability split:** `compute_reach_levels(results, target, selected_adapter) -> ReachLevels { host, selected_adapter }`. `DiagnosisReport` and `ReportDocument` carry `reach` (PC-wide) and `adapter_reach: Option<ReachLevel>`. When `selected_adapter.is_some()`, `is_confirmed` uses `adapter_reach` and never returns `Confirmed` when the path is unverified.
- **C20 & EgressPolicy:** `WindowsPlatform::system_info(DomainController)` returns `dc_address` with `dc_tcp_ok: None`; `check_c20_domain_controller` resolves DNS and probes ports `389/88/445` through `Platform` (hence `EgressPolicy` and `RecordingPlatform`). `EgressPolicy::http_get` validates both `req.url` and `req.via_proxy` host.
- **Settings persistence:** `SettingsStore::load_default()` checks `%APPDATA%\NetSense\settings_location.txt` first (if it points to an existing file), then `<exe_dir>/netsense.json`, then `%APPDATA%\NetSense\netsense.json` fallback. `set_directory(dir)` writes the pointer when `dir != exe_dir` and removes it when switching back to `exe_dir`.
