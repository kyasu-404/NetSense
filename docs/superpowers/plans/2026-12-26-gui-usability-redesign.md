# NetSense GUI Usability & Layout Redesign — Implementation Plan

> **For agentic workers:** Implementing inline task-by-task with strict TDD and headless egui verification.

**Goal:** Redesign NetSense GUI layout and presentation across all 4 tabs (Diagnostics, Adapters, Tools, Settings) so layouts adapt cleanly across DPI/widths and results are self-contained for system administrators.

**Architecture:** Keep `eframe`/`egui 0.38` with zero new external crates; add single-run probe helpers in `ns-checks`, Win32 local-time offset formatter in `ns-platform-windows`, and modular adaptive UI helpers/views in `ns-gui`.

**Tech Stack:** Rust 2024, `eframe`/`egui 0.38`, `windows` crate, `serde`/`serde_json`.

**Spec:** `docs/superpowers/specs/2026-12-26-gui-usability-redesign-design.md`

## Global Constraints
- Preserve existing visual palette/themes and 4 tabs; no new tabs or external crates.
- `TextWrapMode::Extend` must never overflow window boundaries; buttons wrap whole onto next lines and narrow KV rows stack vertically.
- Backward-compatible `netsense.json` (`ui_scale_pct` defaults to `100`; `phase_budgets_ms` stored in ms, edited in seconds without losing ms precision).
- Never multiply `zoom_factor` manually by Windows DPI (`native_pixels_per_point`).
- Tools tables are built exclusively from the single tool execution (zero extra network requests).

## Review Focus
1. Narrow `720×520` and wide `1280×800` viewports across all 4 tabs must have zero horizontal overflow past `screen_rect.right()` and zero mid-word broken buttons/grid keys.
2. Changing Diagnostics sidebar controls after a run finishes must not mutate the completed summary snapshot.
3. Backup DNS failure (`H10`) when primary/system DNS works must show `Предупреждение`, not `Критическая`.
4. Legacy `netsense.json` without `ui_scale_pct` must load at `100%` and non-round ms budgets (e.g. `2500 ms` / `2250 ms`) must round-trip without precision loss.
5. Clicking a hypothesis evidence item must open the corresponding check group and select/highlight that check ID.

---

### Task 1: Foundation Helpers (`ns-platform-windows`, `ns-checks`, `ns-gui/src/components.rs`)
- [ ] Add `format_iso8601_with_offset` & `format_iso8601_utc_to_local_ru` in `ns-platform-windows/src/lib.rs` with unit tests.
- [ ] Add `PingProbe`, `ping_probes`, `MtuProbe`, `path_mtu_probes` in `ns-checks/src/checks.rs` (exported in `lib.rs`); delegate `check_c06_icmp` and `check_c18_path_mtu` to them; add unit tests confirming exact single-pass probe counts.
- [ ] Refactor `primary_action_button` / `secondary_button` (auto-width from text capped to available width) + add `primary_action_button_fill`, `compact_copy_button`, `responsive_kv_row` / `responsive_kv_grid` in `ns-gui/src/components.rs`.

### Task 2: Settings Tab & UI Scale (`settings.rs`, `state.rs`, `settings_view.rs`, `main.rs`)
- [ ] Add `ui_scale_pct: u16` (default `100`, clamp `85..=150`) to `AppSettings`, apply via `ctx.set_zoom_factor` on startup and on change.
- [ ] Add `validate_phase_budgets` + seconds<->ms editor helper preserving exact ms values and checking `quick_total_ms` / `extended_total_ms` consistency; add per-group reset methods on `NetSenseApp`.
- [ ] Rebuild `settings_view.rs`: sticky `Panel::bottom` save bar, visible general/theme/scale/storage cards, collapsible `Расширенные параметры` with responsive seconds grid and control targets.
- [ ] Add unit tests for legacy config default `100%`, ms precision preservation, total budget validation, and per-group resets.

### Task 3: Diagnostics Summary, Export Menu & Self-Contained Hypothesis Cards (`state.rs`, `views/mod.rs`, `views/diag.rs`)
- [ ] Add `CompletedRunSnapshot`, `focused_check_id`, `scroll_to_focused_check` to `NetSenseApp`; capture snapshot at `start_diagnostics()` launch.
- [ ] Add `HypothesisSeverity`, `hypothesis_severity(h, doc)`, `check_summary_counts(&[CheckResult])`, `resolve_adapter_name(...)`, and `format_evidence_summary(result, interfaces)` in `views/mod.rs` with comprehensive unit tests.
- [ ] Update `diag.rs`: single unified summary block (removing duplicate green finished banner), check counts strip, compact `Экспорт ▾` menu + separate `Технический вид`, upgraded hypothesis cards with separate Severity & Confidence badges + clickable human-readable evidence that expands, highlights, and scrolls to the check.

### Task 4: Adapters Tab (`views/adapters.rs`, `state.rs`)
- [ ] Add adapter status helper (`Подключён` / `Нет связи` / `Отключён`) and IPv4-first address selector helper with unit tests.
- [ ] Update `adapters.rs`: ~37%/63% split on wide screens, compact list rows with IPv4 first + secondary IPv6 line, responsive KV details with copy buttons for IP/MAC/DNS, striped route table `Grid`, and collapsible `Технические детали` (`IfIndex`, `LUID`, `if_type`, `tunnel`).

### Task 5: Tools Tab (`views/tools.rs`, `state.rs`)
- [ ] Introduce `ToolResultPayload` (`Ping`, `Dns`, `Traceroute`, `Mtu`, `Tcp`, `Http`, `Generic`) populated directly from single-run `ping_probes`, `path_mtu_probes`, `trace_route_hops`, `check_c08`/`c09`/`c10`/`c11`.
- [ ] Rebuild `tools.rs`: compact 1–2 row input card + full-width results card with «Повторить», «Копировать результат», and structured tables per tool type.

### Task 6: Headless Layout Tests & Full Verification
- [ ] Update/add headless `egui` layout tests in `ns-gui/src/main.rs` for both `720×520` and `1280×800` across all 4 tabs (verifying zero right-edge overflow, no sidebar overlap, Export menu, hypothesis click-to-focus, adapter IPv4-first & status labels, settings zoom factor).
- [ ] Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace`.
