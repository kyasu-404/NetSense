# NetSense GUI Usability & Layout Redesign — Design Spec

**Date:** 2026-12-26  
**Scope:** `ns-gui` (with minimal non-breaking helpers in `ns-checks` and `ns-platform-windows`)

## Goals
1. Eliminate mid-word wrapping and cramped button sizing across DPI scales without overflowing window boundaries.
2. Make the Diagnostics tab result-first: one unified summary block with snapshot parameters from run launch, local time, duration, check counters, and a compact Export menu.
3. Make Hypothesis cards self-contained for system administrators: separate Severity (based on task impact) and Confidence badges, human-readable evidence with resolved adapter names/IPs/MTU values, and click-to-jump to the underlying check.
4. Improve Adapters tab readability: ~37%/63% list/detail split, IPv4-first list entries, Russian status labels, copy actions for IP/MAC/DNS, tabular routes, and collapsible technical IDs.
5. Make Tools compact at the top and full-width tabular below (Ping, DNS, Traceroute, Path MTU, TCP, HTTP), built strictly from the single tool run without extra network requests, plus Repeat and Copy buttons.
6. Reorganize Settings: basic settings visible, timeouts (in seconds preserving ms precision and validating total limits) and control targets under collapsible Advanced section, per-group resets, sticky bottom save bar, and persisted UI scale (`85%–150%`, default `100%` for legacy configs, applied via `egui::Context::set_zoom_factor` without manual Windows DPI multiplication).

## Non-Goals
- No visual restyling (keep existing palette, spacing scale, dark/light themes).
- No new top-level tabs.
- No new external crates (`chrono`, `egui_extras`) and no breaking changes to JSON report schema (`ReportDocument`) or `netsense.json` backward compatibility.

## Approaches Considered
- **Approach A (Selected):** In-place `ns-gui` refactor on `eframe`/`egui 0.38` + single-pass `ping_probes` / `path_mtu_probes` helpers in `ns-checks` + Win32 local-offset formatter in `ns-platform-windows`. Zero new crates, preserves portable binary size and 100% compatibility with existing fixtures and `netsense.json`.
- **Approach B (Rejected):** Adding `egui_extras` + `chrono` + adding `severity` directly into `ns-model::Hypothesis`. Increases binary size/dependencies and modifies report/fixture schemas unnecessarily.

## Detailed Design

### 1. Responsiveness & Adaptive Primitives (`components.rs`)
- Buttons compute width from label text (`Button::wrap_mode(TextWrapMode::Extend)`), bounded by `ui.available_width()` so buttons never wrap mid-word and never overflow the window. Toolbars use `horizontal_wrapped` to wrap whole buttons onto the next row.
- Key-value pairs use a `responsive_kv_grid` helper:
  - When `available_width >= threshold`, render a 2-column `egui::Grid` with non-wrapping key labels (`Label::new(...).extend()`) and `min_col_width` sized to fit keys cleanly while values wrap inside remaining width.
  - When `available_width < threshold`, render label above value vertically so narrow screens never break labels mid-word or overflow horizontally.

### 2. Diagnostics Tab (`diag.rs`, `state.rs`, `views/mod.rs`)
- **Launch snapshot (`CompletedRunSnapshot`):** Captured inside `start_diagnostics()` at launch (scenario, mode, `no_external`, selected adapter LUID + display name, target, launch `Instant`). On completion, records `duration_ms` and local formatted timestamp (`DD.MM.YYYY HH:MM:SS`). Later changes to sidebar controls never mutate the displayed summary of a completed run.
- **Single Summary Block:** Remove the separate green `"Диагностика завершена."` toast banner above the status callout. Show one summary block with: overall status, reach/targets, local time, duration, completed-run parameters (scenario, adapter, mode, external checks enabled/disabled), and compact check counters (`✓ успешно`, `⚠ предупреждения`, `✕ ошибки`, `— пропущено`).
- **Export Menu:** Replace wide save/format/copy/preview/anonymize toolbar with a compact `Экспорт ▾` menu button (containing «Обезличить» checkbox, Save TXT/HTML/JSON/Запись actions, «Копировать TXT», «Предпросмотр обезличивания…») while keeping the «Технический вид» toggle directly visible alongside it.

### 3. Hypothesis Cards (`diag.rs`, `views/mod.rs`)
- **Severity vs Confidence:**
  - `HypothesisSeverity` (`Критическая` / `Важная` / `Предупреждение` / `Справочно`) computed from actual task impact using `h.affects_task`, `h.layer`, `h.id`, `doc.status`, `doc.reach`, and `doc.results` (e.g., `H10` backup DNS failure when system DNS `C08` or another `C09` succeeded → `Предупреждение`, not `Критическая`; `H19` → `Справочно`).
  - Confidence badge rendered separately (`Уверенность: высокая / средняя / низкая`) in neutral/non-error tone.
- **Self-contained Evidence & Click-to-Jump:**
  - Pass `&doc.results` and `&doc.interfaces` (plus fallback `&app.adapters`) into hypothesis card rendering.
  - Resolve LUIDs to adapter friendly names (never raw hex LUID as primary text; hex LUID shown only in technical mode).
  - Format each evidence `ResultId` into a concise Russian admin description (e.g., MTU measured vs interface MTU, DNS server IP + outcome, HTTP status/TLS error, gateway/route details).
  - Clicking an evidence entry sets `app.focused_check_id = Some(id)` and `app.scroll_to_focused_check = true`, expanding that check's group header, highlighting the check card, and scrolling it into view (`scroll_to_me`).

### 4. Adapters Tab (`adapters.rs`)
- Split on wide viewports (`>= 760 px`): ~37% list (`clamp(260, 420)`) / ~63% detail panel; stacked vertically on narrow viewports.
- List rows: compact cards displaying Russian status badge (`✓ Подключён`, `✕ Нет связи` / `⚠ Нет связи`, `— Отключён` from `(admin_up, oper_up, media_up)`), IPv4 first (non-APIPA preferred), IPv6 on a secondary line if IPv4 is also present (or primary if IPv6-only).
- Details: responsive key-value layout, explicit copy buttons for IP, MAC, and DNS (with feedback), striped `Grid` route table (`Назначение` | `Шлюз` | `Метрика`), and collapsible `Технические детали` (`IfIndex`, `LUID`, `if_type`, `tunnel`).

### 5. Tools Tab (`tools.rs`, `state.rs`, `ns-checks/src/checks.rs`)
- Single-run probe helpers in `ns-checks`: `ping_probes(...) -> (CheckResult, Vec<PingProbe>)` and `path_mtu_probes(...) -> (CheckResult, Vec<MtuProbe>)`; `check_c06_icmp` and `check_c18_path_mtu` delegate to them. `trace_route_hops` already returns `(CheckResult, Vec<TraceHop>)`. Zero extra network requests.
- Compact input card (1–2 rows) above full-width results card with «Повторить» and «Копировать результат» buttons and structured tables for Ping, DNS, Traceroute, Path MTU, TCP, and HTTP.

### 6. Settings Tab (`settings.rs`, `settings_view.rs`, `state.rs`, `main.rs`)
- `AppSettings::ui_scale_pct: u16` (default `100`, clamped `85..=150`, `#[serde(default)]` for old configs), applied via `ctx.set_zoom_factor(ui_scale_pct as f32 / 100.0)` without multiplying by Windows DPI.
- Main visible sections: Theme & UI scale, Default diagnostic options (with per-group reset), Settings file & GPU adapter info.
- Collapsible «Расширенные параметры» (collapsed by default):
  - Phase budgets edited in **seconds** while preserving exact millisecond values in `phase_budgets_ms` and validating total budgets (`quick_total_ms`, `extended_total_ms`) against stage budgets + per-group reset.
  - Control targets + per-group reset.
- Sticky bottom bar (`egui::Panel::bottom`) with «Сохранить настройки», «Выбрать папку…», and «Сбросить всё».
