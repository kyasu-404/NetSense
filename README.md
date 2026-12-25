# NetSense

Портативная утилита диагностики сети для **Windows 10 / 11 x64** на Rust (`edition 2024`, статический CRT).

NetSense поэтапно проверяет сетевой стек (адаптеры, адреса, маршруты, шлюз, прокси/PAC, DNS, TCP, HTTP(S)/TLS, NCSI, Wi-Fi, службы, журнал событий, счётчики ошибок, Path MTU, трассировку и контроллер домена), формирует объяснимые гипотезы `H01`–`H23` с уровнями уверенности и основаниями и позволяет безопасно экспортировать обезличенный отчёт.

> **Текущая версия:** `0.1.0` (предрелизная сборка; тег `v1.0.0` планируется после прохождения человеком чек-листа [docs/MANUAL_TESTS.md](docs/MANUAL_TESTS.md)).

## Гарантии и ограничения безопасности
- Работает **без прав администратора** и с носителей **только для чтения** (при невозможности записи `netsense.json` настройки держатся в памяти, можно выбрать другую папку).
- **Не изменяет** настройки Windows, реестр, маршруты, DNS, прокси или брандмауэр.
- **Не отправляет телеметрию**, отчёт сохраняется или копируется только по действию пользователя.
- **Не отключает проверку TLS-сертификатов**, не отправляет учётные данные Windows (`401`/`407`), cookies или пароли; не читает пароли Wi-Fi.
- **Не вызывает** системные shell-утилиты (`ipconfig`, `netsh`, `ping`, `tracert` и т. д.) — только Windows API и `socket2`.

## Состав поставки
- **`netsense.exe`** — графический интерфейс (`eframe` / `egui` / `wgpu` с fallback на WARP; светлая, тёмная и системная темы; вкладки «Диагностика», «Адаптеры», «Инструменты», «Настройки»).
- **`netsense-cli.exe`** — компактная консольная утилита без графических зависимостей для автоматизации, headless-среды и `record`/`replay`.

> **Важно про Windows SmartScreen и `.sha256`:** контрольная сумма SHA-256 (`*.sha256` / `SHA256SUMS.txt`) подтверждает целостность скачанного файла, но **не заменяет цифровую подпись**. Неподписанный EXE может вызвать предупреждение Windows SmartScreen.

## Быстрый старт (CLI)

```powershell
# Инвентаризация адаптеров, отключённых устройств (C03) и маршрутов (C04)
.\netsense-cli.exe adapters
.\netsense-cli.exe adapters --format json

# Быстрая диагностика (лимит 30 с) с обезличиванием
.\netsense-cli.exe diag --scenario internet --anonymize

# Диагностика конкретного ресурса с сохранением HTML-отчёта и записи replay
.\netsense-cli.exe diag --scenario resource --target https://example.com/ --format html --out report.html --record case.json --anonymize

# Предпросмотр замен обезличивания (TXT, JSON или HTML)
.\netsense-cli.exe diag --scenario internet --preview-anonymize --format html --out preview.html

# Расширенная диагностика (C14–C20, лимит 120 с)
.\netsense-cli.exe diag --scenario internet --extended --technical

# Диагностика без внешних проверок (включая отключение PAC-запросов)
.\netsense-cli.exe diag --scenario internet --no-external

# Воспроизведение ранее сохранённой записи без обращения к сети
.\netsense-cli.exe replay fixtures\T01\record.json --format txt --technical
```

**Коды выхода `netsense-cli.exe`:**
- `0` — доступность подтверждена
- `1` — обнаружены проблемы
- `2` — недостаточно данных (включая `--no-external`, отмену или `\\SERVER\SHARE`)
- `3` — неверные аргументы / ошибка формата записи
- `4` — внутренняя ошибка ввода-вывода / ОС

## Отчёты и конфиденциальность
- Форматы: **TXT**, **JSON**, самодостаточный **HTML** (без JavaScript, без внешних ресурсов, строгая CSP, светлая/тёмная темы, экранирование всех полей). Все три строятся из одной модели `ReportDocument`.
- **Обезличивание** (`--anonymize`, `--preview-anonymize`) работает по типам значений (`SensitiveIp`, `MacAddr`, `HostName`, `UrlValue`, `Ssid`, `UserName`, `FilePath`), а не по списку полей. IP-адреса преобразуются с сохранением диапазонов (`10/8`, `172.16/12`, `192.168/16`, `100.64/10`, `fc00::/7`, `fe80::/10`), loopback, APIPA, multicast, тестовых целей по умолчанию и общих префиксов. Свободный текст ошибок и имена адаптеров заменяются на коды/типы.
- Структура сети остаётся видна, поэтому **абсолютная анонимность не гарантируется**.

## Фактические замеры (`v0.1.0`, Windows 10.0.19045 x64)

| Артефакт / команда | Размер / время | Зависимости CRT |
|---|---:|---|
| `netsense-cli.exe` (release, stripped, `+crt-static`) | `2 929 152 Б` (`2,79 МиБ`) | 0 динамических CRT, 18 системных DLL |
| `netsense.exe` (release, stripped, `+crt-static`) | `16 751 104 Б` (`15,98 МиБ`) | 0 динамических CRT, 29 системных DLL |
| `netsense-cli.exe --version` | `37 мс` | — |
| `netsense-cli.exe adapters --format json` | `51 мс` | — |
| `netsense-cli.exe diag --scenario internet --anonymize` (Quick, лимит 30 с) | `446 мс` | — |
| `netsense-cli.exe diag --scenario internet --extended --anonymize` (Extended, лимит 120 с) | `4 071 мс` | — |
| `netsense.exe --auto-close-ms 1500` (инициализация окна + 1 500 мс удержания + выход) | `3 220 мс` (exit `0`) | — |
| `netsense-cli.exe replay fixtures\T01\record.json` | exit `0` | — |

> Времена `diag` зависят от текущей сети (прокси, VPN, тайм-ауты узлов); выше приведены фактические измерения на тестовой машине с активным туннелем.

## Проверки и правила
- **`C01`–`C13` (базовый режим):** адаптеры (`GetAdaptersAddresses`), состояние/счётчики (`GetIfEntry2`), отключённые/неисправные устройства (`SetupAPI`/`CfgMgr32`), маршруты (`GetIpForwardTable2`, `GetBestRoute2`), соседи ARP/NDP (`GetIpNetTable2`), ICMP (`IcmpSendEcho2Ex`/`Icmp6SendEcho2`), прокси/PAC (`WinHTTP`), системный/прямой DNS (`DnsQueryEx`), TCP (`socket2`), HTTP(S)/TLS (`WinHTTP`), NCSI (`INetworkListManager`), расхождение часов (`Date`).
- **`C14`–`C20` (расширенный режим):** Wi-Fi (`wlanapi` с оговоркой про Windows 11 24H2+ Location), службы (read-only SCM), журнал событий за 30 минут (EventID, без зависимости от языка ОС), дельта счётчиков ошибок (3 с), двоичный поиск Path MTU, трассировка (`ICMP` + `TTL`), контроллер домена (`NetGetJoinInformation`, `DsGetDcNameW`, TCP `389/88/445`).
- **Гипотезы `H01`–`H23`:** трёхзначная логика `Tri` (Kleene), строгая привязка к фактическому интерфейсу (`path.iface`), блокировка следствий по слоям, покрытие тестами на фикстурах `T01`–`T36` и матрице по 3 случая на каждое правило.

## Архитектура workspace

| Крейт | Назначение | `unsafe` |
|---|---|---|
| `crates/ns-model` | Типы, `Tri`, чувствительные обёртки, `TargetSpec`, `MsgKey` (RU) | `#![forbid(unsafe_code)]` |
| `crates/ns-platform` | Трейт `Platform`, `EgressPolicy`, `Record`/`Replay` (схема v1), `NonCancellablePool` | `#![forbid(unsafe_code)]` |
| `crates/ns-checks` | Логика проверок `C01`–`C20`, `trace_route_hops`, `compute_reach_level` | `#![forbid(unsafe_code)]` |
| `crates/ns-runner` | Планировщик фаз `P0`–`P4` и `extended`, лимиты, `catch_unwind` | `#![forbid(unsafe_code)]` |
| `crates/ns-analysis` | Вычисление фактов и правил `H01`–`H23` | `#![forbid(unsafe_code)]` |
| `crates/ns-report` | Единая модель отчёта, TXT/JSON/HTML, обезличивание и предпросмотр | `#![forbid(unsafe_code)]` |
| `crates/ns-platform-windows` | Реализация Windows API для `C01`–`C20`, `Ctrl+C`, `MessageBoxW` | разрешён |
| `crates/ns-app` | `netsense-cli.exe` | `#![forbid(unsafe_code)]` |
| `crates/ns-gui` | `netsense.exe` (`eframe` / `egui` / `wgpu`, `theme.rs`, `components.rs`) | `#![forbid(unsafe_code)]` |
| `crates/ns-spikes` | Воспроизводимые пробники рисков M0 и встроенный PE32+ проверщик `+crt-static` | разрешён |

Переносимые крейты (`ns-model`, `ns-platform`, `ns-checks`, `ns-runner`, `ns-analysis`, `ns-report`) тестируются на **Ubuntu** в GitHub Actions CI.

## Сборка, тестирование и упаковка релиза

```powershell
# Проверка форматирования, линтера и всех тестов (62/62)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Release-сборка для Windows x64 (статический CRT задан в .cargo/config.toml)
cargo build --release -p ns-app -p ns-gui -p ns-spikes

# Проверка отсутствия динамического CRT
.\target\release\ns-spikes.exe crt-static --binary .\target\release\netsense-cli.exe --format txt
.\target\release\ns-spikes.exe crt-static --binary .\target\release\netsense.exe --format txt

# Упаковка релиза с ZIP и SHA-256
.\scripts\package-release.ps1
```

## Документация
- [docs/SPEC.md](docs/SPEC.md) — уточнения к спецификации v0.3 → v0.3.1
- [docs/DECISIONS.md](docs/DECISIONS.md) — журнал проектных решений (`D001`–`D007`)
- [docs/SPIKES.md](docs/SPIKES.md) — результаты воспроизводимых пробников Windows API (M0)
- [docs/MANUAL_TESTS.md](docs/MANUAL_TESTS.md) — чек-лист ручных и непроверенных проверок (`NOT_VERIFIED`)

## Лицензия
Распространяется под лицензией [MIT](LICENSE).
