# NetSense — ручные и непроверенные проверки (`docs/MANUAL_TESTS.md`)

Все проверки ниже нельзя было достоверно подтвердить в текущей среде. Они **не** считаются пройденными (`NOT_VERIFIED`).

Выполнять на тестовой VM или выделенной сети; не воспроизводить отказы на рабочей машине.

## Чек-лист этапа M0 (`ns-spikes.exe`)

| ID | Проверка | Команда / как проверить | Ожидаемый результат | Статус |
|---|---|---|---|---|
| M0-01 | `C03`: отключённый адаптер (`CM_PROB_DISABLED`) | Выключить тестовый адаптер в «Сетевых подключениях» (`ncpa.cpl`), затем `ns-spikes.exe c03-adapters` | `c03.disabled_adapter_visible` = `PASS`, адаптер есть в списке `disabled` | `NOT_VERIFIED` |
| M0-02 | `C03`: неисправный адаптер (`CM_PROB_* != DISABLED`) | Смоделировать ошибку устройства/драйвера на VM, затем `ns-spikes.exe c03-adapters` | `c03.faulty_adapter_visible` = `PASS`, код `problem_code` зафиксирован | `NOT_VERIFIED` |
| M0-03 | `C09`: системный `NXDOMAIN` без TUN-перехвата | Отключить VPN (`happ-xray`) и выполнить `ns-spikes.exe c09-dns` | `c09.system_nxdomain` = `PASS` (`status=9003`), `c09.direct_dead_server` уходит в тайм-аут/отмену, а не в `status=0` | `NOT_VERIFIED` |
| M0-04 | `HANG`: реальная отмена зависшего `DnsQueryEx` на недоступный IP | Отключить VPN и выполнить `ns-spikes.exe hang-cancel --dead-dns 192.0.2.1` | `hang.dns_cancel` = `PASS` (`DnsCancelQuery=0`, callback ≤ `1000 мс`) | `NOT_VERIFIED` |
| M0-05 | `WINHTTP`: живой PAC / WPAD | На машине/сети с PAC или тестовым HTTP-сервером PAC: `ns-spikes.exe winhttp-tls-pac --pac-url http://.../proxy.pac` | `winhttp.pac_resolve` = `PASS`, `entries` содержат прокси/bypass | `NOT_VERIFIED` |
| M0-06 | `WINHTTP`: прокси с авторизацией (`407`) | Прогнать против тестового прокси с Basic/NTLM (убедиться, что автологон отключён) | Получен `407` без отправки учётных данных Windows | `NOT_VERIFIED` |
| M0-07 | `WINHTTP`: повтор `expired.badssl.com` и `self-signed.badssl.com` без нестабильности VPN | `ns-spikes.exe winhttp-tls-pac` | Все 3 проверки `badssl.com` стабильно `PASS` с `err=12175` и `cert_on_fail=true` (в JSON-прогоне M0 два хоста временно дали `12029`) | `NOT_VERIFIED` (нестабильно через VPN) |
| M0-08 | `HANG`: зависший PAC-URL на молчащем сервере без VPN | Отключить VPN и выполнить `ns-spikes.exe hang-cancel --dead-dns 192.0.2.1` | `hang.pac_blackhole_ip` = `PASS` (`WinHttpCloseHandle` и `HANDLE_CLOSING` ≤ `1000 мс`) | `NOT_VERIFIED` (под VPN пришёл быстрый `REQUEST_ERROR`) |
| M0-09 | `WGPU`: окно `eframe/wgpu` на VM без видеодрайвера | На чистой Windows VM без GPU-драйвера: `ns-spikes.exe wgpu-gui --window --force-software` и без флага | Окно открывается, кириллица читаема (проверяется визуально человеком) | `NOT_VERIFIED` |
| M0-10 | `WGPU`: окно `eframe/wgpu` по RDP | Подключиться по RDP и запустить `ns-spikes.exe wgpu-gui --window` | Окно открывается и корректно отрисовывается по RDP | `NOT_VERIFIED` |
| M0-11 | `WGPU`: fallback `MessageBoxW` | `ns-spikes.exe wgpu-gui --test-messagebox` | Появляется диалог с причиной ошибки и советом использовать `netsense-cli.exe` | `NOT_VERIFIED` |
| M0-12 | Окружение: чистая Windows 10 и Windows 11 x64 | Запустить `ns-spikes.exe run-all` под обычным пользователем (без админа) и с read-only носителя (USB/ISO) | Запуск без запроса VC++ Redistributable и без прав администратора | `NOT_VERIFIED` |
| M0-13 | Локализация: русская и английская Windows | Запустить `ns-spikes.exe run-all --format json --out report.json` на RU и EN сборках Windows | Коды API и структура отчёта не зависят от языка ОС | `NOT_VERIFIED` |

## Проверка визуального рендера (для человека)
Запуск `ns-spikes.exe wgpu-gui --window --auto-close-ms 1500` и `--force-software --auto-close-ms 1500` проверил отсутствие ошибок инициализации и штатное закрытие с exit code `0`, но **визуальная читаемость кириллицы** должна быть проверена человеком вручную (без `--auto-close-ms`).

## Чек-лист этапа M3 (`netsense-cli.exe` / ядро 0.1)

| ID | Проверка | Команда / как проверить | Ожидаемый результат | Статус |
|---|---|---|---|---|
| M3-01 | Прокси, PAC и авторизация HTTP `407` | В корпоративной сети или с локальным тестовым прокси (PAC / Basic / NTLM): `netsense-cli.exe diag --scenario internet --technical` | `C07` видит PAC/прокси, `C11` получает `407` без отправки учётных данных Windows (`AUTOLOGON_SECURITY_LEVEL_HIGH`) | `NOT_VERIFIED` |
| M3-02 | Отмена по `Ctrl+C` в реальном прогоне | Запустить `netsense-cli.exe diag --scenario internet` с медленным/недоступным ресурсом (или без VPN) и нажать `Ctrl+C` во время выполнения | Завершение ≤ `1 с`, частичный отчёт с пометкой отмены, без зависших потоков | `NOT_VERIFIED` |
| M3-03 | Сбор обезличенных `--record` фикстур реальных отказов | На тестовых ПК/VM (выдернутый кабель, выключенный DHCP, неверный DNS, конфликт VPN, captive portal): `netsense-cli.exe diag --scenario ... --record case.json --anonymize` | Анонимизированные записи проверены вручную на отсутствие ПДн и добавлены в `fixtures/` до этапа M5 | `NOT_VERIFIED` |
| M3-04 | Linux `cargo test` для переносимых крейтов (включая `ns-report`) | Запустить `cargo test -p ns-model -p ns-platform -p ns-checks -p ns-runner -p ns-analysis -p ns-report` на Ubuntu CI (этап M7) | Все тесты зелёные (в локальном WSL2 Debian не установлен `cargo`) | `NOT_VERIFIED` |

## Чек-лист этапа M4 (HTML-отчёт и предпросмотр обезличивания)

| ID | Проверка | Команда / как проверить | Ожидаемый результат | Статус |
|---|---|---|---|---|
| M4-01 | Визуальная проверка офлайн HTML-отчёта и предпросмотра обезличивания | `netsense-cli.exe diag --scenario internet --format html --out report.html` и `--preview-anonymize --format html --out preview.html`, открыть в Edge/Chrome без сети | Корректная кириллица, светлая и тёмная темы, читаемая печать (`Ctrl+P`), раскрытие `<details>` без JS, отсутствие внешних запросов в DevTools Network, понятная таблица замен в предпросмотре | `NOT_VERIFIED` |

## Предстоящие ручные проверки из раздела 14 (этапы M5–M6)
- Wi-Fi на Windows 11 24H2+ с включённым и выключенным разрешением на расположение (C14, M6).
- Проверка GUI `eframe`/`wgpu` (M5).

