# NetSense — результаты пробников этапа M0 (`docs/SPIKES.md`)

**Статус этапа M0:** выполнены воспроизводимые пробники всех 7 рисков, выявлено одно важное расхождение со спецификацией v0.3 по `DnsQueryEx` (требует решения человека перед переходом к M1 — правило 4 раздела 0).

## 1. Окружение прогона

- **Дата:** 2026-12-24
- **ОС:** Windows 10.0.19045 (`x86_64`)
- **Тулчейн:** `rustc 1.100.1 (20ddd0171 2026-11-25)`, `cargo 1.100.1 (3acc79c0c 2026-11-05)`, target `x86_64-pc-windows-msvc` с `+crt-static`
- **Инструмент:** `ns-spikes v0.0.1` (`target\release\ns-spikes.exe`)
- **Размер release-EXE (`strip = true`, `+crt-static`):** `15 869 440` байт (`15.13` МиБ)
- **Активные сетевые интерфейсы во время прогона:**
  1. `happ-xray` (`Happ Tunnel`, Wintun, `if_index=7`, IPv4 `172.19.0.1`, шлюз `0.0.0.0`, DNS `172.19.0.2`) — активный VPN-туннель с перехватом DNS/трафика.
  2. `Ethernet` (`Realtek PCIe GbE Family Controller`, `if_index=4`, IPv4 `10.0.0.67`, шлюз `192.168.6.1`, DNS `8.8.8.8`) — прямой канал без внешнего доступа в обход VPN (TCP `1.1.1.1:443` и DNS `InterfaceIndex=4` уходят в тайм-аут).
- **Видеоадаптеры:** `NVIDIA GeForce GT 740` (DX12 / GL), `Microsoft Basic Render Driver` (DX12 WARP / CPU)

## 2. Воспроизводимый запуск `ns-spikes.exe`

Утилита `ns-spikes.exe` не требует установки, прав администратора и внешних зависимостей. Коды выхода:
- `0` — все выполненные подпроверки `PASS` (нет `FAIL` и нет `NOT_VERIFIED`);
- `1` — есть хотя бы одна подпроверка `FAIL`;
- `2` — `FAIL` нет, но есть непроверенные (`NOT_VERIFIED`).

Основные команды:
```powershell
.\ns-spikes.exe run-all --format txt
.\ns-spikes.exe run-all --format json --out spike-report.json
.\ns-spikes.exe run-all --no-external --format txt
.\ns-spikes.exe c03-adapters
.\ns-spikes.exe c09-dns [--host HOST] [--nxdomain-host HOST] [--server IP] [--dead-server IP] [--iface-index N]
.\ns-spikes.exe iface-bind [--target IP:PORT] [--icmp-target IP] [--http-url URL]
.\ns-spikes.exe winhttp-tls-pac [--url URL] [--pac-url URL]
.\ns-spikes.exe hang-cancel [--dead-dns IP] [--cancel-after-ms 500] [--hard-wait-ms 3000]
.\ns-spikes.exe wgpu-gui --probe-only
.\ns-spikes.exe wgpu-gui --window [--force-software] [--auto-close-ms MS]
.\ns-spikes.exe wgpu-gui --test-messagebox
.\ns-spikes.exe crt-static [--binary PATH]
```

Недоступные в конкретной среде проверки **никогда** не помечаются как `PASS` — они возвращают `NOT_VERIFIED` с причиной и командой воспроизведения.

## 3. Сводка финального прогона

Финальный запуск `ns-spikes.exe run-all` (JSON + TXT):
- **TXT-прогон:** `20 pass, 6 not_verified, 3 fail` (exit code `1`)
- **JSON-прогон:** `18 pass, 8 not_verified, 3 fail` (exit code `1`) — два хоста `badssl.com` (`expired` и `self-signed`) в этом прогоне временно вернули `12029` (сетевая ошибка до TLS через VPN) и были корректно классифицированы как `NOT_VERIFIED`.
- **Интерактивные окна (`wgpu-gui --window`):** оба режима (аппаратный DX12 и `--force-software` WARP) с `--auto-close-ms 1500` завершились `PASS` (exit code `0`).

| Пробник | Итог | Ключевой результат |
|---|---|---|
| `C03` SetupAPI + CfgMgr32 | `NOT_VERIFIED` (1 pass, 2 not_verified, 0 fail) | 11 устройств в `GUID_DEVCLASS_NET` (в `GetAdaptersAddresses`: 34 из-за NDIS-фильтров); отключённых/неисправных адаптеров на ПК нет |
| `C09` `DnsQueryEx` | `FAIL` (4 pass, 0 not_verified, 3 fail) | **Расхождение API:** `pDnsServerList` + `InterfaceIndex` → `status=87` (`ERROR_INVALID_PARAMETER`). По отдельности оба работают |
| `IFACE` выбор интерфейса | `PASS` (3 pass, 0 not_verified, 0 fail) | На 2 активных адаптерах (`happ-xray` и `Ethernet`): TCP `IP_UNICAST_IF`+`bind`, ICMP `sourceaddress`, DNS `InterfaceIndex` (без `pDnsServerList`) и WinHTTP `CONNECTION_INFO` отработали без ошибок API |
| `WINHTTP` прокси, PAC, HTTP, TLS | `NOT_VERIFIED` (6 pass, 1 not_verified, 0 fail в TXT) | Прокси прочитаны, контрольный HTTP `200 OK` + `Date` + `local_ip`, все 3 `badssl.com` отклонены с `12175` и `cert_on_fail=true`; системный PAC/WPAD отсутствует (`NOT_VERIFIED`) |
| `HANG` отмена DNS и PAC | `NOT_VERIFIED` (2 pass, 1 not_verified, 0 fail) | `WinHttpCloseHandle` для зависшего PAC — `0 мс`, `HANDLE_CLOSING` — `0 мс`; `hang.dns_cancel` перехвачен активным VPN (`1 мс`, `status=9003`), но `DnsCancelQuery` подтверждён в `c09.system_nxdomain` и `iface_bind` (`status=1223`, `0 мс` до callback) |
| `WGPU` DX12/GL + WARP + окно | `NOT_VERIFIED` (3 pass, 2 not_verified, 0 fail в probe) | 3 адаптера; `device/queue` OK на NVIDIA DX12 (`93–143 мс`) и WARP DX12 (`36–38 мс`); окна `--window` и `--window --force-software` OK; VM без GPU и RDP — `NOT_VERIFIED` |
| `CRT` PE32+ `+crt-static` | `PASS` (1 pass, 0 not_verified, 0 fail) | 29 системных DLL, **0** динамических CRT DLL; размер `15 869 440` Б (`15.13` МиБ) |

## 4. Детальные результаты по каждому пробнику

### 4.1. `C03` — SetupAPI + CfgMgr32
- `c03.setupapi_enum` (`PASS`, `6–8 ms`): `SetupDiGetClassDevsW(GUID_DEVCLASS_NET, DIGCF_PRESENT)` вернул **11** устройств (включая `Realtek PCIe GbE Family Controller`, `Happ Tunnel` / `Wintun`, `Microsoft Kernel Debug Network Adapter` и 8 `WAN Miniport`).
- `GetAdaptersAddresses` (`GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_INCLUDE_ALL_INTERFACES`) вернул **34** записи: дополнительные 23 — это псевдо-интерфейсы (`Loopback`, `Teredo`, `IP-HTTPS`, `6to4`) и **NDIS Lightweight Filters** (`Kaspersky Lab NDIS 6 Filter`, `Npcap Packet Driver`, `WFP Native MAC Layer`, `QoS Packet Scheduler`).
- `c03.disabled_adapter_visible` (`NOT_VERIFIED`): на ПК нет отключённых адаптеров.
- `c03.faulty_adapter_visible` (`NOT_VERIFIED`): на ПК нет устройств с ошибкой `CM_PROB_*`.

### 4.2. `C09` — `DnsQueryEx`
- `c09.system_existing` (`PASS`, `15–28 ms`): `status=0`, `async=true`, A-записи `www.msftconnecttest.com`.
- `c09.system_nxdomain` (`FAIL`, `3000–3005 ms`): ожидался `9003` (`DNS_ERROR_RCODE_NAME_ERROR`), получен `status=1223` (`ERROR_CANCELLED`) после срабатывания тайм-аута и `DnsCancelQuery` (активный TUN-перехватчик `happ-xray` не вернул NXDOMAIN для `.invalid` в пределах 3 с).
- `c09.direct_existing` (`PASS`, `3–15 ms`): `server=172.19.0.2` (`InterfaceIndex=0`), `status=0`, `async=true`.
- `c09.direct_nxdomain` (`PASS`, `1–2 ms`): `server=172.19.0.2` (`InterfaceIndex=0`), `status=9003` (`NXDOMAIN`), `async=true`.
- **`c09.interface_index_with_server` (`FAIL`, `0 ms`)**: при одновременной передаче `pDnsServerList` и `InterfaceIndex` `DnsQueryEx` синхронно возвращает **`status=87` (`ERROR_INVALID_PARAMETER`)**. Подтверждено на обоих адаптерах:
  - `if_index=7` + `172.19.0.2` → `87`;
  - `if_index=4` + `8.8.8.8` → `87`.
- `c09.interface_index_only` (`PASS`, `0–1 ms` на `if_index=7`): `pDnsServerList = NULL`, только `InterfaceIndex=7` → `status=0`, `async=true`. На `if_index=4` (`Ethernet`) тот же вызов реально пошёл в обход VPN и был отменён через `DnsCancelQuery` со `status=1223` (`3010 ms`).
- `c09.direct_dead_server` (`FAIL`, `1 ms`): `dead=192.0.2.1` вернул `status=0` (перехват активным TUN-адаптером `happ-xray`).

### 4.3. `IFACE` — Выбор интерфейса
- `iface.single_adapter_bind` (`PASS`, `5226–5414 ms`) и `iface.multi_adapter_selection` (`PASS`, 2 активных адаптера):
  - **`happ-xray` (`if_index=7`, `172.19.0.1`, шлюз `0.0.0.0` → отфильтрован как `null`):**
    - TCP `IP_UNICAST_IF` + `bind` к `1.1.1.1:443`: `ip_unicast_if_ok=true`, `local_matches=true`, `outcome="ok"`, `1 ms`.
    - ICMP `IcmpSendEcho2Ex` к `1.1.1.1`: `replies=1`, `rtt_ms=0`, `last_error=0`. *(Примечание: в первом прогоне попытка пинговать `0.0.0.0` вернула `last_error=1214`, `ERROR_INVALID_NETNAME`.)*
    - DNS `DnsQueryEx(InterfaceIndex=7, pDnsServerList=NULL)`: `status=0`, `1 ms`.
  - **`Ethernet` (`if_index=4`, `10.0.0.67`, шлюз `192.168.6.1`):**
    - TCP `IP_UNICAST_IF` + `bind` к `1.1.1.1:443`: `ip_unicast_if_ok=true`, `local_matches=true`, `outcome="timeout"`, `2000 ms` (реально обошёл VPN).
    - ICMP `IcmpSendEcho2Ex` к `192.168.6.1`: `last_error=11010` (`IP_REQ_TIMED_OUT`), `713 ms` (шлюз молчит на ICMP, API отработал штатно).
    - DNS `DnsQueryEx(InterfaceIndex=4, pDnsServerList=NULL)`: `status=1223` (`ERROR_CANCELLED`) после `2509 ms`, `cancel_to_callback_ms=0` (реально обошёл VPN и мгновенно отменился).
- `iface.winhttp_connection_info` (`PASS`, `283–398 ms`): `local_ip="172.19.0.1"`, `remote_ip="23.47.124.79"`, корректно сопоставился с `happ-xray (if_index=7)`.

### 4.4. `WINHTTP` — Прокси, PAC, HTTP и TLS
- `winhttp.proxy_config` (`PASS`, `0 ms`): `ie_user`: `auto_detect=false, auto_config_url=null, proxy=null`; `winhttp_default`: `access_type=1` (`NO_PROXY`).
- `winhttp.pac_resolve` (`NOT_VERIFIED`): в системе не настроен PAC/WPAD, `--pac-url` не передавался.
- `winhttp.control_http` (`PASS`, `54–55 ms`): `http://www.msftconnecttest.com/connecttest.txt` → `200 OK`, тело `"Microsoft Connect Test"`, заголовок `Date`, `local_ip="172.19.0.1"`.
- `winhttp.tls_valid` (`PASS`, `497–585 ms`): `https://www.microsoft.com/` → `200 OK`, `flags=0x00000000`, `SERVER_CERT_CONTEXT` прочитан (`subject="www.microsoft.com"`, `issuer="Microsoft TLS G2 RSA CA OCSP 04"`).
- Негативные TLS-сценарии на `badssl.com` (проверка сертификатов **не** отключалась):
  - `winhttp.tls_expired` (`PASS` в TXT-прогоне, `5188 ms`): `CERT_DATE_INVALID` (`0x00000020`), `err=12175` (`ERROR_WINHTTP_SECURE_FAILURE`), **`cert_on_fail=true`**. (В JSON-прогоне: `NOT_VERIFIED`, `err=12029` до TLS.)
  - `winhttp.tls_wrong_host` (`PASS`, `1668–2505 ms`): `CERT_CN_INVALID` (`0x00000010`), `err=12175`, **`cert_on_fail=true`** (`subject="*.badssl.com"`, `issuer="YR2"`).
  - `winhttp.tls_self_signed` (`PASS` в TXT-прогоне, `823 ms`): `INVALID_CA` (`0x00000008`), `err=12175`, **`cert_on_fail=true`**. (В JSON-прогоне: `NOT_VERIFIED`, `err=12029` до TLS.)
- Важная деталь для M3: при ошибке `WinHttpReceiveResponse` код `GetLastError()` нужно сохранять **сразу** после вызова (до `WinHttpQueryOption`), иначе он затирается на `0`.

### 4.5. `HANG` — Зависшие DNS и PAC
- `hang.dns_cancel` (`NOT_VERIFIED`, `1 ms`): активный DNS-перехватчик `happ-xray` ответил на `192.0.2.1` за `1 ms` (`status=9003`), раньше окна `cancel_after_ms=500`. При этом сама отмена `DnsCancelQuery` фактически подтверждена в `iface_bind` (`if_index=4`): `cancel_to_callback_ms=0 ms`, `status=1223`.
- `hang.pac_stalled_local` (`PASS`, `500–513 ms`): локальный TCP-blackhole `127.0.0.1` → `WinHttpCloseHandle=0 ms`, `HANDLE_CLOSING` через `0 ms`.
- `hang.pac_blackhole_ip` (`PASS`, `0–1 ms`): `http://192.0.2.1/hang.pac` → `callback_status=2097152` (`REQUEST_ERROR` от TUN/стека), `WinHttpCloseHandle=0 ms`, `HANDLE_CLOSING` через `0 ms`.

### 4.6. `WGPU` — Графика `wgpu` (`DX12 | GL`) и `eframe`
- Обнаружены 3 адаптера:
  1. `NVIDIA GeForce GT 740` — `Dx12`, `DiscreteGpu`, `vendor=0x10DE`, `device=0x0FC8`, driver `30.0.14.7514`
  2. `Microsoft Basic Render Driver` — `Dx12`, `Cpu` (WARP), `vendor=0x1414`, `device=0x008C`, driver `10.0.19041.5794`
  3. `NVIDIA GeForce GT 740/PCIe/SSE2` — `Gl`, `Other`, `vendor=0x10DE`
- `wgpu.hardware_device`: `PASS` (`93–143 ms`).
- `wgpu.warp_software_device`: `PASS` (`36–38 ms`).
- Реальный запуск окна `ns-spikes.exe wgpu-gui --window --auto-close-ms 1500`: `PASS` (exit `0`).
- Реальный запуск WARP-окна `ns-spikes.exe wgpu-gui --window --force-software --auto-close-ms 1500`: `PASS` (exit `0`).
- `wgpu.window_vm_no_gpu` и `wgpu.window_rdp`: `NOT_VERIFIED` (требуется ручная проверка).

### 4.7. `CRT` — Статический CRT и таблица импорта PE32+
- `crt.pe_imports` (`PASS`, `5 ms`):
  - Размер EXE: `15 869 440` Б (`15.13` МиБ)
  - Запрещённые динамические CRT DLL (`vcruntime140*`, `msvcp140*`, `ucrtbase.dll`, `concrt140.dll`, `api-ms-win-crt-*`): **отсутствуют (`[]`)**
  - Полный список импортированных DLL (**29**):
    `ntdll.dll`, `kernel32.dll`, `shlwapi.dll`, `user32.dll`, `setupapi.dll`, `cfgmgr32.dll`, `api-ms-win-core-synch-l1-2-0.dll`, `dwrite.dll`, `gdi32.dll`, `advapi32.dll`, `uiautomationcore.dll`, `oleaut32.dll`, `ole32.dll`, `opengl32.dll`, `dxgi.dll`, `combase.dll`, `api-ms-win-core-winrt-error-l1-1-0.dll`, `ws2_32.dll`, `dwmapi.dll`, `shell32.dll`, `crypt32.dll`, `winhttp.dll`, `dnsapi.dll`, `iphlpapi.dll`, `bcryptprimitives.dll`, `KERNEL32.dll`, `USER32.dll`, `imm32.dll`, `uxtheme.dll`.
  - `+crt-static` успешно линкуется с `eframe 0.38.1`, `wgpu 30.0.2` и `windows 0.101.0` без конфликтов `/MT` vs `/MD`.

## 5. Неподтверждённое допущение Windows API (правило 4 — требуется решение перед M1)

**Спецификация v0.3, раздел 6, проверка C09:**
> C09 | Прямой запрос к настроенному DNS-серверу | `DnsQueryEx` + `pDnsServerList`, `InterfaceIndex`

**Факт:** в Win32 `DnsQueryEx` параметры `pDnsServerList` и `InterfaceIndex` **взаимоисключающие**. При одновременной передаче ненулевого `InterfaceIndex` и не-NULL `pDnsServerList` Windows возвращает **`ERROR_INVALID_PARAMETER (87)`** (подтверждено и тестом на Windows 10.0.19045 для обоих адаптеров `if_index=7` и `if_index=4`, и документацией Microsoft Learn).

При этом по отдельности оба режима работают:
- `DnsQueryEx` с `InterfaceIndex != 0` и `pDnsServerList = NULL` реально отправляет запрос через выбранный интерфейс (даже в обход активного VPN-туннеля `happ-xray`).
- `DnsQueryEx` с `pDnsServerList != NULL` и `InterfaceIndex = 0` обращается к указанному DNS-серверу по системному маршруту (но при активном TUN-перехватчике такой запрос перехватывается туннелем).

**Предлагаемая замена (на выбор человека до старта M1):**
- **Вариант A (рекомендуемый, проще и без собственного DNS-парсера):**
  - C08 (системный DNS): `DnsQueryEx` с `pDnsServerList = NULL` и `InterfaceIndex` (если адаптер задан).
  - C09 (прямой запрос к DNS-серверу): `DnsQueryEx` с `pDnsServerList` и `InterfaceIndex = 0`; фактический предполагаемый интерфейс определяется через `GetBestRoute2(dns_server_ip)` (или помечается `path.iface = None`, если маршрут неоднозначен / перехвачен TUN), с явной оговоркой в отчёте.
- **Вариант B (строгая привязка сервер + интерфейс):**
  - C08: `DnsQueryEx` с `InterfaceIndex` (`pDnsServerList = NULL`).
  - C09 при явно заданном адаптере: собственный минимальный UDP/TCP DNS-зонд (только запрос A/AAAA и разбор `RCODE`) поверх `socket2` с `IP_UNICAST_IF` + `bind`, с оговоркой об обходе NRPT/DoH.

## 6. Дополнительные выводы для этапов M1–M3

1. **Фильтрация шлюза `0.0.0.0` (TUN/Wintun):** `GetAdaptersAddresses` возвращает `0.0.0.0` как шлюз у `happ-xray`; передача `0.0.0.0` в `IcmpSendEcho2Ex` даёт `ERROR_INVALID_NETNAME (1214)`. В M1/M2 нужно игнорировать `is_unspecified()` при выборе шлюза.
2. **Фильтрация NDIS-фильтров в C01/C02:** `GetAdaptersAddresses` с `GAA_FLAG_INCLUDE_ALL_INTERFACES` возвращает записи промежуточных драйверов (Npcap, Kaspersky, WFP, QoS) — нужно отделять реальные/виртуальные адаптеры от фильтров.
3. **`WINHTTP_OPTION_SERVER_CERT_CONTEXT` при отказе TLS:** доступен (`cert_on_fail=true`), что позволяет в M3/H13 показывать субъект, издателя и срок действия сертификата даже при ошибке проверки.
4. **Сохранение кода ошибки WinHTTP:** считывать `GetLastError()` (или код `windows::core::Error`) **немедленно** после `WinHttpReceiveResponse`, до любых последующих вызовов `WinHttpQueryOption`.
5. **Вынос в `--worker` подпроцесс по данным M0 не требуется:** `DnsCancelQuery` (`0 мс` до callback) и `WinHttpCloseHandle` для PAC (`0 мс`) завершаются мгновенно; однако нужно перепроверить `hang.dns_cancel` без активного VPN (внесено в `docs/MANUAL_TESTS.md`).
6. **Изменения в API крейтов (по сравнению со старыми примерами):** в `windows 0.101.0` освобождение DNS-записей выполняется через `DnsFree(..., DnsFreeRecordList)` (не `DnsRecordListFree`); `WINHTTP_OPTION_AUTOLOGON_POLICY` = `77`; `DNS_REQUEST_PENDING` имеет тип `i32`; в `eframe 0.38.1` метод трейта `App` называется `ui(&mut self, ui, frame)`.
