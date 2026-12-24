use std::sync::Arc;
use std::time::{Duration, Instant};

use eframe::egui_wgpu;
use eframe::wgpu;

use crate::report::{SpikeReport, SubCheck};

pub fn select_adapter(
    adapters: &[wgpu::Adapter],
    prefer_software: bool,
) -> Result<wgpu::Adapter, String> {
    let mut list: Vec<&wgpu::Adapter> = adapters.iter().collect();
    list.sort_by_key(|a| {
        let info = a.get_info();
        let dev_rank = if prefer_software {
            match info.device_type {
                wgpu::DeviceType::Cpu => 0,
                wgpu::DeviceType::DiscreteGpu => 1,
                wgpu::DeviceType::IntegratedGpu => 2,
                wgpu::DeviceType::VirtualGpu => 3,
                wgpu::DeviceType::Other => 4,
            }
        } else {
            match info.device_type {
                wgpu::DeviceType::DiscreteGpu => 0,
                wgpu::DeviceType::IntegratedGpu => 1,
                wgpu::DeviceType::VirtualGpu => 2,
                wgpu::DeviceType::Other => 3,
                wgpu::DeviceType::Cpu => 4,
            }
        };
        let backend_rank = match info.backend {
            wgpu::Backend::Dx12 => 0,
            wgpu::Backend::Gl => 1,
            _ => 2,
        };
        (dev_rank, backend_rank)
    });
    list.first()
        .map(|a| (*a).clone())
        .ok_or_else(|| "No wgpu adapter found for DX12|GL".to_owned())
}

fn block_on_simple<F: std::future::Future>(fut: F) -> F::Output {
    use std::task::{Context, RawWaker, RawWakerVTable, Waker};
    fn noop(_: *const ()) {}
    fn clone(p: *const ()) -> RawWaker {
        RawWaker::new(p, &VTABLE)
    }
    const VTABLE: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
    let raw = RawWaker::new(std::ptr::null(), &VTABLE);
    let waker = unsafe { Waker::from_raw(raw) };
    let mut cx = Context::from_waker(&waker);
    let mut pinned = std::pin::pin!(fut);
    loop {
        match pinned.as_mut().poll(&mut cx) {
            std::task::Poll::Ready(val) => return val,
            std::task::Poll::Pending => std::thread::yield_now(),
        }
    }
}

pub fn run_probe() -> SpikeReport {
    let t0 = Instant::now();
    let mut checks = Vec::new();

    let instance = wgpu::Instance::new(wgpu::InstanceDescriptor {
        backends: wgpu::Backends::DX12 | wgpu::Backends::GL,
        ..wgpu::InstanceDescriptor::new_without_display_handle()
    });

    let adapters =
        block_on_simple(instance.enumerate_adapters(wgpu::Backends::DX12 | wgpu::Backends::GL));
    let adapter_infos: Vec<serde_json::Value> = adapters
        .iter()
        .map(|a| {
            let i = a.get_info();
            serde_json::json!({
                "name": i.name,
                "backend": format!("{:?}", i.backend),
                "device_type": format!("{:?}", i.device_type),
                "vendor": format!("0x{:04X}", i.vendor),
                "device": format!("0x{:04X}", i.device),
                "driver": i.driver,
            })
        })
        .collect();

    let enum_ms = t0.elapsed().as_millis() as u64;
    if adapters.is_empty() {
        checks.push(SubCheck::fail(
            "wgpu.enumerate_adapters",
            "Перечисление адаптеров wgpu (DX12 | GL)",
            enum_ms,
            "Не найдено ни одного адаптера для DX12 | GL",
            serde_json::json!({ "adapters": [] }),
        ));
    } else {
        checks.push(SubCheck::pass(
            "wgpu.enumerate_adapters",
            "Перечисление адаптеров wgpu (DX12 | GL)",
            enum_ms,
            format!("Найдено {} адаптеров", adapters.len()),
            serde_json::json!({ "adapters": adapter_infos }),
        ));
    }

    let hw_adapter = adapters.iter().find(|a| {
        matches!(
            a.get_info().device_type,
            wgpu::DeviceType::DiscreteGpu
                | wgpu::DeviceType::IntegratedGpu
                | wgpu::DeviceType::VirtualGpu
        )
    });
    if let Some(a) = hw_adapter {
        let dt0 = Instant::now();
        let info = a.get_info();
        match block_on_simple(a.request_device(&wgpu::DeviceDescriptor {
            label: Some("ns-spikes-hw"),
            ..Default::default()
        })) {
            Ok((_dev, _queue)) => checks.push(SubCheck::pass(
                "wgpu.hardware_device",
                "Создание device/queue на аппаратном адаптере",
                dt0.elapsed().as_millis() as u64,
                format!(
                    "OK: {} ({:?}, {:?})",
                    info.name, info.backend, info.device_type
                ),
                serde_json::json!({ "name": info.name, "backend": format!("{:?}", info.backend) }),
            )),
            Err(e) => checks.push(SubCheck::fail(
                "wgpu.hardware_device",
                "Создание device/queue на аппаратном адаптере",
                dt0.elapsed().as_millis() as u64,
                format!("Ошибка request_device на {}: {e}", info.name),
                serde_json::json!({ "name": info.name, "error": e.to_string() }),
            )),
        }
    } else {
        checks.push(SubCheck::not_verified(
            "wgpu.hardware_device",
            "Создание device/queue на аппаратном адаптере",
            0,
            "Аппаратный GPU-адаптер DX12/GL не обнаружен",
            "Проверьте на ПК с видеодрайвером",
            serde_json::json!({}),
        ));
    }

    let sw_adapter = adapters
        .iter()
        .find(|a| a.get_info().device_type == wgpu::DeviceType::Cpu);
    if let Some(a) = sw_adapter {
        let dt0 = Instant::now();
        let info = a.get_info();
        match block_on_simple(a.request_device(&wgpu::DeviceDescriptor {
            label: Some("ns-spikes-warp"),
            ..Default::default()
        })) {
            Ok((_dev, _queue)) => checks.push(SubCheck::pass(
                "wgpu.warp_software_device",
                "Создание device/queue на программном адаптере (WARP / CPU)",
                dt0.elapsed().as_millis() as u64,
                format!("OK: {} ({:?})", info.name, info.backend),
                serde_json::json!({ "name": info.name, "backend": format!("{:?}", info.backend) }),
            )),
            Err(e) => checks.push(SubCheck::fail(
                "wgpu.warp_software_device",
                "Создание device/queue на программном адаптере (WARP / CPU)",
                dt0.elapsed().as_millis() as u64,
                format!("Ошибка request_device на WARP ({}): {e}", info.name),
                serde_json::json!({ "name": info.name, "error": e.to_string() }),
            )),
        }
    } else {
        checks.push(SubCheck::not_verified(
            "wgpu.warp_software_device",
            "Создание device/queue на программном адаптере (WARP / CPU)",
            0,
            "Программный адаптер (WARP / DeviceType::Cpu) не найден",
            "Проверьте на Windows VM без видеодрайвера или с обновлённым WARP",
            serde_json::json!({}),
        ));
    }

    checks.push(SubCheck::not_verified(
        "wgpu.window_vm_no_gpu",
        "Окно eframe/wgpu на VM без видеодрайвера",
        0,
        "Требуется ручная проверка на VM без видеодрайвера",
        "Запустите на VM: ns-spikes.exe wgpu-gui --window --force-software",
        serde_json::json!({}),
    ));
    checks.push(SubCheck::not_verified(
        "wgpu.window_rdp",
        "Окно eframe/wgpu по RDP",
        0,
        "Требуется ручная проверка в RDP-сессии",
        "Подключитесь по RDP и запустите: ns-spikes.exe wgpu-gui --window",
        serde_json::json!({}),
    ));

    SpikeReport::from_checks("WGPU", "Графика wgpu (DX12/GL, WARP, окно eframe)", checks)
}

#[cfg(windows)]
pub fn show_gui_fallback_messagebox(reason: &str) {
    use windows::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MB_OK, MessageBoxW};
    use windows::core::PCWSTR;

    let title = crate::net_helpers::to_wide_null("NetSense — ошибка инициализации графики");
    let text = crate::net_helpers::to_wide_null(&format!(
        "Не удалось создать окно графического интерфейса.\n\nПричина: {reason}\n\nИспользуйте консольную версию: netsense-cli.exe"
    ));
    let _ = unsafe {
        MessageBoxW(
            None,
            PCWSTR(text.as_ptr()),
            PCWSTR(title.as_ptr()),
            MB_OK | MB_ICONERROR,
        )
    };
}

#[cfg(not(windows))]
pub fn show_gui_fallback_messagebox(reason: &str) {
    eprintln!("GUI fallback MessageBox: {reason}");
}

struct SpikeApp {
    started: Instant,
    auto_close_ms: Option<u64>,
    adapter_label: String,
    prefer_software: bool,
    frames: u64,
}

impl eframe::App for SpikeApp {
    fn ui(&mut self, ui: &mut eframe::egui::Ui, _frame: &mut eframe::Frame) {
        self.frames += 1;
        if let Some(limit) = self.auto_close_ms
            && self.started.elapsed() >= Duration::from_millis(limit)
        {
            ui.ctx()
                .send_viewport_cmd(eframe::egui::ViewportCommand::Close);
        }
        eframe::egui::CentralPanel::default().show(ui, |ui| {
            ui.heading("NetSense M0 — проверка wgpu и кириллицы");
            ui.add_space(8.0);
            ui.label(format!(
                "Режим: {}",
                if self.prefer_software {
                    "WARP / программный"
                } else {
                    "Авто (аппаратный → WARP)"
                }
            ));
            ui.label(format!("Адаптер: {}", self.adapter_label));
            ui.label(format!("Кадров отрисовано: {}", self.frames));
            ui.label(
                "Проверка кириллицы: Съешь же ещё этих мягких французских булок, да выпей чаю.",
            );
            ui.add_space(12.0);
            if ui.button("Закрыть").clicked() {
                ui.ctx()
                    .send_viewport_cmd(eframe::egui::ViewportCommand::Close);
            }
        });
        if self.auto_close_ms.is_some() {
            ui.ctx().request_repaint_after(Duration::from_millis(50));
        }
    }
}

pub fn run_window(prefer_software: bool, auto_close_ms: Option<u64>) -> Result<(), String> {
    let mut setup = egui_wgpu::WgpuSetupCreateNew::without_display_handle();
    setup.instance_descriptor.backends = wgpu::Backends::DX12 | wgpu::Backends::GL;
    setup.native_adapter_selector = Some(Arc::new(move |adapters, _surface| {
        select_adapter(adapters, prefer_software)
    }));

    let native_options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default().with_inner_size([640.0, 260.0]),
        wgpu_options: egui_wgpu::WgpuConfiguration {
            wgpu_setup: egui_wgpu::WgpuSetup::CreateNew(setup),
            ..Default::default()
        },
        ..Default::default()
    };

    let res = eframe::run_native(
        "NetSense M0 Spike",
        native_options,
        Box::new(move |cc| {
            let adapter_label = cc
                .wgpu_render_state
                .as_ref()
                .map(|rs| {
                    let info = rs.adapter.get_info();
                    format!("{} ({:?}, {:?})", info.name, info.backend, info.device_type)
                })
                .unwrap_or_else(|| "неизвестен".to_owned());
            Ok(Box::new(SpikeApp {
                started: Instant::now(),
                auto_close_ms,
                adapter_label,
                prefer_software,
                frames: 0,
            }))
        }),
    );

    if let Err(e) = res {
        let msg = e.to_string();
        show_gui_fallback_messagebox(&msg);
        return Err(msg);
    }
    Ok(())
}
