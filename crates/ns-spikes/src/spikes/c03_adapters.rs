use std::time::Instant;

use serde::Serialize;

use crate::report::{SpikeReport, SubCheck};

#[derive(Debug, Clone, Serialize)]
pub struct SetupApiAdapter {
    pub instance_id: String,
    pub friendly_name: String,
    pub device_desc: String,
    pub hardware_ids: Vec<String>,
    pub devnode_status: u32,
    pub problem_code: u32,
    pub state: String,
}

#[cfg(windows)]
pub fn run() -> SpikeReport {
    use windows::Win32::Devices::DeviceAndDriverInstallation::{
        CM_DEVNODE_STATUS_FLAGS, CM_Get_DevNode_Status, CM_PROB, CM_PROB_DISABLED, DIGCF_PRESENT,
        DN_HAS_PROBLEM, DN_STARTED, GUID_DEVCLASS_NET, SETUP_DI_REGISTRY_PROPERTY, SP_DEVINFO_DATA,
        SPDRP_DEVICEDESC, SPDRP_FRIENDLYNAME, SPDRP_HARDWAREID, SetupDiDestroyDeviceInfoList,
        SetupDiEnumDeviceInfo, SetupDiGetClassDevsW, SetupDiGetDeviceInstanceIdW,
        SetupDiGetDeviceRegistryPropertyW,
    };
    use windows::core::PCWSTR;

    use crate::net_helpers::list_adapters;

    fn read_reg_prop_string(
        dev_info_set: windows::Win32::Devices::DeviceAndDriverInstallation::HDEVINFO,
        dev_info: &SP_DEVINFO_DATA,
        prop: SETUP_DI_REGISTRY_PROPERTY,
    ) -> String {
        let mut required: u32 = 0;
        let _ = unsafe {
            SetupDiGetDeviceRegistryPropertyW(
                dev_info_set,
                dev_info,
                prop,
                None,
                None,
                Some(&mut required),
            )
        };
        if required == 0 {
            return String::new();
        }
        let mut buf = vec![0u8; required as usize];
        if unsafe {
            SetupDiGetDeviceRegistryPropertyW(
                dev_info_set,
                dev_info,
                prop,
                None,
                Some(&mut buf),
                Some(&mut required),
            )
        }
        .is_err()
        {
            return String::new();
        }
        let u16s: Vec<u16> = buf
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        crate::net_helpers::utf16_slice_to_string(&u16s)
    }

    fn read_reg_prop_multi_sz(
        dev_info_set: windows::Win32::Devices::DeviceAndDriverInstallation::HDEVINFO,
        dev_info: &SP_DEVINFO_DATA,
        prop: SETUP_DI_REGISTRY_PROPERTY,
    ) -> Vec<String> {
        let mut required: u32 = 0;
        let _ = unsafe {
            SetupDiGetDeviceRegistryPropertyW(
                dev_info_set,
                dev_info,
                prop,
                None,
                None,
                Some(&mut required),
            )
        };
        if required == 0 {
            return Vec::new();
        }
        let mut buf = vec![0u8; required as usize];
        if unsafe {
            SetupDiGetDeviceRegistryPropertyW(
                dev_info_set,
                dev_info,
                prop,
                None,
                Some(&mut buf),
                Some(&mut required),
            )
        }
        .is_err()
        {
            return Vec::new();
        }
        let u16s: Vec<u16> = buf
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        u16s.split(|&c| c == 0)
            .filter(|s| !s.is_empty())
            .map(String::from_utf16_lossy)
            .collect()
    }

    fn read_instance_id(
        dev_info_set: windows::Win32::Devices::DeviceAndDriverInstallation::HDEVINFO,
        dev_info: &SP_DEVINFO_DATA,
    ) -> String {
        let mut required: u32 = 0;
        let _ = unsafe {
            SetupDiGetDeviceInstanceIdW(dev_info_set, dev_info, None, Some(&mut required))
        };
        if required == 0 {
            return String::new();
        }
        let mut buf = vec![0u16; required as usize];
        if unsafe {
            SetupDiGetDeviceInstanceIdW(dev_info_set, dev_info, Some(&mut buf), Some(&mut required))
        }
        .is_err()
        {
            return String::new();
        }
        crate::net_helpers::utf16_slice_to_string(&buf)
    }

    let t0 = Instant::now();
    let mut checks = Vec::new();

    let hdevinfo = match unsafe {
        SetupDiGetClassDevsW(
            Some(&GUID_DEVCLASS_NET),
            PCWSTR::null(),
            None,
            DIGCF_PRESENT,
        )
    } {
        Ok(h) => h,
        Err(e) => {
            checks.push(SubCheck::fail(
                "c03.setupapi_enum",
                "Перечисление GUID_DEVCLASS_NET через SetupAPI + CfgMgr32",
                t0.elapsed().as_millis() as u64,
                format!("SetupDiGetClassDevsW завершилась ошибкой: {e}"),
                serde_json::json!({ "error": e.to_string() }),
            ));
            return SpikeReport::from_checks(
                "C03",
                "Отключённые и неисправные адаптеры (SetupAPI)",
                checks,
            );
        }
    };

    let mut adapters = Vec::new();
    let mut idx = 0u32;
    loop {
        let mut dev_info = SP_DEVINFO_DATA {
            cbSize: std::mem::size_of::<SP_DEVINFO_DATA>() as u32,
            ..Default::default()
        };
        if unsafe { SetupDiEnumDeviceInfo(hdevinfo, idx, &mut dev_info) }.is_err() {
            break;
        }
        idx += 1;

        let friendly_name = read_reg_prop_string(hdevinfo, &dev_info, SPDRP_FRIENDLYNAME);
        let device_desc = read_reg_prop_string(hdevinfo, &dev_info, SPDRP_DEVICEDESC);
        let hardware_ids = read_reg_prop_multi_sz(hdevinfo, &dev_info, SPDRP_HARDWAREID);
        let instance_id = read_instance_id(hdevinfo, &dev_info);

        let mut status = CM_DEVNODE_STATUS_FLAGS(0);
        let mut problem = CM_PROB(0);
        let cr = unsafe { CM_Get_DevNode_Status(&mut status, &mut problem, dev_info.DevInst, 0) };

        let state = if cr.0 != 0 {
            format!("cm_error_{}", cr.0)
        } else if (status.0 & DN_HAS_PROBLEM.0) != 0 && problem == CM_PROB_DISABLED {
            "disabled".to_owned()
        } else if (status.0 & DN_HAS_PROBLEM.0) != 0 {
            "problem".to_owned()
        } else if (status.0 & DN_STARTED.0) != 0 {
            "running".to_owned()
        } else {
            "other".to_owned()
        };

        adapters.push(SetupApiAdapter {
            instance_id,
            friendly_name,
            device_desc,
            hardware_ids,
            devnode_status: status.0,
            problem_code: problem.0,
            state,
        });
    }

    let _ = unsafe { SetupDiDestroyDeviceInfoList(hdevinfo) };
    let enum_ms = t0.elapsed().as_millis() as u64;

    let ip_helper_res = list_adapters();
    let ip_helper_count = ip_helper_res.as_ref().map(|v| v.len()).unwrap_or(0);
    let ip_helper_names: Vec<String> = ip_helper_res
        .as_ref()
        .map(|v| {
            v.iter()
                .map(|a| format!("{} ({})", a.friendly_name, a.description))
                .collect()
        })
        .unwrap_or_default();

    let disabled: Vec<&SetupApiAdapter> =
        adapters.iter().filter(|a| a.state == "disabled").collect();
    let faulty: Vec<&SetupApiAdapter> = adapters.iter().filter(|a| a.state == "problem").collect();

    if adapters.is_empty() {
        checks.push(SubCheck::fail(
            "c03.setupapi_enum",
            "Перечисление GUID_DEVCLASS_NET через SetupAPI + CfgMgr32",
            enum_ms,
            "SetupAPI не вернул ни одного сетевого адаптера",
            serde_json::json!({ "ip_helper_count": ip_helper_count }),
        ));
    } else {
        checks.push(SubCheck::pass(
            "c03.setupapi_enum",
            "Перечисление GUID_DEVCLASS_NET через SetupAPI + CfgMgr32",
            enum_ms,
            format!(
                "Найдено {} устройств SetupAPI (в GetAdaptersAddresses: {})",
                adapters.len(),
                ip_helper_count
            ),
            serde_json::json!({
                "setupapi_count": adapters.len(),
                "ip_helper_count": ip_helper_count,
                "ip_helper_adapters": ip_helper_names,
                "devices": adapters,
            }),
        ));
    }

    if !disabled.is_empty() {
        checks.push(SubCheck::pass(
            "c03.disabled_adapter_visible",
            "Видимость отключённого адаптера (CM_PROB_DISABLED)",
            0,
            format!(
                "Обнаружено {} отключённых адаптеров через DIGCF_PRESENT",
                disabled.len()
            ),
            serde_json::json!({ "disabled": disabled }),
        ));
    } else {
        checks.push(SubCheck::not_verified(
            "c03.disabled_adapter_visible",
            "Видимость отключённого адаптера (CM_PROB_DISABLED)",
            0,
            "На этом ПК не обнаружено ни одного отключённого адаптера",
            "Отключите тестовый адаптер в «Сетевых подключениях» (ncpa.cpl) и запустите: ns-spikes.exe c03-adapters",
            serde_json::json!({ "disabled_count": 0 }),
        ));
    }

    if !faulty.is_empty() {
        checks.push(SubCheck::pass(
            "c03.faulty_adapter_visible",
            "Видимость неисправного адаптера (CM_PROB_* != DISABLED)",
            0,
            format!("Обнаружено {} неисправных адаптеров", faulty.len()),
            serde_json::json!({ "faulty": faulty }),
        ));
    } else {
        checks.push(SubCheck::not_verified(
            "c03.faulty_adapter_visible",
            "Видимость неисправного адаптера (CM_PROB_* != DISABLED)",
            0,
            "На этом ПК не обнаружено адаптеров с кодом ошибки устройства",
            "Для проверки воспроизведите ошибку драйвера/устройства на тестовой VM и запустите: ns-spikes.exe c03-adapters",
            serde_json::json!({ "faulty_count": 0 }),
        ));
    }

    SpikeReport::from_checks(
        "C03",
        "Отключённые и неисправные адаптеры (SetupAPI)",
        checks,
    )
}

#[cfg(not(windows))]
pub fn run() -> SpikeReport {
    SpikeReport::from_checks(
        "C03",
        "Отключённые и неисправные адаптеры (SetupAPI)",
        vec![SubCheck::not_verified(
            "c03.setupapi_enum",
            "Перечисление GUID_DEVCLASS_NET через SetupAPI + CfgMgr32",
            0,
            "SetupAPI доступен только на Windows",
            "Запустите ns-spikes.exe c03-adapters на Windows 10/11 x64",
            serde_json::json!({}),
        )],
    )
}
