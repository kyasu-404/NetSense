use ns_model::{OsError, OsErrorKind};
use ns_platform::{DeviceStateRecord, SystemData};
use windows::Win32::Devices::DeviceAndDriverInstallation::{
    CM_DEVNODE_STATUS_FLAGS, CM_Get_DevNode_Status, CM_PROB, CM_PROB_DISABLED, DIGCF_PRESENT,
    DN_HAS_PROBLEM, GUID_DEVCLASS_NET, HDEVINFO, SETUP_DI_REGISTRY_PROPERTY, SP_DEVINFO_DATA,
    SPDRP_DEVICEDESC, SPDRP_FRIENDLYNAME, SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInfo,
    SetupDiGetClassDevsW, SetupDiGetDeviceInstanceIdW, SetupDiGetDeviceRegistryPropertyW,
};
use windows::core::PCWSTR;

use crate::helpers::utf16_slice_to_string;

fn read_reg_prop_string(
    dev_info_set: HDEVINFO,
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
    utf16_slice_to_string(&u16s)
}

fn read_instance_id(dev_info_set: HDEVINFO, dev_info: &SP_DEVINFO_DATA) -> String {
    let mut required: u32 = 0;
    let _ =
        unsafe { SetupDiGetDeviceInstanceIdW(dev_info_set, dev_info, None, Some(&mut required)) };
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
    utf16_slice_to_string(&buf)
}

/// C03: перечисление сетевых устройств через SetupAPI + CfgMgr32 (включая отключённые и неисправные).
pub fn collect_device_states() -> Result<SystemData, OsError> {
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
            let code = e.code().0;
            let kind = if (code as u32) == 0x8007_0005 || code == 5 {
                OsErrorKind::AccessDenied
            } else {
                OsErrorKind::Other
            };
            return Err(OsError::new("SetupDiGetClassDevsW", code, kind));
        }
    };

    let mut disabled_count = 0u32;
    let mut faulty_count = 0u32;
    let mut problem_codes = Vec::new();
    let mut devices = Vec::new();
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
        let instance_id = read_instance_id(hdevinfo, &dev_info);

        let mut status = CM_DEVNODE_STATUS_FLAGS(0);
        let mut problem = CM_PROB(0);
        let cr = unsafe { CM_Get_DevNode_Status(&mut status, &mut problem, dev_info.DevInst, 0) };

        let (disabled, faulty) = if cr.0 == 0 && (status.0 & DN_HAS_PROBLEM.0) != 0 {
            if problem == CM_PROB_DISABLED {
                disabled_count += 1;
                (true, false)
            } else {
                faulty_count += 1;
                problem_codes.push(problem.0);
                (false, true)
            }
        } else {
            (false, false)
        };

        devices.push(DeviceStateRecord {
            instance_id,
            friendly_name,
            device_desc,
            devnode_status: status.0,
            problem_code: problem.0,
            disabled,
            faulty,
        });
    }

    let _ = unsafe { SetupDiDestroyDeviceInfoList(hdevinfo) };

    Ok(SystemData::DeviceStates {
        disabled_count,
        faulty_count,
        problem_codes,
        devices,
    })
}
