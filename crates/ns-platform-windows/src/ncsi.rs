use ns_model::{Luid, OsError, OsErrorKind, UrlValue};
use ns_platform::SystemData;
use windows::Win32::Foundation::{ERROR_SUCCESS, RPC_E_CHANGED_MODE, S_FALSE, S_OK};
use windows::Win32::NetworkManagement::IpHelper::ConvertInterfaceGuidToLuid;
use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows::Win32::Networking::NetworkListManager::{
    INetworkConnection, INetworkListManager, NLM_CONNECTIVITY_IPV4_INTERNET,
    NLM_CONNECTIVITY_IPV6_INTERNET, NetworkListManager,
};
use windows::Win32::System::Com::{
    CLSCTX_ALL, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize,
};
use windows::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW};
use windows::core::PCWSTR;

use crate::helpers::{to_wide_null, utf16_slice_to_string};

/// C12: мнение NCSI по каждому сетевому подключению через COM `INetworkListManager`.
pub fn collect_ncsi() -> Result<SystemData, OsError> {
    let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
    let need_uninit = hr == S_OK || hr == S_FALSE;
    if hr.is_err() && hr != RPC_E_CHANGED_MODE {
        return Err(OsError::new("CoInitializeEx", hr.0, OsErrorKind::Other));
    }

    let result = (|| -> Result<SystemData, OsError> {
        let mgr: INetworkListManager = unsafe {
            CoCreateInstance(&NetworkListManager, None, CLSCTX_ALL)
        }
        .map_err(|e| OsError::new("CoCreateInstance(NLM)", e.code().0, OsErrorKind::Other))?;

        let enum_conns = unsafe { mgr.GetNetworkConnections() }
            .map_err(|e| OsError::new("GetNetworkConnections", e.code().0, OsErrorKind::Other))?;

        let mut states = Vec::new();
        loop {
            let mut slot: [Option<INetworkConnection>; 1] = [None];
            let mut fetched = 0u32;
            let res = unsafe { enum_conns.Next(&mut slot, Some(&mut fetched)) };
            if res.is_err() || fetched == 0 {
                break;
            }
            if let Some(conn) = slot[0].take()
                && let Ok(guid) = unsafe { conn.GetAdapterId() }
                && let Ok(c) = unsafe { conn.GetConnectivity() }
            {
                let mut luid = NET_LUID_LH::default();
                if unsafe { ConvertInterfaceGuidToLuid(&guid, &mut luid) } == ERROR_SUCCESS {
                    let internet = (c.0
                        & (NLM_CONNECTIVITY_IPV4_INTERNET.0 | NLM_CONNECTIVITY_IPV6_INTERNET.0))
                        != 0;
                    states.push((Luid(unsafe { luid.Value }), internet));
                }
            }
        }
        Ok(SystemData::Ncsi { states })
    })();

    if need_uninit {
        unsafe { CoUninitialize() };
    }
    result
}

fn read_reg_sz(subkey: &str, value_name: &str) -> Option<String> {
    let sub_w = to_wide_null(subkey);
    let val_w = to_wide_null(value_name);
    let mut size: u32 = 0;
    let err = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(sub_w.as_ptr()),
            PCWSTR(val_w.as_ptr()),
            RRF_RT_REG_SZ,
            None,
            None,
            Some(&mut size),
        )
    };
    if err != ERROR_SUCCESS || size < 2 {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    let err2 = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(sub_w.as_ptr()),
            PCWSTR(val_w.as_ptr()),
            RRF_RT_REG_SZ,
            None,
            Some(buf.as_mut_ptr().cast()),
            Some(&mut size),
        )
    };
    if err2 != ERROR_SUCCESS {
        return None;
    }
    let u16s: Vec<u16> = buf
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let s = utf16_slice_to_string(&u16s);
    (!s.trim().is_empty()).then_some(s)
}

/// Читает корпоративный override пробы NCSI из реестра (раздел 5 спецификации).
pub fn collect_ncsi_override() -> Result<SystemData, OsError> {
    const KEY: &str = r"SYSTEM\CurrentControlSet\Services\NlaSvc\Parameters\Internet";
    let host = read_reg_sz(KEY, "ActiveWebProbeHost");
    let path = read_reg_sz(KEY, "ActiveWebProbePath");
    let body = read_reg_sz(KEY, "ActiveWebProbeContent");

    if let (Some(h), Some(p), Some(b)) = (host, path, body)
        && !h.eq_ignore_ascii_case("www.msftconnecttest.com")
    {
        let p_clean = p.trim_start_matches('/');
        return Ok(SystemData::NcsiProbeOverride {
            url: Some(UrlValue(format!("http://{h}/{p_clean}"))),
            expected_body: Some(b),
        });
    }
    Ok(SystemData::NcsiProbeOverride {
        url: None,
        expected_body: None,
    })
}
