use ns_model::{Luid, OsError, OsErrorKind, Ssid};
use ns_platform::SystemData;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::IpHelper::ConvertInterfaceGuidToLuid;
use windows::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows::Win32::NetworkManagement::WiFi::{
    WLAN_CONNECTION_ATTRIBUTES, WLAN_INTERFACE_INFO_LIST, WlanCloseHandle, WlanEnumInterfaces,
    WlanFreeMemory, WlanOpenHandle, WlanQueryInterface, wlan_intf_opcode_channel_number,
    wlan_intf_opcode_current_connection, wlan_intf_opcode_rssi,
};

const ERROR_FILE_NOT_FOUND_U32: u32 = 2;
const ERROR_ACCESS_DENIED_U32: u32 = 5;
const ERROR_SERVICE_NOT_ACTIVE_U32: u32 = 1062;

pub fn collect_wifi(iface: Luid) -> Result<SystemData, OsError> {
    let mut negotiated = 0u32;
    let mut client = HANDLE::default();
    let open_rc = unsafe { WlanOpenHandle(2, None, &mut negotiated, &mut client) };
    if open_rc == ERROR_SERVICE_NOT_ACTIVE_U32 || open_rc == ERROR_FILE_NOT_FOUND_U32 {
        return Ok(SystemData::Wifi {
            ssid: None,
            rssi_dbm: None,
            channel: None,
            location_denied: false,
        });
    }
    if open_rc != 0 {
        let kind = if open_rc == ERROR_ACCESS_DENIED_U32 {
            OsErrorKind::AccessDenied
        } else {
            OsErrorKind::Other
        };
        return Err(OsError::new("WlanOpenHandle", open_rc as i32, kind));
    }

    let result = query_wlan_for_luid(client, iface);
    unsafe {
        let _ = WlanCloseHandle(client, None);
    }
    result
}

fn query_wlan_for_luid(client: HANDLE, target_luid: Luid) -> Result<SystemData, OsError> {
    let mut list_ptr: *mut WLAN_INTERFACE_INFO_LIST = std::ptr::null_mut();
    let enum_rc = unsafe { WlanEnumInterfaces(client, None, &mut list_ptr) };
    if enum_rc != 0 {
        let kind = if enum_rc == ERROR_ACCESS_DENIED_U32 {
            OsErrorKind::AccessDenied
        } else {
            OsErrorKind::Other
        };
        return Err(OsError::new("WlanEnumInterfaces", enum_rc as i32, kind));
    }
    if list_ptr.is_null() {
        return Ok(SystemData::Wifi {
            ssid: None,
            rssi_dbm: None,
            channel: None,
            location_denied: false,
        });
    }

    let mut matched_guid = None;
    unsafe {
        let count = (*list_ptr).dwNumberOfItems as usize;
        let infos = std::slice::from_raw_parts((*list_ptr).InterfaceInfo.as_ptr(), count);
        for info in infos {
            let mut luid = NET_LUID_LH::default();
            if ConvertInterfaceGuidToLuid(&info.InterfaceGuid, &mut luid).0 == 0
                && luid.Value == target_luid.0
            {
                matched_guid = Some(info.InterfaceGuid);
                break;
            }
        }
        WlanFreeMemory(list_ptr.cast());
    }

    let Some(guid) = matched_guid else {
        // Не Wi-Fi интерфейс (например, Ethernet или VPN).
        return Ok(SystemData::Wifi {
            ssid: None,
            rssi_dbm: None,
            channel: None,
            location_denied: false,
        });
    };

    let mut ssid = None;
    let mut location_denied = false;
    let mut data_size = 0u32;
    let mut data_ptr: *mut core::ffi::c_void = std::ptr::null_mut();
    let conn_rc = unsafe {
        WlanQueryInterface(
            client,
            &guid,
            wlan_intf_opcode_current_connection,
            None,
            &mut data_size,
            &mut data_ptr,
            None,
        )
    };
    if conn_rc == ERROR_ACCESS_DENIED_U32 {
        // На Windows 11 24H2+ SSID/BSSID требуют разрешения на расположение.
        location_denied = true;
    } else if conn_rc == 0 && !data_ptr.is_null() {
        unsafe {
            if data_size as usize >= std::mem::size_of::<WLAN_CONNECTION_ATTRIBUTES>() {
                let attr = &*(data_ptr.cast::<WLAN_CONNECTION_ATTRIBUTES>());
                let raw_ssid = &attr.wlanAssociationAttributes.dot11Ssid;
                let len = (raw_ssid.uSSIDLength as usize).min(raw_ssid.ucSSID.len());
                if len > 0 {
                    ssid = Some(Ssid(
                        String::from_utf8_lossy(&raw_ssid.ucSSID[..len]).into_owned(),
                    ));
                }
            }
            WlanFreeMemory(data_ptr);
        }
    }

    // RSSI в dBm — только прямое значение от драйвера (проценты wlanSignalQuality НЕ пересчитываем!).
    let mut rssi_dbm = None;
    let mut rssi_size = 0u32;
    let mut rssi_ptr: *mut core::ffi::c_void = std::ptr::null_mut();
    let rssi_rc = unsafe {
        WlanQueryInterface(
            client,
            &guid,
            wlan_intf_opcode_rssi,
            None,
            &mut rssi_size,
            &mut rssi_ptr,
            None,
        )
    };
    if rssi_rc == 0 && !rssi_ptr.is_null() {
        unsafe {
            if rssi_size as usize >= std::mem::size_of::<i32>() {
                let val = *(rssi_ptr.cast::<i32>());
                if (-120..=0).contains(&val) {
                    rssi_dbm = Some(val);
                }
            }
            WlanFreeMemory(rssi_ptr);
        }
    }

    let mut channel = None;
    let mut ch_size = 0u32;
    let mut ch_ptr: *mut core::ffi::c_void = std::ptr::null_mut();
    let ch_rc = unsafe {
        WlanQueryInterface(
            client,
            &guid,
            wlan_intf_opcode_channel_number,
            None,
            &mut ch_size,
            &mut ch_ptr,
            None,
        )
    };
    if ch_rc == 0 && !ch_ptr.is_null() {
        unsafe {
            if ch_size as usize >= std::mem::size_of::<u32>() {
                let val = *(ch_ptr.cast::<u32>());
                if val > 0 {
                    channel = Some(val);
                }
            }
            WlanFreeMemory(ch_ptr);
        }
    }

    Ok(SystemData::Wifi {
        ssid,
        rssi_dbm,
        channel,
        location_denied,
    })
}
