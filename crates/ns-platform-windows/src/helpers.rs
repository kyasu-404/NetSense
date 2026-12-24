use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use windows::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, IN_ADDR, IN_ADDR_0, IN6_ADDR, IN6_ADDR_0, SOCKADDR, SOCKADDR_IN,
    SOCKADDR_IN6, SOCKADDR_INET,
};

pub fn sockaddr_to_ip(sockaddr: *const SOCKADDR, len: i32) -> Option<IpAddr> {
    if sockaddr.is_null() || len < 2 {
        return None;
    }
    let family = unsafe { (*sockaddr).sa_family };
    if family == AF_INET && len as usize >= std::mem::size_of::<SOCKADDR_IN>() {
        let sin = unsafe { &*(sockaddr.cast::<SOCKADDR_IN>()) };
        let bytes = unsafe { sin.sin_addr.S_un.S_addr.to_ne_bytes() };
        Some(IpAddr::V4(Ipv4Addr::from(bytes)))
    } else if family == AF_INET6 && len as usize >= std::mem::size_of::<SOCKADDR_IN6>() {
        let sin6 = unsafe { &*(sockaddr.cast::<SOCKADDR_IN6>()) };
        let bytes = unsafe { sin6.sin6_addr.u.Byte };
        Some(IpAddr::V6(Ipv6Addr::from(bytes)))
    } else {
        None
    }
}

pub fn sockaddr_inet_to_ip(sa: &SOCKADDR_INET) -> Option<IpAddr> {
    let family = unsafe { sa.si_family };
    if family == AF_INET {
        let bytes = unsafe { sa.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes() };
        Some(IpAddr::V4(Ipv4Addr::from(bytes)))
    } else if family == AF_INET6 {
        let bytes = unsafe { sa.Ipv6.sin6_addr.u.Byte };
        Some(IpAddr::V6(Ipv6Addr::from(bytes)))
    } else {
        None
    }
}

pub fn ip_to_sockaddr_inet(ip: IpAddr) -> SOCKADDR_INET {
    match ip {
        IpAddr::V4(v4) => SOCKADDR_INET {
            Ipv4: SOCKADDR_IN {
                sin_family: AF_INET,
                sin_port: 0,
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(v4.octets()),
                    },
                },
                sin_zero: [0; 8],
            },
        },
        IpAddr::V6(v6) => SOCKADDR_INET {
            Ipv6: SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_port: 0,
                sin6_flowinfo: 0,
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 { Byte: v6.octets() },
                },
                Anonymous: Default::default(),
            },
        },
    }
}

pub fn utf16_slice_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}
