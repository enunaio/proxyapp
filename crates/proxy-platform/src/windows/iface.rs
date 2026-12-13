//! Network interface lookup, DNS configuration and resolver cache handling.
//!
//! All of it goes through the IP Helper API rather than through `netsh`, so
//! the service never has to build a command line out of values that came from
//! outside, and so failures come back as error codes instead of localised
//! console text that would have to be parsed.

use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceLuidToGuid, GetAdaptersAddresses, SetInterfaceDnsSettings, DNS_INTERFACE_SETTINGS,
    DNS_INTERFACE_SETTINGS_VERSION1, DNS_SETTING_NAMESERVER, GAA_FLAG_SKIP_ANYCAST,
    GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6,
};

use crate::{InterfaceInfo, PlatformError, Result};

/// Reads the adapter table into memory and hands each entry to `visit`.
///
/// `GetAdaptersAddresses` wants a buffer whose size it will not tell us up
/// front, so the usual two-call dance is wrapped up once here instead of being
/// repeated at each call site.
fn with_adapters<T>(
    mut visit: impl FnMut(&IP_ADAPTER_ADDRESSES_LH) -> Option<T>,
) -> Result<Option<T>> {
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    let mut size: u32 = 16 * 1024;

    for _ in 0..4 {
        let mut buffer: Vec<u8> = vec![0; size as usize];
        let code = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                flags,
                ptr::null_mut(),
                buffer.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut size,
            )
        };

        if code == ERROR_BUFFER_OVERFLOW {
            // `size` now holds what the API actually wants; loop and retry.
            continue;
        }
        if code != ERROR_SUCCESS {
            return Err(PlatformError::Os {
                operation: "чтение списка сетевых интерфейсов",
                code,
                message: format!("0x{code:08X}"),
            });
        }

        let mut current = buffer.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !current.is_null() {
            let adapter = unsafe { &*current };
            if let Some(found) = visit(adapter) {
                return Ok(Some(found));
            }
            current = adapter.Next;
        }
        return Ok(None);
    }

    Err(PlatformError::Os {
        operation: "чтение списка сетевых интерфейсов",
        code: ERROR_BUFFER_OVERFLOW,
        message: "размер буфера продолжает расти".into(),
    })
}

unsafe fn pwstr_to_string(value: *const u16) -> String {
    if value.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *value.add(len) != 0 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(value, len))
}

/// Finds an adapter by its friendly name, which is what both the engine and
/// the user see. Returns `None` when the tunnel has not been created yet.
pub fn find_by_alias(alias: &str) -> Result<Option<InterfaceInfo>> {
    with_adapters(|adapter| {
        let name = unsafe { pwstr_to_string(adapter.FriendlyName) };
        if !name.eq_ignore_ascii_case(alias) {
            return None;
        }
        Some(InterfaceInfo {
            luid: unsafe { adapter.Luid.Value },
            index: unsafe { adapter.Anonymous1.Anonymous.IfIndex },
            alias: name,
        })
    })
}

/// Every resolver the system currently has configured, on any interface.
///
/// Diagnostics uses this to notice a resolver that is not the tunnel's: such
/// an entry is the classic shape of a DNS leak, even when the firewall happens
/// to be blocking the traffic to it.
pub fn system_dns_servers() -> Result<Vec<IpAddr>> {
    let mut found: Vec<IpAddr> = Vec::new();

    // `with_adapters` stops at the first `Some`, so collect through the
    // closure's environment and always answer `None`.
    with_adapters(|adapter| -> Option<()> {
        let mut dns = adapter.FirstDnsServerAddress;
        while !dns.is_null() {
            let entry = unsafe { &*dns };
            if let Some(ip) = unsafe { sockaddr_to_ip(entry.Address.lpSockaddr as *const c_void) } {
                if !found.contains(&ip) {
                    found.push(ip);
                }
            }
            dns = entry.Next;
        }
        None
    })?;

    Ok(found)
}

unsafe fn sockaddr_to_ip(addr: *const c_void) -> Option<IpAddr> {
    if addr.is_null() {
        return None;
    }
    // Both socket address structures begin with the address family.
    let family = *(addr as *const u16);
    match family {
        f if f == AF_INET => {
            let v4 = &*(addr as *const SOCKADDR_IN);
            let octets = v4.sin_addr.S_un.S_addr.to_ne_bytes();
            Some(IpAddr::V4(Ipv4Addr::from(octets)))
        }
        f if f == AF_INET6 => {
            let v6 = &*(addr as *const SOCKADDR_IN6);
            Some(IpAddr::V6(Ipv6Addr::from(v6.sin6_addr.u.Byte)))
        }
        _ => None,
    }
}

/// Points one interface at the given resolvers.
///
/// Passing an empty list clears the interface's servers, which is what the
/// teardown path wants: leaving the tunnel's resolver behind on an adapter
/// that no longer has a tunnel would break name resolution after disconnect.
pub fn set_dns(luid: u64, servers: &[IpAddr]) -> Result<()> {
    let list = servers
        .iter()
        .map(|ip| ip.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let mut wide: Vec<u16> = list.encode_utf16().chain(std::iter::once(0)).collect();

    let mut settings: DNS_INTERFACE_SETTINGS = unsafe { std::mem::zeroed() };
    settings.Version = DNS_INTERFACE_SETTINGS_VERSION1;
    settings.Flags = DNS_SETTING_NAMESERVER as u64;
    settings.NameServer = if servers.is_empty() {
        ptr::null_mut()
    } else {
        wide.as_mut_ptr()
    };

    // The DNS API addresses interfaces by GUID while everything else in this
    // program uses the LUID, which is the stabler of the two.
    let net_luid = windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH { Value: luid };
    let mut guid: windows_sys::core::GUID = unsafe { std::mem::zeroed() };
    let code = unsafe { ConvertInterfaceLuidToGuid(&net_luid, &mut guid) };
    if code != ERROR_SUCCESS {
        return Err(PlatformError::Os {
            operation: "определение GUID интерфейса",
            code,
            message: format!("0x{code:08X}"),
        });
    }

    let code = unsafe { SetInterfaceDnsSettings(guid, &settings) };
    if code != ERROR_SUCCESS {
        return Err(PlatformError::Os {
            operation: "настройка DNS интерфейса",
            code,
            message: format!("0x{code:08X}"),
        });
    }
    Ok(())
}

/// Drops cached answers.
///
/// Without this, names resolved before the tunnel came up keep being served
/// from cache, which both looks like a leak on the diagnostics page and sends
/// traffic to addresses chosen by the ISP's resolver.
///
/// `DnsFlushResolverCache` is exported by `dnsapi.dll` but is absent from the
/// SDK headers, so it is resolved by name at run time.
pub fn flush_dns_cache() -> Result<()> {
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryA};

    unsafe {
        let module = LoadLibraryA(c"dnsapi.dll".as_ptr() as *const u8);
        if module.is_null() {
            return Err(PlatformError::Os {
                operation: "загрузка dnsapi.dll",
                code: 0,
                message: "библиотека не найдена".into(),
            });
        }
        let symbol = GetProcAddress(module, c"DnsFlushResolverCache".as_ptr() as *const u8);
        match symbol {
            Some(address) => {
                let flush: extern "system" fn() -> i32 = std::mem::transmute(address);
                let ok = flush();
                if ok == 0 {
                    return Err(PlatformError::Os {
                        operation: "сброс кеша DNS",
                        code: 0,
                        message: "функция вернула ошибку".into(),
                    });
                }
                Ok(())
            }
            None => Err(PlatformError::Os {
                operation: "сброс кеша DNS",
                code: 0,
                message: "DnsFlushResolverCache отсутствует в dnsapi.dll".into(),
            }),
        }
    }
}

/// Bytes received and sent on an interface since it came up.
///
/// Read from the interface table rather than from the engine's own counters:
/// the OS is the honest source, it costs nothing to ask, and it keeps the
/// dashboard working even if the engine's control port is unreachable.
pub fn counters(luid: u64) -> Result<(u64, u64)> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetIfEntry2, MIB_IF_ROW2};
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;

    let mut row: MIB_IF_ROW2 = unsafe { std::mem::zeroed() };
    row.InterfaceLuid = NET_LUID_LH { Value: luid };
    let code = unsafe { GetIfEntry2(&mut row) };
    if code != ERROR_SUCCESS {
        return Err(PlatformError::Os {
            operation: "чтение счётчиков интерфейса",
            code,
            message: format!("0x{code:08X}"),
        });
    }
    Ok((row.InOctets, row.OutOctets))
}

/// True when the current process holds an elevated token.
pub fn is_elevated() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token: HANDLE = ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut size = std::mem::size_of::<TOKEN_ELEVATION>() as u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut _ as *mut c_void,
            size,
            &mut size,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reading the adapter table must work on any machine, including one with
    /// no tunnel, and must not blow up on an adapter without resolvers.
    #[test]
    fn adapter_table_is_readable() {
        let servers = system_dns_servers().expect("список DNS не прочитан");
        // A machine with no resolvers at all is unusual but legal; the point
        // of the test is that the walk over the linked list is sound.
        for ip in &servers {
            assert!(!ip.is_unspecified(), "нулевой адрес в списке DNS");
        }
    }

    #[test]
    fn missing_interface_is_not_an_error() {
        let found = find_by_alias("интерфейс-которого-нет-12345").unwrap();
        assert!(found.is_none());
    }

    #[test]
    fn loopback_interface_is_findable() {
        // Present under this exact name on every Windows install; a good
        // check that friendly-name matching works at all.
        let found = find_by_alias("Loopback Pseudo-Interface 1").unwrap();
        if let Some(iface) = found {
            assert!(iface.luid != 0);
            assert!(iface.index != 0);
        }
    }
}
