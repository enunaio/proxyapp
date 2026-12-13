//! The kill switch: a block-everything rule set in the Windows Filtering
//! Platform, with a short, explicit list of exceptions.
//!
//! Three properties matter here, and each one is a deliberate design choice.
//!
//! **It outlives this program.** The filters carry
//! `FWPM_FILTER_FLAG_PERSISTENT`, so they live in the filtering engine's own
//! database rather than in our process. Killing the service, crashing it or
//! pulling the power does not lift them. With `boot_time` they are also
//! enforced during the window between power-on and the moment the filtering
//! service starts.
//!
//! **It changes atomically.** Every modification runs inside a WFP
//! transaction. There is no instant at which the old rules have been removed
//! and the new ones are not yet in force, which is exactly the instant a leak
//! would slip through on reconnect.
//!
//! **It touches nothing but its own rules.** All objects belong to a provider
//! and a sublayer owned by proxyapp, and every filter has a deterministic GUID
//! derived from its slot number. Cleanup deletes those GUIDs and nothing else,
//! so a third-party VPN or the Windows firewall is never disturbed.
//!
//! Recovery, should the service be unable to run while a lockdown is in place:
//! `proxyapp-service.exe --release-lockdown`, or `scripts\unlock.ps1`.

#![allow(non_snake_case)]

use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::ptr;

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_SUCCESS, FWP_E_ALREADY_EXISTS, FWP_E_BUILTIN_OBJECT,
    FWP_E_FILTER_NOT_FOUND, FWP_E_INCOMPATIBLE_LAYER, FWP_E_IN_USE, FWP_E_NOT_FOUND,
    FWP_E_PROVIDER_NOT_FOUND, FWP_E_SUBLAYER_NOT_FOUND, FWP_E_TIMEOUT, FWP_E_TXN_IN_PROGRESS,
    FWP_E_TYPE_MISMATCH, HANDLE,
};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;

use crate::{LockdownPolicy, LockdownState, PlatformError, Protocol, Result};

// ── Identity ────────────────────────────────────────────────────────────────
// Fixed GUIDs. They are what lets a fresh process recognise and clean up the
// rules left behind by a previous one.

const PROVIDER_KEY: GUID = GUID::from_u128(0x6f1a6f3e_7a3b_4a2d_9d51_1f4b0c8e5a01);
const SUBLAYER_KEY: GUID = GUID::from_u128(0x6f1a6f3e_7a3b_4a2d_9d51_1f4b0c8e5a02);

/// Filter GUIDs are `FILTER_KEY_BASE` with the slot number in the low bytes.
const FILTER_KEY_BASE: u128 = 0x6f1a6f3e_7a3b_4a2d_9d51_1f4b0c8e0000;

/// Slots probed when counting or clearing. Must exceed the largest rule set we
/// can generate: eight layers times the fixed rules, plus four layers per
/// bootstrap hole, plus the boot-time block.
const MAX_SLOTS: u16 = 448;

/// Boot-time filters live in their own slot range so that the runtime rules
/// can be rebuilt on every reconnect without touching them.
const BOOT_SLOT_START: u16 = 384;

/// Highest possible sublayer weight: our verdict is evaluated against the
/// Windows firewall's, and a block from our side must not be overridable.
const SUBLAYER_WEIGHT: u16 = u16::MAX;

// Filter weights inside our sublayer, lowest first. Within a sublayer the
// heaviest matching filter decides, and a block beats a permit of equal
// weight, so this ladder is the policy:
//
//   block everything
//     < DHCP, neighbour discovery, the local network may pass
//       < but plain DNS may not, even to the router
//         < loopback may, so a local resolver still works
//           < the tunnel may
//             < and the engine may reach the proxy server
const W_BLOCK_ALL: u8 = 0;
const W_PERMIT_DHCP: u8 = 2;
const W_PERMIT_NDP: u8 = 3;
const W_PERMIT_LAN: u8 = 4;
const W_BLOCK_DNS: u8 = 6;
const W_PERMIT_LOOPBACK: u8 = 8;
const W_PERMIT_TUNNEL: u8 = 10;
const W_PERMIT_BOOTSTRAP: u8 = 12;

const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const IPPROTO_ICMPV6: u8 = 58;

/// `RPC_C_AUTHN_DEFAULT`; spelled out to avoid pulling in the RPC headers.
const RPC_C_AUTHN_DEFAULT: u32 = 0xFFFF_FFFF;

/// The `Fwpm*` functions return a `WIN32_ERROR`-shaped `u32`, while the
/// `FWP_E_*` constants are declared as `HRESULT`. Same bits, different Rust
/// type; converting in one place beats transcribing the numbers by hand,
/// which is how `FWP_E_ALREADY_EXISTS` first got written down as the value of
/// `FWP_E_IN_USE`.
const fn hr(code: windows_sys::core::HRESULT) -> u32 {
    code as u32
}

// ── Engine handle ───────────────────────────────────────────────────────────

/// An open session with the filtering engine.
///
/// The session is deliberately **not** dynamic: a dynamic session discards its
/// objects when the handle closes, which is the opposite of what a kill switch
/// needs.
struct Engine {
    handle: HANDLE,
}

impl Engine {
    fn open() -> Result<Self> {
        let mut name: Vec<u16> = wide("proxyapp");
        let mut description: Vec<u16> = wide("Блокировка трафика мимо туннеля");

        let mut session: FWPM_SESSION0 = unsafe { std::mem::zeroed() };
        session.displayData.name = name.as_mut_ptr();
        session.displayData.description = description.as_mut_ptr();
        // No FWPM_SESSION_FLAG_DYNAMIC: objects must outlive the handle.
        session.flags = 0;
        session.txnWaitTimeoutInMSec = 10_000;

        let mut handle: HANDLE = ptr::null_mut();
        let code = unsafe {
            FwpmEngineOpen0(
                ptr::null(),
                RPC_C_AUTHN_DEFAULT,
                ptr::null(),
                &session,
                &mut handle,
            )
        };
        check(code, "открытие движка фильтрации")?;
        Ok(Engine { handle })
    }

    fn transaction(&self) -> Result<Transaction<'_>> {
        let code = unsafe { FwpmTransactionBegin0(self.handle, 0) };
        check(code, "начало транзакции")?;
        Ok(Transaction {
            engine: self,
            done: false,
        })
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe { FwpmEngineClose0(self.handle) };
        }
    }
}

/// Rolls the transaction back unless `commit` was called.
///
/// This is what guarantees the atomicity the kill switch depends on: if adding
/// the twentieth filter fails, the previous nineteen never become visible and
/// the lockdown that was already in place stays exactly as it was.
struct Transaction<'a> {
    engine: &'a Engine,
    done: bool,
}

impl Transaction<'_> {
    fn commit(mut self) -> Result<()> {
        let code = unsafe { FwpmTransactionCommit0(self.engine.handle) };
        self.done = true;
        check(code, "фиксация транзакции")
    }
}

impl Drop for Transaction<'_> {
    fn drop(&mut self) {
        if !self.done {
            unsafe { FwpmTransactionAbort0(self.engine.handle) };
        }
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn check(code: u32, operation: &'static str) -> Result<()> {
    if code == ERROR_SUCCESS {
        return Ok(());
    }
    if code == ERROR_ACCESS_DENIED {
        return Err(PlatformError::AccessDenied(operation));
    }
    Err(PlatformError::Os {
        operation,
        code,
        message: describe(code),
    })
}

fn describe(code: u32) -> String {
    let text = match code {
        c if c == hr(FWP_E_FILTER_NOT_FOUND) => "фильтр не найден",
        c if c == hr(FWP_E_SUBLAYER_NOT_FOUND) => "подслой не найден",
        c if c == hr(FWP_E_PROVIDER_NOT_FOUND) => "провайдер не найден",
        c if c == hr(FWP_E_NOT_FOUND) => "объект не найден",
        c if c == hr(FWP_E_ALREADY_EXISTS) => "объект уже существует",
        c if c == hr(FWP_E_IN_USE) => "объект используется и не может быть удалён",
        c if c == hr(FWP_E_BUILTIN_OBJECT) => "встроенный объект изменять нельзя",
        c if c == hr(FWP_E_TXN_IN_PROGRESS) => "транзакция уже начата",
        c if c == hr(FWP_E_TIMEOUT) => "движок фильтрации не ответил вовремя",
        c if c == hr(FWP_E_INCOMPATIBLE_LAYER) => "условие не применимо к этому слою",
        c if c == hr(FWP_E_TYPE_MISMATCH) => "тип значения не подходит условию",
        c if c == ERROR_ACCESS_DENIED => "отказано в доступе",
        _ => return format!("0x{code:08X}"),
    };
    text.into()
}

// ── Condition building ──────────────────────────────────────────────────────

/// Owns every heap value a filter's conditions point at.
///
/// WFP condition values for 64-bit integers, byte arrays and blobs are
/// *pointers*. The engine reads them during `FwpmFilterAdd0`, so the backing
/// storage has to stay put and stay alive until that call returns. Boxing into
/// this arena is what makes that true even as the vectors grow.
#[derive(Default)]
// clippy предлагает убрать Box внутри Vec как лишний. Здесь это не лишнее и
// не стилистика: движок фильтрации получает сырые указатели на эти значения,
// а Vec при росте переносит своё содержимое в новое место. Без Box указатели
// стали бы висячими ровно в тот момент, когда к арене добавили ещё одно
// условие. Box держит значение на месте, что бы ни делал Vec.
#[allow(clippy::vec_box)]
struct Arena {
    u64s: Vec<Box<u64>>,
    addr16: Vec<Box<FWP_BYTE_ARRAY16>>,
    v4masks: Vec<Box<FWP_V4_ADDR_AND_MASK>>,
    v6masks: Vec<Box<FWP_V6_ADDR_AND_MASK>>,
    app_ids: Vec<AppId>,
}

/// An application identifier obtained from the engine, freed by the engine.
struct AppId(*mut FWP_BYTE_BLOB);

impl AppId {
    fn for_path(path: &Path) -> Result<Self> {
        use std::os::windows::ffi::OsStrExt;
        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut blob: *mut FWP_BYTE_BLOB = ptr::null_mut();
        let code = unsafe { FwpmGetAppIdFromFileName0(wide.as_ptr(), &mut blob) };
        check(code, "получение идентификатора приложения")?;
        Ok(AppId(blob))
    }
}

impl Drop for AppId {
    fn drop(&mut self) {
        if !self.0.is_null() {
            let mut raw = self.0 as *mut c_void;
            unsafe { FwpmFreeMemory0(&mut raw) };
            self.0 = ptr::null_mut();
        }
    }
}

#[derive(Clone, Debug)]
enum Condition {
    /// Traffic entering or leaving on this interface, matched by LUID.
    LocalInterface(u64),
    /// Only this executable.
    AppId(std::path::PathBuf),
    RemoteAddrV4(Ipv4Addr),
    RemoteAddrV6(Ipv6Addr),
    RemoteSubnetV4 { addr: Ipv4Addr, prefix: u8 },
    RemoteSubnetV6 { addr: Ipv6Addr, prefix: u8 },
    RemotePort(u16),
    LocalPort(u16),
    IpProtocol(u8),
    Loopback,
    IcmpType(u16),
}

impl Condition {
    fn lower(&self, arena: &mut Arena) -> Result<FWPM_FILTER_CONDITION0> {
        let mut c: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
        c.matchType = FWP_MATCH_EQUAL;

        match self {
            Condition::LocalInterface(luid) => {
                c.fieldKey = FWPM_CONDITION_IP_LOCAL_INTERFACE;
                c.conditionValue.r#type = FWP_UINT64;
                arena.u64s.push(Box::new(*luid));
                let slot = arena.u64s.last_mut().unwrap();
                c.conditionValue.Anonymous.uint64 = &mut **slot as *mut u64;
            }
            Condition::AppId(path) => {
                c.fieldKey = FWPM_CONDITION_ALE_APP_ID;
                c.conditionValue.r#type = FWP_BYTE_BLOB_TYPE;
                let id = AppId::for_path(path)?;
                let raw = id.0;
                arena.app_ids.push(id);
                c.conditionValue.Anonymous.byteBlob = raw;
            }
            Condition::RemoteAddrV4(addr) => {
                c.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
                c.conditionValue.r#type = FWP_UINT32;
                // WFP takes IPv4 addresses in host byte order.
                c.conditionValue.Anonymous.uint32 = u32::from(*addr);
            }
            Condition::RemoteAddrV6(addr) => {
                c.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
                c.conditionValue.r#type = FWP_BYTE_ARRAY16_TYPE;
                arena.addr16.push(Box::new(FWP_BYTE_ARRAY16 {
                    byteArray16: addr.octets(),
                }));
                let slot = arena.addr16.last_mut().unwrap();
                c.conditionValue.Anonymous.byteArray16 = &mut **slot as *mut FWP_BYTE_ARRAY16;
            }
            Condition::RemoteSubnetV4 { addr, prefix } => {
                c.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
                c.conditionValue.r#type = FWP_V4_ADDR_MASK;
                arena.v4masks.push(Box::new(FWP_V4_ADDR_AND_MASK {
                    addr: u32::from(*addr),
                    mask: prefix_to_mask_v4(*prefix),
                }));
                let slot = arena.v4masks.last_mut().unwrap();
                c.conditionValue.Anonymous.v4AddrMask = &mut **slot as *mut FWP_V4_ADDR_AND_MASK;
            }
            Condition::RemoteSubnetV6 { addr, prefix } => {
                c.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
                c.conditionValue.r#type = FWP_V6_ADDR_MASK;
                arena.v6masks.push(Box::new(FWP_V6_ADDR_AND_MASK {
                    addr: addr.octets(),
                    prefixLength: *prefix,
                }));
                let slot = arena.v6masks.last_mut().unwrap();
                c.conditionValue.Anonymous.v6AddrMask = &mut **slot as *mut FWP_V6_ADDR_AND_MASK;
            }
            Condition::RemotePort(port) => {
                c.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
                c.conditionValue.r#type = FWP_UINT16;
                c.conditionValue.Anonymous.uint16 = *port;
            }
            Condition::LocalPort(port) => {
                c.fieldKey = FWPM_CONDITION_IP_LOCAL_PORT;
                c.conditionValue.r#type = FWP_UINT16;
                c.conditionValue.Anonymous.uint16 = *port;
            }
            Condition::IpProtocol(proto) => {
                c.fieldKey = FWPM_CONDITION_IP_PROTOCOL;
                c.conditionValue.r#type = FWP_UINT8;
                c.conditionValue.Anonymous.uint8 = *proto;
            }
            Condition::Loopback => {
                c.fieldKey = FWPM_CONDITION_FLAGS;
                c.matchType = FWP_MATCH_FLAGS_ALL_SET;
                c.conditionValue.r#type = FWP_UINT32;
                c.conditionValue.Anonymous.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
            }
            Condition::IcmpType(ty) => {
                // WFP has no dedicated ICMP-type key: on these layers the
                // type is carried in the local port field, and the code in
                // the remote port field.
                c.fieldKey = FWPM_CONDITION_IP_LOCAL_PORT;
                c.conditionValue.r#type = FWP_UINT16;
                c.conditionValue.Anonymous.uint16 = *ty;
            }
        }
        Ok(c)
    }
}

fn prefix_to_mask_v4(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix.min(32))
    }
}

// ── Rule set ────────────────────────────────────────────────────────────────

// Two families of layers, and the difference between them is the whole reason
// both are used.
//
// The ALE layers are consulted once, when a socket is being connected or a
// connection accepted. That is where the identity of the calling program is
// known, so it is the only place the bootstrap hole can be pinned to one
// executable. But a verdict there says nothing about traffic on a connection
// that was already open: an ALE-only rule set lets a download started before
// the lockdown keep running.
//
// The transport layers see every packet. They cannot match on the program,
// but they do cut existing flows the moment the rules change — which is
// exactly what "the VPS went away" has to mean.
//
// Installing both gives a connection two gates to pass instead of one.

const LAYER_CONNECT_V4: GUID = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
const LAYER_CONNECT_V6: GUID = FWPM_LAYER_ALE_AUTH_CONNECT_V6;
const LAYER_RECV_V4: GUID = FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4;
const LAYER_RECV_V6: GUID = FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6;

const ALE_V4: [GUID; 2] = [LAYER_CONNECT_V4, LAYER_RECV_V4];
const ALE_V6: [GUID; 2] = [LAYER_CONNECT_V6, LAYER_RECV_V6];

const TRANSPORT_V4: [GUID; 2] = [
    FWPM_LAYER_OUTBOUND_TRANSPORT_V4,
    FWPM_LAYER_INBOUND_TRANSPORT_V4,
];
const TRANSPORT_V6: [GUID; 2] = [
    FWPM_LAYER_OUTBOUND_TRANSPORT_V6,
    FWPM_LAYER_INBOUND_TRANSPORT_V6,
];

/// Every layer the lockdown touches.
fn all_layers() -> Vec<GUID> {
    ALE_V4
        .iter()
        .chain(ALE_V6.iter())
        .chain(TRANSPORT_V4.iter())
        .chain(TRANSPORT_V6.iter())
        .copied()
        .collect()
}

fn v4_layers() -> Vec<GUID> {
    ALE_V4.iter().chain(TRANSPORT_V4.iter()).copied().collect()
}

fn v6_layers() -> Vec<GUID> {
    ALE_V6.iter().chain(TRANSPORT_V6.iter()).copied().collect()
}

fn is_ale(layer: &GUID) -> bool {
    ALE_V4.iter().chain(ALE_V6.iter()).any(|l| guid_eq(l, layer))
}

/// Used by the test that no IPv6 permit can reach the public internet.
#[cfg_attr(not(test), allow(dead_code))]
fn is_v6_layer(layer: &GUID) -> bool {
    ALE_V6
        .iter()
        .chain(TRANSPORT_V6.iter())
        .any(|l| guid_eq(l, layer))
}

fn guid_eq(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

struct Rule {
    name: String,
    layer: GUID,
    block: bool,
    weight: u8,
    boot_time: bool,
    conditions: Vec<Condition>,
}

impl Rule {
    fn new(name: impl Into<String>, layer: GUID, block: bool, weight: u8) -> Self {
        Rule {
            name: name.into(),
            layer,
            block,
            weight,
            boot_time: false,
            conditions: Vec::new(),
        }
    }

    fn with(mut self, condition: Condition) -> Self {
        self.conditions.push(condition);
        self
    }

    fn at_boot(mut self) -> Self {
        self.boot_time = true;
        self
    }
}

/// Turns the policy into the exact list of filters to install.
///
/// Kept as a pure function so the rule set can be inspected and unit tested
/// without touching the filtering engine.
fn build_rules(policy: &LockdownPolicy) -> Vec<Rule> {
    let mut rules = Vec::new();

    // 1. Deny everything. Everything below is an exception to this.
    for layer in all_layers() {
        rules.push(Rule::new("блокировать весь трафик", layer, true, W_BLOCK_ALL));
    }

    // 2. Loopback. Without it the machine cannot talk to itself, which breaks
    //    the engine's own control socket and a great deal of ordinary
    //    software. It never leaves the machine, so it leaks nothing.
    //
    //    Matched twice: by the loopback flag, which the ALE layers set, and by
    //    address range, because the flag is not reliably present on every
    //    packet at the transport layers.
    for layer in all_layers() {
        rules.push(
            Rule::new("разрешить петлю", layer, false, W_PERMIT_LOOPBACK)
                .with(Condition::Loopback),
        );
    }
    for layer in v4_layers() {
        rules.push(
            Rule::new("разрешить 127.0.0.0/8", layer, false, W_PERMIT_LOOPBACK).with(
                Condition::RemoteSubnetV4 {
                    addr: Ipv4Addr::new(127, 0, 0, 0),
                    prefix: 8,
                },
            ),
        );
    }
    for layer in v6_layers() {
        rules.push(
            Rule::new("разрешить ::1", layer, false, W_PERMIT_LOOPBACK).with(
                Condition::RemoteSubnetV6 {
                    addr: Ipv6Addr::LOCALHOST,
                    prefix: 128,
                },
            ),
        );
    }

    // 3. The tunnel itself. Traffic on the TUN adapter is by definition
    //    traffic that has already been handed to the proxy.
    if let Some(luid) = policy.tunnel_interface_luid {
        for layer in all_layers() {
            rules.push(
                Rule::new("разрешить туннель", layer, false, W_PERMIT_TUNNEL)
                    .with(Condition::LocalInterface(luid)),
            );
        }
    }

    // 4. The bootstrap hole: the engine process reaching the proxy server.
    //    This is real traffic that leaves outside the tunnel, so it is pinned
    //    as tightly as each layer allows — on the ALE layers to one
    //    executable, address, port and protocol; on the transport layers,
    //    where the program is not visible, to the address, port and protocol.
    //    A packet has to satisfy both.
    for allow in &policy.bootstrap {
        for layer in layers_for(allow.remote_ip) {
            let mut rule = Rule::new(
                format!("разрешить подключение к прокси {}", allow.remote_port),
                layer,
                false,
                W_PERMIT_BOOTSTRAP,
            )
            .with(Condition::RemotePort(allow.remote_port));

            if is_ale(&layer) {
                rule = rule.with(Condition::AppId(allow.app_path.clone()));
            }

            rule = match allow.remote_ip {
                IpAddr::V4(v4) => rule.with(Condition::RemoteAddrV4(v4)),
                IpAddr::V6(v6) => rule.with(Condition::RemoteAddrV6(v6)),
            };

            rule = match allow.protocol {
                Protocol::Tcp => rule.with(Condition::IpProtocol(IPPROTO_TCP)),
                Protocol::Udp => rule.with(Condition::IpProtocol(IPPROTO_UDP)),
                Protocol::Any => rule,
            };

            rules.push(rule);
        }
    }

    // 5. DHCP. A machine that cannot renew its lease loses the very link the
    //    tunnel runs over. Restricted to the protocol's own ports.
    if policy.allow_dhcp {
        for layer in v4_layers() {
            let mut rule = Rule::new("разрешить DHCP", layer, false, W_PERMIT_DHCP)
                .with(Condition::IpProtocol(IPPROTO_UDP))
                .with(Condition::LocalPort(68));
            // The inbound direction sees the server's port as remote, so only
            // the outbound side can pin both ends.
            if guid_eq(&layer, &LAYER_CONNECT_V4)
                || guid_eq(&layer, &FWPM_LAYER_OUTBOUND_TRANSPORT_V4)
            {
                rule = rule.with(Condition::RemotePort(67));
            }
            rules.push(rule);
        }
        if !policy.block_ipv6 {
            for layer in v6_layers() {
                let mut rule = Rule::new("разрешить DHCPv6", layer, false, W_PERMIT_DHCP)
                    .with(Condition::IpProtocol(IPPROTO_UDP))
                    .with(Condition::LocalPort(546));
                if guid_eq(&layer, &LAYER_CONNECT_V6)
                    || guid_eq(&layer, &FWPM_LAYER_OUTBOUND_TRANSPORT_V6)
                {
                    rule = rule.with(Condition::RemotePort(547));
                }
                rules.push(rule);
            }
        }
    }

    // 6. The local network, if the user wants printers and file shares to keep
    //    working. Off by default is tempting, but a machine that loses its NAS
    //    the moment protection turns on gets the protection turned off.
    if policy.allow_lan {
        for (addr, prefix) in [
            (Ipv4Addr::new(10, 0, 0, 0), 8),
            (Ipv4Addr::new(172, 16, 0, 0), 12),
            (Ipv4Addr::new(192, 168, 0, 0), 16),
            (Ipv4Addr::new(169, 254, 0, 0), 16),
            (Ipv4Addr::new(224, 0, 0, 0), 4),
            (Ipv4Addr::new(255, 255, 255, 255), 32),
        ] {
            for layer in v4_layers() {
                rules.push(
                    Rule::new("разрешить локальную сеть", layer, false, W_PERMIT_LAN)
                        .with(Condition::RemoteSubnetV4 { addr, prefix }),
                );
            }
        }
        if !policy.block_ipv6 {
            for (addr, prefix) in [
                (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
                (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
                (Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),
            ] {
                for layer in v6_layers() {
                    rules.push(
                        Rule::new("разрешить локальную сеть IPv6", layer, false, W_PERMIT_LAN)
                            .with(Condition::RemoteSubnetV6 { addr, prefix }),
                    );
                }
            }
        }
    }

    // 7. Neighbour discovery. IPv6 link-local addressing stops working without
    //    it, and it cannot carry traffic off the link.
    if !policy.block_ipv6 {
        for icmp_type in [133u16, 134, 135, 136] {
            for layer in ALE_V6 {
                rules.push(
                    Rule::new("разрешить обнаружение соседей", layer, false, W_PERMIT_NDP)
                        .with(Condition::IpProtocol(IPPROTO_ICMPV6))
                        .with(Condition::IcmpType(icmp_type)),
                );
            }
        }
    }

    // 8. Plain DNS, nailed shut.
    //
    //    Without this the local-network exception above would quietly undo
    //    the DNS protection: on most home networks the resolver *is* the
    //    router, so queries would be permitted as local traffic and the ISP
    //    would see every name looked up. Encrypted DNS needs no special case
    //    here — it is caught by the block-everything rule like anything else.
    if policy.block_plain_dns {
        for (port, proto) in [(53u16, IPPROTO_UDP), (53, IPPROTO_TCP), (853, IPPROTO_TCP)] {
            for layer in all_layers() {
                rules.push(
                    Rule::new(
                        format!("блокировать DNS мимо туннеля ({port})"),
                        layer,
                        true,
                        W_BLOCK_DNS,
                    )
                    .with(Condition::IpProtocol(proto))
                    .with(Condition::RemotePort(port)),
                );
            }
        }
    }

    // 9. Protection during boot, before the filtering service is up. These
    //    filters carry no interface or application conditions, because none of
    //    those objects exist that early.
    if policy.boot_time {
        for layer in all_layers() {
            rules.push(
                Rule::new("блокировать трафик при загрузке", layer, true, W_BLOCK_ALL).at_boot(),
            );
            rules.push(
                Rule::new("разрешить петлю при загрузке", layer, false, W_PERMIT_LOOPBACK)
                    .at_boot()
                    .with(Condition::Loopback),
            );
        }
    }

    rules
}

fn layers_for(ip: IpAddr) -> Vec<GUID> {
    match ip {
        IpAddr::V4(_) => v4_layers(),
        IpAddr::V6(_) => v6_layers(),
    }
}

fn filter_key(slot: u16) -> GUID {
    GUID::from_u128(FILTER_KEY_BASE | slot as u128)
}

// ── Public operations ───────────────────────────────────────────────────────

/// Installs the lockdown described by `policy`, replacing any rule set this
/// program installed earlier. Atomic.
pub fn engage(policy: &LockdownPolicy) -> Result<()> {
    install(policy, true)
}

/// Offers the whole rule set to the filtering engine and then abandons the
/// transaction, so nothing is ever enforced.
///
/// The engine validates every filter and condition as it is added, and a
/// single rejected one aborts the entire transaction. Strict mode is the only
/// path that adds the boot-time filters, and none of the live tests had ever
/// exercised them, so a condition the engine refuses at boot-time layers
/// would have surfaced as «не удалось включить блокировку» on the first real
/// connect in strict mode. This finds that out without touching the network.
pub fn validate(policy: &LockdownPolicy) -> Result<()> {
    install(policy, false)
}

fn install(policy: &LockdownPolicy, commit: bool) -> Result<()> {
    let engine = Engine::open()?;
    let rules = build_rules(policy);

    let runtime: Vec<&Rule> = rules.iter().filter(|r| !r.boot_time).collect();
    let boot: Vec<&Rule> = rules.iter().filter(|r| r.boot_time).collect();

    if runtime.len() > BOOT_SLOT_START as usize {
        return Err(PlatformError::Os {
            operation: "построение правил",
            code: 0,
            message: format!("правил {} — больше, чем зарезервировано слотов", runtime.len()),
        });
    }
    if boot.len() > (MAX_SLOTS - BOOT_SLOT_START) as usize {
        return Err(PlatformError::Os {
            operation: "построение правил",
            code: 0,
            message: "слишком много правил на время загрузки".into(),
        });
    }

    let tx = engine.transaction()?;

    ensure_provider(&engine)?;
    ensure_sublayer(&engine)?;
    delete_all_filters(&engine)?;

    // The arena must outlive every FwpmFilterAdd0 call below, because the
    // engine reads through the pointers the conditions carry.
    let mut arena = Arena::default();

    for (i, rule) in runtime.iter().enumerate() {
        add_filter(&engine, rule, filter_key(i as u16), &mut arena)?;
    }
    for (i, rule) in boot.iter().enumerate() {
        add_filter(
            &engine,
            rule,
            filter_key(BOOT_SLOT_START + i as u16),
            &mut arena,
        )?;
    }

    if !commit {
        // Dropping an uncommitted transaction aborts it; every provider,
        // sublayer and filter added above is discarded unseen.
        drop(tx);
        drop(arena);
        return Ok(());
    }

    tx.commit()?;
    drop(arena);
    tracing::info!(
        runtime = runtime.len(),
        boot = boot.len(),
        "блокировка установлена"
    );
    Ok(())
}

/// Removes every object this program owns. Safe to call when nothing is
/// installed.
pub fn release() -> Result<()> {
    let engine = Engine::open()?;
    let tx = engine.transaction()?;

    delete_all_filters(&engine)?;

    // "Not found" is the normal answer when nothing was installed, which is
    // what `release` is routinely called with.
    let code = unsafe { FwpmSubLayerDeleteByKey0(engine.handle, &SUBLAYER_KEY) };
    if code != ERROR_SUCCESS && code != hr(FWP_E_SUBLAYER_NOT_FOUND) && code != hr(FWP_E_NOT_FOUND)
    {
        check(code, "удаление подслоя")?;
    }
    let code = unsafe { FwpmProviderDeleteByKey0(engine.handle, &PROVIDER_KEY) };
    if code != ERROR_SUCCESS && code != hr(FWP_E_PROVIDER_NOT_FOUND) && code != hr(FWP_E_NOT_FOUND)
    {
        check(code, "удаление провайдера")?;
    }

    tx.commit()?;
    tracing::info!("блокировка снята");
    Ok(())
}

/// Counts the filters that are actually present in the engine right now.
///
/// Deliberately asks the OS rather than trusting anything this process
/// remembers: after a crash, the engine is the only honest source.
pub fn state() -> Result<LockdownState> {
    let engine = Engine::open()?;
    let mut count = 0u32;
    for slot in 0..MAX_SLOTS {
        let key = filter_key(slot);
        let mut filter: *mut FWPM_FILTER0 = ptr::null_mut();
        let code = unsafe { FwpmFilterGetByKey0(engine.handle, &key, &mut filter) };
        if code == ERROR_SUCCESS {
            count += 1;
            let mut raw = filter as *mut c_void;
            unsafe { FwpmFreeMemory0(&mut raw) };
        }
    }
    Ok(LockdownState {
        active: count > 0,
        filter_count: count,
        persistent: count > 0,
    })
}

fn ensure_provider(engine: &Engine) -> Result<()> {
    let mut name = wide("proxyapp");
    let mut description = wide("Правила Kill Switch приложения proxyapp");

    let mut provider: FWPM_PROVIDER0 = unsafe { std::mem::zeroed() };
    provider.providerKey = PROVIDER_KEY;
    provider.displayData.name = name.as_mut_ptr();
    provider.displayData.description = description.as_mut_ptr();
    provider.flags = FWPM_PROVIDER_FLAG_PERSISTENT;

    let code = unsafe { FwpmProviderAdd0(engine.handle, &provider, ptr::null_mut()) };
    if code == hr(FWP_E_ALREADY_EXISTS) {
        return Ok(());
    }
    check(code, "создание провайдера")
}

fn ensure_sublayer(engine: &Engine) -> Result<()> {
    let mut name = wide("proxyapp kill switch");
    let mut description = wide("Запрет трафика мимо туннеля");

    let mut provider_key = PROVIDER_KEY;
    let mut sublayer: FWPM_SUBLAYER0 = unsafe { std::mem::zeroed() };
    sublayer.subLayerKey = SUBLAYER_KEY;
    sublayer.displayData.name = name.as_mut_ptr();
    sublayer.displayData.description = description.as_mut_ptr();
    sublayer.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
    sublayer.providerKey = &mut provider_key;
    sublayer.weight = SUBLAYER_WEIGHT;

    let code = unsafe { FwpmSubLayerAdd0(engine.handle, &sublayer, ptr::null_mut()) };
    if code == hr(FWP_E_ALREADY_EXISTS) {
        return Ok(());
    }
    check(code, "создание подслоя")
}

fn delete_all_filters(engine: &Engine) -> Result<()> {
    for slot in 0..MAX_SLOTS {
        let key = filter_key(slot);
        let code = unsafe { FwpmFilterDeleteByKey0(engine.handle, &key) };
        if code != ERROR_SUCCESS && code != hr(FWP_E_FILTER_NOT_FOUND) && code != hr(FWP_E_NOT_FOUND)
        {
            check(code, "удаление фильтра")?;
        }
    }
    Ok(())
}

fn add_filter(engine: &Engine, rule: &Rule, key: GUID, arena: &mut Arena) -> Result<()> {
    let mut conditions: Vec<FWPM_FILTER_CONDITION0> = Vec::with_capacity(rule.conditions.len());
    for c in &rule.conditions {
        conditions.push(c.lower(arena)?);
    }

    let mut name = wide(&rule.name);
    let mut provider_key = PROVIDER_KEY;

    let mut filter: FWPM_FILTER0 = unsafe { std::mem::zeroed() };
    filter.filterKey = key;
    filter.displayData.name = name.as_mut_ptr();
    filter.layerKey = rule.layer;
    filter.subLayerKey = SUBLAYER_KEY;
    filter.providerKey = &mut provider_key;
    filter.flags = if rule.boot_time {
        FWPM_FILTER_FLAG_BOOTTIME
    } else {
        FWPM_FILTER_FLAG_PERSISTENT
    };
    filter.weight.r#type = FWP_UINT8;
    filter.weight.Anonymous.uint8 = rule.weight;
    filter.action.r#type = if rule.block {
        FWP_ACTION_BLOCK
    } else {
        FWP_ACTION_PERMIT
    };
    filter.numFilterConditions = conditions.len() as u32;
    filter.filterCondition = if conditions.is_empty() {
        ptr::null_mut()
    } else {
        conditions.as_mut_ptr()
    };

    let code = unsafe { FwpmFilterAdd0(engine.handle, &filter, ptr::null_mut(), ptr::null_mut()) };
    check(code, "создание фильтра")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::BootstrapAllow;
    use std::path::PathBuf;

    fn policy() -> LockdownPolicy {
        LockdownPolicy {
            tunnel_interface_luid: Some(0x1234),
            bootstrap: vec![BootstrapAllow {
                app_path: PathBuf::from(r"C:\Program Files\proxyapp\sing-box.exe"),
                remote_ip: "203.0.113.10".parse().unwrap(),
                remote_port: 24901,
                protocol: Protocol::Tcp,
            }],
            allow_lan: true,
            allow_dhcp: true,
            block_ipv6: true,
            block_plain_dns: true,
            boot_time: true,
        }
    }

    #[test]
    fn every_layer_gets_a_block_all() {
        let rules = build_rules(&policy());
        for layer in all_layers() {
            let found = rules.iter().any(|r| {
                r.block && r.conditions.is_empty() && !r.boot_time && guid_eq(&r.layer, &layer)
            });
            assert!(found, "в слое нет безусловной блокировки");
        }
    }

    /// Both families must be present, or the lockdown would only stop new
    /// connections and leave running ones alone.
    #[test]
    fn both_ale_and_transport_layers_are_covered() {
        let rules = build_rules(&policy());
        assert_eq!(all_layers().len(), 8);
        assert!(rules.iter().any(|r| is_ale(&r.layer)));
        assert!(rules.iter().any(|r| !is_ale(&r.layer)));
    }

    /// The property that makes the exception list safe: no permit may be
    /// unconditional, or it would swallow the block-all.
    #[test]
    fn no_permit_is_unconditional() {
        for rule in build_rules(&policy()) {
            if !rule.block {
                assert!(
                    !rule.conditions.is_empty(),
                    "безусловное разрешение «{}» открыло бы весь трафик",
                    rule.name
                );
            }
        }
    }

    #[test]
    fn permits_outweigh_the_block() {
        for rule in build_rules(&policy()) {
            if !rule.block {
                assert!(
                    rule.weight > W_BLOCK_ALL,
                    "разрешение «{}» не перевесит блокировку",
                    rule.name
                );
            }
        }
    }

    #[test]
    fn blocking_ipv6_leaves_no_ipv6_permits() {
        let p = LockdownPolicy {
            block_ipv6: true,
            ..policy()
        };
        for rule in build_rules(&p) {
            if is_v6_layer(&rule.layer) && !rule.block {
                // Loopback and the tunnel itself are the only exceptions, and
                // neither can carry traffic to the public internet. The
                // loopback address is spelled out rather than accepting any
                // subnet, so that widening it later trips this test.
                let ok = rule.conditions.iter().any(|c| {
                    matches!(c, Condition::Loopback | Condition::LocalInterface(_))
                        || matches!(
                            c,
                            Condition::RemoteSubnetV6 {
                                addr: Ipv6Addr::LOCALHOST,
                                prefix: 128
                            }
                        )
                });
                assert!(ok, "IPv6 выпущен наружу правилом «{}»", rule.name);
            }
        }
    }

    #[test]
    fn bootstrap_rule_is_pinned_to_app_address_and_port() {
        let rules = build_rules(&policy());
        let bootstrap: Vec<_> = rules
            .iter()
            .filter(|r| r.weight == W_PERMIT_BOOTSTRAP)
            .collect();
        assert!(!bootstrap.is_empty());
        for rule in bootstrap {
            // Only the ALE layers can see which program is calling.
            if is_ale(&rule.layer) {
                assert!(
                    rule.conditions
                        .iter()
                        .any(|c| matches!(c, Condition::AppId(_))),
                    "правило на ALE-слое не привязано к программе"
                );
            }
            assert!(rule
                .conditions
                .iter()
                .any(|c| matches!(c, Condition::RemoteAddrV4(_) | Condition::RemoteAddrV6(_))));
            assert!(rule
                .conditions
                .iter()
                .any(|c| matches!(c, Condition::RemotePort(_))));
        }
    }

    #[test]
    fn without_a_tunnel_nothing_is_permitted_on_an_interface() {
        let p = LockdownPolicy {
            tunnel_interface_luid: None,
            ..policy()
        };
        assert!(!build_rules(&p).iter().any(|r| r
            .conditions
            .iter()
            .any(|c| matches!(c, Condition::LocalInterface(_)))));
    }

    #[test]
    fn rule_count_fits_the_reserved_slots() {
        let maximal = LockdownPolicy {
            tunnel_interface_luid: Some(1),
            bootstrap: (0..8)
                .map(|i| BootstrapAllow {
                    app_path: PathBuf::from(r"C:\x.exe"),
                    remote_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, i)),
                    remote_port: 1080,
                    protocol: Protocol::Any,
                })
                .collect(),
            allow_lan: true,
            allow_dhcp: true,
            block_ipv6: false,
            block_plain_dns: true,
            boot_time: true,
        };
        let rules = build_rules(&maximal);
        let runtime = rules.iter().filter(|r| !r.boot_time).count();
        let boot = rules.iter().filter(|r| r.boot_time).count();
        assert!(runtime <= BOOT_SLOT_START as usize, "правил среды: {runtime}");
        assert!(
            boot <= (MAX_SLOTS - BOOT_SLOT_START) as usize,
            "правил загрузки: {boot}"
        );
    }

    #[test]
    fn filter_keys_are_distinct() {
        let mut seen = std::collections::HashSet::new();
        for slot in 0..MAX_SLOTS {
            let k = filter_key(slot);
            assert!(
                seen.insert((k.data1, k.data2, k.data3, k.data4)),
                "повтор GUID на слоте {slot}"
            );
        }
    }

    /// The weight ladder is the policy, so it is checked at compile time:
    /// a value changed by accident never builds, let alone ships.
    const _: () = {
        assert!(W_PERMIT_DHCP > W_BLOCK_ALL);
        assert!(W_PERMIT_LAN > W_BLOCK_ALL);
        assert!(W_BLOCK_DNS > W_PERMIT_LAN, "разрешение LAN перевесит запрет DNS");
        assert!(
            W_PERMIT_LOOPBACK > W_BLOCK_DNS,
            "локальный резолвер перестанет работать"
        );
        assert!(
            W_PERMIT_TUNNEL > W_BLOCK_DNS,
            "запрет DNS перевесит туннель и сломает разрешение имён"
        );
        assert!(W_PERMIT_BOOTSTRAP > W_PERMIT_TUNNEL);
    };

    /// The local-network exception must not become a DNS exception.
    #[test]
    fn dns_block_outweighs_the_lan_permit() {
        let rules = build_rules(&policy());
        let dns_blocks: Vec<_> = rules
            .iter()
            .filter(|r| r.block && r.weight == W_BLOCK_DNS)
            .collect();
        assert!(!dns_blocks.is_empty(), "DNS мимо туннеля не заблокирован");
        // Three port-and-protocol pairs on every layer.
        assert_eq!(dns_blocks.len(), 3 * all_layers().len());
    }

    #[test]
    fn dns_block_can_be_switched_off() {
        let p = LockdownPolicy {
            block_plain_dns: false,
            ..policy()
        };
        assert!(!build_rules(&p).iter().any(|r| r.weight == W_BLOCK_DNS));
    }

    #[test]
    fn prefix_masks() {
        assert_eq!(prefix_to_mask_v4(0), 0);
        assert_eq!(prefix_to_mask_v4(8), 0xFF00_0000);
        assert_eq!(prefix_to_mask_v4(24), 0xFFFF_FF00);
        assert_eq!(prefix_to_mask_v4(32), 0xFFFF_FFFF);
    }
}
