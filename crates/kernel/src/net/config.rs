//! Interface configuration and routing-table surface for the loopback stack.
//!
//! Builds the Darwin routing-socket message formats consumed by
//! `getifaddrs(3)`, `if_indextoname(3)` and `sysctl(CTL_NET, PF_ROUTE, ...)]:
//! `if_msghdr2` + `sockaddr_dl`/`sockaddr_in`/`sockaddr_in6` address records
//! for `NET_RT_IFLIST2` (and the older `NET_RT_IFLIST` form), plus a minimal
//! loopback route dump.

use macsandbox_vfs::NetAddr;

use crate::abi::*;

use super::NetCore;

#[derive(Debug, Clone)]
pub(crate) struct IfaceInfo {
    pub(crate) name: &'static str,
    pub(crate) index: u16,
    pub(crate) flags: u16,
    pub(crate) mtu: u32,
    pub(crate) link_type: u8,
    pub(crate) mac: Option<[u8; 6]>,
    pub(crate) v4: Option<([u8; 4], [u8; 4], [u8; 4])>,
    pub(crate) v6: Option<([u8; 16], u8)>,
}

/// The synthetic interface list: loopback `lo0` (index 1) with IPv4
/// `127.0.0.1/8` and IPv6 `::1/128`, plus a link-only `en0` stub (index 2)
/// that advertises no IP addresses (external networking is not available).
pub(crate) fn interfaces(core: &NetCore) -> Vec<IfaceInfo> {
    vec![
        IfaceInfo {
            name: "lo0",
            index: 1,
            flags: core.lo_flags,
            mtu: core.lo_mtu,
            link_type: 0x18, // IFT_LOOP
            mac: None,
            v4: Some(([127, 0, 0, 1], [255, 0, 0, 0], [127, 255, 255, 255])),
            v6: Some((
                {
                    let mut a = [0u8; 16];
                    a[15] = 1;
                    a
                },
                128,
            )),
        },
        IfaceInfo {
            name: "en0",
            index: 2,
            flags: IFF_UP | IFF_BROADCAST | IFF_RUNNING,
            mtu: 1500,
            link_type: 0x06, // IFT_ETHER
            mac: Some([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]),
            v4: None,
            v6: None,
        },
    ]
}

pub(crate) fn find_iface(core: &NetCore, name: &str) -> Option<IfaceInfo> {
    interfaces(core).into_iter().find(|i| i.name == name)
}

/// Encodes `struct sockaddr_in` (16 bytes, network byte order address/port).
pub(crate) fn encode_v4(addr: [u8; 4], port: u16) -> Vec<u8> {
    let mut out = vec![0u8; 16];
    out[0] = 16;
    out[1] = AF_INET as u8;
    out[2..4].copy_from_slice(&port.to_be_bytes());
    out[4..8].copy_from_slice(&addr);
    out
}

/// Encodes `struct sockaddr_in6` (28 bytes).
pub(crate) fn encode_v6(addr: [u8; 16], port: u16, scope_id: u32) -> Vec<u8> {
    let mut out = vec![0u8; 28];
    out[0] = 28;
    out[1] = AF_INET6 as u8;
    out[2..4].copy_from_slice(&port.to_be_bytes());
    out[8..24].copy_from_slice(&addr);
    out[24..28].copy_from_slice(&scope_id.to_le_bytes());
    out
}

pub(crate) fn encode_net_addr(addr: NetAddr) -> Vec<u8> {
    match addr {
        NetAddr::V4 { addr, port } => encode_v4(addr, port),
        NetAddr::V6 {
            addr,
            port,
            scope_id,
        } => encode_v6(addr, port, scope_id),
    }
}

fn encode_sockaddr_dl(index: u16, link_type: u8, name: &str, mac: Option<[u8; 6]>) -> Vec<u8> {
    let nlen = name.len().min(12);
    let alen = mac.map_or(0, |_| 6);
    let len = 8 + nlen + alen;
    let mut out = vec![0u8; len];
    out[0] = len as u8;
    out[1] = AF_LINK as u8;
    out[2..4].copy_from_slice(&index.to_le_bytes());
    out[4] = link_type;
    out[5] = nlen as u8;
    out[6] = alen as u8;
    out[7] = 0;
    out[8..8 + nlen].copy_from_slice(&name.as_bytes()[..nlen]);
    if let Some(mac) = mac {
        out[8 + nlen..8 + nlen + 6].copy_from_slice(&mac);
    }
    out
}

fn pad4(mut bytes: Vec<u8>) -> Vec<u8> {
    while !bytes.len().is_multiple_of(4) {
        bytes.push(0);
    }
    bytes
}

fn put_u16(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

fn put_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn put_u64(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn if_data64(iface: &IfaceInfo, core: &NetCore) -> Vec<u8> {
    let mut d = vec![0u8; 128];
    d[0] = iface.link_type;
    d[3] = iface.mac.map_or(0, |_| 6); // ifi_addrlen
    put_u32(&mut d, 8, iface.mtu); // ifi_mtu
    put_u32(&mut d, 12, 1); // ifi_metric
    let (rx_pkts, tx_pkts, rx_bytes, tx_bytes) = if iface.index == 1 {
        (
            core.lo_rx_packets,
            core.lo_tx_packets,
            core.lo_rx_bytes,
            core.lo_tx_bytes,
        )
    } else {
        (0, 0, 0, 0)
    };
    put_u64(&mut d, 16, if iface.index == 1 { 0 } else { 1_000_000_000 }); // baudrate
    put_u64(&mut d, 24, rx_pkts); // ifi_ipackets
    put_u64(&mut d, 40, tx_pkts); // ifi_opackets
    put_u64(&mut d, 64, rx_bytes); // ifi_ibytes
    put_u64(&mut d, 72, tx_bytes); // ifi_obytes
    d
}

fn ifinfo2_msg(iface: &IfaceInfo, core: &NetCore) -> Vec<u8> {
    // struct if_msghdr2: 32 bytes fixed + if_data64 (128) = 160.
    let mut msg = vec![0u8; 160];
    let link = pad4(encode_sockaddr_dl(
        iface.index,
        iface.link_type,
        iface.name,
        iface.mac,
    ));
    let total = 160 + link.len();
    put_u16(&mut msg, 0, total as u16);
    msg[2] = RTM_VERSION;
    msg[3] = RTM_IFINFO2;
    put_u32(&mut msg, 4, 0x10); // RTA_IFP
    put_u32(&mut msg, 8, i32::from(iface.flags) as u32);
    put_u16(&mut msg, 12, iface.index);
    // ifm_snd_len/snd_maxlen/snd_drops/timer zero at 16..32.
    let data = if_data64(iface, core);
    msg[32..160].copy_from_slice(&data);
    msg.extend_from_slice(&link);
    msg
}

fn newaddr_msg(iface: &IfaceInfo, addrs: &[u8], addr_bits: u32) -> Vec<u8> {
    // struct ifa_msghdr: 20 bytes.
    let mut msg = vec![0u8; 20];
    let total = 20 + addrs.len();
    put_u16(&mut msg, 0, total as u16);
    msg[2] = RTM_VERSION;
    msg[3] = RTM_NEWADDR;
    put_u32(&mut msg, 4, addr_bits);
    put_u32(&mut msg, 8, RTF_UP as u32);
    put_u16(&mut msg, 12, iface.index);
    put_u32(&mut msg, 16, 0); // ifam_metric
    msg.extend_from_slice(addrs);
    msg
}

fn address_msgs(iface: &IfaceInfo, af: i32) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    if let Some((addr, mask, brd)) = iface.v4
        && (af == 0 || af == AF_INET)
    {
        let mut sockaddrs = Vec::new();
        sockaddrs.extend_from_slice(&pad4(encode_v4(mask, 0)));
        sockaddrs.extend_from_slice(&pad4(encode_v4(addr, 0)));
        sockaddrs.extend_from_slice(&pad4(encode_v4(brd, 0)));
        out.push(newaddr_msg(iface, &sockaddrs, 0x04 | 0x20 | 0x80));
    }
    if let Some((addr, prefix_len)) = iface.v6
        && (af == 0 || af == AF_INET6)
    {
        let mut mask = [0u8; 16];
        let full = (prefix_len / 8) as usize;
        let rem = prefix_len % 8;
        for b in mask.iter_mut().take(full) {
            *b = 0xff;
        }
        if full < 16 && rem != 0 {
            mask[full] = 0xff << (8 - rem);
        }
        let mut sockaddrs = Vec::new();
        sockaddrs.extend_from_slice(&pad4(encode_v6(mask, 0, 0)));
        sockaddrs.extend_from_slice(&pad4(encode_v6(addr, 0, 0)));
        out.push(newaddr_msg(iface, &sockaddrs, 0x04 | 0x20));
    }
    out
}

/// `sysctl(CTL_NET, PF_ROUTE, 0, af, NET_RT_IFLIST2, ifindex)` payload.
pub(crate) fn iflist2(core: &NetCore, af: i32, ifindex_filter: i32) -> Vec<u8> {
    let mut out = Vec::new();
    for iface in interfaces(core) {
        if ifindex_filter != 0 && i32::from(iface.index) != ifindex_filter {
            continue;
        }
        out.extend_from_slice(&ifinfo2_msg(&iface, core));
        for msg in address_msgs(&iface, af) {
            out.extend_from_slice(&msg);
        }
    }
    out
}

fn ifinfo_msg(iface: &IfaceInfo, _core: &NetCore) -> Vec<u8> {
    // struct if_msghdr (16) + struct if_data (96) = 112.
    let mut msg = vec![0u8; 112];
    let link = pad4(encode_sockaddr_dl(
        iface.index,
        iface.link_type,
        iface.name,
        iface.mac,
    ));
    let total = 112 + link.len();
    put_u16(&mut msg, 0, total as u16);
    msg[2] = RTM_VERSION;
    msg[3] = RTM_IFINFO;
    put_u32(&mut msg, 4, 0x10); // RTA_IFP
    put_u32(&mut msg, 8, i32::from(iface.flags) as u32);
    put_u16(&mut msg, 12, iface.index);
    let d = &mut msg[16..112];
    d[0] = iface.link_type;
    d[3] = iface.mac.map_or(0, |_| 6);
    put_u32(d, 8, iface.mtu);
    put_u32(d, 12, 1);
    put_u32(
        d,
        16,
        if iface.index == 1 {
            0
        } else {
            1_000_000_000u32
        },
    );
    msg.extend_from_slice(&link);
    msg
}

/// Older `NET_RT_IFLIST` payload (compatibility for tools that do not use
/// `NET_RT_IFLIST2`).
pub(crate) fn iflist(core: &NetCore, af: i32, ifindex_filter: i32) -> Vec<u8> {
    let mut out = Vec::new();
    for iface in interfaces(core) {
        if ifindex_filter != 0 && i32::from(iface.index) != ifindex_filter {
            continue;
        }
        out.extend_from_slice(&ifinfo_msg(&iface, core));
        for msg in address_msgs(&iface, af) {
            out.extend_from_slice(&msg);
        }
    }
    out
}

fn route_msg(
    dst: Vec<u8>,
    gateway: Vec<u8>,
    netmask: Vec<u8>,
    flags: i32,
    index: u16,
    mtu: u32,
) -> Vec<u8> {
    // struct rt_msghdr = 92 bytes.
    let mut msg = vec![0u8; 92];
    let mut addrs = Vec::new();
    let mut bits = 0u32;
    addrs.extend_from_slice(&pad4(dst));
    bits |= 0x1; // RTA_DST
    addrs.extend_from_slice(&pad4(gateway));
    bits |= 0x2; // RTA_GATEWAY
    addrs.extend_from_slice(&pad4(netmask));
    bits |= 0x4; // RTA_NETMASK
    let total = 92 + addrs.len();
    put_u16(&mut msg, 0, total as u16);
    msg[2] = RTM_VERSION;
    msg[3] = 0x4; // RTM_GET
    put_u16(&mut msg, 4, index);
    put_u32(&mut msg, 8, flags as u32);
    put_u32(&mut msg, 12, bits);
    put_u32(&mut msg, 16, 0); // rtm_pid
    put_u32(&mut msg, 20, 0); // rtm_seq
    put_u32(&mut msg, 24, 0); // rtm_errno
    put_u32(&mut msg, 28, 0); // rtm_use
    put_u32(&mut msg, 32, 0); // rtm_inits
    // rt_metrics starts at 36; rmx_mtu at 40.
    put_u32(&mut msg, 40, mtu);
    msg.extend_from_slice(&addrs);
    msg
}

/// Minimal empty `net.inet.{tcp,udp}.pcblist*` payload: a single `xinpgen`
/// header (`xig_len = 24`, `xig_count = 0`) describing no active PCBs. The
/// sandbox does not expose per-socket PCB records yet; tools that iterate the
/// list see a well-formed empty snapshot.
pub(crate) fn pcblist_n() -> Vec<u8> {
    let mut out = vec![0u8; 24];
    put_u32(&mut out, 0, 24); // xig_len
    put_u32(&mut out, 4, 0); // xig_count
    put_u64(&mut out, 8, 1); // xig_gen
    put_u64(&mut out, 16, 1); // xig_sogen
    out
}

/// Minimal loopback routing table dump for `NET_RT_DUMP`.
pub(crate) fn route_dump(af: i32) -> Vec<u8> {
    let mut out = Vec::new();
    if af == 0 || af == AF_INET {
        let dst = encode_v4([127, 0, 0, 0], 0);
        let gw = encode_v4([127, 0, 0, 1], 0);
        let mask = encode_v4([255, 0, 0, 0], 0);
        out.extend_from_slice(&route_msg(dst, gw, mask, RTF_UP | RTF_STATIC, 1, 16384));
    }
    if af == 0 || af == AF_INET6 {
        let mut lo = [0u8; 16];
        lo[15] = 1;
        let mut dst = [0u8; 16];
        dst[15] = 1;
        let mask = [0xffu8; 16];
        out.extend_from_slice(&route_msg(
            encode_v6(dst, 0, 0),
            encode_v6(lo, 0, 0),
            encode_v6(mask, 0, 0),
            RTF_UP | RTF_HOST | RTF_STATIC,
            1,
            16384,
        ));
    }
    out
}
