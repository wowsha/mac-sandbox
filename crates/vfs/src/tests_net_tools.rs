//! Cross-session loopback tests for the network tools: ICMP ping and raw
//! sockets through the VFS broker, plus the synthetic `/etc/hosts`,
//! `/etc/services` and `/etc/protocols` lookup files.

use super::*;
use crate::broker::BrokerServer;
use crate::net::NetAddr;

fn v4(addr: [u8; 4], port: u16) -> NetAddr {
    NetAddr::V4 { addr, port }
}

fn v6_loopback(port: u16) -> NetAddr {
    let mut addr = [0u8; 16];
    addr[15] = 1;
    NetAddr::V6 {
        addr,
        port,
        scope_id: 0,
    }
}

fn icmp_echo_request(id: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
    let mut msg = vec![8u8, 0, 0, 0];
    msg.extend_from_slice(&id.to_be_bytes());
    msg.extend_from_slice(&seq.to_be_bytes());
    msg.extend_from_slice(payload);
    let mut sum = 0u32;
    let mut i = 0usize;
    while i + 1 < msg.len() {
        sum += u16::from_be_bytes([msg[i], msg[i + 1]]) as u32;
        i += 2;
    }
    if i < msg.len() {
        sum += (msg[i] as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let csum = !(sum as u16);
    msg[2..4].copy_from_slice(&csum.to_be_bytes());
    msg
}

#[test]
fn broker_icmp_ping_and_raw_sockets() {
    let server = BrokerServer::start().expect("broker start");
    let a = server.client().expect("session a");
    let b = server.client().expect("session b");

    let ping = b
        .net_create(AF_INET, SOCK_DGRAM, IPPROTO_ICMP)
        .expect("create ICMP dgram");
    let req = icmp_echo_request(0x4242, 3, b"broker-ping");
    let n = b
        .net_sendto(ping, &req, 0, Some(v4([127, 0, 0, 1], 0)))
        .expect("send ping");
    assert_eq!(n, req.len());
    let (reply, from) = b.net_recvfrom(ping, 128, 0).expect("recv reply");
    assert_eq!(reply.len(), req.len());
    assert_eq!(reply[0], ICMPV4_ECHO_REPLY);
    assert_eq!(&reply[4..8], &[0x42, 0x42, 0, 3]);
    assert_eq!(&reply[8..], b"broker-ping");
    assert_eq!(from, Some(v4([127, 0, 0, 1], 0)));
    // MSG_TRUNC returns the full datagram length even with a short buffer.
    let _ = b
        .net_sendto(ping, &req, 0, Some(v4([127, 0, 0, 1], 0)))
        .unwrap();
    let (n, data, _) = b
        .net_recvfrom_n(ping, 4, MSG_PEEK | MSG_TRUNC)
        .expect("truncated peek");
    assert_eq!(n, req.len());
    assert_eq!(data.len(), 4);
    b.net_recvfrom(ping, 128, 0).unwrap();

    // ICMPv6 dgram socket through the broker with filter round-trip.
    let p6 = a
        .net_create(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6)
        .expect("create ICMPv6 dgram");
    let allow = {
        let mut filter = [0u8; 32];
        filter[4 * 4..4 * 4 + 4].copy_from_slice(&2u32.to_le_bytes());
        filter
    };
    a.net_setsockopt(p6, IPPROTO_IPV6, ICMP6_FILTER, &allow)
        .unwrap();
    assert_eq!(
        a.net_getsockopt(p6, IPPROTO_IPV6, ICMP6_FILTER, 32)
            .unwrap(),
        allow.to_vec()
    );
    let req6 = [128u8, 0, 0, 0, 0x11, 0x22, 0, 1, b'v', b'6'];
    let n = a
        .net_sendto(p6, &req6, 0, Some(v6_loopback(0)))
        .expect("send ping6");
    assert_eq!(n, req6.len());
    let (reply6, from6) = a.net_recvfrom(p6, 64, 0).expect("recv reply6");
    assert_eq!(reply6[0], ICMPV6_ECHO_REPLY);
    assert_eq!(&reply6[8..], b"v6");
    assert_eq!(from6, Some(v6_loopback(0)));

    // Raw ICMP socket through the broker receives an IPv4 header + reply.
    let raw = b
        .net_create(AF_INET, SOCK_RAW, IPPROTO_ICMP)
        .expect("create raw ICMP");
    let n = b
        .net_sendto(raw, &req, 0, Some(v4([127, 0, 0, 1], 0)))
        .expect("raw send");
    assert_eq!(n, req.len());
    let (pkt, _) = b.net_recvfrom(raw, 256, 0).expect("raw recv");
    assert_eq!(pkt.len(), 20 + req.len());
    assert_eq!(pkt[0], 0x45);
    assert_eq!(pkt[9], IPPROTO_ICMP as u8);
    assert_eq!(&pkt[12..16], &[127, 0, 0, 1]);
    assert_eq!(pkt[20], ICMPV4_ECHO_REPLY);

    // Unsupported family/protocol combinations still fail at the broker.
    let err = a
        .net_create(AF_INET, SOCK_DGRAM, IPPROTO_ICMPV6)
        .unwrap_err();
    assert_eq!(err.errno(), EPROTONOSUPPORT);
}

#[test]
fn virtual_etc_hosts_services_protocols() {
    let base = std::env::temp_dir().join(format!(
        "macsandbox-vfs-nettools-etc-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(base.join("bin")).unwrap();
    let mut vfs = Vfs::new(base.clone());

    for (path, needle) in [
        ("/etc/hosts", "localhost"),
        ("/private/etc/hosts", "127.0.0.1"),
        ("/etc/services", "http\t\t80/tcp"),
        ("/etc/services", "https\t\t443/tcp"),
        ("/etc/protocols", "icmp\t\t1\tICMP"),
        ("/etc/protocols", "ipv6-icmp\t58"),
    ] {
        let fd = vfs.open(path, O_RDONLY).expect("open virtual etc file");
        let mut buf = [0u8; 4096];
        let mut text = String::new();
        loop {
            let n = vfs.read(fd, &mut buf).expect("read");
            if n == 0 {
                break;
            }
            text.push_str(&String::from_utf8_lossy(&buf[..n]));
        }
        assert!(text.contains(needle), "{path} should contain {needle:?}");
        vfs.close(fd).unwrap();
    }

    // Virtual files stay read-only.
    let err = vfs.open("/etc/hosts", O_WRONLY).unwrap_err();
    assert_eq!(err.errno(), EROFS);

    let _ = fs::remove_dir_all(&base);
}
