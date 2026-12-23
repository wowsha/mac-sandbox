//! Loopback network-tool support tests: ICMP/ICMPv6 ping sockets, raw IP
//! sockets, socket options, `ifconfig` ioctls and `netstat` sysctls.

use std::time::{SystemTime, UNIX_EPOCH};

use macsandbox_arch::GuestState;
use macsandbox_vfs::Vfs;
use macsandbox_vfs::abi as vabi;

use crate::abi::*;
use crate::*;

fn call_bsd(kernel: &mut Kernel, number: u16, args: &[u64]) -> (SyscallOutcome, GuestState) {
    let mut state = GuestState::default();
    state.x[16] = number as u64;
    for (i, arg) in args.iter().enumerate() {
        state.x[i] = *arg;
    }
    let outcome = kernel.handle_syscall(&mut state);
    (outcome, state)
}

fn call(kernel: &mut Kernel, number: u16, args: &[u64]) -> GuestState {
    let (outcome, state) = call_bsd(kernel, number, args);
    assert_eq!(outcome, SyscallOutcome::Continue, "unexpected blocked step");
    state
}

fn assert_ok(state: &GuestState, expected_x0: u64) {
    assert!(
        !state.carry(),
        "expected success, got errno {} ({})",
        state.x[0],
        vabi::errno_name(state.x[0])
    );
    assert_eq!(state.x[0], expected_x0);
}

fn assert_ok_val(state: &GuestState) -> u64 {
    assert!(
        !state.carry(),
        "expected success, got errno {} ({})",
        state.x[0],
        vabi::errno_name(state.x[0])
    );
    state.x[0]
}

fn assert_err(state: &GuestState, expected_errno: u64) {
    assert!(state.carry(), "expected error {expected_errno}, got success");
    assert_eq!(state.x[0], expected_errno);
}

fn map_scratch(kernel: &mut Kernel, size: usize) -> u64 {
    kernel.memory.map_anon(size, 0).expect("scratch mapping")
}

fn write_guest(kernel: &mut Kernel, addr: u64, bytes: &[u8]) {
    assert!(kernel.memory.write_bytes(addr, bytes));
}

fn read_guest(kernel: &Kernel, addr: u64, len: usize) -> Vec<u8> {
    kernel
        .memory
        .read_bytes(addr, len)
        .expect("mapped guest bytes")
        .to_vec()
}

fn put_sockaddr_in(kernel: &mut Kernel, addr: [u8; 4], port: u16) -> u64 {
    let p = map_scratch(kernel, 64);
    let mut b = [0u8; 16];
    b[0] = 16;
    b[1] = AF_INET as u8;
    b[2..4].copy_from_slice(&port.to_be_bytes());
    b[4..8].copy_from_slice(&addr);
    write_guest(kernel, p, &b);
    p
}

fn put_sockaddr_in6(kernel: &mut Kernel, addr: [u8; 16], port: u16) -> u64 {
    let p = map_scratch(kernel, 64);
    let mut b = [0u8; 28];
    b[0] = 28;
    b[1] = AF_INET6 as u8;
    b[2..4].copy_from_slice(&port.to_be_bytes());
    b[8..24].copy_from_slice(&addr);
    write_guest(kernel, p, &b);
    p
}

fn loopback_v4() -> [u8; 4] {
    [127, 0, 0, 1]
}

fn loopback_v6() -> [u8; 16] {
    let mut a = [0u8; 16];
    a[15] = 1;
    a
}

fn new_sock(kernel: &mut Kernel, domain: i32, sock_type: i32, proto: i32) -> i32 {
    let st = call(
        kernel,
        SYS_SOCKET,
        &[domain as u64, sock_type as u64, proto as u64],
    );
    assert_ok_val(&st) as i32
}

fn new_sock_err(kernel: &mut Kernel, domain: i32, sock_type: i32, proto: i32, errno: u64) {
    let st = call(
        kernel,
        SYS_SOCKET,
        &[domain as u64, sock_type as u64, proto as u64],
    );
    assert_err(&st, errno);
}

fn setsockopt_i32(kernel: &mut Kernel, fd: i32, level: i32, name: i32, value: i32) -> GuestState {
    let p = map_scratch(kernel, 16);
    write_guest(kernel, p, &value.to_le_bytes());
    call(
        kernel,
        SYS_SETSOCKOPT,
        &[fd as u64, level as u64, name as u64, p, 4],
    )
}

fn getsockopt_i32(kernel: &mut Kernel, fd: i32, level: i32, name: i32) -> (GuestState, i32) {
    let p = map_scratch(kernel, 64);
    let l = map_scratch(kernel, 16);
    write_guest(kernel, l, &64u32.to_le_bytes());
    let st = call(
        kernel,
        SYS_GETSOCKOPT,
        &[fd as u64, level as u64, name as u64, p, l],
    );
    if st.carry() {
        return (st, 0);
    }
    let v = i32::from_le_bytes(read_guest(kernel, p, 4).try_into().unwrap());
    (st, v)
}

fn getsockopt_bytes(kernel: &mut Kernel, fd: i32, level: i32, name: i32) -> (GuestState, Vec<u8>) {
    let p = map_scratch(kernel, 512);
    let l = map_scratch(kernel, 16);
    write_guest(kernel, l, &512u32.to_le_bytes());
    let st = call(
        kernel,
        SYS_GETSOCKOPT,
        &[fd as u64, level as u64, name as u64, p, l],
    );
    if st.carry() {
        return (st, Vec::new());
    }
    let n = kernel.memory.read_u32(l).unwrap() as usize;
    (st, read_guest(kernel, p, n))
}

fn sendto_guest(
    kernel: &mut Kernel,
    fd: i32,
    data: &[u8],
    flags: i32,
    dest: Option<u64>,
) -> GuestState {
    let p = map_scratch(kernel, data.len().max(1));
    write_guest(kernel, p, data);
    let (to, tolen) = dest.map_or((0, 0), |d| {
        let len = kernel
            .memory
            .read_bytes(d, 1)
            .map(|b| b[0] as u64)
            .unwrap_or(16);
        (d, len)
    });
    call(
        kernel,
        SYS_SENDTO,
        &[fd as u64, p, data.len() as u64, flags as u64, to, tolen],
    )
}

fn recvfrom_guest(
    kernel: &mut Kernel,
    fd: i32,
    max: usize,
    flags: i32,
) -> (GuestState, Vec<u8>, Option<Vec<u8>>) {
    let p = map_scratch(kernel, max.max(1));
    let from = map_scratch(kernel, 128);
    let fromlen = map_scratch(kernel, 16);
    write_guest(kernel, fromlen, &128u32.to_le_bytes());
    let st = call(
        kernel,
        SYS_RECVFROM,
        &[fd as u64, p, max as u64, flags as u64, from, fromlen],
    );
    if st.carry() {
        return (st, Vec::new(), None);
    }
    let n = st.x[0] as usize;
    let len = kernel.memory.read_u32(fromlen).unwrap() as usize;
    let src = read_guest(kernel, from, len.min(128));
    (st, read_guest(kernel, p, n), Some(src))
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0usize;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn valid_checksum(data: &[u8]) -> bool {
    let mut copy = data.to_vec();
    copy[2] = 0;
    copy[3] = 0;
    let want = checksum(&copy);
    u16::from_be_bytes([data[2], data[3]]) == want
}

fn valid_icmpv6_checksum(src: &[u8; 16], dst: &[u8; 16], msg: &[u8]) -> bool {
    let mut zeroed = msg.to_vec();
    zeroed[2] = 0;
    zeroed[3] = 0;
    let mut buf = Vec::new();
    buf.extend_from_slice(src);
    buf.extend_from_slice(dst);
    buf.extend_from_slice(&(zeroed.len() as u32).to_be_bytes());
    buf.extend_from_slice(&[0, 0, 0, IPPROTO_ICMPV6 as u8]);
    buf.extend_from_slice(&zeroed);
    let want = checksum(&buf);
    u16::from_be_bytes([msg[2], msg[3]]) == want
}

fn ipv4_header_checksum_ok(header: &[u8]) -> bool {
    checksum(header) == 0
}

fn icmp_echo_request(id: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
    let mut msg = vec![8u8, 0, 0, 0];
    msg.extend_from_slice(&id.to_be_bytes());
    msg.extend_from_slice(&seq.to_be_bytes());
    msg.extend_from_slice(payload);
    let sum = checksum(&msg);
    msg[2..4].copy_from_slice(&sum.to_be_bytes());
    msg
}

fn icmp6_echo_request(id: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
    let mut msg = vec![128u8, 0, 0, 0];
    msg.extend_from_slice(&id.to_be_bytes());
    msg.extend_from_slice(&seq.to_be_bytes());
    msg.extend_from_slice(payload);
    msg
}

static NEXT_TREE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

struct VfsTree {
    root: std::path::PathBuf,
}

impl VfsTree {
    fn new(tag: &str) -> Self {
        let id = NEXT_TREE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "macsandbox-kernel-nettools-{}-{}-{}-{}",
            tag,
            std::process::id(),
            id,
            nanos
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("bin")).expect("create temp root");
        Self { root }
    }

    fn kernel(&self) -> Kernel {
        Kernel::with_vfs(Vfs::new(self.root.clone()))
    }
}

impl Drop for VfsTree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[test]
fn ping_dgram_icmpv4_synthetic_echo() {
    let tree = VfsTree::new("ping4");
    let mut kernel = tree.kernel();
    let fd = new_sock(&mut kernel, AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
    let (st, ty) = getsockopt_i32(&mut kernel, fd, SOL_SOCKET, SO_TYPE);
    assert_ok(&st, 0);
    assert_eq!(ty, SOCK_DGRAM);

    let dest = put_sockaddr_in(&mut kernel, loopback_v4(), 0);
    let req = icmp_echo_request(0x1234, 7, b"ping-payload");
    let st = sendto_guest(&mut kernel, fd, &req, 0, Some(dest));
    assert_ok(&st, req.len() as u64);

    let fion = map_scratch(&mut kernel, 8);
    let st = call(&mut kernel, SYS_IOCTL, &[fd as u64, FIONREAD, fion]);
    assert_ok(&st, 0);
    assert_eq!(
        kernel.memory.read_u32(fion).unwrap() as usize,
        req.len()
    );

    // poll sees the queued echo reply through NetSocket::poll.
    let mut pfd = [0u8; 8];
    pfd[0..4].copy_from_slice(&fd.to_le_bytes());
    pfd[4..6].copy_from_slice(&POLLIN.to_le_bytes());
    let pfds = map_scratch(&mut kernel, 8);
    write_guest(&mut kernel, pfds, &pfd);
    let st = call(&mut kernel, SYS_POLL, &[pfds, 1, 0]);
    assert_ok(&st, 1);
    let rev = i16::from_le_bytes(read_guest(&kernel, pfds + 6, 2).try_into().unwrap());
    assert_ne!(rev & POLLIN, 0);

    let (st, reply, from) = recvfrom_guest(&mut kernel, fd, 64, 0);
    assert_ok(&st, req.len() as u64);
    let from = from.expect("source address");
    assert_eq!(from[0], 16);
    assert_eq!(from[1], AF_INET as u8);
    assert_eq!(&from[4..8], &loopback_v4());
    assert_eq!(reply[0], ICMPV4_ECHO_REPLY);
    assert_eq!(reply[1], 0);
    assert_eq!(&reply[4..6], &0x1234u16.to_be_bytes());
    assert_eq!(&reply[6..8], &7u16.to_be_bytes());
    assert_eq!(&reply[8..], b"ping-payload");
    assert!(valid_checksum(&reply), "ICMPv4 reply checksum");

    let (st, _, _) = recvfrom_guest(&mut kernel, fd, 64, 0);
    assert_err(&st, EAGAIN);
    let (st, _, _) = recvfrom_guest(&mut kernel, fd, 64, MSG_DONTWAIT);
    assert_err(&st, EAGAIN);

    // MSG_PEEK does not consume; MSG_TRUNC reports the full datagram length.
    let st = sendto_guest(&mut kernel, fd, &req, 0, Some(dest));
    assert_ok(&st, req.len() as u64);
    let p = map_scratch(&mut kernel, 8);
    let st = call(
        &mut kernel,
        SYS_RECVFROM,
        &[fd as u64, p, 4, MSG_PEEK as u64, 0, 0],
    );
    assert_ok(&st, 4);
    let st = call(&mut kernel, SYS_IOCTL, &[fd as u64, FIONREAD, fion]);
    assert_ok(&st, 0);
    assert_eq!(
        kernel.memory.read_u32(fion).unwrap() as usize,
        req.len()
    );
    let (st, _, _) = recvfrom_guest(&mut kernel, fd, 4, MSG_TRUNC);
    assert_ok(&st, req.len() as u64);
    let (st, _, _) = recvfrom_guest(&mut kernel, fd, 64, 0);
    assert_err(&st, EAGAIN);

    // Connected ping socket: write/read after connect (port 0 allowed).
    let c = new_sock(&mut kernel, AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
    let dest0 = put_sockaddr_in(&mut kernel, loopback_v4(), 0);
    let st = call(&mut kernel, SYS_CONNECT, &[c as u64, dest0, 16]);
    assert_ok(&st, 0);
    let p = map_scratch(&mut kernel, req.len());
    write_guest(&mut kernel, p, &req);
    let st = call(
        &mut kernel,
        SYS_WRITE,
        &[c as u64, p, req.len() as u64],
    );
    assert_ok(&st, req.len() as u64);
    let out = map_scratch(&mut kernel, 64);
    let st = call(&mut kernel, SYS_READ, &[c as u64, out, 64]);
    assert_ok(&st, req.len() as u64);
    let got = read_guest(&kernel, out, req.len());
    assert_eq!(got[0], ICMPV4_ECHO_REPLY);
    assert!(valid_checksum(&got));

    // Bind to loopback records the local address.
    let b = new_sock(&mut kernel, AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
    let ba = put_sockaddr_in(&mut kernel, loopback_v4(), 0);
    let st = call(&mut kernel, SYS_BIND, &[b as u64, ba, 16]);
    assert_ok(&st, 0);
    let namep = map_scratch(&mut kernel, 128);
    let namelen = map_scratch(&mut kernel, 16);
    write_guest(&mut kernel, namelen, &128u32.to_le_bytes());
    let st = call(&mut kernel, SYS_GETSOCKNAME, &[b as u64, namep, namelen]);
    assert_ok(&st, 0);
    let name = read_guest(&kernel, namep, 16);
    assert_eq!(&name[4..8], &loopback_v4());

    // Error cases: malformed request, non-loopback target, wrong family.
    let st = sendto_guest(&mut kernel, fd, &[8, 0, 0], 0, Some(dest));
    assert_err(&st, EINVAL);
    let nonloop = put_sockaddr_in(&mut kernel, [192, 0, 2, 1], 0);
    let st = sendto_guest(&mut kernel, fd, &req, 0, Some(nonloop));
    assert_err(&st, ENETUNREACH);
    let v6 = put_sockaddr_in6(&mut kernel, loopback_v6(), 0);
    let st = sendto_guest(&mut kernel, fd, &req, 0, Some(v6));
    assert_err(&st, EAFNOSUPPORT);
    let st = sendto_guest(&mut kernel, fd, &req, 0, None);
    assert_err(&st, EDESTADDRREQ);
    let st = call(&mut kernel, SYS_LISTEN, &[fd as u64, 1]);
    assert_err(&st, EOPNOTSUPP);
}

#[test]
fn ping_dgram_icmpv6_synthetic_echo_and_filter() {
    let tree = VfsTree::new("ping6");
    let mut kernel = tree.kernel();
    let fd = new_sock(&mut kernel, AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6);
    let dest = put_sockaddr_in6(&mut kernel, loopback_v6(), 0);
    let req = icmp6_echo_request(0xabcd, 9, b"six");
    let st = sendto_guest(&mut kernel, fd, &req, 0, Some(dest));
    assert_ok(&st, req.len() as u64);
    let (st, reply, from) = recvfrom_guest(&mut kernel, fd, 64, 0);
    assert_ok(&st, req.len() as u64);
    let from = from.expect("source address");
    assert_eq!(from[1], AF_INET6 as u8);
    assert_eq!(&from[8..24], &loopback_v6());
    assert_eq!(reply[0], ICMPV6_ECHO_REPLY);
    assert_eq!(&reply[4..8], &[0xab, 0xcd, 0, 9]);
    assert_eq!(&reply[8..], b"six");
    assert!(valid_icmpv6_checksum(
        &loopback_v6(),
        &loopback_v6(),
        &reply
    ));

    // Default filter is all-pass and reads back as 0xff words.
    let (st, filter) = getsockopt_bytes(&mut kernel, fd, IPPROTO_IPV6, ICMP6_FILTER);
    assert_ok(&st, 0);
    assert_eq!(filter.len(), 32);
    assert!(filter.iter().all(|b| *b == 0xff));

    // Block-all filter suppresses the synthetic reply.
    let p = map_scratch(&mut kernel, 32);
    write_guest(&mut kernel, p, &[0u8; 32]);
    let st = call(
        &mut kernel,
        SYS_SETSOCKOPT,
        &[
            fd as u64,
            IPPROTO_IPV6 as u64,
            ICMP6_FILTER as u64,
            p,
            32,
        ],
    );
    assert_ok(&st, 0);
    let st = sendto_guest(&mut kernel, fd, &req, 0, Some(dest));
    assert_ok(&st, req.len() as u64);
    let (st, _, _) = recvfrom_guest(&mut kernel, fd, 64, 0);
    assert_err(&st, EAGAIN);

    // Pass only ICMPv6 echo reply (type 129 => word 4, bit 1).
    let mut allow_reply = [0u8; 32];
    allow_reply[4 * 4..4 * 4 + 4].copy_from_slice(&(1u32 << 1).to_le_bytes());
    write_guest(&mut kernel, p, &allow_reply);
    let st = call(
        &mut kernel,
        SYS_SETSOCKOPT,
        &[
            fd as u64,
            IPPROTO_IPV6 as u64,
            ICMP6_FILTER as u64,
            p,
            32,
        ],
    );
    assert_ok(&st, 0);
    let st = sendto_guest(&mut kernel, fd, &req, 0, Some(dest));
    assert_ok(&st, req.len() as u64);
    let (st, reply, _) = recvfrom_guest(&mut kernel, fd, 64, 0);
    assert_ok(&st, req.len() as u64);
    assert_eq!(reply[0], ICMPV6_ECHO_REPLY);
    let (st, got_filter) = getsockopt_bytes(&mut kernel, fd, IPPROTO_IPV6, ICMP6_FILTER);
    assert_ok(&st, 0);
    assert_eq!(got_filter, allow_reply);

    // Family/protocol mismatch is rejected.
    new_sock_err(
        &mut kernel,
        AF_INET6,
        SOCK_DGRAM,
        IPPROTO_ICMP,
        EPROTONOSUPPORT,
    );
    new_sock_err(
        &mut kernel,
        AF_INET,
        SOCK_DGRAM,
        IPPROTO_ICMPV6,
        EPROTONOSUPPORT,
    );
}

#[test]
fn raw_icmp_and_raw_ip_loopback() {
    let tree = VfsTree::new("raw");
    let mut kernel = tree.kernel();
    let fd = new_sock(&mut kernel, AF_INET, SOCK_RAW, IPPROTO_ICMP);
    let (st, ty) = getsockopt_i32(&mut kernel, fd, SOL_SOCKET, SO_TYPE);
    assert_ok(&st, 0);
    assert_eq!(ty, SOCK_RAW);

    // Without IP_HDRINCL the payload is the ICMP message; receive prepends IP.
    let dest = put_sockaddr_in(&mut kernel, loopback_v4(), 0);
    let req = icmp_echo_request(0x2222, 1, b"raw");
    let st = sendto_guest(&mut kernel, fd, &req, 0, Some(dest));
    assert_ok(&st, req.len() as u64);
    let (st, pkt, from) = recvfrom_guest(&mut kernel, fd, 128, 0);
    assert_ok(&st, (20 + req.len()) as u64);
    assert_eq!(from.unwrap()[1], AF_INET as u8);
    assert_eq!(pkt[0] >> 4, 4);
    assert_eq!((pkt[0] & 0x0f) * 4, 20);
    assert_eq!(pkt[9], IPPROTO_ICMP as u8);
    assert_eq!(&pkt[12..16], &loopback_v4());
    assert_eq!(&pkt[16..20], &loopback_v4());
    assert!(ipv4_header_checksum_ok(&pkt[..20]));
    assert_eq!(pkt[20], ICMPV4_ECHO_REPLY);
    assert!(valid_checksum(&pkt[20..]));

    // IP_HDRINCL stores the option and accepts an IPv4 header from the app.
    let st = setsockopt_i32(&mut kernel, fd, IPPROTO_IP, IP_HDRINCL, 1);
    assert_ok(&st, 0);
    let (st, hdr) = getsockopt_i32(&mut kernel, fd, IPPROTO_IP, IP_HDRINCL);
    assert_ok(&st, 0);
    assert_eq!(hdr, 1);
    let mut hdr_req = vec![0u8; 20 + req.len()];
    let hdr_len = hdr_req.len() as u16;
    hdr_req[0] = 0x45;
    hdr_req[2..4].copy_from_slice(&hdr_len.to_be_bytes());
    hdr_req[8] = 64;
    hdr_req[9] = IPPROTO_ICMP as u8;
    hdr_req[12..16].copy_from_slice(&loopback_v4());
    hdr_req[16..20].copy_from_slice(&loopback_v4());
    let ip_sum = checksum(&hdr_req[..20]);
    hdr_req[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    hdr_req[20..].copy_from_slice(&req);
    let st = sendto_guest(&mut kernel, fd, &hdr_req, 0, Some(dest));
    assert_ok(&st, hdr_req.len() as u64);
    let (st, pkt2, _) = recvfrom_guest(&mut kernel, fd, 128, 0);
    assert_ok(&st, hdr_req.len() as u64);
    assert_eq!(pkt2[20], ICMPV4_ECHO_REPLY);
    assert!(valid_checksum(&pkt2[20..]));

    // Raw IPv6 ICMPv6 gets a synthetic IPv6 header + reply.
    let fd6 = new_sock(&mut kernel, AF_INET6, SOCK_RAW, IPPROTO_ICMPV6);
    let dest6 = put_sockaddr_in6(&mut kernel, loopback_v6(), 0);
    let req6 = icmp6_echo_request(0x3333, 2, b"raw6");
    let st = sendto_guest(&mut kernel, fd6, &req6, 0, Some(dest6));
    assert_ok(&st, req6.len() as u64);
    let (st, pkt6, _) = recvfrom_guest(&mut kernel, fd6, 128, 0);
    assert_ok(&st, (40 + req6.len()) as u64);
    assert_eq!(pkt6[0] >> 4, 6);
    assert_eq!(pkt6[6], IPPROTO_ICMPV6 as u8);
    assert_eq!(&pkt6[8..24], &loopback_v6());
    assert_eq!(&pkt6[24..40], &loopback_v6());
    assert_eq!(pkt6[40], ICMPV6_ECHO_REPLY);
    assert!(valid_icmpv6_checksum(
        &loopback_v6(),
        &loopback_v6(),
        &pkt6[40..]
    ));

    // Raw non-ICMP protocol loops the raw packet back to the sender.
    let raw_proto = new_sock(&mut kernel, AF_INET, SOCK_RAW, 253);
    let st = sendto_guest(&mut kernel, raw_proto, b"rawdata", 0, Some(dest));
    assert_ok(&st, 7);
    let (st, looped, _) = recvfrom_guest(&mut kernel, raw_proto, 128, 0);
    assert_ok(&st, 27);
    assert_eq!(looped[9], 253);
    assert_eq!(&looped[20..], b"rawdata");
    assert!(ipv4_header_checksum_ok(&looped[..20]));

    let nonloop = put_sockaddr_in(&mut kernel, [10, 1, 2, 3], 0);
    let st = sendto_guest(&mut kernel, raw_proto, b"x", 0, Some(nonloop));
    assert_err(&st, ENETUNREACH);
}

#[test]
fn socket_options_and_udp_msg_trunc_edge_cases() {
    let tree = VfsTree::new("opts");
    let mut kernel = tree.kernel();
    let u = new_sock(&mut kernel, AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    for (name, val) in [
        (SO_TIMESTAMP, 1),
        (SO_TIMESTAMP_MONOTONIC, 1),
        (SO_DONTTRUNC, 1),
        (SO_WANTMORE, 1),
        (SO_WANTOOBFLAG, 1),
        (SO_SNDLOWAT, 2048),
        (SO_RCVLOWAT, 1),
        (SO_NET_SERVICE_TYPE, 5),
    ] {
        let st = setsockopt_i32(&mut kernel, u, SOL_SOCKET, name, val);
        assert_ok(&st, 0);
        let (st, got) = getsockopt_i32(&mut kernel, u, SOL_SOCKET, name);
        assert_ok(&st, 0);
        assert_eq!(got, val, "option {name:#x}");
    }
    let dev = map_scratch(&mut kernel, 16);
    write_guest(&mut kernel, dev, b"lo0\0");
    let st = call(
        &mut kernel,
        SYS_SETSOCKOPT,
        &[u as u64, SOL_SOCKET as u64, SO_BINDTODEVICE as u64, dev, 4],
    );
    assert_ok(&st, 0);
    let (st, devgot) = getsockopt_bytes(&mut kernel, u, SOL_SOCKET, SO_BINDTODEVICE);
    assert_ok(&st, 0);
    assert_eq!(devgot, b"lo0\0");
    write_guest(&mut kernel, dev, b"bogus0\0");
    let st = call(
        &mut kernel,
        SYS_SETSOCKOPT,
        &[u as u64, SOL_SOCKET as u64, SO_BINDTODEVICE as u64, dev, 7],
    );
    assert_err(&st, ENODEV);
    let st = setsockopt_i32(&mut kernel, u, SOL_SOCKET, 0x7777, 1);
    assert_err(&st, ENOPROTOOPT);
    let st = setsockopt_i32(&mut kernel, u, 1234, 1, 1);
    assert_err(&st, ENOPROTOOPT);
    let st = setsockopt_i32(&mut kernel, u, IPPROTO_IPV6, IPV6_CHECKSUM, 2);
    assert_ok(&st, 0);
    let (st, got) = getsockopt_i32(&mut kernel, u, IPPROTO_IPV6, IPV6_CHECKSUM);
    assert_ok(&st, 0);
    assert_eq!(got, 2);

    // UDP datagram truncation semantics (non-peek MSG_TRUNC returns full size).
    let r = new_sock(&mut kernel, AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    let bindp = put_sockaddr_in(&mut kernel, loopback_v4(), 0);
    let st = call(&mut kernel, SYS_BIND, &[r as u64, bindp, 16]);
    assert_ok(&st, 0);
    let namep = map_scratch(&mut kernel, 64);
    let namelen = map_scratch(&mut kernel, 16);
    write_guest(&mut kernel, namelen, &64u32.to_le_bytes());
    let st = call(&mut kernel, SYS_GETSOCKNAME, &[r as u64, namep, namelen]);
    assert_ok(&st, 0);
    let name = read_guest(&kernel, namep, 16);
    let port = u16::from_be_bytes([name[2], name[3]]);
    let s = new_sock(&mut kernel, AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    let dest = put_sockaddr_in(&mut kernel, loopback_v4(), port);
    let payload = [b'x'; 32];
    let st = sendto_guest(&mut kernel, s, &payload, 0, Some(dest));
    assert_ok(&st, 32);
    let (st, short, _) = recvfrom_guest(&mut kernel, r, 8, 0);
    assert_ok(&st, 8);
    assert_eq!(short.len(), 8);
    let (st, _, _) = recvfrom_guest(&mut kernel, r, 8, MSG_DONTWAIT);
    assert_err(&st, EAGAIN);

    let st = sendto_guest(&mut kernel, s, &payload, 0, Some(dest));
    assert_ok(&st, 32);
    let (st, _, _) = recvfrom_guest(&mut kernel, r, 8, MSG_PEEK | MSG_TRUNC);
    assert_ok(&st, 32);
    let fion = map_scratch(&mut kernel, 8);
    let st = call(&mut kernel, SYS_IOCTL, &[r as u64, FIONREAD, fion]);
    assert_ok(&st, 0);
    assert_eq!(kernel.memory.read_u32(fion).unwrap(), 32);
    let (st, _, _) = recvfrom_guest(&mut kernel, r, 8, MSG_TRUNC);
    assert_ok(&st, 32);
    let (st, _, _) = recvfrom_guest(&mut kernel, r, 8, 0);
    assert_err(&st, EAGAIN);

    // SO_ERROR on a fresh TCP socket is 0 and clears pending errors.
    let t = new_sock(&mut kernel, AF_INET, SOCK_STREAM, IPPROTO_TCP);
    let (st, err) = getsockopt_i32(&mut kernel, t, SOL_SOCKET, SO_ERROR);
    assert_ok(&st, 0);
    assert_eq!(err, 0);
}

#[test]
fn ifconfig_extra_ioctls_and_netstat_sysctls() {
    let tree = VfsTree::new("ifconfig");
    let mut kernel = tree.kernel();
    let sock = new_sock(&mut kernel, AF_INET, SOCK_DGRAM, IPPROTO_UDP);

    fn ifreq(kernel: &mut Kernel, tag: &str, name: &[u8], size: usize) -> u64 {
        let p = map_scratch(kernel, size.max(64));
        let mut buf = vec![0u8; size.max(64)];
        buf[..name.len().min(15)].copy_from_slice(&name[..name.len().min(15)]);
        write_guest(kernel, p, &buf);
        let _ = tag;
        p
    }

    // SIOCGIFMEDIA / SIOCGIFXMEDIA (ifmediareq, 44 bytes pack(4)).
    for req in [SIOCGIFMEDIA, SIOCGIFXMEDIA] {
        let p = ifreq(&mut kernel, "media", b"lo0\0", 64);
        let st = call(&mut kernel, SYS_IOCTL, &[sock as u64, req, p]);
        assert_ok(&st, 0);
        let out = read_guest(&kernel, p, 44);
        assert_eq!(&out[..4], b"lo0\0");
        let status = u32::from_le_bytes(out[24..28].try_into().unwrap());
        assert_eq!(status & 3, 3, "AVALID|ACTIVE");
        let p = ifreq(&mut kernel, "media", b"en0\0", 64);
        let st = call(&mut kernel, SYS_IOCTL, &[sock as u64, req, p]);
        assert_ok(&st, 0);
        let out = read_guest(&kernel, p, 44);
        let current = u32::from_le_bytes(out[16..20].try_into().unwrap());
        assert_eq!(current, 0x20, "IFM_ETHER");
    }

    // SIOCGIFPHYS / METRIC / CAP / DEVMTU / WAKEFLAGS / STATUS.
    let p = ifreq(&mut kernel, "phys", b"en0\0", 64);
    let st = call(&mut kernel, SYS_IOCTL, &[sock as u64, SIOCGIFPHYS, p]);
    assert_ok(&st, 0);
    assert_eq!(
        i32::from_le_bytes(read_guest(&kernel, p + 16, 4).try_into().unwrap()),
        0x20
    );
    let p = ifreq(&mut kernel, "metric", b"lo0\0", 64);
    let st = call(&mut kernel, SYS_IOCTL, &[sock as u64, SIOCGIFMETRIC, p]);
    assert_ok(&st, 0);
    assert_eq!(
        i32::from_le_bytes(read_guest(&kernel, p + 16, 4).try_into().unwrap()),
        0
    );
    let p = ifreq(&mut kernel, "cap", b"lo0\0", 64);
    let st = call(&mut kernel, SYS_IOCTL, &[sock as u64, SIOCGIFCAP, p]);
    assert_ok(&st, 0);
    assert_eq!(read_guest(&kernel, p + 16, 8), vec![0u8; 8]);
    let p = ifreq(&mut kernel, "devmtu", b"lo0\0", 64);
    let st = call(&mut kernel, SYS_IOCTL, &[sock as u64, SIOCGIFDEVMTU, p]);
    assert_ok(&st, 0);
    let dm = read_guest(&kernel, p + 16, 12);
    assert_eq!(
        i32::from_le_bytes(dm[0..4].try_into().unwrap()),
        16384
    );
    assert_eq!(
        i32::from_le_bytes(dm[4..8].try_into().unwrap()),
        16384
    );
    let p = ifreq(&mut kernel, "wake", b"en0\0", 64);
    let st = call(&mut kernel, SYS_IOCTL, &[sock as u64, SIOCGIFWAKEFLAGS, p]);
    assert_ok(&st, 0);
    assert_eq!(kernel.memory.read_u32(p + 16).unwrap(), 0);
    let p = ifreq(&mut kernel, "status", b"lo0\0", 1024);
    let st = call(&mut kernel, SYS_IOCTL, &[sock as u64, SIOCGIFSTATUS, p]);
    assert_ok(&st, 0);
    let out = read_guest(&kernel, p, 817);
    assert_eq!(&out[..4], b"lo0\0");
    assert_eq!(out[16], 0);
    let p = ifreq(&mut kernel, "bad", b"xx0\0", 64);
    let st = call(&mut kernel, SYS_IOCTL, &[sock as u64, SIOCGIFMEDIA, p]);
    assert_err(&st, ENXIO);

    // net.inet.ip.portrange.* via sysctlbyname.
    let namep = map_scratch(&mut kernel, 64);
    let valp = map_scratch(&mut kernel, 64);
    let vlen = map_scratch(&mut kernel, 16);
    for (name, want) in [
        ("net.inet.ip.portrange.first", 49152),
        ("net.inet.ip.portrange.last", 65535),
        ("net.inet.ip.portrange.lowfirst", 49152),
        ("net.inet.ip.portrange.lowlast", 65535),
        ("net.inet.ip.portrange.hifirst", 49152),
        ("net.inet.ip.portrange.hilast", 65535),
        ("net.inet.udp.checksum", 1),
        ("net.inet.udp.maxdgram", 9216),
    ] {
        let nb = format!("{name}\0");
        write_guest(&mut kernel, namep, nb.as_bytes());
        write_guest(&mut kernel, vlen, &4u32.to_le_bytes());
        let st = call(
            &mut kernel,
            SYS_SYSCTLBYNAME,
            &[namep, nb.len() as u64, valp, vlen, 0, 0],
        );
        assert_ok(&st, 0);
        let got = i32::from_le_bytes(read_guest(&kernel, valp, 4).try_into().unwrap());
        assert_eq!(got, want, "sysctl {name}");
    }

    // netstat PCB list sysctls return a well-formed empty xinpgen snapshot.
    for name in [
        "net.inet.tcp.pcblist_n",
        "net.inet.tcp.pcblist64",
        "net.inet.tcp.pcblist",
        "net.inet.udp.pcblist_n",
        "net.inet.udp.pcblist64",
        "net.inet.udp.pcblist",
        "net.inet6.tcp6.pcblist_n",
        "net.inet6.udp6.pcblist_n",
    ] {
        let nb = format!("{name}\0");
        write_guest(&mut kernel, namep, nb.as_bytes());
        write_guest(&mut kernel, vlen, &64u32.to_le_bytes());
        let st = call(
            &mut kernel,
            SYS_SYSCTLBYNAME,
            &[namep, nb.len() as u64, valp, vlen, 0, 0],
        );
        assert_ok(&st, 0);
        let got = kernel.memory.read_u32(vlen).unwrap();
        assert_eq!(got, 24, "{name}");
        let hdr = read_guest(&kernel, valp, 24);
        assert_eq!(u32::from_le_bytes(hdr[0..4].try_into().unwrap()), 24);
        assert_eq!(u32::from_le_bytes(hdr[4..8].try_into().unwrap()), 0);
        assert_ne!(u64::from_le_bytes(hdr[8..16].try_into().unwrap()), 0);
    }

    // Raw MIB [CTL_NET, PF_INET, IPPROTO_TCP, TCPCTL_PCBLIST=11] works too.
    let mib = [4i32, 2, 6, 11];
    let mibp = map_scratch(&mut kernel, 64);
    let mut mb = Vec::new();
    for m in mib {
        mb.extend_from_slice(&m.to_le_bytes());
    }
    write_guest(&mut kernel, mibp, &mb);
    let lenp = map_scratch(&mut kernel, 16);
    write_guest(&mut kernel, lenp, &0u32.to_le_bytes());
    let st = call(&mut kernel, SYS_SYSCTL, &[mibp, 4, 0, lenp, 0, 0]);
    assert_ok(&st, 0);
    let need = kernel.memory.read_u32(lenp).unwrap() as usize;
    assert_eq!(need, 24);
    let buf = map_scratch(&mut kernel, need + 64);
    write_guest(&mut kernel, lenp, &(need as u32).to_le_bytes());
    let st = call(&mut kernel, SYS_SYSCTL, &[mibp, 4, buf, lenp, 0, 0]);
    assert_ok(&st, 0);
    assert_eq!(kernel.memory.read_u32(lenp).unwrap() as usize, 24);
}
