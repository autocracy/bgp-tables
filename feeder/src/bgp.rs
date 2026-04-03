/// Minimal BGP-4 speaker for injecting routes directly into BIRD.
///
/// Supports:
///  - BGP OPEN with 4-byte-AS and multiprotocol (IPv4 + IPv6 unicast) capabilities
///  - KEEPALIVE (sent inline every KEEPALIVE_BATCH routes during announcement)
///  - UPDATE for IPv4 unicast (NEXT_HOP path attribute + NLRI)
///  - UPDATE for IPv6 unicast (MP_REACH_NLRI attribute)
///  - Passive read of any message from BIRD (keepalives / route-refresh, discarded)
///
/// No async runtime required — all I/O is blocking on a single TCP stream.
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, TcpStream};
use std::time::Duration;

use ipnet::{Ipv4Net, Ipv6Net};

// ── Constants ─────────────────────────────────────────────────────────────────

const MARKER: [u8; 16] = [0xFF; 16];

const MSG_OPEN: u8 = 1;
const MSG_UPDATE: u8 = 2;
const MSG_NOTIFICATION: u8 = 3;
const MSG_KEEPALIVE: u8 = 4;

// Path attribute flags
const PA_WELL_KNOWN_TRANS: u8 = 0x40; // well-known, transitive
const PA_OPTIONAL_NON_TRANS: u8 = 0x80; // optional, non-transitive
const PA_OPTIONAL_NON_TRANS_EXTLEN: u8 = 0x90; // optional, non-transitive, extended length

// Path attribute types
const PA_ORIGIN: u8 = 1;
const PA_AS_PATH: u8 = 2;
const PA_NEXT_HOP: u8 = 3;
const PA_MP_REACH_NLRI: u8 = 14;

// AFI / SAFI
const AFI_IPV4: u16 = 1;
const AFI_IPV6: u16 = 2;
const SAFI_UNICAST: u8 = 1;

// Send a keepalive every this many routes to stay well within the hold timer.
pub const KEEPALIVE_EVERY: usize = 5_000;

// ── Low-level framing ─────────────────────────────────────────────────────────

fn bgp_msg(msg_type: u8, payload: &[u8]) -> Vec<u8> {
    let total = 19 + payload.len();
    assert!(total <= 65_535, "BGP message too large: {total}");
    let mut buf = Vec::with_capacity(total);
    buf.extend_from_slice(&MARKER);
    buf.extend_from_slice(&(total as u16).to_be_bytes());
    buf.push(msg_type);
    buf.extend_from_slice(payload);
    buf
}

fn read_msg(stream: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut hdr = [0u8; 19];
    stream.read_exact(&mut hdr).expect("BGP read header failed");
    assert!(hdr[..16].iter().all(|&b| b == 0xFF), "invalid BGP marker");
    let len = u16::from_be_bytes([hdr[16], hdr[17]]) as usize;
    let msg_type = hdr[18];
    let mut payload = vec![0u8; len - 19];
    if !payload.is_empty() {
        stream.read_exact(&mut payload).expect("BGP read payload failed");
    }
    (msg_type, payload)
}

// ── Message builders ──────────────────────────────────────────────────────────

pub fn keepalive() -> Vec<u8> {
    bgp_msg(MSG_KEEPALIVE, &[])
}

pub fn open(my_as: u32, router_id: Ipv4Addr, hold_time: u16) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.push(4u8); // BGP version
    // 2-byte AS field: use AS_TRANS (23456) for 4-byte ASNs > 65535
    let as2: u16 = if my_as <= 65535 { my_as as u16 } else { 23456 };
    payload.extend_from_slice(&as2.to_be_bytes());
    payload.extend_from_slice(&hold_time.to_be_bytes());
    payload.extend_from_slice(&router_id.octets());

    // Capabilities (optional parameters)
    let mut caps: Vec<u8> = Vec::new();

    // CAP 65: 4-byte AS number
    let c65 = [65u8, 4,
        (my_as >> 24) as u8, (my_as >> 16) as u8,
        (my_as >>  8) as u8,  my_as        as u8];
    caps.extend_from_slice(&[2, c65.len() as u8]);
    caps.extend_from_slice(&c65);

    // CAP 1: multiprotocol IPv4 unicast
    let c1v4 = [1u8, 4, (AFI_IPV4 >> 8) as u8, AFI_IPV4 as u8, 0, SAFI_UNICAST];
    caps.extend_from_slice(&[2, c1v4.len() as u8]);
    caps.extend_from_slice(&c1v4);

    // CAP 1: multiprotocol IPv6 unicast
    let c1v6 = [1u8, 4, (AFI_IPV6 >> 8) as u8, AFI_IPV6 as u8, 0, SAFI_UNICAST];
    caps.extend_from_slice(&[2, c1v6.len() as u8]);
    caps.extend_from_slice(&c1v6);

    payload.push(caps.len() as u8); // optional-parameters length
    payload.extend_from_slice(&caps);

    bgp_msg(MSG_OPEN, &payload)
}

fn as_path_attr(asn: u32) -> Vec<u8> {
    // AS_SEQUENCE with one 4-byte ASN: flags(1) type(1) len(1) seg_type(1) seg_count(1) asn(4)
    let mut a = vec![PA_WELL_KNOWN_TRANS, PA_AS_PATH, 6u8, 2u8, 1u8];
    a.extend_from_slice(&asn.to_be_bytes());
    a
}

pub fn update_v4(net: Ipv4Net, next_hop: Ipv4Addr, asn: u32) -> Vec<u8> {
    let mut attrs = Vec::new();

    // ORIGIN: IGP
    attrs.extend_from_slice(&[PA_WELL_KNOWN_TRANS, PA_ORIGIN, 1, 0]);
    // AS_PATH
    attrs.extend_from_slice(&as_path_attr(asn));
    // NEXT_HOP
    attrs.extend_from_slice(&[PA_WELL_KNOWN_TRANS, PA_NEXT_HOP, 4]);
    attrs.extend_from_slice(&next_hop.octets());

    // NLRI
    let plen = net.prefix_len();
    let bytes = ((plen + 7) / 8) as usize;
    let mut nlri = vec![plen];
    nlri.extend_from_slice(&net.network().octets()[..bytes]);

    let mut payload = Vec::new();
    payload.extend_from_slice(&0u16.to_be_bytes()); // withdrawn len = 0
    payload.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    payload.extend_from_slice(&attrs);
    payload.extend_from_slice(&nlri);

    bgp_msg(MSG_UPDATE, &payload)
}

pub fn update_v6(net: Ipv6Net, next_hop: Ipv6Addr, asn: u32) -> Vec<u8> {
    let plen = net.prefix_len();
    let bytes = ((plen + 7) / 8) as usize;

    // MP_REACH_NLRI payload: AFI(2) + SAFI(1) + nh_len(1) + nh(16) + reserved(1) + NLRI
    let mut mp = Vec::new();
    mp.extend_from_slice(&AFI_IPV6.to_be_bytes()); // AFI
    mp.push(SAFI_UNICAST);                          // SAFI
    mp.push(16u8);                                  // next-hop length (global only)
    mp.extend_from_slice(&next_hop.octets());       // next-hop address
    mp.push(0u8);                                   // SNPA count = 0
    mp.push(plen);                                  // NLRI prefix length
    mp.extend_from_slice(&net.network().octets()[..bytes]); // NLRI address

    let mut attrs = Vec::new();
    attrs.extend_from_slice(&[PA_WELL_KNOWN_TRANS, PA_ORIGIN, 1, 0]);
    attrs.extend_from_slice(&as_path_attr(asn));

    // MP_REACH_NLRI: optional non-transitive, may need extended length flag
    if mp.len() < 256 {
        attrs.extend_from_slice(&[PA_OPTIONAL_NON_TRANS, PA_MP_REACH_NLRI, mp.len() as u8]);
    } else {
        attrs.extend_from_slice(&[PA_OPTIONAL_NON_TRANS_EXTLEN, PA_MP_REACH_NLRI]);
        attrs.extend_from_slice(&(mp.len() as u16).to_be_bytes());
    }
    attrs.extend_from_slice(&mp);

    let mut payload = Vec::new();
    payload.extend_from_slice(&0u16.to_be_bytes()); // withdrawn len = 0
    payload.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    payload.extend_from_slice(&attrs);
    // no classic NLRI for IPv6 (embedded in MP_REACH_NLRI)

    bgp_msg(MSG_UPDATE, &payload)
}

// ── Session ───────────────────────────────────────────────────────────────────

pub struct Session {
    stream: TcpStream,
}

impl Session {
    /// Connect to `bird_addr` (e.g. "172.28.0.2:179"), perform OPEN/KEEPALIVE
    /// handshake, and return an established session.
    pub fn connect(bird_addr: &str, my_as: u32, router_id: Ipv4Addr, hold_time: u16) -> Self {
        // Retry loop — BIRD might not be ready yet
        let mut stream = loop {
            match TcpStream::connect(bird_addr) {
                Ok(s) => break s,
                Err(e) => {
                    eprintln!("[feeder-rs] connect to {bird_addr} failed ({e}), retrying in 5s…");
                    std::thread::sleep(Duration::from_secs(5));
                }
            }
        };
        stream.set_nodelay(true).ok();
        stream.set_read_timeout(Some(Duration::from_secs(30))).ok();

        // OPEN → receive OPEN → KEEPALIVE → receive KEEPALIVE
        stream.write_all(&open(my_as, router_id, hold_time)).unwrap();

        let (t, _) = read_msg(&mut stream);
        match t {
            MSG_OPEN => eprintln!("[feeder-rs] received OPEN from BIRD"),
            MSG_NOTIFICATION => panic!("BIRD sent NOTIFICATION during handshake"),
            other => panic!("unexpected message type {other} during handshake"),
        }

        stream.write_all(&keepalive()).unwrap();

        let (t, _) = read_msg(&mut stream);
        assert_eq!(t, MSG_KEEPALIVE, "expected KEEPALIVE from BIRD");

        // After handshake, use a generous read timeout so we can drain
        // any BIRD-initiated messages (keepalives, route-refresh) without
        // blocking indefinitely.
        stream.set_read_timeout(Some(Duration::from_millis(50))).ok();

        eprintln!("[feeder-rs] BGP session Established with {bird_addr}");
        Session { stream }
    }

    pub fn send(&mut self, msg: &[u8]) {
        self.stream.write_all(msg).expect("BGP write failed");
    }

    /// Drain any inbound messages from BIRD (keepalives, route-refresh).
    /// Uses the 50ms read timeout set in connect() so this never blocks long.
    pub fn drain_inbound(&mut self) {
        loop {
            let mut hdr = [0u8; 19];
            match self.stream.read_exact(&mut hdr) {
                Ok(_) => {
                    let len = u16::from_be_bytes([hdr[16], hdr[17]]) as usize;
                    let msg_type = hdr[18];
                    let mut payload = vec![0u8; len - 19];
                    if !payload.is_empty() {
                        self.stream.read_exact(&mut payload).ok();
                    }
                    if msg_type == MSG_NOTIFICATION {
                        eprintln!("[feeder-rs] received NOTIFICATION from BIRD — reconnecting");
                        panic!("NOTIFICATION received");
                    }
                    // keepalive / route-refresh: just discard
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock
                           || e.kind() == std::io::ErrorKind::TimedOut => {
                    break; // nothing more to read right now
                }
                Err(e) => panic!("BGP read error: {e}"),
            }
        }
    }
}
