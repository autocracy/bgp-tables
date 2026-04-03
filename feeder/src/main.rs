///! feeder-rs — BGP route feeder
///!
///! Downloads the latest RouteViews MRT RIB dumps for IPv4 and IPv6,
///! aggregates prefixes per origin AS (minimising the announced prefix
///! count while preserving the origin), then injects them into BIRD via
///! a minimal native BGP session implemented in bgp.rs.
///!
///! Usage: feeder-rs [v4-url-or-path [v6-url-or-path [bird-addr:port]]]
///!        feeder-rs   — auto-selects latest RouteViews2 + route-views6 RIBs,
///!                      connects to BIRD at 172.28.0.2:179
mod bgp;

use std::collections::HashMap;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::thread;
use std::time::Duration;

use bgpkit_parser::models::{AsPathSegment, ElemType};
use bgpkit_parser::{BgpElem, BgpkitParser};
use chrono::{Duration as CDuration, Timelike, Utc};
use ipnet::{Ipv4Net, Ipv6Net};

// ── URL helpers ───────────────────────────────────────────────────────────────

/// Returns the URL of the latest completed 2-hour RIB slot for a given
/// RouteViews collector (e.g. "route-views2" or "route-views6").
fn latest_rib_url(collector: &str) -> String {
    let now  = Utc::now();
    let slot = now
        .with_minute(0).unwrap()
        .with_second(0).unwrap()
        .with_nanosecond(0).unwrap();
    let slot = slot.with_hour((slot.hour() / 2) * 2).unwrap();
    // If the slot is < 30 min old the bz2 may still be uploading
    let slot = if (now - slot).num_seconds() < 1800 {
        slot - CDuration::hours(2)
    } else {
        slot
    };
    format!(
        "http://archive.routeviews.org/{}/bgpdata/{}/RIBS/rib.{}.{}.bz2",
        collector,
        slot.format("%Y.%m"),
        slot.format("%Y%m%d"),
        slot.format("%H%M"),
    )
}

// ── Download cache ────────────────────────────────────────────────────────────

const CACHE_DIR: &str = "/cache";

/// If `source` is an HTTP URL, download it to CACHE_DIR and return the local
/// path (skipping the download if the file is already there).  If it looks
/// like a local path already, return it unchanged.
fn cache_or_download(source: &str) -> String {
    if !source.starts_with("http://") && !source.starts_with("https://") {
        return source.to_string();
    }
    // Include the collector name so route-views2 and route-views6 don't collide
    // URL form: http://archive.routeviews.org/{collector}/bgpdata/…/{filename}
    let collector = source.splitn(4, '/').nth(3)
        .and_then(|s| s.split('/').next())
        .unwrap_or("unknown");
    let filename = source.rsplit('/').next().unwrap_or("rib.bz2");
    let dest = format!("{CACHE_DIR}/{collector}.{filename}");
    if Path::new(&dest).exists() {
        eprintln!("[feeder-rs] cache hit: {dest}");
        return dest;
    }
    fs::create_dir_all(CACHE_DIR).expect("cannot create cache dir");
    eprintln!("[feeder-rs] downloading {source}");
    let tmp = format!("{dest}.tmp");
    let resp = ureq::get(source).call().expect("HTTP GET failed");
    let mut reader = resp.into_reader();
    {
        let mut f = fs::File::create(&tmp).expect("cannot create temp file");
        std::io::copy(&mut reader, &mut f).expect("download failed");
    }
    fs::rename(&tmp, &dest).expect("rename failed");
    eprintln!("[feeder-rs] cached {dest}");
    dest
}

// ── Origin-AS extraction ──────────────────────────────────────────────────────

fn origin_asn(elem: &BgpElem) -> Option<u32> {
    let path = elem.as_path.as_ref()?;
    for seg in path.segments.iter().rev() {
        let candidate = match seg {
            AsPathSegment::AsSequence(seq) | AsPathSegment::ConfedSequence(seq) => {
                seq.last().copied()
            }
            AsPathSegment::AsSet(set) | AsPathSegment::ConfedSet(set) => {
                set.iter().next().copied()
            }
        };
        if let Some(asn) = candidate {
            return Some(asn.into());
        }
    }
    None
}

// ── IPv4 parse + aggregate ────────────────────────────────────────────────────

fn process_v4(source: &str) -> Vec<(Ipv4Net, u32)> {
    eprintln!("[feeder-rs] IPv4: opening {source}");
    let parser = BgpkitParser::new(source).expect("cannot open IPv4 MRT");

    let mut seen: std::collections::HashSet<u64> =
        std::collections::HashSet::with_capacity(1_200_000);
    let mut by_origin: HashMap<u32, Vec<Ipv4Net>> = HashMap::with_capacity(90_000);
    let mut raw: u64 = 0;

    for elem in parser {
        if elem.elem_type != ElemType::ANNOUNCE {
            continue;
        }
        let net = match elem.prefix.prefix {
            ipnet::IpNet::V4(n) => n,
            _ => continue,
        };
        let key = (u32::from(net.network()) as u64) << 8 | net.prefix_len() as u64;
        if !seen.insert(key) {
            continue;
        }
        raw += 1;
        let Some(asn) = origin_asn(&elem) else { continue };
        by_origin.entry(asn).or_default().push(net);
    }

    eprintln!("[feeder-rs] IPv4: {raw} raw prefixes, {} ASes — aggregating…", by_origin.len());

    let mut result = Vec::with_capacity(raw as usize / 3);
    for (asn, nets) in by_origin {
        for supernet in collapse_v4(nets) {
            result.push((supernet, asn));
        }
    }
    eprintln!("[feeder-rs] IPv4: {} aggregated prefixes", result.len());
    result
}

// ── IPv6 parse + aggregate ────────────────────────────────────────────────────

fn process_v6(source: &str) -> Vec<(Ipv6Net, u32)> {
    eprintln!("[feeder-rs] IPv6: opening {source}");
    let parser = BgpkitParser::new(source).expect("cannot open IPv6 MRT");

    // Dedup key: high 128 bits of addr crammed into (addr_hi ^ addr_lo ^ len)
    // We use a simpler string-based seen set for IPv6 to avoid u128 packing fuss
    let mut seen: std::collections::HashSet<(u128, u8)> =
        std::collections::HashSet::with_capacity(300_000);
    let mut by_origin: HashMap<u32, Vec<Ipv6Net>> = HashMap::with_capacity(30_000);
    let mut raw: u64 = 0;

    for elem in parser {
        if elem.elem_type != ElemType::ANNOUNCE {
            continue;
        }
        let net = match elem.prefix.prefix {
            ipnet::IpNet::V6(n) => n,
            _ => continue,
        };
        let key = (u128::from(net.network()), net.prefix_len());
        if !seen.insert(key) {
            continue;
        }
        raw += 1;
        let Some(asn) = origin_asn(&elem) else { continue };
        by_origin.entry(asn).or_default().push(net);
    }

    eprintln!("[feeder-rs] IPv6: {raw} raw prefixes, {} ASes — aggregating…", by_origin.len());

    let mut result = Vec::with_capacity(raw as usize / 2);
    for (asn, nets) in by_origin {
        for supernet in collapse_v6(nets) {
            result.push((supernet, asn));
        }
    }
    eprintln!("[feeder-rs] IPv6: {} aggregated prefixes", result.len());
    result
}

// ── Announce via direct BGP session ──────────────────────────────────────────

fn announce_all(
    v4: &[(Ipv4Net, u32)],
    v6: &[(Ipv6Net, u32)],
    bird_addr: &str,
) {
    let my_as: u32 = 65001;
    let router_id: Ipv4Addr = "172.28.0.3".parse().unwrap();
    let next_hop_v4: Ipv4Addr = "172.28.0.3".parse().unwrap();
    let next_hop_v6: Ipv6Addr = "fd00:dead:beef::3".parse().unwrap();

    let mut sess = bgp::Session::connect(bird_addr, my_as, router_id, 3600);

    let total = v4.len() + v6.len();
    let mut count = 0usize;

    for (net, asn) in v4 {
        sess.send(&bgp::update_v4(*net, next_hop_v4, *asn));
        count += 1;
        if count % bgp::KEEPALIVE_EVERY == 0 {
            sess.send(&bgp::keepalive());
            sess.drain_inbound();
            eprintln!("[feeder-rs] announced {count}/{total}");
        }
    }
    for (net, asn) in v6 {
        sess.send(&bgp::update_v6(*net, next_hop_v6, *asn));
        count += 1;
        if count % bgp::KEEPALIVE_EVERY == 0 {
            sess.send(&bgp::keepalive());
            sess.drain_inbound();
            eprintln!("[feeder-rs] announced {count}/{total}");
        }
    }

    eprintln!("[feeder-rs] Done — {count} routes announced, keeping session alive");
    loop {
        thread::sleep(Duration::from_secs(60));
        sess.send(&bgp::keepalive());
        sess.drain_inbound();
    }
}

// ── Entry point ───────────────────────────────────────────────────────────────

fn main() {
    let args: Vec<String> = std::env::args().collect();

    let v4_source = args.get(1).cloned()
        .unwrap_or_else(|| latest_rib_url("route-views2"));
    let v6_source = args.get(2).cloned()
        .unwrap_or_else(|| latest_rib_url("route-views6"));

    eprintln!("[feeder-rs] IPv4 source: {v4_source}");
    eprintln!("[feeder-rs] IPv6 source: {v6_source}");

    // Download to local cache if not already present (avoids re-downloading on restart)
    let v4_path = cache_or_download(&v4_source);
    let v6_path = cache_or_download(&v6_source);

    // Parse both RIBs (slow part — do this while BIRD is starting up)
    let v4_routes = process_v4(&v4_path);
    let v6_routes = process_v6(&v6_path);

    let total = v4_routes.len() + v6_routes.len();
    eprintln!("[feeder-rs] Parsed {total} total aggregated prefixes ({} v4, {} v6)",
        v4_routes.len(), v6_routes.len());

    let bird_addr = args.get(3).map(String::as_str).unwrap_or("172.28.0.2:179");

    eprintln!("[feeder-rs] Announcing {total} routes → {bird_addr}");
    announce_all(&v4_routes, &v6_routes, bird_addr);
}

// ── IPv4 collapse ─────────────────────────────────────────────────────────────

fn collapse_v4(mut nets: Vec<Ipv4Net>) -> Vec<Ipv4Net> {
    if nets.len() <= 1 { return nets; }
    nets.sort_unstable();
    nets.dedup();
    loop {
        let mut deduped: Vec<Ipv4Net> = Vec::with_capacity(nets.len());
        for &net in &nets {
            match deduped.last() {
                Some(&prev) if prev.contains(&net) => {}
                _ => deduped.push(net),
            }
        }
        let mut result: Vec<Ipv4Net> = Vec::with_capacity(deduped.len());
        let mut merged = false;
        let mut i = 0;
        while i < deduped.len() {
            if i + 1 < deduped.len() {
                if let Some(p) = try_merge_v4(deduped[i], deduped[i + 1]) {
                    result.push(p); i += 2; merged = true; continue;
                }
            }
            result.push(deduped[i]); i += 1;
        }
        if !merged { return result; }
        result.sort_unstable();
        nets = result;
    }
}

fn try_merge_v4(a: Ipv4Net, b: Ipv4Net) -> Option<Ipv4Net> {
    if a.prefix_len() != b.prefix_len() || a.prefix_len() == 0 { return None; }
    let len = a.prefix_len();
    let a_u = u32::from(a.network());
    let b_u = u32::from(b.network());
    let bit = 1u32 << (32 - len);
    if a_u & bit == 0 && b_u == a_u | bit {
        Ipv4Net::new(Ipv4Addr::from(a_u), len - 1).ok()
    } else { None }
}

// ── IPv6 collapse ─────────────────────────────────────────────────────────────

fn collapse_v6(mut nets: Vec<Ipv6Net>) -> Vec<Ipv6Net> {
    if nets.len() <= 1 { return nets; }
    nets.sort_unstable();
    nets.dedup();
    loop {
        let mut deduped: Vec<Ipv6Net> = Vec::with_capacity(nets.len());
        for &net in &nets {
            match deduped.last() {
                Some(&prev) if prev.contains(&net) => {}
                _ => deduped.push(net),
            }
        }
        let mut result: Vec<Ipv6Net> = Vec::with_capacity(deduped.len());
        let mut merged = false;
        let mut i = 0;
        while i < deduped.len() {
            if i + 1 < deduped.len() {
                if let Some(p) = try_merge_v6(deduped[i], deduped[i + 1]) {
                    result.push(p); i += 2; merged = true; continue;
                }
            }
            result.push(deduped[i]); i += 1;
        }
        if !merged { return result; }
        result.sort_unstable();
        nets = result;
    }
}

fn try_merge_v6(a: Ipv6Net, b: Ipv6Net) -> Option<Ipv6Net> {
    if a.prefix_len() != b.prefix_len() || a.prefix_len() == 0 { return None; }
    let len = a.prefix_len();
    let a_u = u128::from(a.network());
    let b_u = u128::from(b.network());
    let bit = 1u128 << (128 - len);
    if a_u & bit == 0 && b_u == a_u | bit {
        Ipv6Net::new(Ipv6Addr::from(a_u), len - 1).ok()
    } else { None }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(s: &str) -> Ipv4Net { s.parse().unwrap() }
    fn v6(s: &str) -> Ipv6Net { s.parse().unwrap() }

    #[test] fn v4_merges_siblings()     { assert_eq!(collapse_v4(vec![v4("10.0.0.0/24"), v4("10.0.1.0/24")]), vec![v4("10.0.0.0/23")]); }
    #[test] fn v4_recursive_merge()     { assert_eq!(collapse_v4(vec![v4("10.0.0.0/24"), v4("10.0.1.0/24"), v4("10.0.2.0/24"), v4("10.0.3.0/24")]), vec![v4("10.0.0.0/22")]); }
    #[test] fn v4_removes_covered()     { assert_eq!(collapse_v4(vec![v4("10.0.0.0/23"), v4("10.0.0.0/24"), v4("10.0.1.0/24")]), vec![v4("10.0.0.0/23")]); }
    #[test] fn v4_non_adjacent_kept()   { assert_eq!(collapse_v4(vec![v4("10.0.0.0/24"), v4("10.0.2.0/24")]), vec![v4("10.0.0.0/24"), v4("10.0.2.0/24")]); }
    #[test] fn v6_merges_siblings()     { assert_eq!(collapse_v6(vec![v6("2001:db8::/33"), v6("2001:db8:8000::/33")]), vec![v6("2001:db8::/32")]); }
    #[test] fn v6_recursive_merge()     {
        let input = vec![v6("2001:db8::/34"), v6("2001:db8:4000::/34"), v6("2001:db8:8000::/34"), v6("2001:db8:c000::/34")];
        assert_eq!(collapse_v6(input), vec![v6("2001:db8::/32")]);
    }
}
