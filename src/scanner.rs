/// Pure-Rust Clean IPv6/IPv4 scanner (Cloudflare official prefixes),
/// parallel worker pool, Anti-DPI TLS ClientHello fragmentation, and SNI Finder.

use crate::crypto::random_bytes;
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

pub const CF_IPV6_PREFIXES: &[([u16; 2], u8)] = &[
    ([0x2400, 0xcb00], 32),
    ([0x2606, 0x4700], 32),
    ([0x2803, 0xf800], 32),
    ([0x2405, 0xb500], 32),
    ([0x2405, 0x8100], 32),
    ([0x2a06, 0x98c0], 29),
    ([0x2c0f, 0xf248], 32),
];

pub const CF_IPV4_PREFIXES: &[([u8; 4], u8)] = &[
    ([104, 16, 0, 0], 13),
    ([172, 64, 0, 0], 13),
    ([104, 24, 0, 0], 14),
    ([162, 159, 128, 0], 17),
    ([188, 114, 96, 0], 20),
];

/// Curated list of commonly used Cloudflare/CDN SNI hostnames (no GPL list copied).
pub const DEFAULT_SNIS: &[&str] = &[
    "www.cloudflare.com",
    "speed.cloudflare.com",
    "workers.dev",
    "cdnjs.cloudflare.com",
    "challenges.cloudflare.com",
    "api.cloudflare.com",
    "one.one.one.one",
    "www.microsoft.com",
    "www.apple.com",
    "www.amazon.com",
    "cdn.jsdelivr.net",
    "ajax.googleapis.com",
    "fonts.googleapis.com",
    "www.gstatic.com",
    "discord.com",
    "chatgpt.com",
    "api.openai.com",
    "chat.deepseek.com",
    "archive.org",
    "askubuntu.com",
    "stackexchange.com",
    "airtable.com",
    "calendly.com",
    "bun.sh",
];

#[derive(Debug, Clone)]
pub struct ScanResult {
    pub target: String,
    pub ok: bool,
    pub rtt_ms: f64,
    pub detail: String,
}

/// Anti-DPI TLS ClientHello fragmentation settings (no root/WinDivert required).
#[derive(Debug, Clone)]
pub struct FragmentConfig {
    pub enabled: bool,
    /// Per-segment byte sizes cycled while sending the initial ClientHello flight.
    pub lengths: Vec<usize>,
    /// Delay between fragments in milliseconds.
    pub delay_ms: u64,
    /// Maximum number of fragments before sending the remainder in one write (0 = unlimited).
    pub max_split: usize,
}

impl Default for FragmentConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            lengths: vec![104, 1, 16, 1],
            delay_ms: 1,
            max_split: 12,
        }
    }
}

impl FragmentConfig {
    pub fn antidpi_default() -> Self {
        Self {
            enabled: true,
            lengths: vec![104, 1, 16, 1],
            delay_ms: 1,
            max_split: 12,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub port: u16,
    pub timeout_ms: u64,
    pub threads: usize,
    pub verify_tls: bool,
    pub sni: String,
    pub fragment: FragmentConfig,
    pub gentle: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            port: 443,
            timeout_ms: 2000,
            threads: 16,
            verify_tls: true,
            sni: "www.cloudflare.com".to_string(),
            fragment: FragmentConfig::default(),
            gentle: false,
        }
    }
}

impl ScanOptions {
    pub fn effective_threads(&self) -> usize {
        let t = self.threads.max(1);
        if self.gentle {
            t.min(25)
        } else {
            t.min(256)
        }
    }

    pub fn effective_timeout(&self) -> Duration {
        let ms = if self.gentle {
            self.timeout_ms.max(6000)
        } else {
            self.timeout_ms.max(200)
        };
        Duration::from_millis(ms)
    }

    pub fn pace_delay(&self) -> Option<Duration> {
        if self.gentle {
            Some(Duration::from_millis(25))
        } else {
            None
        }
    }
}

/// Generates a random IPv6 address inside one of Cloudflare's official prefixes.
pub fn sample_cf_ipv6(idx: usize) -> Ipv6Addr {
    let (base, bits) = CF_IPV6_PREFIXES[idx % CF_IPV6_PREFIXES.len()];
    let r = random_bytes(12);
    let mut segs = [0u16; 8];
    segs[0] = base[0];
    if bits == 29 {
        segs[1] = (base[1] & 0xFFF8) | ((r[0] as u16) & 0x0007);
    } else {
        segs[1] = base[1];
    }
    for i in 0..6 {
        segs[i + 2] = u16::from_be_bytes([r[i * 2], r[i * 2 + 1]]);
    }
    Ipv6Addr::new(
        segs[0], segs[1], segs[2], segs[3], segs[4], segs[5], segs[6], segs[7],
    )
}

/// Generates a random IPv4 address inside one of Cloudflare's official prefixes.
pub fn sample_cf_ipv4(idx: usize) -> Ipv4Addr {
    let (base, bits) = CF_IPV4_PREFIXES[idx % CF_IPV4_PREFIXES.len()];
    let base_u32 = u32::from_be_bytes(base);
    let host_mask = if bits >= 32 {
        0
    } else {
        (1u32 << (32 - bits)) - 1
    };
    let r = random_bytes(4);
    let rand_u32 = u32::from_be_bytes([r[0], r[1], r[2], r[3]]);
    let ip_u32 = (base_u32 & !host_mask) | (rand_u32 & host_mask);
    Ipv4Addr::from(ip_u32)
}

/// Splits a byte buffer according to `FragmentConfig` (pure function, easy to unit-test).
pub fn split_client_hello<'a>(data: &'a [u8], cfg: &FragmentConfig) -> Vec<&'a [u8]> {
    if !cfg.enabled || cfg.lengths.is_empty() || data.is_empty() {
        return vec![data];
    }
    let mut parts = Vec::new();
    let mut offset = 0usize;
    let mut i = 0usize;
    while offset < data.len() {
        if cfg.max_split > 0 && parts.len() >= cfg.max_split {
            parts.push(&data[offset..]);
            break;
        }
        let seg = cfg.lengths[i % cfg.lengths.len()].max(1);
        let end = (offset + seg).min(data.len());
        parts.push(&data[offset..end]);
        offset = end;
        i += 1;
    }
    parts
}

/// Writes `data` over `stream`, optionally fragmenting ClientHello with TCP_NODELAY.
pub fn write_fragmented(
    stream: &mut TcpStream,
    data: &[u8],
    cfg: &FragmentConfig,
) -> std::io::Result<()> {
    if !cfg.enabled {
        return stream.write_all(data);
    }
    let _ = stream.set_nodelay(true);
    let parts = split_client_hello(data, cfg);
    for (idx, chunk) in parts.iter().enumerate() {
        stream.write_all(chunk)?;
        let _ = stream.flush();
        if idx + 1 < parts.len() && cfg.delay_ms > 0 {
            thread::sleep(Duration::from_millis(cfg.delay_ms));
        }
    }
    Ok(())
}

/// Measures TCP connect RTT to a SocketAddr with timeout.
pub fn probe_tcp(addr: SocketAddr, timeout: Duration) -> ScanResult {
    let start = Instant::now();
    match TcpStream::connect_timeout(&addr, timeout) {
        Ok(s) => {
            let _ = s.shutdown(std::net::Shutdown::Both);
            let rtt = start.elapsed().as_secs_f64() * 1000.0;
            ScanResult {
                target: addr.to_string(),
                ok: true,
                rtt_ms: rtt,
                detail: "tcp-open".into(),
            }
        }
        Err(e) => ScanResult {
            target: addr.to_string(),
            ok: false,
            rtt_ms: 0.0,
            detail: format!("tcp-fail:{}", e.kind()),
        },
    }
}

/// Builds a valid TLS 1.2 ClientHello record carrying SNI, supported_groups, ec_point_formats,
/// signature_algorithms, and ALPN so strict TLS servers reply with ServerHello.
pub fn build_tls_client_hello(sni: &str) -> Vec<u8> {
    let name = sni.as_bytes();
    let mut sni_ext = Vec::with_capacity(9 + name.len());
    sni_ext.extend_from_slice(&[0x00, 0x00]); // server_name
    let ext_len = (5 + name.len()) as u16;
    sni_ext.extend_from_slice(&ext_len.to_be_bytes());
    let list_len = (3 + name.len()) as u16;
    sni_ext.extend_from_slice(&list_len.to_be_bytes());
    sni_ext.push(0x00); // host_name
    sni_ext.extend_from_slice(&(name.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(name);

    let ec_fmt: [u8; 6] = [0x00, 0x0b, 0x00, 0x02, 0x01, 0x00];
    let groups: [u8; 12] = [
        0x00, 0x0a, 0x00, 0x08, 0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18,
    ];
    let sig_algs: [u8; 18] = [
        0x00, 0x0d, 0x00, 0x0e, 0x00, 0x0c,
        0x04, 0x03, // ecdsa_secp256r1_sha256
        0x08, 0x04, // rsa_pss_rsae_sha256
        0x04, 0x01, // rsa_pkcs1_sha256
        0x05, 0x03, // ecdsa_secp384r1_sha384
        0x08, 0x05, // rsa_pss_rsae_sha384
        0x05, 0x01, // rsa_pkcs1_sha384
    ];
    let alpn: [u8; 18] = [
        0x00, 0x10, 0x00, 0x0e, 0x00, 0x0c,
        0x02, b'h', b'2',
        0x08, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1',
    ];

    let mut exts = Vec::with_capacity(
        sni_ext.len() + ec_fmt.len() + groups.len() + sig_algs.len() + alpn.len(),
    );
    exts.extend_from_slice(&sni_ext);
    exts.extend_from_slice(&ec_fmt);
    exts.extend_from_slice(&groups);
    exts.extend_from_slice(&sig_algs);
    exts.extend_from_slice(&alpn);

    let mut body = Vec::with_capacity(80 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
    body.extend_from_slice(&random_bytes(32));
    body.push(0x00); // session_id len
    body.extend_from_slice(&[
        0x00, 0x0a,
        0xc0, 0x2b, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        0xc0, 0x2f, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        0xcc, 0xa9, // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
        0xcc, 0xa8, // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
        0xc0, 0x30, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
    ]);
    body.extend_from_slice(&[0x01, 0x00]); // compression null
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(0x01); // ClientHello
    let bl = body.len();
    hs.push(((bl >> 16) & 0xff) as u8);
    hs.push(((bl >> 8) & 0xff) as u8);
    hs.push((bl & 0xff) as u8);
    hs.extend_from_slice(&body);

    let mut rec = Vec::with_capacity(5 + hs.len());
    rec.push(0x16); // Handshake
    rec.extend_from_slice(&[0x03, 0x01]);
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

/// Probes a target SocketAddr using a real TLS ClientHello (optionally fragmented) and checks for ServerHello.
pub fn probe_tls_addr(
    addr: SocketAddr,
    sni: &str,
    timeout: Duration,
    frag: &FragmentConfig,
    label: &str,
) -> ScanResult {
    let start = Instant::now();
    let mut stream = match TcpStream::connect_timeout(&addr, timeout) {
        Ok(s) => s,
        Err(e) => {
            return ScanResult {
                target: label.to_string(),
                ok: false,
                rtt_ms: 0.0,
                detail: format!("tcp-fail:{}", e.kind()),
            };
        }
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let hello = build_tls_client_hello(sni);
    if let Err(e) = write_fragmented(&mut stream, &hello, frag) {
        return ScanResult {
            target: label.to_string(),
            ok: false,
            rtt_ms: 0.0,
            detail: format!("write-err:{}", e.kind()),
        };
    }
    let mut resp = [0u8; 7];
    match stream.read(&mut resp) {
        Ok(n) if n >= 2 && resp[0] == 0x16 && resp[1] == 0x03 => {
            let tag = if frag.enabled {
                "server-hello+frag"
            } else {
                "server-hello"
            };
            ScanResult {
                target: label.to_string(),
                ok: true,
                rtt_ms: start.elapsed().as_secs_f64() * 1000.0,
                detail: tag.into(),
            }
        }
        Ok(n) if n >= 7 && resp[0] == 0x15 => ScanResult {
            target: label.to_string(),
            ok: false,
            rtt_ms: 0.0,
            detail: format!("tls-alert:{}", resp[6]),
        },
        Ok(0) => ScanResult {
            target: label.to_string(),
            ok: false,
            rtt_ms: 0.0,
            detail: "eof".into(),
        },
        Ok(n) => ScanResult {
            target: label.to_string(),
            ok: false,
            rtt_ms: 0.0,
            detail: format!("unexpected:{}b:{:02x}", n, resp[0]),
        },
        Err(e) => ScanResult {
            target: label.to_string(),
            ok: false,
            rtt_ms: 0.0,
            detail: format!("read-err:{}", e.kind()),
        },
    }
}

/// Probes a target IP:port string with `sni` and returns (ScanResult, reason).
pub fn probe_sni_detail(target_addr: &str, sni: &str, timeout_ms: u64) -> (ScanResult, String) {
    let Ok(addr) = target_addr.parse::<SocketAddr>() else {
        return (
            ScanResult {
                target: sni.to_string(),
                ok: false,
                rtt_ms: 0.0,
                detail: "bad-addr".into(),
            },
            "bad-addr".into(),
        );
    };
    let r = probe_tls_addr(
        addr,
        sni,
        Duration::from_millis(timeout_ms),
        &FragmentConfig::default(),
        sni,
    );
    let d = r.detail.clone();
    (r, d)
}

/// Convenience wrapper for `probe_sni_detail`.
pub fn probe_sni(target_addr: &str, sni: &str, timeout_ms: u64) -> ScanResult {
    probe_sni_detail(target_addr, sni, timeout_ms).0
}

pub fn sort_results(results: &mut [ScanResult]) {
    results.sort_by(|a, b| match (a.ok, b.ok) {
        (true, false) => std::cmp::Ordering::Less,
        (false, true) => std::cmp::Ordering::Greater,
        (true, true) => a
            .rtt_ms
            .partial_cmp(&b.rtt_ms)
            .unwrap_or(std::cmp::Ordering::Equal),
        (false, false) => std::cmp::Ordering::Equal,
    });
}

/// Parallel scan of arbitrary `SocketAddr` targets using `std::thread::scope`.
pub fn scan_addrs_parallel(addrs: &[SocketAddr], opts: &ScanOptions) -> Vec<ScanResult> {
    if addrs.is_empty() {
        return Vec::new();
    }
    let workers = opts.effective_threads().min(addrs.len());
    let timeout = opts.effective_timeout();
    let pace = opts.pace_delay();
    let next = AtomicUsize::new(0);
    let out: Mutex<Vec<ScanResult>> = Mutex::new(Vec::with_capacity(addrs.len()));

    thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| loop {
                let idx = next.fetch_add(1, Ordering::Relaxed);
                if idx >= addrs.len() {
                    break;
                }
                let addr = addrs[idx];
                let res = if opts.verify_tls {
                    let lbl = addr.to_string();
                    probe_tls_addr(addr, &opts.sni, timeout, &opts.fragment, &lbl)
                } else {
                    probe_tcp(addr, timeout)
                };
                if let Ok(mut guard) = out.lock() {
                    guard.push(res);
                }
                if let Some(d) = pace {
                    thread::sleep(d);
                }
            });
        }
    });

    let mut results = out.into_inner().unwrap_or_default();
    sort_results(&mut results);
    results
}

/// Parallel SNI Finder against a single target `IP:port`.
pub fn find_snis_parallel(
    target_addr: &str,
    snis: &[String],
    opts: &ScanOptions,
) -> Vec<ScanResult> {
    let Ok(addr) = target_addr.parse::<SocketAddr>() else {
        return snis
            .iter()
            .map(|s| ScanResult {
                target: s.clone(),
                ok: false,
                rtt_ms: 0.0,
                detail: "bad-addr".into(),
            })
            .collect();
    };
    if snis.is_empty() {
        return Vec::new();
    }
    let workers = opts.effective_threads().min(snis.len());
    let timeout = opts.effective_timeout();
    let pace = opts.pace_delay();
    let next = AtomicUsize::new(0);
    let out: Mutex<Vec<ScanResult>> = Mutex::new(Vec::with_capacity(snis.len()));

    thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| loop {
                let idx = next.fetch_add(1, Ordering::Relaxed);
                if idx >= snis.len() {
                    break;
                }
                let sni = &snis[idx];
                let res = probe_tls_addr(addr, sni, timeout, &opts.fragment, sni);
                if let Ok(mut guard) = out.lock() {
                    guard.push(res);
                }
                if let Some(d) = pace {
                    thread::sleep(d);
                }
            });
        }
    });

    let mut results = out.into_inner().unwrap_or_default();
    sort_results(&mut results);
    results
}

/// Scans `count` random Cloudflare IPv6 addresses with options.
pub fn scan_ipv6_opts(count: usize, opts: &ScanOptions) -> Vec<ScanResult> {
    let addrs: Vec<SocketAddr> = (0..count)
        .map(|i| SocketAddr::new(sample_cf_ipv6(i).into(), opts.port))
        .collect();
    scan_addrs_parallel(&addrs, opts)
}

/// Scans `count` random Cloudflare IPv4 addresses with options.
pub fn scan_ipv4_opts(count: usize, opts: &ScanOptions) -> Vec<ScanResult> {
    let addrs: Vec<SocketAddr> = (0..count)
        .map(|i| SocketAddr::new(sample_cf_ipv4(i).into(), opts.port))
        .collect();
    scan_addrs_parallel(&addrs, opts)
}

/// Generates up to `count` random neighbor IPv4 addresses within the same `/24` subnet as `seed`.
pub fn sample_neighbors_v4(seed: Ipv4Addr, count: usize) -> Vec<Ipv4Addr> {
    let oct = seed.octets();
    let max = count.min(254);
    let mut out = Vec::with_capacity(max);
    let mut used = [false; 256];
    used[0] = true;
    used[255] = true;
    used[oct[3] as usize] = true;
    let mut attempts = 0;
    while out.len() < max && attempts < 1024 {
        let r = random_bytes(1)[0];
        attempts += 1;
        if !used[r as usize] {
            used[r as usize] = true;
            out.push(Ipv4Addr::new(oct[0], oct[1], oct[2], r));
        }
    }
    out
}

/// Scans neighbors in the same `/24` subnet as a healthy seed IPv4 address.
pub fn scan_neighbors_opts(seed: Ipv4Addr, count: usize, opts: &ScanOptions) -> Vec<ScanResult> {
    let addrs: Vec<SocketAddr> = sample_neighbors_v4(seed, count)
        .into_iter()
        .map(|ip| SocketAddr::new(ip.into(), opts.port))
        .collect();
    scan_addrs_parallel(&addrs, opts)
}

/// Backwards-compatible TCP-only IPv6 scan helper.
pub fn scan_ipv6(count: usize, port: u16, timeout_ms: u64) -> Vec<ScanResult> {
    let opts = ScanOptions {
        port,
        timeout_ms,
        verify_tls: false,
        ..ScanOptions::default()
    };
    scan_ipv6_opts(count, &opts)
}

/// Backwards-compatible TCP-only IPv4 scan helper.
pub fn scan_ipv4(count: usize, port: u16, timeout_ms: u64) -> Vec<ScanResult> {
    let opts = ScanOptions {
        port,
        timeout_ms,
        verify_tls: false,
        ..ScanOptions::default()
    };
    scan_ipv4_opts(count, &opts)
}

/// Parses a target list text (IPv4, IPv6, CIDR /24..32 for IPv4, ignores blanks & `#` comments).
pub fn parse_targets_text(text: &str, default_port: u16, max_expand: usize) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        // Full SocketAddr (IPv4:port or [IPv6]:port)
        if let Ok(sa) = line.parse::<SocketAddr>() {
            out.push(sa);
        } else if let Ok(ip) = line.parse::<IpAddr>() {
            out.push(SocketAddr::new(ip, default_port));
        } else if let Some((ip_s, prefix_s)) = line.split_once('/') {
            if let (Ok(ip4), Ok(bits)) = (ip_s.trim().parse::<Ipv4Addr>(), prefix_s.trim().parse::<u8>()) {
                if (16..=32).contains(&bits) {
                    let base = u32::from(ip4);
                    let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
                    let start = base & mask;
                    let total = (1u64 << (32 - bits)).min(max_expand as u64);
                    for offset in 0..total {
                        let ip = Ipv4Addr::from(start.wrapping_add(offset as u32));
                        out.push(SocketAddr::new(ip.into(), default_port));
                    }
                }
            }
        }
        if out.len() >= max_expand {
            out.truncate(max_expand);
            break;
        }
    }
    out
}

/// Loads SNI hostnames from a file (one per line, `#` comments ignored).
pub fn load_snis_file(path: &str) -> std::io::Result<Vec<String>> {
    let text = fs::read_to_string(path)?;
    let list = text
        .lines()
        .filter_map(|l| {
            let s = l.split('#').next().unwrap_or("").trim();
            if s.is_empty() {
                None
            } else {
                Some(s.to_string())
            }
        })
        .collect();
    Ok(list)
}

/// Formats results as clean JSON without external crates.
pub fn results_to_json(results: &[ScanResult]) -> String {
    let mut s = String::from("[");
    for (i, r) in results.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        let target = r.target.replace('\\', "\\\\").replace('"', "\\\"");
        let detail = r.detail.replace('\\', "\\\\").replace('"', "\\\"");
        s.push_str(&format!(
            r#"{{"target":"{}","ok":{},"rtt_ms":{:.2},"detail":"{}"}}"#,
            target, r.ok, r.rtt_ms, detail
        ));
    }
    s.push(']');
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cf_ipv6_and_ipv4_sampling() {
        for i in 0..CF_IPV6_PREFIXES.len() {
            let ip = sample_cf_ipv6(i);
            assert!(!ip.is_loopback());
            assert_eq!(ip.segments()[0], CF_IPV6_PREFIXES[i].0[0]);
        }
        for i in 0..CF_IPV4_PREFIXES.len() {
            let ip = sample_cf_ipv4(i);
            assert!(!ip.is_loopback());
        }
    }

    #[test]
    fn test_tls_client_hello_contains_sni() {
        let ch = build_tls_client_hello("speed.cloudflare.com");
        assert_eq!(ch[0], 0x16); // TLS Handshake record
        assert_eq!(ch[5], 0x01); // ClientHello
        let hay = ch.windows(20).any(|w| w == b"speed.cloudflare.com");
        assert!(hay, "ClientHello missing SNI bytes");
    }

    #[test]
    fn test_split_client_hello_fragmentation() {
        let data: Vec<u8> = (0u8..160).collect();
        let cfg = FragmentConfig::antidpi_default();
        let parts = split_client_hello(&data, &cfg);
        assert!(parts.len() > 2, "expected multiple fragments");
        assert_eq!(parts[0].len(), 104);
        assert_eq!(parts[1].len(), 1);
        let joined: Vec<u8> = parts.into_iter().flat_map(|p| p.iter().copied()).collect();
        assert_eq!(joined, data, "fragmentation must preserve exact bytes");
    }

    #[test]
    fn test_parse_targets_text_ip_cidr_comments() {
        let text = "# comment\n1.1.1.1\n1.0.0.1:8443\n[2606:4700:4700::1111]:443\n192.0.2.0/30\n";
        let addrs = parse_targets_text(text, 443, 64);
        assert_eq!(addrs.len(), 7); // 1 + 1 + 1 + 4
        assert_eq!(addrs[0].to_string(), "1.1.1.1:443");
        assert_eq!(addrs[1].to_string(), "1.0.0.1:8443");
        assert_eq!(addrs[2].to_string(), "[2606:4700:4700::1111]:443");
        assert_eq!(addrs[3].to_string(), "192.0.2.0:443");
        assert_eq!(addrs[6].to_string(), "192.0.2.3:443");
    }

    #[test]
    fn test_results_to_json() {
        let rs = vec![ScanResult {
            target: "1.1.1.1:443".into(),
            ok: true,
            rtt_ms: 12.345,
            detail: "server-hello+frag".into(),
        }];
        let j = results_to_json(&rs);
        assert!(j.contains("\"target\":\"1.1.1.1:443\""));
        assert!(j.contains("\"ok\":true"));
        assert!(j.contains("server-hello+frag"));
    }

    #[test]
    fn test_gentle_caps_threads_and_timeout() {
        let opts = ScanOptions {
            threads: 128,
            timeout_ms: 1000,
            gentle: true,
            ..ScanOptions::default()
        };
        assert_eq!(opts.effective_threads(), 25);
        assert_eq!(opts.effective_timeout(), Duration::from_millis(6000));
        assert!(opts.pace_delay().is_some());
    }

    #[test]
    fn test_sample_neighbors_v4_unique_same_slash24() {
        let seed = Ipv4Addr::new(104, 17, 107, 69);
        let ns = sample_neighbors_v4(seed, 20);
        assert_eq!(ns.len(), 20);
        for ip in &ns {
            let o = ip.octets();
            assert_eq!([o[0], o[1], o[2]], [104, 17, 107]);
            assert_ne!(o[3], 69);
            assert_ne!(o[3], 0);
            assert_ne!(o[3], 255);
        }
    }
}