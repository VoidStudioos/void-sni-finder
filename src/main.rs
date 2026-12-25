#![allow(dead_code)]

mod crypto;
mod reality_scorer;
mod scanner;
mod spoof;

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;

const VERSION: &str = "1.0.0 (Void SNI Finder • Pure Rust)";
const WEB_HTML: &str = include_str!("web.html");

fn arg_val<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    let alt = format!("-{}", flag.trim_start_matches("--"));
    args.windows(2)
        .find(|w| w[0] == flag || w[0] == alt)
        .map(|w| w[1].as_str())
}

fn has_flag(args: &[String], flag: &str) -> bool {
    let alt = format!("-{}", flag.trim_start_matches("--"));
    args.iter().any(|a| a == flag || a == &alt)
}

fn query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        if k == key {
            Some(v)
        } else {
            None
        }
    })
}

fn parse_scan_opts(args: &[String]) -> scanner::ScanOptions {
    let port: u16 = arg_val(args, "--port").and_then(|v| v.parse().ok()).unwrap_or(443);
    let timeout_ms: u64 = arg_val(args, "--timeout").and_then(|v| v.parse().ok()).unwrap_or(2000);
    let threads: usize = arg_val(args, "--threads").and_then(|v| v.parse().ok()).unwrap_or(16);
    let sni = arg_val(args, "--sni").unwrap_or("www.cloudflare.com").to_string();
    let fragment = if has_flag(args, "--fragment") {
        scanner::FragmentConfig::antidpi_default()
    } else {
        scanner::FragmentConfig::default()
    };
    let gentle = has_flag(args, "--gentle");
    let verify_tls = !has_flag(args, "--tcp-only");
    scanner::ScanOptions {
        port,
        timeout_ms,
        threads,
        verify_tls,
        sni,
        fragment,
        gentle,
    }
}

fn print_and_save(results: &[scanner::ScanResult], args: &[String], width: usize) {
    let out = if has_flag(args, "--json") {
        scanner::results_to_json(results)
    } else {
        let mut s = String::new();
        for r in results {
            s.push_str(&format!(
                "{:<w$} ok={:<5} rtt={:>6.1}ms  [{}]\n",
                r.target,
                r.ok,
                r.rtt_ms,
                r.detail,
                w = width
            ));
        }
        s
    };
    print!("{}", out);
    if let Some(p) = arg_val(args, "--out") {
        let _ = fs::write(p, &out);
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("serve");

    match cmd {
        "version" | "--version" | "-V" => println!("void-sni-finder v{}", VERSION),
        "scan-v4" => {
            let count: usize = arg_val(&args, "--count").and_then(|v| v.parse().ok()).unwrap_or(15);
            let opts = parse_scan_opts(&args);
            let results = scanner::scan_ipv4_opts(count, &opts);
            print_and_save(&results, &args, 24);
        }
        "scan-v6" => {
            let count: usize = arg_val(&args, "--count").and_then(|v| v.parse().ok()).unwrap_or(14);
            let opts = parse_scan_opts(&args);
            let results = scanner::scan_ipv6_opts(count, &opts);
            print_and_save(&results, &args, 45);
        }
        "scan-neighbors" => {
            let ip_s = arg_val(&args, "--ip").unwrap_or("1.1.1.1");
            let Ok(seed) = ip_s.parse::<std::net::Ipv4Addr>() else {
                eprintln!("invalid IPv4 seed: {}", ip_s);
                std::process::exit(1);
            };
            let count: usize = arg_val(&args, "--count").and_then(|v| v.parse().ok()).unwrap_or(16);
            let opts = parse_scan_opts(&args);
            let results = scanner::scan_neighbors_opts(seed, count, &opts);
            print_and_save(&results, &args, 24);
        }
        "scan-file" => {
            let Some(path) = arg_val(&args, "--targets-file") else {
                eprintln!("usage: void-sni-finder scan-file --targets-file <path>");
                std::process::exit(1);
            };
            let opts = parse_scan_opts(&args);
            let max_expand: usize = arg_val(&args, "--max").and_then(|v| v.parse().ok()).unwrap_or(1024);
            let text = match fs::read_to_string(path) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("failed to read {}: {}", path, e);
                    std::process::exit(1);
                }
            };
            let addrs = scanner::parse_targets_text(&text, opts.port, max_expand);
            let results = scanner::scan_addrs_parallel(&addrs, &opts);
            print_and_save(&results, &args, 45);
        }
        "find-sni" => {
            let target = arg_val(&args, "--target").unwrap_or("1.1.1.1:443");
            let opts = parse_scan_opts(&args);
            let snis: Vec<String> = if let Some(p) = arg_val(&args, "--sni-file") {
                scanner::load_snis_file(p).unwrap_or_else(|_| reality_scorer::default_sni_list())
            } else {
                reality_scorer::default_sni_list()
            };
            let results = scanner::find_snis_parallel(target, &snis, &opts);
            print_and_save(&results, &args, 28);
        }
        "score-snis" => {
            let target = arg_val(&args, "--target").unwrap_or("1.1.1.1:443");
            let probes: usize = arg_val(&args, "--probes").and_then(|v| v.parse().ok()).unwrap_or(2);
            let threads: usize = arg_val(&args, "--threads").and_then(|v| v.parse().ok()).unwrap_or(8);
            let frag = has_flag(&args, "--fragment");
            let snis = if let Some(p) = arg_val(&args, "--sni-file") {
                scanner::load_snis_file(p).unwrap_or_else(|_| reality_scorer::default_sni_list())
            } else {
                reality_scorer::default_sni_list()
            };
            let scores = reality_scorer::score_snis_parallel(target, &snis, probes, threads, 2000, frag);
            if has_flag(&args, "--json") {
                println!("{}", reality_scorer::scores_to_json(&scores));
            } else {
                for r in &scores {
                    println!(
                        "{:<26} grade={:<2} [{:<5}] score={:>5.1}  rtt={:>5.1}ms  jit={:>4.1}ms  {}",
                        r.sni, r.grade, r.bucket, r.score, r.avg_rtt_ms, r.jitter_ms, r.reason
                    );
                }
            }
        }
        "spoof-profiles" => println!("{}", spoof::all_profiles_json()),
        "spoof-test" => {
            let prof = arg_val(&args, "--profile").unwrap_or("tls-appdata");
            let text = arg_val(&args, "--text").unwrap_or("void-sni-finder-ping");
            let sni = arg_val(&args, "--sni").unwrap_or("www.cloudflare.com");
            let pad: usize = arg_val(&args, "--pad").and_then(|v| v.parse().ok()).unwrap_or(24);
            println!("{}", spoof::preview_json(prof, text, sni, pad));
        }
        "serve" => {
            let listen = arg_val(&args, "--listen").unwrap_or("127.0.0.1:7800");
            serve(listen);
        }
        _ => {
            println!(
                "Void SNI Finder v{}\n\nUsage:\n  void-sni-finder serve [--listen 127.0.0.1:7800]\n  void-sni-finder scan-v4 [--count 15] [--port 443] [--threads 16] [--sni host] [--fragment] [--gentle] [--tcp-only] [--json] [--out file]\n  void-sni-finder scan-v6 [--count 14] [--port 443] [--threads 16] [--sni host] [--fragment] [--gentle] [--tcp-only] [--json] [--out file]\n  void-sni-finder scan-neighbors --ip <ipv4> [--count 16] [--threads 16] [--fragment] [--gentle] [--json]\n  void-sni-finder scan-file --targets-file <path> [--port 443] [--threads 16] [--fragment] [--gentle] [--json]\n  void-sni-finder find-sni [--target 1.1.1.1:443] [--threads 8] [--sni-file list.txt] [--fragment] [--gentle] [--json]\n  void-sni-finder score-snis [--target 1.1.1.1:443] [--probes 2] [--threads 8] [--fragment] [--sni-file list.txt] [--json]\n  void-sni-finder spoof-profiles\n  void-sni-finder spoof-test [--profile tls-appdata] [--sni host] [--pad 24] [--text msg]\n  void-sni-finder version",
                VERSION
            );
        }
    }
}

fn serve(addr: &str) {
    let listener = TcpListener::bind(addr).expect("failed to bind address");
    println!("Void SNI Finder v{} listening on http://{}", VERSION, addr);
    for stream in listener.incoming() {
        if let Ok(conn) = stream {
            thread::spawn(move || handle_client(conn));
        }
    }
}

fn handle_client(mut stream: TcpStream) {
    let mut buf = [0u8; 4096];
    let n = match stream.read(&mut buf) {
        Ok(n) if n > 0 => n,
        _ => return,
    };
    let req = String::from_utf8_lossy(&buf[..n]);
    let first_line = req.lines().next().unwrap_or("");
    let raw_target = first_line.split_whitespace().nth(1).unwrap_or("/");
    let (path, query) = raw_target.split_once('?').unwrap_or((raw_target, ""));

    let (status, content_type, body): (&str, &str, String) = match path {
        "/" | "/index.html" => ("200 OK", "text/html; charset=utf-8", WEB_HTML.to_string()),
        "/api/scan/snis" => {
            let mut j = String::from("[");
            for (i, s) in scanner::DEFAULT_SNIS.iter().enumerate() {
                if i > 0 {
                    j.push(',');
                }
                j.push('"');
                j.push_str(s);
                j.push('"');
            }
            j.push(']');
            ("200 OK", "application/json", j)
        }
        "/api/scan/v4" | "/api/scan/v6" => {
            let count = query_param(query, "count")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(15)
                .min(200);
            let port = query_param(query, "port")
                .and_then(|v| v.parse::<u16>().ok())
                .unwrap_or(443);
            let threads = query_param(query, "threads")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(16);
            let sni = query_param(query, "sni").unwrap_or("www.cloudflare.com").to_string();
            let frag = query_param(query, "fragment") == Some("1");
            let gentle = query_param(query, "gentle") == Some("1");
            let verify_tls = query_param(query, "tcp_only") != Some("1");
            let opts = scanner::ScanOptions {
                port,
                timeout_ms: 2000,
                threads,
                verify_tls,
                sni,
                fragment: if frag {
                    scanner::FragmentConfig::antidpi_default()
                } else {
                    scanner::FragmentConfig::default()
                },
                gentle,
            };
            let results = if path == "/api/scan/v6" {
                scanner::scan_ipv6_opts(count, &opts)
            } else {
                scanner::scan_ipv4_opts(count, &opts)
            };
            ("200 OK", "application/json", scanner::results_to_json(&results))
        }
        "/api/scan/neighbors" => {
            let ip_s = query_param(query, "ip").unwrap_or("1.1.1.1");
            if let Ok(seed) = ip_s.parse::<std::net::Ipv4Addr>() {
                let count = query_param(query, "count")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(16)
                    .min(128);
                let port = query_param(query, "port")
                    .and_then(|v| v.parse::<u16>().ok())
                    .unwrap_or(443);
                let threads = query_param(query, "threads")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(16);
                let sni = query_param(query, "sni").unwrap_or("www.cloudflare.com").to_string();
                let frag = query_param(query, "fragment") == Some("1");
                let gentle = query_param(query, "gentle") == Some("1");
                let opts = scanner::ScanOptions {
                    port,
                    timeout_ms: 2000,
                    threads,
                    verify_tls: query_param(query, "tcp_only") != Some("1"),
                    sni,
                    fragment: if frag {
                        scanner::FragmentConfig::antidpi_default()
                    } else {
                        scanner::FragmentConfig::default()
                    },
                    gentle,
                };
                let results = scanner::scan_neighbors_opts(seed, count, &opts);
                ("200 OK", "application/json", scanner::results_to_json(&results))
            } else {
                ("400 Bad Request", "application/json", r#"{"error":"invalid ipv4"}"#.to_string())
            }
        }
        "/api/scan/sni" => {
            let target = query_param(query, "target").unwrap_or("1.1.1.1:443");
            let threads = query_param(query, "threads")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(8);
            let frag = query_param(query, "fragment") == Some("1");
            let gentle = query_param(query, "gentle") == Some("1");
            let opts = scanner::ScanOptions {
                port: 443,
                timeout_ms: 2000,
                threads,
                verify_tls: true,
                sni: "www.cloudflare.com".into(),
                fragment: if frag {
                    scanner::FragmentConfig::antidpi_default()
                } else {
                    scanner::FragmentConfig::default()
                },
                gentle,
            };
            let snis = reality_scorer::default_sni_list();
            let results = scanner::find_snis_parallel(target, &snis, &opts);
            ("200 OK", "application/json", scanner::results_to_json(&results))
        }
        "/api/reality/score" => {
            let target = query_param(query, "target").unwrap_or("1.1.1.1:443");
            let probes = query_param(query, "probes").and_then(|v| v.parse::<usize>().ok()).unwrap_or(2);
            let threads = query_param(query, "threads").and_then(|v| v.parse::<usize>().ok()).unwrap_or(8);
            let frag = query_param(query, "fragment") == Some("1");
            let snis = reality_scorer::default_sni_list();
            let scores = reality_scorer::score_snis_parallel(target, &snis, probes, threads, 2000, frag);
            ("200 OK", "application/json", reality_scorer::scores_to_json(&scores))
        }
        "/api/reality/snippet" => {
            let sni = query_param(query, "sni").unwrap_or("www.cloudflare.com");
            ("200 OK", "application/json", reality_scorer::reality_settings_snippet(sni))
        }
        "/api/spoof/profiles" => ("200 OK", "application/json", spoof::all_profiles_json()),
        "/api/spoof/preview" => {
            let prof = query_param(query, "profile").unwrap_or("tls-appdata");
            let text = query_param(query, "text").unwrap_or("void-sni-finder-ping");
            let sni = query_param(query, "sni").unwrap_or("www.cloudflare.com");
            let pad = query_param(query, "pad").and_then(|v| v.parse::<usize>().ok()).unwrap_or(24);
            ("200 OK", "application/json", spoof::preview_json(prof, text, sni, pad))
        }
        _ => ("404 Not Found", "application/json", r#"{"error":"not found"}"#.to_string()),
    };

    let resp = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        status,
        content_type,
        body.len(),
        body
    );
    let _ = stream.write_all(resp.as_bytes());
}
