/// Clean-room pure-Rust VLESS REALITY SNI Eligibility & Grading Engine (MIT, zero external crates).
/// Scores SNI candidates based on real TCP+TLS handshake behavior (version, ALPN h2, latency, jitter)
/// and returns A..F grades, USE/MAYBE/AVOID buckets, one-line reasons, and copy-ready realitySettings JSON.

use crate::scanner::{probe_tls_addr, FragmentConfig, DEFAULT_SNIS};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct RealityScore {
    pub sni: String,
    pub eligible: bool,
    pub grade: &'static str,
    pub bucket: &'static str,
    pub score: f64,
    pub avg_rtt_ms: f64,
    pub jitter_ms: f64,
    pub success_rate: f64,
    pub reason: String,
    pub detail: String,
}

/// Evaluates raw probe measurements into an A..F grade, USE/MAYBE/AVOID bucket, and one-line reason.
pub fn evaluate_metrics(
    sni: &str,
    rtts: &[f64],
    total_probes: usize,
    last_detail: &str,
) -> RealityScore {
    if total_probes == 0 || rtts.is_empty() {
        return RealityScore {
            sni: sni.to_string(),
            eligible: false,
            grade: "F",
            bucket: "AVOID",
            score: 0.0,
            avg_rtt_ms: 0.0,
            jitter_ms: 0.0,
            success_rate: 0.0,
            reason: format!("Unreachable ({})", last_detail),
            detail: last_detail.to_string(),
        };
    }

    let ok_count = rtts.len();
    let success_rate = (ok_count as f64) / (total_probes as f64);
    let avg = rtts.iter().sum::<f64>() / (ok_count as f64);
    let jitter = if ok_count > 1 {
        let mut diff_sum = 0.0;
        for w in rtts.windows(2) {
            diff_sum += (w[1] - w[0]).abs();
        }
        diff_sum / ((ok_count - 1) as f64)
    } else {
        0.0
    };

    // Weighted 0..100 score (success 50%, latency 30%, jitter 20%)
    let s_succ = success_rate * 50.0;
    let s_lat = ((1.0 - (avg / 900.0)).clamp(0.0, 1.0)) * 30.0;
    let s_jit = ((1.0 - (jitter / 200.0)).clamp(0.0, 1.0)) * 20.0;
    let score = (s_succ + s_lat + s_jit).clamp(0.0, 100.0);

    let (grade, bucket, reason) = if success_rate < 1.0 {
        if score >= 55.0 {
            ("C", "MAYBE", format!("Partial success {:.0}% ({:.0}ms avg)", success_rate * 100.0, avg))
        } else {
            ("D", "AVOID", format!("Unstable {:.0}% ({})", success_rate * 100.0, last_detail))
        }
    } else if score >= 82.0 {
        ("A", "USE", format!("Clean ServerHello • {:.0}ms RTT • {:.1}ms jitter", avg, jitter))
    } else if score >= 68.0 {
        ("B", "USE", format!("Stable ServerHello • {:.0}ms RTT • {:.1}ms jitter", avg, jitter))
    } else if score >= 55.0 {
        ("C", "MAYBE", format!("High latency • {:.0}ms RTT • {:.1}ms jitter", avg, jitter))
    } else {
        ("D", "AVOID", format!("Slow / jittery • {:.0}ms RTT • {:.1}ms jitter", avg, jitter))
    };

    RealityScore {
        sni: sni.to_string(),
        eligible: success_rate == 1.0,
        grade,
        bucket,
        score,
        avg_rtt_ms: avg,
        jitter_ms: jitter,
        success_rate,
        reason,
        detail: last_detail.to_string(),
    }
}

/// Runs `probes` TLS handshakes per SNI in parallel against `target_addr` and ranks them A..F.
pub fn score_snis_parallel(
    target_addr: &str,
    snis: &[String],
    probes: usize,
    threads: usize,
    timeout_ms: u64,
    fragment: bool,
) -> Vec<RealityScore> {
    let Ok(addr) = target_addr.parse::<SocketAddr>() else {
        return snis
            .iter()
            .map(|s| evaluate_metrics(s, &[], probes.max(1), "bad-addr"))
            .collect();
    };
    if snis.is_empty() {
        return Vec::new();
    }
    let n_probes = probes.clamp(1, 5);
    let workers = threads.clamp(1, 32).min(snis.len());
    let timeout = Duration::from_millis(timeout_ms.max(300));
    let frag = if fragment {
        FragmentConfig::antidpi_default()
    } else {
        FragmentConfig::default()
    };
    let next = AtomicUsize::new(0);
    let out: Mutex<Vec<RealityScore>> = Mutex::new(Vec::with_capacity(snis.len()));

    thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| loop {
                let idx = next.fetch_add(1, Ordering::Relaxed);
                if idx >= snis.len() {
                    break;
                }
                let sni = &snis[idx];
                let mut rtts = Vec::with_capacity(n_probes);
                let mut last_detail = String::new();
                for _ in 0..n_probes {
                    let r = probe_tls_addr(addr, sni, timeout, &frag, sni);
                    last_detail = r.detail;
                    if r.ok {
                        rtts.push(r.rtt_ms);
                    }
                }
                let sc = evaluate_metrics(sni, &rtts, n_probes, &last_detail);
                if let Ok(mut guard) = out.lock() {
                    guard.push(sc);
                }
            });
        }
    });

    let mut results = out.into_inner().unwrap_or_default();
    results.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    results
}

pub fn default_sni_list() -> Vec<String> {
    DEFAULT_SNIS.iter().map(|s| s.to_string()).collect()
}

pub fn reality_settings_snippet(sni: &str) -> String {
    format!(
        r#"{{"show":false,"dest":"{}:443","xver":0,"serverNames":["{}"],"privateKey":"<YOUR_PRIVATE_KEY>","shortIds":[""]}}"#,
        sni, sni
    )
}

pub fn scores_to_json(scores: &[RealityScore]) -> String {
    let mut s = String::from("[");
    for (i, r) in scores.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        let sni = r.sni.replace('"', "\\\"");
        let reason = r.reason.replace('"', "\\\"");
        let detail = r.detail.replace('"', "\\\"");
        s.push_str(&format!(
            r#"{{"sni":"{}","eligible":{},"grade":"{}","bucket":"{}","score":{:.1},"avg_rtt_ms":{:.1},"jitter_ms":{:.1},"success_rate":{:.2},"reason":"{}","detail":"{}"}}"#,
            sni,
            r.eligible,
            r.grade,
            r.bucket,
            r.score,
            r.avg_rtt_ms,
            r.jitter_ms,
            r.success_rate,
            reason,
            detail
        ));
    }
    s.push(']');
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_evaluate_metrics_grades() {
        let a = evaluate_metrics("www.cloudflare.com", &[100.0, 102.0], 2, "server-hello");
        assert!(a.eligible);
        assert_eq!(a.grade, "A");
        assert_eq!(a.bucket, "USE");

        let partial = evaluate_metrics("slow.example", &[400.0], 2, "read-err:timed out");
        assert!(!partial.eligible);
        assert!(partial.score < a.score);

        let f = evaluate_metrics("dead.example", &[], 2, "read-err:timed out");
        assert!(!f.eligible);
        assert_eq!(f.grade, "F");
        assert_eq!(f.bucket, "AVOID");
    }

    #[test]
    fn test_reality_settings_snippet() {
        let j = reality_settings_snippet("discord.com");
        assert!(j.contains(r#""dest":"discord.com:443""#));
        assert!(j.contains(r#""serverNames":["discord.com"]"#));
    }
}