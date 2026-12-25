/// Pure-Rust Data Spoofing / Protocol Mimicry engine (zero external crates).
/// Wraps and unwraps arbitrary tunnel payloads into realistic protocol frames
/// (HTTP/1.1 POST, DNS-over-TCP, TLS AppData, Entropy-Padded frames) and
/// generates decoy TLS ClientHello preambles for DPI-resilience testing.

use crate::crypto::random_bytes;
use crate::scanner::build_tls_client_hello;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpoofProfile {
    HttpPost,
    DnsTcp,
    TlsAppData,
    EntropyPad,
    DecoyClientHello,
}

impl SpoofProfile {
    pub fn parse(name: &str) -> Self {
        match name.to_ascii_lowercase().as_str() {
            "http" | "http-post" | "http-post-nginx" => Self::HttpPost,
            "dns" | "dns-tcp" | "dns-query" => Self::DnsTcp,
            "tls" | "tls-record" | "tls-appdata" => Self::TlsAppData,
            "entropy" | "entropy-pad" | "pad" => Self::EntropyPad,
            "decoy" | "decoy-hello" | "sni-decoy-hello" => Self::DecoyClientHello,
            _ => Self::TlsAppData,
        }
    }

    pub fn id(self) -> &'static str {
        match self {
            Self::HttpPost => "http-post",
            Self::DnsTcp => "dns-tcp",
            Self::TlsAppData => "tls-appdata",
            Self::EntropyPad => "entropy-pad",
            Self::DecoyClientHello => "sni-decoy-hello",
        }
    }

    pub fn description_fa(self) -> &'static str {
        match self {
            Self::HttpPost => "پوشش HTTP/1.1 POST با هدرهای واقعی nginx و X-Request-Id",
            Self::DnsTcp => "فریم DNS-over-TCP با هدر ۱۲ بایتی و طول‌دهی استاندارد",
            Self::TlsAppData => "رکورد ظاهری TLS 1.2/1.3 AppData (0x17 0x03 0x03) با پدینگ اختیاری",
            Self::EntropyPad => "تزریق بایت‌های تصادفی (پدینگ آنتروپی) برای هموارکردن سایز بسته‌ها",
            Self::DecoyClientHello => "پیش‌درآمد ClientHello واقعی با SNI دلخواه + فریم TLS AppData",
        }
    }
}

pub fn all_profiles_json() -> String {
    let profiles = [
        SpoofProfile::HttpPost,
        SpoofProfile::DnsTcp,
        SpoofProfile::TlsAppData,
        SpoofProfile::EntropyPad,
        SpoofProfile::DecoyClientHello,
    ];
    let mut s = String::from("[");
    for (i, p) in profiles.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        s.push_str(&format!(
            r#"{{"id":"{}","description_fa":"{}"}}"#,
            p.id(),
            p.description_fa()
        ));
    }
    s.push(']');
    s
}

/// Wraps `payload` using the selected spoof profile.
/// Returns the wire bytes ready to transmit.
pub fn wrap_payload(profile: SpoofProfile, payload: &[u8], sni: &str, pad_len: usize) -> Vec<u8> {
    let pad = pad_len.min(512);
    match profile {
        SpoofProfile::HttpPost => {
            let rid = crate::crypto::hex_encode(&random_bytes(8));
            let host = if sni.is_empty() { "www.cloudflare.com" } else { sni };
            let head = format!(
                "POST /api/v1/sync HTTP/1.1\r\nHost: {}\r\nUser-Agent: Mozilla/5.0\r\nContent-Type: application/octet-stream\r\nX-Request-Id: {}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                host,
                rid,
                payload.len()
            );
            let mut out = Vec::with_capacity(head.len() + payload.len());
            out.extend_from_slice(head.as_bytes());
            out.extend_from_slice(payload);
            out
        }
        SpoofProfile::DnsTcp => {
            let txid = random_bytes(2);
            let mut body = Vec::with_capacity(12 + 4 + payload.len());
            // 12-byte DNS query header (standard recursive query flags 0x0100)
            body.extend_from_slice(&[
                txid[0], txid[1], 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ]);
            body.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            body.extend_from_slice(payload);
            let mut out = Vec::with_capacity(2 + body.len());
            out.extend_from_slice(&(body.len() as u16).to_be_bytes());
            out.extend_from_slice(&body);
            out
        }
        SpoofProfile::TlsAppData => {
            let mut inner = Vec::with_capacity(4 + payload.len() + pad);
            inner.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            inner.extend_from_slice(&(pad as u16).to_be_bytes());
            inner.extend_from_slice(payload);
            if pad > 0 {
                inner.extend_from_slice(&random_bytes(pad));
            }
            let mut out = Vec::with_capacity(5 + inner.len());
            out.push(0x17); // TLS Application Data
            out.extend_from_slice(&[0x03, 0x03]); // TLS 1.2/1.3 legacy record version
            out.extend_from_slice(&(inner.len() as u16).to_be_bytes());
            out.extend_from_slice(&inner);
            out
        }
        SpoofProfile::EntropyPad => {
            let mut out = Vec::with_capacity(4 + payload.len() + pad);
            out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            out.extend_from_slice(&(pad as u16).to_be_bytes());
            out.extend_from_slice(payload);
            if pad > 0 {
                out.extend_from_slice(&random_bytes(pad));
            }
            out
        }
        SpoofProfile::DecoyClientHello => {
            let host = if sni.is_empty() { "www.cloudflare.com" } else { sni };
            let hello = build_tls_client_hello(host);
            let app = wrap_payload(SpoofProfile::TlsAppData, payload, host, pad);
            let mut out = Vec::with_capacity(hello.len() + app.len());
            out.extend_from_slice(&hello);
            out.extend_from_slice(&app);
            out
        }
    }
}

/// Unwraps bytes produced by `wrap_payload` and returns the exact original payload.
pub fn unwrap_payload(profile: SpoofProfile, wire: &[u8]) -> Option<Vec<u8>> {
    match profile {
        SpoofProfile::HttpPost => {
            let marker = b"\r\n\r\n";
            let pos = wire.windows(4).position(|w| w == marker)?;
            Some(wire[pos + 4..].to_vec())
        }
        SpoofProfile::DnsTcp => {
            if wire.len() < 18 {
                return None;
            }
            let frame_len = u16::from_be_bytes([wire[0], wire[1]]) as usize;
            if wire.len() < 2 + frame_len {
                return None;
            }
            let plen = u32::from_be_bytes([wire[14], wire[15], wire[16], wire[17]]) as usize;
            if 18 + plen > wire.len() {
                return None;
            }
            Some(wire[18..18 + plen].to_vec())
        }
        SpoofProfile::TlsAppData => {
            if wire.len() < 9 || wire[0] != 0x17 || wire[1] != 0x03 {
                return None;
            }
            let plen = u16::from_be_bytes([wire[5], wire[6]]) as usize;
            if 9 + plen > wire.len() {
                return None;
            }
            Some(wire[9..9 + plen].to_vec())
        }
        SpoofProfile::EntropyPad => {
            if wire.len() < 4 {
                return None;
            }
            let plen = u16::from_be_bytes([wire[0], wire[1]]) as usize;
            if 4 + plen > wire.len() {
                return None;
            }
            Some(wire[4..4 + plen].to_vec())
        }
        SpoofProfile::DecoyClientHello => {
            // Skip initial TLS Handshake record (0x16 0x03 0x01 <len>)
            if wire.len() < 5 || wire[0] != 0x16 {
                return None;
            }
            let hello_len = u16::from_be_bytes([wire[3], wire[4]]) as usize;
            let start = 5 + hello_len;
            if start >= wire.len() {
                return None;
            }
            unwrap_payload(SpoofProfile::TlsAppData, &wire[start..])
        }
    }
}

pub fn preview_json(profile_name: &str, text: &str, sni: &str, pad_len: usize) -> String {
    let profile = SpoofProfile::parse(profile_name);
    let raw = text.as_bytes();
    let wire = wrap_payload(profile, raw, sni, pad_len);
    let back = unwrap_payload(profile, &wire);
    let verified = back.as_deref() == Some(raw);
    let overhead = wire.len().saturating_sub(raw.len());
    let hex_len = wire.len().min(64);
    let hex_preview = wire[..hex_len]
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect::<Vec<_>>()
        .join(" ");
    let ascii_preview: String = wire[..wire.len().min(96)]
        .iter()
        .map(|&b| {
            if (0x20..=0x7e).contains(&b) && b != b'"' && b != b'\\' {
                b as char
            } else {
                '.'
            }
        })
        .collect();
    format!(
        r#"{{"profile":"{}","raw_bytes":{},"wire_bytes":{},"overhead_bytes":{},"verified":{},"hex_preview":"{}","ascii_preview":"{}"}}"#,
        profile.id(),
        raw.len(),
        wire.len(),
        overhead,
        verified,
        hex_preview,
        ascii_preview
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_all_spoof_profiles_roundtrip() {
        let payload = b"void-tunnel-spoof-payload-test-12345";
        let profiles = [
            SpoofProfile::HttpPost,
            SpoofProfile::DnsTcp,
            SpoofProfile::TlsAppData,
            SpoofProfile::EntropyPad,
            SpoofProfile::DecoyClientHello,
        ];
        for p in profiles {
            let wire = wrap_payload(p, payload, "speed.cloudflare.com", 24);
            assert!(wire.len() > payload.len(), "expected overhead for {:?}", p);
            let out = unwrap_payload(p, &wire).expect("unwrap failed");
            assert_eq!(out.as_slice(), payload, "roundtrip mismatch for {:?}", p);
        }
    }

    #[test]
    fn test_preview_json_verified() {
        let j = preview_json("http-post", "hello", "www.cloudflare.com", 16);
        assert!(j.contains(r#""verified":true"#));
        assert!(j.contains(r#""profile":"http-post""#));
    }
}