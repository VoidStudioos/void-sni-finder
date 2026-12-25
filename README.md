# Void SNI Finder (`v1.0.0`)

ابزار مستقل و فوق‌سبک **Pure Rust** (صفر وابستگی خارجی / MIT) برای:
- اسکن موازی **آی‌پی تمیز Cloudflare** (IPv4 و IPv6 + اسکن همسایه `/24` + فایل/CIDR)
- **Anti-DPI TLS ClientHello Fragmentation** بدون نیاز به root یا WinDivert
- **SNI Finder** و **امتیازدهی REALITY (`A–F` / `USE / MAYBE / AVOID`)** با کپی سریع `realitySettings`
- **Data Spoofing / Protocol Mimicry** (`http-post`, `dns-tcp`, `tls-appdata`, `entropy-pad`, `sni-decoy-hello`)

## اجرا

```powershell
# پنل وب مستقل (روی 127.0.0.1:7800)
.\target\release\void-sni-finder.exe serve --listen 127.0.0.1:7800

# اسکن IPv4 با Anti-DPI Fragment
.\target\release\void-sni-finder.exe scan-v4 --count 30 --threads 16 --fragment

# اسکن IPv6 با حالت ملایم
.\target\release\void-sni-finder.exe scan-v6 --count 30 --threads 16 --fragment --gentle

# امتیازدهی A-F به SNIها
.\target\release\void-sni-finder.exe score-snis --target 1.1.1.1:443 --probes 2 --threads 8 --fragment

# تست اسپوفینگ دیتا
.\target\release\void-sni-finder.exe spoof-test --profile sni-decoy-hello --sni speed.cloudflare.com --pad 16
```

## بیلد و تست

```powershell
cargo test
cargo build --release
```
