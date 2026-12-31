<div dir="rtl">

# Void SNI Finder

ابزار مستقل و فوق‌سبک به زبان **Pure Rust** (بدون هیچ وابستگی خارجی) برای پیدا کردن آی‌پی تمیز Cloudflare، امتیازدهی دامنه‌های SNI برای REALITY و تست تکنیک‌های Anti-DPI. این ابزار بدون نیاز به دسترسی root یا درایورهای اضافی اجرا می‌شود و یک پنل وب داخلی نیز در اختیار کاربر قرار می‌دهد.

## قابلیت‌های پیاده‌سازی‌شده

- **اسکنر موازی آی‌پی تمیز Cloudflare**: پشتیبانی از IPv4 و IPv6، اسکن همسایه `/24` و ورودی فایل/CIDR
- **Anti-DPI TLS ClientHello Fragmentation**: تکه‌تکه‌سازی ClientHello بدون نیاز به root یا WinDivert
- **SNI Finder و امتیازدهی REALITY**: ارزیابی دامنه‌های SNI با رتبه‌بندی `A–F` و وضعیت `USE / MAYBE / AVOID` همراه با کپی سریع `realitySettings`
- **تست Data Spoofing / Protocol Mimicry**: پشتیبانی از پروفایل‌های `http-post`، `dns-tcp`، `tls-appdata`، `entropy-pad` و `sni-decoy-hello`
- **پنل وب مستقل**: رابط تحت وب داخلی روی `127.0.0.1:7800`

## نصب و اجرا

### برای کاربران عادی (پیشنهادی)
فایل باینری آماده سیستم‌عامل خود (Windows، Linux یا macOS) را از بخش [GitHub Releases](https://github.com/VoidStudioos/void-sni-finder/releases) دانلود و اجرا کنید.

### بیلد از سورس (توسعه‌دهندگان)

```bash
cargo test
cargo build --release
```

فایل خروجی در مسیر `target/release/void-sni-finder` (یا `void-sni-finder.exe` در ویندوز) ساخته می‌شود.

## نحوه استفاده

```powershell
# اجرای پنل وب مستقل روی 127.0.0.1:7800
.\void-sni-finder.exe serve --listen 127.0.0.1:7800

# اسکن IPv4 با Anti-DPI Fragment
.\void-sni-finder.exe scan-v4 --count 30 --threads 16 --fragment

# اسکن IPv6 با حالت ملایم
.\void-sni-finder.exe scan-v6 --count 30 --threads 16 --fragment --gentle

# امتیازدهی A-F به دامنه‌های SNI
.\void-sni-finder.exe score-snis --target 1.1.1.1:443 --probes 2 --threads 8 --fragment

# تست Data Spoofing
.\void-sni-finder.exe spoof-test --profile sni-decoy-hello --sni speed.cloudflare.com --pad 16
```

## مشارکت

برای گزارش خطا یا ارسال ویژگی جدید، یک Issue ثبت کنید یا پس از Fork کردن مخزن و اطمینان از پاس شدن `cargo test`، درخواست Pull Request ارسال نمایید.

## مجوز

منتشرشده تحت مجوز MIT.

</div>
