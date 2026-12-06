# ⚡ Aether VPN Hub & Full-Stack Suite (v3.0)

> **اکوسیستم کامل و همه‌فن‌حریف عبور از فیلترینگ: پنل دسکتاپ با هسته متصل Xray + اسکنر رمزنگاری واقعی + زنجیره WARP + پنل سرورلس Cloudflare Pages KV + اپلیکیشن بومی اندروید (APK)**  
> *Aether VPN v3.0: Full-stack anti-censorship suite uniting a local Xray-core desktop tunnel, real cryptographic Noise_IKpsk2 scanner, BPB-inspired Cloudflare Pages KV panel, and native Android VPN app.*

---

## 🌟 اجزای پروژه (Architecture Overview)

```mermaid
flowchart TD
    subgraph Desktop["۱. هاب و کلاینت دسکتاپ (server.py + aether_core)"]
        UI["داشبورد وب آفلاین (Strict CSP + PIN Auth)"] --> Core["هسته متصل Xray (Port 8083) + آمار زنده + Auto-Failover"]
        UI --> Batch["تستر دسته‌ای HTTP 204 از داخل Xray"]
        UI --> Scan["اسکنر واقعی WireGuard Noise_IKpsk2 & TLS /cdn-cgi/trace"]
        UI --> Chain["زنجیره ۲ لایه WARP-over-VLESS & پروتکل‌های اضطراری (DNSTT/Usque)"]
    end

    subgraph Serverless["۲. پنل تمام‌ابری ۲۴ ساعته (cloudflare-pages-panel/)"]
        CF["Cloudflare Pages + KV"] --> VLESS["پروکسی VLESS-WS روی Edge کلودفلر"]
        CF --> DoH["سرور اختصاصی Private DoH (/dns-query)"]
        CF --> SubCF["لینک سابسکریپشن چندفرمته (/sub)"]
    end

    subgraph Android["۳. اپلیکیشن بومی اندروید (android-app/)"]
        APK["Kotlin + AndroidLibXrayLite (libv2ray.aar)"] --> VpnSvc["Android VpnService + Xray TUN"]
        APK --> WarpPhone["تولید مستقیم WARP روی گوشی (RFC 7748 X25519)"]
        APK --> CI["بیلد خودکار APK در GitHub Actions"]
    end
```

---

## 🚀 قابلیت‌های کلیدی نسخه v3.0

1. **🚀 هسته متصل Xray داخل داشبورد (`aether_core/tunnel.py`):**
   * اتصال تک‌کلیک به سریع‌ترین سرور، Cloudflare WARP، یا هر نود دلخواه روی پورت `127.0.0.1:8083` (`Mixed SOCKS5 + HTTP`).
   * کنترل ۱-کلیک **System Proxy ویندوز**، نمایش **سرعت لحظه‌ای آپلود/دانلود**، **لاگ زنده هسته**، و **Auto-Failover Watchdog** برای سوییچ خودکار هنگام قطعی.
2. **🎯 تستر واقعی HTTP 204 + زمان‌بند خودترمیمی (Auto-Heal):**
   * اجرای تست واقعی `generate_204` با راه‌اندازی تنها یک پروسه موقت Xray به‌صورت هم‌زمان روی ۲۰ نود (بدون تداخل پورت).
   * زمان‌بند پس‌زمینه برای به‌روزرسانی و پاکسازی دوره‌ای سرورهای ازکارافتاده.
3. **🔗 Proxy Chaining (WARP-over-VLESS) و پروتکل‌های اضطراری:**
   * عبور ترافیک WARP از روی تانل VLESS/Trojan (`dialerProxy`) برای دریافت IP ثابت کلودفلر و عبور از تحریم.
   * تولیدکننده دستورات اضطراری **DNSTT (DNS Tunnel)** و **Usque (Cloudflare MASQUE HTTP/3)**.
4. **☁️ نسخه سرورلس Cloudflare Pages + KV (`cloudflare-pages-panel/`):**
   * دیپلوی یک پنل مستقل ۲۴ ساعته با ذخیره تنظیمات در KV، پروکسی داخلی VLESS-WS، سرور DoH و خروجی `/sub` چندفرمته.
5. **📱 اپلیکیشن بومی اندروید (`android-app/`) + بیلد خودکار APK در گیت‌هاب:**
   * ساخته شده با Kotlin + `2dust/AndroidLibXrayLite` (`libv2ray.aar`)، شامل TUN بومی، تست پینگ ۲۰۴، ساخت مستقیم WARP با پیاده‌سازی RFC 7748 X25519، اسکنر Clean IP کلودفلر، TLS Fragment و زنجیره WARP.

---

## 🛠️ راهنمای اجرا و تست

### ۱. اجرای هاب دسکتاپ (Windows / Linux)
```bash
pip install -r requirements.txt
python server.py
```
سپس داشبورد را در مرورگر باز کنید: `http://localhost:3101`

### ۲. اجرای تست‌های خودکار
```bash
# تست‌های بک‌اند و هسته پایتون
pytest -v

# تست‌های ورکر سرورلس Cloudflare Pages
cd cloudflare-pages-panel && node --test tests/worker.test.mjs
```

### ۳. دیپلوی پنل ابری روی Cloudflare Pages
```bash
cd cloudflare-pages-panel
npx wrangler pages deploy public
```
*(تنظیم اختیاری `AETHER_KV`، `ADMIN_PASS` و `SUB_TOKEN` در داشبورد Cloudflare Pages).*

### ۴. دانلود فایل نصبی اندروید (`.apk`)
ورک‌فلوی `.github/workflows/build-android.yml` با هر Push به شاخه `main` به‌صورت خودکار پروژه اندروید را کامپایل و امضا کرده و فایل‌های `AetherVPN-v3.0-release.apk` و `AetherVPN-v3.0-debug.apk` را در بخش **GitHub Actions -> Artifacts** آماده دانلود قرار می‌دهد.

---

## 🙏 تقدیر و تشکر از رفرنس‌ها (Special Thanks & Acknowledgments)

این پروژه با الهام و بهره‌گیری از دستاوردهای درخشان جامعه متن‌باز شکل گرفته است:

| پروژه / مرجع | توسعه‌دهنده / سازمان | نقش و الهام در این پروژه |
| :--- | :--- | :--- |
| **[Xray-core](https://github.com/XTLS/Xray-core)** & **[AndroidLibXrayLite](https://github.com/2dust/AndroidLibXrayLite)** | **Team XTLS, @rprx & @2dust** | موتور پردازش ترافیک VLESS، REALITY، XHTTP، Fragment، TUN بومی و بایندینگ اندروید |
| **[BPB-Worker-Panel](https://github.com/bia-pain-bache/BPB-Worker-Panel)** | **@bia-pain-bache** | پیشگام معماری پنل‌های سرورلس Cloudflare Pages/KV، زنجیره WARP، Fragment و DoH |
| **[PurVPN](https://github.com/davudsedft/purvpn)** | **@davudsedft** | الهام‌بخش تجمیع تمام پروتکل‌ها (All-in-One)، AmneziaWG، Usque و تونلینگ DNS |
| **[Hiddify-Manager](https://github.com/hiddify/Hiddify-Manager)** | **@hiddify Team** | الگوی معماری چندپروتکله، قوانین مسیردهی ایران و پرتال هوشمند سابسکریپشن |
| **[Happ (Proxy Utility)](https://github.com/happ-proxy)** | **@happ-proxy Team** | الهام‌بخش طراحی مینیمال، سبک و تجربه کاربری مدرن موبایل |
| **[3X-UI](https://github.com/MHSanaei/3x-ui)** | **@MHSanaei (محمدحسین سنایی)** | مدیریت ورودی‌ها، تشخیص خودکار User-Agent کلاینت‌ها و سیستم آمارگیری |
| **[x-ui](https://github.com/alireza0/x-ui)** | **@alireza0 (علیرضا)** | پیشگام و پایه‌گذار پنل‌های مدیریت مدرن در کامیونیتی ایران |
| **Community Subscriptions** | **@barry-far & @MatinGhanbari** | پایش و اشتراک‌گذاری مداوم مخازن سابسکریپشن‌های رایگان |

---

## 📄 لایسنس (License)

تحت مجوز متن‌باز **MIT License**.
