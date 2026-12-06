# ⚡ Aether VPN Hub & Manager (v2.0)

> **سامانه یکپارچه، سبک، امن و آفلاین‌پسند برای مدیریت پروکسی و عبور از فیلترینگ با تجمیع برترین فناوری‌های متن‌باز و اتصال به منابع ۱۰۰٪ رایگان**  
> *Aether VPN: A hardened, persistent, multi-protocol proxy hub & subscription manager inspired by the best open-source circumvention projects.*

---

## 🌟 درباره پروژه (About Aether VPN v2.0)

پروژه **Aether VPN** با تلفیق قابلیت‌های کلیدی برترین پروژه‌های متن‌باز جامعه ایران و جهان، یک هاب مرکزی سبک برای کامپیوتر و موبایل ارائه می‌دهد که بدون نیاز به خرید سرور، اکانت اختصاصی WARP می‌سازد، آی‌پی‌های تمیز واقعی را اسکن می‌کند، سرورهای رایگان را روی اینترنت شما تست پینگ می‌گیرد و خروجی استاندارد برای تمام کلاینت‌های موبایل و دسکتاپ تولید می‌کند.

```mermaid
flowchart TD
    Mobile["گوشی / کلاینت (v2rayNG, Happ, Hiddify, Clash, Sing-box)"] -->|"دریافت چندفرمته (/api/sub)"| Hub["Aether VPN v2.0 (Port 3101)"]
    
    subgraph Core["هسته مدولار (aether_core)"]
        Hub --> DB["SQLite Persistence + PIN/Token Security"]
        Hub --> Net["Wi-Fi/LAN Adapter Detector (حذف TUN/WSL)"]
        Hub --> Scan["Real WireGuard Noise_IKpsk2 & TLS /cdn-cgi/trace Scanner"]
        Hub --> Probe["Concurrent TCP/TLS Node Health Tester"]
        Hub --> Fmt["Multi-Format Engine (Base64, Clash YAML, Sing-box, Xray Fragment)"]
    end

    subgraph Serverless["پکیج سرورلس داخل مخزن (toolkit/)"]
        Hub --> CFW["Cloudflare Worker (VLESS-WS)"]
        Hub --> CFP["Cloudflare Pages Function (مدل BPB)"]
        Hub --> S00["Serv00 FreeBSD Installer"]
        Hub --> HF["HuggingFace 16GB RAM Docker"]
        Hub --> GAS["Google Apps Script Relay"]
    end
```

---

## 🚀 ویژگی‌های نسخه جدید (v2.0 Highlights)

* **🛡️ اسکنر واقعی به جای پینگ صوری:**
  * **اسکنر WARP (UDP):** ساخت پکت رمزنگاری‌شده واقعی **WireGuard Handshake Initiation (`Noise_IKpsk2`)** و اندازه‌گیری RTT واقعی پاسخ سرورهای کلودفلر.
  * **اسکنر CDN (TLS 443):** برقراری اتصال واقعی TLS و فراخوانی `/cdn-cgi/trace` با نمایش دیتاسنتر کلودفلر (`colo`) و لتنسی دقیق.
* **⚡ ژنراتور پیشرفته Cloudflare WARP:**
  * استخراج خودکار ۳ بایت واقعی **`reserved`** از `client_id` کلودفلر، پشتیبانی از پارامترهای ضد‌فیلتر **WireGuard Noise**، خروجی `.conf` استاندارد و **AmneziaWG**، و ذخیره دائمی در SQLite.
* **🎁 تجمیع و تستر سلامت سرورهای لایو:**
  * پشتیبانی از **VLESS (Reality/WS/XHTTP)**، **VMess**، **Trojan**، **Shadowsocks** و **Hysteria2** همراه با تست پینگ هم‌زمان و حذف نودهای ازکارافتاده، plus مدیریت منابع و نودهای شخصی.
* **📱 سرور سابسکریپشن هوشمند چندفرمته (`/api/sub`):**
  * تشخیص خودکار کلاینت از طریق `User-Agent` یا پارامتر `?format=` برای تحویل **Base64**، **Clash/Mihomo YAML**، **Sing-box JSON** و **Xray ClientHello Fragment JSON**.
* **📡 انتخاب هوشمند آی‌پی وای‌فای (LAN IP Selector):**
  * تشخیص و جداسازی کارت‌های شبکه واقعی `Wi-Fi`/`Ethernet` از آداپتورهای مجازی (`tun0`, `WSL`, `Hyper-V`) تا گوشی همیشه به آدرس درست متصل شود.
* **🔐 امنیت سخت‌گیرانه و کارکرد آفلاین:**
  * بدون هیچ وابستگی به CDN خارجی، اعمال **Strict CSP** بدون `'unsafe-inline'`، پاکسازی XSS در DOM، محافظت در برابر SSRF و پیمایش مسیر، قفل **PIN امنیتی** روی شبکه و توکن خصوصی سابسکریپشن.

---

## 🛠️ نصب و اجرا (Quick Start)

```bash
pip install -r requirements.txt
python server.py
```
سپس در مرورگر وارد آدرس زیر شوید:  
👉 `http://localhost:3101`

### اجرای تست‌های خودکار:
```bash
pytest -v
```

---

## 🙏 تقدیر و تشکر از رفرنس‌ها (Special Thanks & Acknowledgments)

این پروژه با الهام از تلاش‌های ارزشمند نخبگان و توسعه‌دهندگان جامعه متن‌باز ایران و جهان ساخته شده است. از تمام پروژه‌ها و سازندگان زیر صمیمانه قدردانی می‌کنیم:

| پروژه / مرجع | توسعه‌دهنده / سازمان | نقش و الهام در این پروژه |
| :--- | :--- | :--- |
| **[BPB-Worker-Panel](https://github.com/bia-pain-bache/BPB-Worker-Panel)** | **@bia-pain-bache** | پیشگام معماری پنل‌های سرورلس روی Cloudflare Pages/KV و فناوری TLS Fragment |
| **[Xray-core](https://github.com/XTLS/Xray-core)** | **Team XTLS & @rprx** | خالق پروتکل‌های انقلابی VLESS، REALITY، XHTTP و موتور پردازش ترافیک مدرن |
| **[PurVPN](https://github.com/davudsedft/purvpn)** | **@davudsedft** | الهام‌بخش رویکرد همه‌فن‌حریف (All-in-One)، AmneziaWG و پیاده‌سازی ضد DPI وارپ |
| **[Hiddify-Manager](https://github.com/hiddify/Hiddify-Manager)** | **@hiddify Team** | الگوی معماری چندپروتکله Sing-box، مسیردهی ایران و پرتال هوشمند سابسکریپشن |
| **[Happ (Proxy Utility)](https://github.com/happ-proxy)** | **@happ-proxy Team** | الهام‌بخش طراحی مینیمال، سبک و تجربه کاربری بهینه‌سازی‌شده برای موبایل و iOS |
| **[3X-UI](https://github.com/MHSanaei/3x-ui)** | **@MHSanaei (محمدحسین سنایی)** | معماری قدرتمند مدیریت سابسکریپشن، تشخیص User-Agent کلاینت‌ها و کنترل دسترسی |
| **[x-ui](https://github.com/alireza0/x-ui)** | **@alireza0 (علیرضا)** | پیشگام توسعه پنل‌های مدرن در ایران و استانداردسازی مدیریت نودها |
| **Community Subscriptions** | **@barry-far & @MatinGhanbari** | اشتراک‌گذاری و پایش مداوم مخازن سابسکریپشن‌های رایگان برای عموم کاربران |

---

## 📄 لایسنس (License)

این پروژه تحت مجوز متن‌باز **MIT License** منتشر شده است.
