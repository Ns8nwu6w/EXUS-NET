# NEXUS-NET

أداة اكتشاف وتشخيص ودفاع للشبكات الخاصة التي تملكها أو لديك تصريح صريح
بفحصها. الإصدار 2.1.0.

A network discovery, diagnostics, and defensive-audit toolkit for authorized
private networks. Version 2.1.0.

## Live web version / نسخة الويب

https://ns8nwu6w.github.io/EXUS-NET/

نسخة الويب (عربية/إنجليزية) تحسب وتخطط فورًا: حاسبة IPv4، تقسيم CIDR مع
نسخ القائمة، مخطط VLSM مع تصدير CSV/JSON، دمج الشبكات (Supernet)، حاسبة
IPv6 الخاصة (ULA/link-local)، ومرجع مخاطر المنافذ الشائعة، وأداة معلومات
الصورة (EXIF/GPS): اختر صورة أو اسحبها لاكتشاف موقع GPS إن وجد والكاميرا
والعدسة وتاريخ التصوير والأبعاد وإعدادات التصوير وكل البيانات الوصفية مع
تصدير JSON — المعالجة في متصفحك فقط ولا تُرفع الصورة إلى أي خادم. اكتشاف الأجهزة
فعليًا يحتاج نسخة Python المحلية، لأن المتصفح لا يستطيع الوصول إلى شبكتك
الخاصة.

## Features / المميزات

- Private IPv4 subnet validation and calculations (web + CLI)
- CIDR splitting into equal subnets, with a copyable list
- VLSM address planner (right-sized, non-overlapping) with CSV/JSON export
- Supernet merge of private subnets
- Private IPv6 (ULA/link-local) calculator
- Parallel TCP port discovery with ready-made port profiles
  (`basic`, `web`, `remote`, `files`, `database`, `iot`, `full`)
- Open-port risk classification (critical/high/medium/low) with
  defensive recommendations, worst-first findings
- Service banner grabbing from open ports
- TCP latency and jitter measurement
- Wake-on-LAN magic packets for your own devices
- MAC vendor lookup from a built-in OUI table (+ local/multicast flags)
- Full defensive report mode (subnet + hosts + banners + risks) as JSON
- Optional reverse hostname lookup
- Image info tool (EXIF/GPS) on web + CLI: GPS location with a privacy
  warning, camera/lens, date & time, dimensions/size/format, shooting
  settings (ISO/aperture/shutter/focal length), full metadata table,
  JSON export. Web parsing is 100% local in your browser (vendored
  [exifr](https://github.com/MikeKovarik/exifr) 7.1.3, MIT, in
  `vendor/exifr/` — no CDN, no upload); the CLI reads the file locally
  with a built-in stdlib EXIF parser (Pillow optional for other formats)
- Arabic/English web calculator and planners
- SHA-256 project signature verification
- Python CLI plus native C and C++ utilities

Feature ideas were inspired by well-known network tools — Nmap (service/banner
detection), Angry IP Scanner (export, vendor lookup), Fing (device naming),
Advanced IP Scanner (Wake-on-LAN), and GitHub VLSM/IPv6 subnet planners.
All code in this project is original, except the vendored exifr library
(`vendor/exifr/`, MIT — see `vendor/exifr/LICENSE`) used by the web
image-info tool.

## Requirements

- Python 3.10+
- C/C++ compilers only for the native utilities

## Installation

```bash
python -m pip install .
```

## Usage

Subnet calculations without scanning:

```bash
nexus --subnet 192.168.1.0/24 --info
nexus --subnet 192.168.1.0/24 --split 26        # four /26 subnets
nexus --subnet 192.168.1.0/24 --vlsm 50,20,10,2
nexus --merge 192.168.1.0/25,192.168.1.128/25
nexus --ipv6 fd00::/64
```

Discover hosts, with profiles, banners, and risk classification:

```bash
nexus --subnet 192.168.1.0/24
nexus --subnet 192.168.1.0/24 --profile full --hostnames --banners --risk
nexus --subnet 192.168.1.0/24 --profile iot --report
nexus --subnet 192.168.1.0/24 --ports 22,80,443,8000-8010
```

Latency, Wake-on-LAN, and MAC vendor:

```bash
nexus --latency 192.168.1.1:443
nexus --wol b8:27:eb:12:34:56 --broadcast 192.168.1.255
nexus --mac b8:27:eb:12:34:56
```

Image metadata (EXIF/GPS), read locally only:

```bash
nexus --image-info photo.jpg
```

Project signature:

```bash
nexus --signature
```

## Safety

Use this toolkit only on networks you own or have explicit permission to
test. It is defensive/administrative only: discovery, diagnostics, planning,
and hardening advice — no exploitation, password guessing, denial of
service, evasion, or traffic interception. The Python scanner intentionally
accepts only private IPv4 subnets with at most 256 addresses, and private
(ULA/link-local) IPv6 networks for calculations.

## Tests

```bash
python -m pip install -e ".[test]"
pytest
```

## Changelog

- 2.1.0 — Image info tool (EXIF/GPS) in web (vendored exifr, local-only)
  and CLI (`--image-info`); `--version` flag; fixed `__version__`
  (was still 1.0.0); IPv6 calculator now accepts only ULA/link-local
  (documentation ranges rejected); invalid `--ports` values now give a
  clean error instead of a traceback.
