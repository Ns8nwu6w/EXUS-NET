# NEXUS-NET

أداة اكتشاف وتشخيص ودفاع للشبكات الخاصة التي تملكها أو لديك تصريح صريح
بفحصها. الإصدار 2.3.0.

A network discovery, diagnostics, and defensive-audit toolkit for authorized
private networks. Version 2.3.0.

## Live web version / نسخة الويب

https://ns8nwu6w.github.io/EXUS-NET/

نسخة الويب (عربية/إنجليزية) تحسب وتخطط فورًا: حاسبة IPv4، تقسيم CIDR مع
نسخ القائمة، مخطط VLSM مع تصدير CSV/JSON، دمج الشبكات (Supernet)، حاسبة
IPv6 الخاصة (ULA/link-local)، ومرجع مخاطر المنافذ الشائعة، وأداة معلومات
الصورة (EXIF/GPS): اختر صورة أو اسحبها لاكتشاف الكاميرا والعدسة وتاريخ
التصوير والأبعاد وإعدادات التصوير والبيانات الوصفية مع تصدير JSON —
المعالجة في متصفحك فقط ولا تُرفع الصورة إلى أي خادم. موقع GPS إن وجد
يبقى مخفيًا (ولا يدخل في التصدير) ولا يظهر إلا بعد الموافقة على الشروط
والضغط على «إظهار موقع الصورة»، وعندها تظهر الإحداثيات وروابط خرائط
Google وOpenStreetMap ونسخ الإحداثيات وبحث اسم المكان عبر Nominatim. وتضم
نسخة الويب أيضًا أدوات الخصوصية والأمان العشر الإضافية (انظر المميزات
والشروط أدناه)، مخفية خلف موافقة صريحة ومعالجة محلية. اكتشاف الأجهزة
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
- Image info tool (EXIF/GPS) on web + CLI: camera/lens, date & time,
  dimensions/size/format, shooting settings (ISO/aperture/shutter/focal
  length), metadata table, JSON export. GPS location is hidden by
  default (and excluded from exports) and is shown only after agreeing
  to the legal terms below and explicitly revealing it (web button /
  CLI `--show-location`), with Google Maps + OpenStreetMap links, copy
  coordinates, and optional Nominatim place-name lookup. Web parsing is
  100% local in your browser (vendored
  [exifr](https://github.com/MikeKovarik/exifr) 7.1.3, MIT, in
  `vendor/exifr/` — no CDN, no upload); the CLI reads the file locally
  with a built-in stdlib EXIF parser (Pillow optional for other formats)
- Extra privacy/security tools (web + CLI), hidden by default behind
  explicit consent to the legal terms below (web: agree + enable
  button; CLI: each flag's help states the terms and every result
  carries the legal warning). Files are processed locally — web in
  your browser, CLI on your machine — and never uploaded. The ten
  tools: (1) strip EXIF/GPS from JPEG (APP1/APP13/COM) / PNG
  (eXIf/text) with a verified clean copy; (2) image-edit hints
  (Software tag, date gaps, thumbnail, XMP/Photoshop) — heuristics
  only, never proof; (3) MP4/MOV info (mvhd dates/duration, ©xyz
  location hidden until revealed) and MP3 ID3 tags; (4) PDF
  Info/XMP and DOCX core.xml/app.xml metadata; (5) SHA-256 file
  fingerprint and two-file comparison (WebCrypto on web); (6) link
  check without opening it — tracking parameters, known shorteners,
  punycode, IP host, @ trick, clean link (browser cannot reveal a
  shortener's destination cross-origin; CLI `--follow-redirects`
  traces the chain); (7) approximate IP country/city/ISP via
  ipwho.is, disclosed and only on tap — approximate, never for
  tracking people; (8) pwned-password check for your own password
  via Have I Been Pwned k-anonymity (only the first 5 SHA-1 chars
  are sent, nothing stored); (9) site certificate/security — the
  browser honestly cannot read TLS certificates or headers
  cross-origin, so the web tool says so and the CLI `--site-check`
  does the full TLS + security-header check; (10) pasted
  email-header analysis (From/Reply-To/Return-Path, SPF/DKIM/DMARC,
  mismatch warnings) for messages delivered to you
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
nexus --image-info photo.jpg                  # GPS hidden by default
nexus --image-info photo.jpg --show-location  # reveal GPS + map links (terms below)
```

Extra privacy/security tools (terms below; files stay local):

```bash
nexus --strip-image photo.jpg                 # verified clean copy
nexus --strip-image photo.jpg --output clean.jpg
nexus --detect-edit photo.jpg                 # hints only, not proof
nexus --media-info clip.mp4                   # ©xyz location hidden
nexus --media-info clip.mp4 --show-location   # reveal it (terms below)
nexus --media-info song.mp3                   # ID3 tags
nexus --doc-info report.pdf                   # Info/XMP metadata
nexus --doc-info letter.docx                  # core.xml/app.xml
nexus --sha256 file.bin
nexus --sha256 file.bin --compare other.bin
nexus --url-check "https://bit.ly/x?utm_source=a"   # not opened
nexus --url-check "https://bit.ly/x" --follow-redirects  # trace hops
nexus --ip-info 203.0.113.7                   # sends IP to ipwho.is
nexus --ip-info                               # your own public IP
nexus --pwned-check                           # hidden prompt, k-anonymity
nexus --site-check example.com                # TLS cert + headers
nexus --email-headers headers.txt             # or '-' for stdin
```

Project signature:

```bash
nexus --signature
```

## شروط إظهار موقع الصورة والمسؤولية / Image-location terms & liability

- الاستخدام فقط على صور تملكها، أو لديك إذن صريح بفحصها.
- المسؤولية القانونية كاملة على المستخدم وحده عن كيفية استخدام الموقع،
  وصاحب الأداة غير مسؤول عن أي إساءة استخدام.
- ممنوع تتبع الأشخاص أو انتهاك خصوصية أي شخص.
- الأداة تقرأ فقط بيانات موجودة أصلًا في الملف، محليًا في متصفحك أو على
  جهازك، ولا تجمع الصورة ولا ترسلها إلى أي جهة.
- عند ضغطك رابط خريطة أو زر البحث عن اسم المكان فقط، تُرسل الإحداثيات
  وحدها إلى خدمة الخرائط تلك (خرائط Google / OpenStreetMap / Nominatim).
- إن لم يوجد GPS في الصورة، تقول الأداة ذلك صراحة ولا تخمّن أي موقع.

- Use image-location lookup only on photos you own, or have explicit
  permission to inspect.
- You alone bear full legal responsibility for how you use the location;
  the tool's author is not responsible for misuse.
- Tracking people or violating anyone's privacy is prohibited.
- The tool only reads metadata already stored in the file, locally in
  your browser or on your machine; it does not collect the photo or send
  it anywhere.
- Only when you tap a map link or the place-name lookup are the
  coordinates alone sent to that map service (Google Maps /
  OpenStreetMap / Nominatim).
- If the image has no GPS data, the tool says so plainly and never
  guesses a location.

## شروط أدوات الخصوصية والأمان الإضافية / Extra-tools terms & liability

- الاستخدام فقط على ملفات وصور وفيديوهات ومستندات وكلمات مرور وروابط
  ورسائل ومواقع تملكها، أو لديك إذن صريح بفحصها. كلمة المرور المفحوصة
  كلمتك أنت، وترويسات الإيميل من رسائل وصلتك أنت.
- المسؤولية القانونية كاملة على المستخدم وحده عن كيفية استخدام
  النتائج، وصاحب الأداة غير مسؤول عن أي إساءة استخدام.
- ممنوع تتبع الأشخاص أو انتهاك خصوصية أي شخص، بما في ذلك إساءة
  استخدام معلومات IP أو موقع ملف.
- الملفات تُعالج محليًا (في المتصفح أو على جهازك) ولا تُرفع إلى أي
  جهة. الاستثناءات المعلنة وبفعل صريح منك فقط: استعلام IP يرسل الـIP
  إلى ipwho.is، وفحص كلمة المرور يرسل أول 5 خانات من بصمة SHA-1 إلى
  Have I Been Pwned، وتتبع تحويلات رابط أو فحص موقع يرسل طلبات لتلك
  الوجهة.
- النتائج إرشادية دفاعية: مؤشرات تعديل الصورة ليست إثباتًا، وموقع IP
  تقريبي، وغياب كلمة المرور من التسريبات لا يضمن أمانها، ورابط نظيف
  لا يضمن سلامة وجهته، ونتائج مصادقة الإيميل موثوقة فقط إذا كتبها
  مزود بريدك.
- في الويب الأدوات مخفية افتراضيًا ولا تُفعَّل إلا بعد الموافقة على
  هذه الشروط؛ وفي CLI نص الشروط في مساعدة كل علم والتحذير القانوني
  داخل كل نتيجة.

- Use the extra tools only on files, photos, videos, documents,
  passwords, links, messages, and sites you own, or have explicit
  permission to inspect. The password you check is your own; email
  headers come from messages delivered to you.
- You alone bear full legal responsibility for how you use the
  results; the tool's author is not responsible for misuse.
- Tracking people or violating anyone's privacy is prohibited,
  including misuse of IP info or a file's location.
- Files are processed locally (browser or your machine) and never
  uploaded. Disclosed exceptions, only by your explicit action: IP
  lookup sends the IP to ipwho.is; the password check sends the
  first 5 SHA-1 chars to Have I Been Pwned; redirect tracing and
  site checks send requests to that destination.
- Results are defensive guidance: image-edit hints are not proof, IP
  location is approximate, absence from breach data does not
  guarantee a password is safe, a clean link does not guarantee a
  safe destination, and email auth results are trustworthy only when
  written by your own provider.
- On the web the tools are hidden by default and enabled only after
  agreeing to these terms; in the CLI the terms are in each flag's
  help and the legal warning is inside every result.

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

- 2.3.0 — Ten extra defensive privacy/security tools (web + CLI),
  hidden behind explicit consent to bilingual legal terms, local
  processing only: image metadata stripper with verification,
  image-edit hints (honest heuristic limits), MP4/MP3 media info
  (©xyz location hidden until revealed), PDF/DOCX document info,
  SHA-256 + compare, link checker (tracking/shortener/punycode/IP/@
  trick; redirect tracing in CLI), approximate IP info via ipwho.is
  (disclosed, on tap), pwned-password k-anonymity check, site
  TLS/header check (full in CLI; browser limit stated honestly in
  the web UI), and pasted email-header analysis. No new libraries:
  vendored exifr + WebCrypto on web, Python stdlib in CLI.
- 2.2.0 — Image GPS location now hidden by default behind explicit
  consent to legal terms (web: agree + "Show photo location" button;
  CLI: `--show-location`); coordinates excluded from display/export
  before consent; after revealing: precise coordinates, Google Maps +
  OpenStreetMap links, copy coordinates, Nominatim place-name lookup
  (coordinates only, on tap, with clear network-failure message);
  clear "no GPS in this image" message with no guessing.
- 2.1.0 — Image info tool (EXIF/GPS) in web (vendored exifr, local-only)
  and CLI (`--image-info`); `--version` flag; fixed `__version__`
  (was still 1.0.0); IPv6 calculator now accepts only ULA/link-local
  (documentation ranges rejected); invalid `--ports` values now give a
  clean error instead of a traceback.
