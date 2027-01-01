# NEXUS-NET

أداة اكتشاف وتشخيص ودفاع للشبكات الخاصة التي تملكها أو لديك تصريح صريح
بفحصها. الإصدار 4.4.0.

A network discovery, diagnostics, and defensive-audit toolkit for authorized
private networks. Version 4.4.0.

## Live web version / نسخة الويب

https://ns8nwu6w.github.io/EXUS-NET/

نسخة الويب (عربية فصحى/إنجليزية) منظمة مثل تطبيق بقائمة جانبية على
الشاشات الواسعة وقائمة سفلية ودرج قابل للطي على الجوال، وصفحة رئيسة
ببطاقات الأدوات وبحث عن أداة، ولكل أداة من الأدوات السبع والأربعين صفحتها
الخاصة برابط مباشر قابل للحفظ والمشاركة (مثل
`#/tool/subnet-calculator` و`#/tool/photo-map`) مع زر لنسخ رابط الصفحة
وتنقل دون إعادة تحميل، والروابط القديمة للأقسام (مثل `#sec-network`
و`#adv-map`) تتحول تلقائيًا إلى صفحات الأدوات الجديدة. أزرار كبيرة
مناسبة للجوال، وتحسب وتخطط فورًا: حاسبة IPv4،
تقسيم CIDR مع نسخ القائمة، تخطيط عناوين الشبكات الفرعية (VLSM) مع تصدير
CSV/JSON، دمج الشبكات في شبكة جامعة، حاسبة عناوين IPv6 الخاصة، ومرجع
مخاطر المنافذ الشائعة، وأداة معلومات الصورة وموقعها: اختر صورة أو اسحبها
لمعرفة الكاميرا والعدسة وتاريخ
التصوير والأبعاد وإعدادات التصوير والبيانات الوصفية مع تصدير JSON —
المعالجة في متصفحك فقط ولا تُرفع الصورة إلى أي خادم. موقع GPS إن وجد
يبقى مخفيًا (ولا يدخل في التصدير) ولا يظهر إلا بعد الموافقة على الشروط
والضغط على «إظهار موقع الصورة»، وعندها تظهر الإحداثيات وروابط خرائط
Google وOpenStreetMap ونسخ الإحداثيات وبحث اسم المكان عبر Nominatim. وتضم
نسخة الويب أيضًا أدوات الخصوصية والأمان العشر وأدوات الصورة والموقع
المتقدمة الثماني وأداة البحث عن اسم المستخدم في 99 موقعًا معروفًا
والأدوات الجديدة العشر (فحص أسرار مسربة، وفك ترميز، وأين بريدك مسجل،
ونطاقات فرعية سلبية، وبصمة متصفح، وتشفير ملفات، ومولد كلمات مرور،
وإنشاء QR وقراءته بأمان، وتاريخ موقع في أرشيف Wayback، وتحويل صوت
وفيديو محليًا)
(انظر المميزات والشروط أدناه)، مخفية خلف موافقة صريحة. في الويب يفحص
المتصفح فعليًا 11 موقعًا عبر واجهاتها العامة التي تسمح بقيود النطاقات
(CORS)، ويجهّز لبقية المواقع روابط حسابات للفحص اليدوي بضغطة واحدة،
لأن المتصفح لا يستطيع فحص أغلب المواقع مباشرة؛ والفحص الآلي الكامل
في نسخة سطر الأوامر. جميع النصوص العربية في الواجهة بالعربية الفصحى. اكتشاف الأجهزة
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
- Advanced image/location tools (web + CLI, 2.4.0), hidden behind
  explicit consent to bilingual legal terms, local processing, every
  external send/download disclosed beforehand and only on your action:
  (1) multi-photo Leaflet map (library bundled locally in
  `vendor/leaflet/`, BSD-2-Clause; OpenStreetMap tiles load only via a
  separate disclosed button) with time-ordered timeline, path legs,
  distances and speeds — CLI `--photo-map`; (2) sun/shadow check with
  bundled SunCalc (`vendor/suncalc/`) on web and a stdlib NOAA solar
  calculation in CLI `--sun-check` (altitude, azimuth, shadow
  direction/length, sunrise/sunset; camera-clock limits stated);
  (3) Arabic/English OCR — web lazy-loads Tesseract.js 5.1.1 engine +
  language data (several MB) from jsDelivr only after explicit consent
  (image itself never sent; heavy/slow/error-prone warning), CLI
  `--ocr` uses a locally installed Tesseract or prints install steps;
  (4) C2PA content-credentials presence/structure detection
  (JPEG APP11/JUMBF, PNG caBX, ISOBMFF) — honestly no cryptographic
  signature/certificate verification; (5) deep metadata: XMP, IPTC-IIM,
  ICC profile name, maker-note presence (GPS redacted unless revealed),
  plus full ExifTool tags in CLI when ExifTool is installed locally
  (`--deep-metadata`, install steps otherwise); (6) GeoCLIP location
  guess in CLI only (`--geoclip`) if you install it yourself
  (`pip install geoclip`, PyTorch + multi-GB weights, never downloaded
  for you) under strict guess-not-evidence terms; (7) AI-generated
  image indicators from metadata (generator markers, PNG parameters,
  C2PA, missing camera tags, dimensions) — probability, never proof;
  (8) reverse-search links (Google Lens/Yandex/TinEye) behind an
  upload warning — nothing is uploaded automatically, you upload on
  the service's site yourself
- Username search (web + CLI, 2.5.0): check whether a public profile
  with your own username (or one whose owner gave explicit permission)
  exists on 99 well-known sites (GitHub, GitLab, X, Instagram, TikTok,
  YouTube, Reddit, Twitch, Steam, Telegram, Snapchat, Pinterest,
  Medium, DEV, Hacker News, Keybase, Spotify, SoundCloud, Vimeo,
  Flickr, Behance, Dribbble, CodePen, Replit, npm, PyPI, Docker Hub,
  Roblox, and more), hidden behind explicit consent to the terms
  below. CLI (`--username-search`): one plain GET per site with a
  clear User-Agent, short timeouts and limited concurrency, reported
  honestly as found / not found / unknown from HTTP status, public
  APIs, and known page markers; sites that block automated checks or
  need login (X, Instagram, Facebook, LinkedIn, TikTok, Threads,
  Twitch, Spotify, Dailymotion, 500px, Topcoder, Imgur, Stack Overflow
  name search) are never requested
  and stay "unknown" with a manual link — no login bypass, no private
  data, no captcha/block evasion. Discord has no public username
  profile URL and cannot be checked this way. Web: the browser really
  checks 11 sites through CORS-allowing public APIs (GitHub, GitLab,
  DEV, Hacker News, Keybase, crates.io, Bluesky, Codeforces,
  Chess.com, Lichess, Wikipedia) and prepares ready profile links for
  the other 88 for one-tap manual checking, stating the CORS limit
  honestly in the UI. The site list was written by hand for this
  project from each service's well-known public profile URL pattern,
  inspired by the idea behind Sherlock
  (sherlock-project/sherlock, ~124.7k stars, MIT) and Maigret
  (soxoj/maigret, ~42.4k stars, MIT); no code or site data was copied
  from either project
- Eleven new tools (web + CLI where stated; post-quantum added in 2.8.0), hidden behind explicit
  consent to bilingual legal terms, local-first with disclosed external
  actions only, inspired by well-known open-source projects with no code
  copied from any of them: (1) leaked-secret scan of pasted text/files
  (web) or a file/folder tree (CLI `--secret-scan`), Gitleaks-style
  patterns written here, masked results, honest miss/false-positive
  limits; (2) mini decoder (Base64/Hex/JWT/XOR/URL/ROT13), JWT decoded
  WITHOUT signature verification with a clear warning; (3) where your
  own email is registered — real checks via Gravatar (MD5 hash only)
  and GitHub public search (email sent, disclosed), manual links for
  other sites, no login/reset flow driven and no block/captcha ever
  bypassed, found/not-found/unknown/manual reported honestly;
  (4) passive subdomains from public certificate logs (crt.sh +
  Cert Spotter, domain sent and disclosed; target never contacted);
  (5) browser-fingerprint/privacy signals implemented from scratch
  (screen, fonts, WebGL, timezone, language, cores), local only,
  nothing stored or sent; (6) local file encryption — web
  AES-256-GCM + PBKDF2 600k (WebCrypto), CLI ChaCha20 + HMAC-SHA256 +
  PBKDF2 600k (stdlib, RFC 8439); the two formats are labelled and not
  interchangeable, and losing the password loses the file;
  (7) password/passphrase generator (CSPRNG) with a rough
  zxcvbn-style strength/crack-time estimate; (8) QR create/read —
  vendored qrcode-generator 1.4.4 (MIT) + jsQR 1.4.0 (Apache-2.0),
  lazy-loaded locally, camera only with explicit permission, a read
  link is shown and link-checked and never opened automatically;
  (9) Wayback Machine history for a domain/URL (sent to
  web.archive.org, disclosed; closest-snapshot fallback stated when
  the full CDX index times out); (10) local audio/video conversion —
  audio to WAV (Web Audio) and video to WebM (MediaRecorder,
  real-time) with no upload, plus optional ffmpeg.wasm for
  MP3/MP4/GIF etc. only after separate consent to download the heavy
  engine (tens of MB) from jsDelivr, with plain failure reporting;
  (11) post-quantum encryption (web, 2.8.0) — hybrid ML-KEM-768 +
  X25519 keys, files/video/PDF/text and passphrase mode, locally in
  the browser with typage (age-encryption 0.4.0, BSD-3, by the age
  author) vendored in `vendor/typage/` and lazy-loaded from this
  repository, interoperable with the official age tool; the private
  key is never stored in the browser by default, and losing the key
  or password loses the file. AES-256 with a strong password is
  already practically quantum-resistant; post-quantum key exchange
  matters when sharing to a public key
- Easier structure (2.4.0): sticky section navigation, tool search
  filter, clear Arabic (Fusha) headings with technical names explained,
  large touch-friendly buttons and a single-column mobile layout;
  consent gates and hidden-location behaviour unchanged
- Arabic/English web calculator and planners
- SHA-256 project signature verification
- Python CLI plus native C and C++ utilities

Feature ideas were inspired by well-known network tools — Nmap (service/banner
detection), Angry IP Scanner (export, vendor lookup), Fing (device naming),
Advanced IP Scanner (Wake-on-LAN), and GitHub VLSM/IPv6 subnet planners.
All code in this project is original, except the vendored libraries:
exifr (`vendor/exifr/`, MIT), Leaflet 1.9.4 (`vendor/leaflet/`,
BSD-2-Clause), SunCalc (`vendor/suncalc/`, BSD-2-Clause),
qrcode-generator 1.4.4 (`vendor/qrcode-generator/`, MIT), jsQR
1.4.0 (`vendor/jsqr/`, Apache-2.0) and typage / age-encryption
0.4.0 (`vendor/typage/`, BSD-3, with its noble/scure dependency
licenses), each with its license file.
Tesseract.js and ffmpeg.wasm are not vendored (heavy WASM); the web
OCR and media tools lazy-load them from jsDelivr only after explicit
consent, as disclosed in the UI.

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

Advanced image/location tools (terms below; files stay local):

```bash
nexus --photo-map a.jpg b.jpg c.jpg        # timeline/path, GPS hidden
nexus --photo-map a.jpg b.jpg --show-location
nexus --sun-check photo.jpg --show-location --tz-offset 3
nexus --ocr photo.jpg                      # local Tesseract, ara+eng
nexus --c2pa photo.jpg                     # presence only, no crypto verify
nexus --deep-metadata photo.jpg            # XMP/IPTC/maker note + ExifTool if installed
nexus --geoclip photo.jpg                  # only if you installed geoclip; a guess, not evidence
nexus --ai-hints photo.jpg                 # probability indicators, never proof
nexus --reverse-search                     # Lens/Yandex/TinEye links + upload warning
```

Username search (your own username, or with the owner's permission;
terms below):

```bash
nexus --username-search USERNAME              # 99 sites, found/not/unknown
nexus --username-search USERNAME --search-workers 4 --search-timeout 8
```

New tools 2.8.0 (terms below; local unless a send is stated):

```bash
nexus --secret-scan ./my-project        # leaked secrets, masked, local
nexus --secret-scan-text < config.txt   # scan stdin, local
nexus --decode base64 --decode-text aGVsbG8=
nexus --decode jwt --decode-text TOKEN  # signature NOT verified
nexus --decode xor --decode-key KEY --decode-text BASE64
nexus --email-check you@example.com     # your own email; sends to GitHub/Gravatar
nexus --subdomains example.com          # sends domain to crt.sh/Cert Spotter
nexus --encrypt-file secret.pdf         # hidden password prompt, local
nexus --decrypt-file secret.pdf.nexenc  # CLI format only
nexus --gen-password --password-length 24
nexus --gen-passphrase --password-words 6
nexus --password-strength               # hidden prompt, local estimate
nexus --wayback example.com             # sends domain to web.archive.org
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

## شروط أدوات الصورة والموقع المتقدمة / Advanced image/location terms

- الاستخدام فقط على صور وملفات تملكها، أو لديك إذن صريح بفحصها.
  المسؤولية القانونية كاملة على المستخدم وحده، وصاحب الأداة غير مسؤول
  عن أي إساءة استخدام. ممنوع تتبع الأشخاص أو انتهاك خصوصية أي شخص.
- الملفات تُعالج محليًا ولا تُرفع إلى أي جهة. الاستثناءات المعلنة وبفعل
  صريح منك فقط: بلاطات خريطة OpenStreetMap ترسل منطقة الخريطة وعنوانك
  إلى خوادمها؛ استخراج النص في الويب ينزّل محرك Tesseract.js وبيانات
  اللغة من jsDelivr دون إرسال الصورة؛ البحث العكسي رفع تقوم به بنفسك
  في موقع Google أو Yandex أو TinEye وقد تحتفظ تلك الجهة بالصورة وفق
  سياستها؛ وGeoCLIP وExifTool وTesseract في سطر الأوامر برامج تثبّتها
  بنفسك ولا تنزّلها الأداة عنك.
- الحدود بصدق: كشف C2PA وجود وبنية فقط دون تحقق تشفيري، ومؤشرات الصور
  المولّدة احتمال لا إثبات، وتخمين GeoCLIP ليس دليلًا وكثيرًا ما يخطئ
  بمئات الكيلومترات، وفحص الشمس والظل حساب فلكي يفترض صحة ساعة
  الكاميرا وموقعها، واستخراج النص يخطئ خاصة في العربية والخط اليدوي.

- Use only on photos/files you own or may inspect; full legal
  responsibility is yours; tracking people or violating privacy is
  prohibited. Files are processed locally and never uploaded.
  Disclosed exceptions, only by your explicit action: OpenStreetMap
  tiles send the map area and your address to its servers; web OCR
  downloads the Tesseract.js engine + language data from jsDelivr
  without sending the image; reverse search is your own upload on
  Google/Yandex/TinEye under their policies; GeoCLIP/ExifTool/
  Tesseract in the CLI are programs you install yourself.
- Honest limits: C2PA detection is presence/structure only (no
  cryptographic verification), AI indicators are probability not
  proof, a GeoCLIP guess is not evidence and is often wrong by
  hundreds of kilometres, the sun/shadow check assumes the camera
  clock/GPS are correct, and OCR makes mistakes.

## شروط البحث عن اسم المستخدم والمسؤولية / Username-search terms & liability

- ابحث عن اسم المستخدم الخاص بك فقط، أو عن اسم لديك إذن صريح من صاحبه
  بالبحث عنه.
- يُمنع تتبع الأشخاص أو التحرش بهم أو جمع بيانات خاصة عنهم.
- النتيجة روابط حسابات عامة فقط، ووجود حساب بالاسم نفسه لا يعني أنه
  الشخص نفسه.
- في سطر الأوامر طلب واحد بسيط لكل موقع بمهلة قصيرة وتزامن محدود
  وUser-Agent واضح، والمواقع التي تمنع الفحص الآلي أو تحتاج تسجيل
  دخول لا تُطلب أصلًا وتُصنف «غير مؤكد» مع رابط للفحص اليدوي؛ لا تجاوز
  لتسجيل الدخول ولا كشط لبيانات خاصة ولا تجاوز لحظر أو كابتشا. وفي
  الويب يُرسل الاسم فقط إلى واجهات المواقع الأحد عشر القابلة للفحص من
  المتصفح عند ضغطك الزر، وبقية الروابط لا تُفتح ولا تُرسل حتى تضغطها
  بنفسك.
- المسؤولية القانونية كاملة عليك وحدك عن كيفية استخدام النتائج، وصاحب
  الأداة غير مسؤول عن أي إساءة استخدام.

- Search only your own username, or a username whose owner gave you
  explicit permission.
- Tracking or harassing people and collecting private data are
  prohibited.
- Results are public profile links only; an account with the same
  name does not mean it is the same person.
- In the CLI: one plain request per site, short timeouts, limited
  concurrency, clear User-Agent; sites that block automated checks
  or need login are never requested and stay "unknown" with a manual
  link — no login bypass, no private-data scraping, no captcha/block
  evasion. On the web the name is sent only to the 11 browser-checkable
  APIs when you tap search; the other links are neither opened nor
  sent anywhere until you tap them yourself.
- You alone bear full legal responsibility for how you use the
  results; the tool's author is not responsible for misuse.

## شروط الأدوات الجديدة والمسؤولية / New-tools terms & liability

- الاستخدام فقط على نصوص وملفات وبريد ونطاقات وروابط ووسائط تملكها، أو
  لديك إذن صريح من صاحبها. البريد المفحوص بريدك أنت، والنطاق نطاقك أو
  بحث مشروع مصرح به.
- المسؤولية القانونية كاملة على المستخدم وحده عن كيفية استخدام
  النتائج، وصاحب الأداة غير مسؤول عن أي إساءة استخدام.
- ممنوع تتبع الأشخاص أو انتهاك خصوصية أي شخص، بما في ذلك فحص بريد
  غيرك أو نطاقاته دون إذن.
- المعالجة محلية قدر الإمكان ولا تُرفع ملفاتك. الاستثناءات المعلنة
  وبضغطك وموافقتك فقط: فحص البريد يرسله إلى GitHub وبصمة MD5 إلى
  Gravatar وبقية المواقع روابط يدوية لا يُرسل إليها شيء ولا نتجاوز
  حظرًا أو كابتشا؛ النطاقات الفرعية ترسل النطاق إلى crt.sh وCert
  Spotter ولا يُتصل بالنطاق نفسه؛ الأرشيف يرسل النطاق أو الرابط إلى
  web.archive.org؛ تحويل ffmpeg.wasm ينزّل المحرك الثقيل من jsDelivr
  بموافقة منفصلة دون رفع ملفك؛ والكاميرا لقراءة QR بإذنك الصريح فقط
  والرابط المقروء لا يُفتح تلقائيًا أبدًا.
- الحدود بصدق: أنماط الأسرار قد تفوت وتنذر كذبًا، وفك JWT دون تحقق من
  التوقيع، و«غير موجود» في البريد أو الأرشيف ليس إثبات غياب،
  والنطاقات الفرعية تاريخ سلبي قد لا يعمل اليوم، وتقدير قوة كلمة
  المرور تقريبي، وصيغتا تشفير الويب وCLI غير قابلتين للتبادل، وضياع
  كلمة مرور التشفير يعني ضياع الملف نهائيًا.

- Use only on text, files, email, domains, links and media you own, or
  with the owner's explicit permission. The checked email is your own;
  the domain is yours or authorised research.
- You alone bear full legal responsibility; the tool's author is not
  responsible for misuse. Tracking people or violating privacy is
  prohibited, including checking someone else's email/domains.
- Local processing wherever possible; files are not uploaded.
  Disclosed exceptions, on your tap and consent only: email check
  sends it to GitHub and its MD5 hash to Gravatar (other sites are
  manual links, nothing sent, no block/captcha bypass); subdomains
  send the domain to crt.sh/Cert Spotter (target never contacted);
  archive sends the domain/URL to web.archive.org; ffmpeg.wasm
  downloads the heavy engine from jsDelivr with separate consent
  without uploading your file; camera reads QR only with explicit
  permission and a read link is never opened automatically.
- Honest limits: secret patterns can miss and false-positive, JWT
  decoding does not verify the signature, email/archive "not found"
  is not proof of absence, subdomains are passive history, password
  strength is a rough estimate, web/CLI encryption formats are not
  interchangeable, and losing an encryption password loses the file.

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

## اختبار أنظمتك أنت (3.1.0) / Test your own systems

عشر أدوات شبه هجومية دفاعية لموقعك وشبكتك وحساباتك أنت فقط، خلف
كلام واضح تقرأه قبل أن تبدأ، وإقرار أنك تفحص أشياءك أنت فقط: فحص منافذ موقعك وبانراتها،
كشف ملفات مكشوفة بطلبات HEAD فقط دون تنزيل محتوى، درجة أمان موقعك من Mozilla Observatory وترويسات HackerTarget بإفصاح وموافقة صريحة وإقرار ملكية
والشهادة والكوكيز، تنبيه نطاق فرعي مهدد بالاستيلاء، تدقيق كلمات
مرورك محليًا، قائمة قوة حساباتك، محاكاة تصيد تدريبية لنفسك، فحص
أسرار مقوّى، تحليل شبكتك المحلية الخاصة، وتقرير اختبار بدرجات خطورة
وإصلاحات وتصدير Markdown. لا استغلال ثغرات، ولا تخمين كلمات مرور،
ولا تجاوز حماية أو كابتشا، وحدود طلبات ومهلات ومنفذ ضبط يكشف اعتراض
الاتصال فيجعل النتيجة «غير مؤكد» بدل إيجابيات كاذبة. في سطر الأوامر
لا يعمل أي فحص شبكي دون علم الإقرار:
`nexus --pentest-report URL --i-own-this-target`

وفي 3.7.0 أضفنا خمس عشرة أداة أخرى في القسم نفسه: ثغرات مكتبات
OSV، مكتبات قديمة محليًا، انتحال بريد النطاق، نطاقات مقلدة، بصمة
تقنيات، صفحات ظاهرة، GraphQL، نقر خادع، CSP، شهادات، صحة DNS،
تخزين سحابي تملكه، درجة مستودع، تسريب WebRTC، وJWT وكوكيز
محليًا، فصارت أدوات القسم 25 والموقع 62 أداة.

Ten defensive semi-offensive tools for your own site, network and
accounts only, behind plain words you read first and a declaration that you only check your own things: your site's ports and banners,
exposed-file detection by HEAD requests only (contents never
downloaded), header/certificate/cookie security grade, subdomain
takeover alert, local password audit, account-exposure checklist,
phishing training for yourself, strengthened secret scan, private
LAN analysis, and a self-test report with severities, fixes and
Markdown export. No exploitation, no credential guessing, no
protection or captcha bypass; request limits, delays, and a control
port that detects intercepted TCP paths and reports inconclusive
instead of false positives. In the CLI no network check runs without
the declaration flag:
`nexus --pentest-report URL --i-own-this-target`

## عملات EXUS / EXUS coins

ثلاث أدوات مجانية فقط، و59 أداة مقفلة (95٪) تنفتح بعملات لعبة محلية
أسعارها 500 أو 1500 أو 3000 عملة، وفتح الكل 25000 عملة، من صفحة
المتجر والبنك `#/shop`. جمع العملات صعب: هدية البداية 50، ومكافأة
اليوم 10، ومهام اليوم كلها 50 عملة كحد أقصى، ومكافأة الانضمام إلى
القناة 1000 عملة مرة واحدة. سيرفر Discord:
https://discord.gg/3avdDAAmg5

باقات الهدية الرسمية تفتح كل الأدوات لمدة محددة، 5 باقات: يوم 3 ريالات
أو 0.99 دولار، أسبوع 5 ريالات أو 1.99 دولار، شهر 10 ريالات أو 3.99
دولار، 3 أشهر 25 ريالًا أو 9.99 دولار، سنة 79 ريالًا أو 29.99 دولار.
تتفق مع الإدارة قبل إرسال الهدية الرسمية في Discord إلى راقي، وبعد
تحققها يدويًا من وصولها تصنع لك رمز تفعيل فريدًا موقّعًا مرتبطًا بمعرف
حسابك المحلي وبباقتك وحده، تدخله في المتجر مع معرف حسابك فتنفتح كل
الأدوات في جهازك لمدة الباقة مع تاريخ انتهاء وعدّاد محليين. لا دفع
تلقائي ولا تحقق تلقائي في الموقع. الهدية لا تُسترد بعد قبولها
وتفعيلها إلا بحسب قواعد Discord، ولا ترسل كلمة مرور أو توكن أبدًا.
عملات اللعبة نفسها لا مال حقيقي؛ الرصيد والأدوات المفتوحة محفوظة في جهازك
(localStorage وقاعدة Dexie)، والقفل للعب فقط وليس حماية دفع حقيقية
لأن كود الموقع الثابت ظاهر. شروط كل أداة وموافقتها تبقى كما هي
بعد فتحها بالعملات.

Only three tools are free; 59 are locked (95%) and unlock with local
game coins priced 500, 1500 or 3000, or everything for 25000, from
the shop/bank page `#/shop`. Earning is hard: 50 starting coins, 10
daily, at most 50 a day from all missions, and a one-time 1000-coin
channel join bonus.

Five official-gift packages open every tool for a set time: 1 day
3 SAR/0.99 USD, 1 week 5/1.99, 1 month 10/3.99, 3 months 25/9.99,
1 year 79/29.99. Agree with the team before sending the official
Discord gift to راقي; after manual checking they give you an
unique signed activation code bound to your local account ID and
package alone for the shop, opening every tool on your device for
the package length with a local expiry date and countdown. No
automatic payment or checking. A gift is not refundable after
acceptance and activation except under Discord's own rules, and never
send a password or token. The game coins themselves are not real
money; balance
and unlocks live on your device, and the lock is for play only, not
real payment protection, because static-site code is visible. Each
tool's terms and consent still apply after unlocking.

## Changelog

- 4.4.0 — Old shared activation codes cancelled for good. Each buyer
  gets a unique signed code bound to their local account ID and package
  alone; the site verifies with the public key only, so codes cannot be
  forged and a published code does not work for anyone else. Activation
  asks for account ID and code together.

- 4.3.0 — Harder coins, 95% locked (3 free, 59 locked at
  500/1500/3000, everything 25000; 50 starting, 10 daily, at most 50
  a day from missions, join bonus still 1000) and five timed
  official-gift packages (day 3 SAR/0.99 USD, week 5/1.99, month
  10/3.99, 3 months 25/9.99, year 79/29.99) activated by a code from
  the team after manual gift checking, with local expiry/countdown.

- 4.2.0 — Global-site structural polish: big quick actions on the home
  page (check a photo, encrypt a file, account, shop), sticky search
  with clear button and empty state, collapsible home sections, lighter
  cards, stronger contrast/focus, larger touch targets and lazy
  rendering. Simple mode stays default; no tool, terms, coin, account
  or direct-link changes.

- 4.1.0 — Join the channel and get a thousand coins: Discord join button
  plus a one-time local claim of 1000 EXUS coins per device in the shop
  and on the home page. The static site cannot verify Discord membership
  automatically, so claiming is local and on trust, with a local marker
  preventing repeats.
- 4.0.0 — Local account on this device (`#/account`): account ID and a
  hidden BIP39-style 12-word recovery phrase (128-bit entropy + checksum)
  revealed only after tap, confirmation and PIN, auto-hidden after 30s;
  6-digit PIN stored only as PBKDF2-HMAC-SHA256 (600,000 iterations,
  random salt) with exponential lockout after 5 wrong tries; phrase stored
  only AES-256-GCM-wrapped under a PIN-derived key, never in plain text;
  encrypted backup export/import and phrase restore. No account server,
  no sync. Full security audit: CSP/referrer meta, profile import and
  photo validation, coin-state validation, service worker no longer
  caches version.json.

- 4.0.0 — Official Discord gift unlocks every tool: a gift to راقي
  worth about 100 SAR or 49 USD, manually confirmed by the team,
  grants the Discord role for owning every tool and unlocks every
  site tool. No automatic payment or payment gateway on the site;
  no refund after acceptance and unlocking except under Discord's
  own rules; never send a password or token.

- 3.8.0 — EXUS game coins: six free tools, 56 tools unlocked with
  local coins (100/300/700, everything for 5000), shop/bank page,
  daily anti-spam missions, Discord quests link, balance in
  localStorage + Dexie. No real money and no terms/consent changes.

- 3.7.0 — Fifteen more self-testing tools (62 total): OSV library
  vulnerabilities, old libraries locally, email spoofing (SPF/DMARC),
  lookalike domains, tech fingerprint, exposed pages probe, GraphQL
  introspection, clickjacking/CORS headers, CSP evaluation, certificate
  expiry via crt.sh, DNS health + RDAP, own cloud buckets (HEAD only),
  OpenSSF repository score, WebRTC leak, and local JWT/cookie audit.
  Terms and all self-testing wording rewritten in natural human
  language. Disclosed sends only, gentle request limits, no
  exploitation, guessing, flooding, bypass, or sensitive downloads.

- 3.6.0 — Global app structural polish: brief splash screen, unified bottom navigation (Home/Search/Profile/Settings/Menu), profile entry in the header, home trust chips, consistent cards/spacing/type/focus, route progress bar, offline banner, maskable install icons and app shortcuts. Presentation only; no new tools and no terms/consent changes.
- 3.5.0 — "My profile on this device" page (`#/profile`): local name, symbol or photo, notes, export/import and confirmed erase, with no email, password, account or sync; Dexie.js local database (bundled under `vendor/dexie/`, Apache-2.0) for favorites/recent/settings/history/notes with safe migration from localStorage; MiniSearch offline search (bundled under `vendor/minisearch/`, MIT) over tools, guide, FAQ and local notes with Arabic normalization and synonyms.

- 3.4.0 — Site security grade from the phone: Mozilla Observatory grade/tests
  plus HackerTarget raw headers scored locally, only after explicit disclosure,
  ownership declaration and consent (hostname to Mozilla, home-page URL with no
  query to HackerTarget, device IP reaches both, no files or secrets); either
  service failing shows the other result and the failure reason.
- 3.3.0 — Trust layer so the site reads like a trusted app/site:
  honest About page, Contact via the public GitHub repository only
  (no personal email published), in-app Changelog with release dates,
  FAQ, and a short user Guide; a footer on every page with the version
  badge, last-updated date, general Terms, Privacy, FAQ, Guide,
  Changelog, Status, GitHub source and Licenses links; an in-app
  update notice ("Update now") driven by `version.json` and the
  service-worker update lifecycle; a last-checked time with a recheck
  button on the Status page; friendly Modern Standard Arabic error
  messages with a retry button (also injected into failure results);
  confirmation dialogs before clearing local data/history and before
  revealing a photo/file location; wider accessibility (skip link,
  landmarks, live announcer, 48px targets, stronger focus ring,
  contrast); and a unified black-and-white share image
  (`og-image.svg`) with Open Graph/Twitter cards, canonical URL,
  search description, JSON-LD, `robots.txt` and `sitemap.xml`
  (hash routes live inside the single GitHub Pages page, so the
  sitemap lists the canonical URL honestly). No tool, gate, consent,
  hidden-location, local-processing behavior, page, or link changed.
- 3.2.0 — Simplification layer so the 47 tools stop being confusing:
  sidebar categories are collapsible (names only until tapped, the
  current tool's category opens itself) and single-tool categories are
  folded into their nearest group (8 categories become 5: Network &
  ports, Photo & location, Privacy & accounts, More tools, Test your
  own systems); short tool names on cards and in the menu with the
  full name kept on each tool page and one-line-clamped descriptions;
  a distinct white line icon per tool; a "What do you want to do?"
  row of big shortcut buttons on the home page; ready search-example
  chips under the search box; favorites and recently used stay on
  top; and a Simple/Advanced mode saved on the device — Simple is
  the default and shows only the 12 most useful tools, Advanced
  shows all, and search always searches every tool. No tool, gate,
  consent, hidden-location, local-processing behavior, page, or link
  changed.
- 3.1.0 — Authorised self-testing: ten defensive semi-offensive
  tools for your own systems only, behind plain words and a
  declaration that you only check your own things (web gate with two checkboxes;
  CLI refuses network checks without --i-own-this-target). Port scan
  with banners and an interception control port, HEAD-only exposed
  files, site security grade, subdomain takeover alert, password
  audit, account exposure, phishing training, strengthened secret
  scan, private LAN analysis, and a Markdown self-test report.
- 3.0.0 — Structural layer over the black-and-white app shell:
  favorites (star) and recently used tools on the home page, stored
  only on the device; category counters; smart Arabic/English search
  with synonyms and a quick-search button; keyboard shortcuts
  (Ctrl/⌘+K, /, Alt+H, Alt+S) and a back-to-top button; a unified
  tool-page footer with copy/share/export-result actions, ready
  examples where suitable, related tools, and a limits link; an
  optional local history (tool name/time, result text only for safe
  network tools — never secrets, keys, passwords, photo locations or
  files) with full clear; font-size, spacing and reduced-motion
  settings stored on the device; unified white line icons and logo;
  a loading progress bar for heavy tools; general terms, privacy and
  honest tool-status pages in Modern Standard Arabic (and English);
  installable PWA (`manifest.webmanifest` + `sw.js`, same-origin
  cache only, disclosed external sends never intercepted) so local
  tools work offline after first load; and lazy loading of the heavy
  exifr/Leaflet/SunCalc libraries only when their tool page opens.
  No tool, consent gate, hidden-location rule, or local-processing
  behavior changed.

- 2.9.0 — Calm black theme: black background and cards, white logos, icons and tool names, clearer structure on mobile and desktop.
- 2.8.0 — Post-quantum encryption page (`#/tool/post-quantum-encryption`,
  37 tools total): hybrid ML-KEM-768 + X25519 key generation, local
  file/video/PDF/text encryption and decryption plus passphrase mode
  via vendored typage (age-encryption 0.4.0, BSD-3), interoperable
  with official age, behind the same consent gate; private keys are
  not stored in the browser by default
- 2.7.0 — Ten new tools (36 total), each on its own page behind
  explicit consent to bilingual legal terms, local-first with
  disclosed external sends/loads only: leaked-secret scan (masked,
  web + CLI folder scan), mini decoder (Base64/Hex/JWT-no-verify/XOR/
  URL/ROT13), where-your-email-is-registered (Gravatar + GitHub real
  checks disclosed, manual links for the rest, no bypass), passive
  subdomains (crt.sh + Cert Spotter), browser-fingerprint signals
  (local, nothing stored/sent), file encryption (web AES-256-GCM +
  PBKDF2 600k; CLI ChaCha20+HMAC+PBKDF2 600k; formats labelled, not
  interchangeable), password/passphrase generator + rough strength
  estimate, QR create/read (vendored qrcode-generator MIT + jsQR
  Apache-2.0, lazy-loaded locally; camera by permission; read links
  checked, never auto-opened), Wayback history (closest-snapshot
  fallback stated on CDX timeout), and local media conversion
  (WAV/WebM with no upload; ffmpeg.wasm only after separate consent
  to download the heavy engine from jsDelivr). Inspired by Gitleaks,
  CyberChef, Holehe, Subfinder, hat.sh, zxcvbn, ArchiveBox/waymore
  and ffmpeg.wasm; no code copied from any of them (Holehe is GPL —
  idea only). New CLI flags and tests included.
- 2.6.0 — Web app restructure: sidebar on wide screens, bottom navigation
  plus a slide-in drawer on phones, a home page with tool cards and search
  across all 26 tools, and one shareable hash page per tool
  (`#/tool/<slug>`, plus `#/` home and `#/about`) with copy-link buttons
  and no-reload navigation. Old section anchors (`#sec-network`,
  `#adv-map`, …) redirect to the new tool pages. No tool behavior changed:
  consent gates, hidden locations, disclosed external actions, and local
  processing are exactly as before; the split/VLSM pages now carry the
  shared network-address field on the page itself.
- 2.5.0 — Username search across 99 well-known sites (web + CLI),
  hidden behind explicit consent to bilingual legal terms (own
  username or owner's permission only; no tracking/harassment/private
  data; public links only; same name ≠ same person; full legal
  responsibility on the user). CLI checks each site with one plain
  request (clear User-Agent, 8s default timeout, 8 default workers)
  and reports found / not found / unknown honestly from HTTP status,
  public APIs and known page markers; 13 sites that block automated
  checks or need login are manual-link only and never requested.
  Web really checks 11 sites via CORS-allowing public APIs and gives
  ready manual profile links for the other 88, stating the browser
  CORS limit in the UI. Hand-built site list inspired by Sherlock
  (sherlock-project/sherlock, ~124.7k stars, MIT) and Maigret
  (soxoj/maigret, ~42.4k stars, MIT); nothing copied from either.
- 2.4.0 — Eight advanced image/location tools (web + CLI) behind
  explicit consent, local-first with disclosed external actions only:
  multi-photo Leaflet map (bundled locally; OSM tiles on disclosed
  consent) with timeline/path, sun/shadow check (bundled SunCalc +
  CLI NOAA calculation), Arabic/English OCR (web: lazy-loaded
  Tesseract.js from jsDelivr after explicit consent, image never sent;
  CLI: local Tesseract), C2PA presence detection (no cryptographic
  verification, stated honestly), deep XMP/IPTC/ICC/maker-note metadata
  (+ ExifTool in CLI when installed), GeoCLIP CLI guess placement with
  strict guess-not-evidence terms (not bundled/downloaded), AI-image
  metadata indicators (probability, never proof), and reverse-search
  links behind an upload warning (no automatic upload). Easier
  structure: sticky navigation, tool search, large mobile-friendly
  buttons, and all Arabic UI text in Fusha with simple headings.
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
