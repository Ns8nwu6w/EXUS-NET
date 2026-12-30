"""Command-line interface for NEXUS-NET."""

import argparse
import json

from nexus.discovery import (
    PORT_PROFILES,
    discover_hosts,
    full_report,
    ipv6_info,
    mac_vendor,
    measure_latency,
    merge_subnets,
    risk_report,
    split_subnet,
    subnet_info,
    vlsm_plan,
    wake_on_lan,
)
from nexus import __version__
from nexus.extra_tools import (
    LEGAL_WARNING,
    check_url,
    compare_files,
    detect_image_edit,
    document_info,
    email_headers,
    ip_info,
    media_info,
    pwned_password,
    sha256_file,
    site_check,
    strip_image_metadata,
)
from nexus.image_advanced import (
    ai_image_hints,
    c2pa_detect,
    deep_metadata,
    geoclip_guess,
    ocr_image,
    photo_timeline,
    reverse_search_links,
    sun_check,
)
from nexus.image_info import image_info
from nexus.signature import get_signature
from nexus.username_search import search_username
from nexus.pentest import (
    account_exposure,
    exposed_files,
    lan_analysis,
    password_audit,
    pentest_report,
    phishing_training,
    scan_ports,
    secret_scan_plus_path,
    secret_scan_plus_text,
    site_grade,
    subdomain_takeover,
)
from nexus.new_tools import (
    check_email_registration,
    decode_tool,
    decrypt_file_cli,
    encrypt_file_cli,
    find_subdomains,
    generate_password,
    password_strength,
    scan_secrets_path,
    scan_secrets_text,
    wayback_history,
)


def parse_ports(value: str) -> tuple[int, ...]:
    ports: set[int] = set()
    for part in value.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            if "-" in part:
                start, end = (int(item) for item in part.split("-", 1))
                if start > end:
                    raise argparse.ArgumentTypeError(f"Invalid port range: {part}")
                ports.update(range(start, end + 1))
            else:
                ports.add(int(part))
        except ValueError:
            raise argparse.ArgumentTypeError(
                f"Invalid port value: {part!r} (example: 22,80,443 or 8000-8010)"
            ) from None
    if not ports or any(not 1 <= port <= 65535 for port in ports):
        raise argparse.ArgumentTypeError("Ports must be between 1 and 65535.")
    return tuple(sorted(ports))


def _print(value) -> None:
    print(json.dumps(value, indent=2, ensure_ascii=False))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="NEXUS-NET private network diagnostics (authorized networks only)"
    )
    parser.add_argument("--subnet", help="Authorized private IPv4 subnet, e.g. 192.168.1.0/24")
    parser.add_argument("--info", action="store_true", help="Show subnet calculations without scanning")
    parser.add_argument("--split", type=int, metavar="PREFIX",
                        help="Split the subnet into equal subnets with this prefix length, e.g. --split 26")
    parser.add_argument("--vlsm", metavar="HOSTS",
                        help="VLSM plan inside --subnet for host counts, e.g. --vlsm 50,20,10,2")
    parser.add_argument("--merge", metavar="CIDRS",
                        help="Merge private subnets into a supernet, e.g. --merge 192.168.1.0/25,192.168.1.128/25")
    parser.add_argument("--ipv6", metavar="CIDR",
                        help="IPv6 ULA/link-local calculator, e.g. --ipv6 fd00::/64")
    parser.add_argument("--ports", type=parse_ports, default=None,
                        help="Comma-separated ports/ranges, e.g. 22,80,443 or 8000-8010")
    parser.add_argument("--profile", choices=sorted(PORT_PROFILES),
                        help="Ready-made port profile: " + ", ".join(sorted(PORT_PROFILES)))
    parser.add_argument("--timeout", type=float, default=0.5, help="TCP timeout in seconds")
    parser.add_argument("--workers", type=int, default=64, help="Parallel workers")
    parser.add_argument("--hostnames", action="store_true", help="Resolve reverse hostnames")
    parser.add_argument("--banners", action="store_true", help="Grab service banners from open ports")
    parser.add_argument("--risk", action="store_true",
                        help="Add open-port risk classification with recommendations")
    parser.add_argument("--report", action="store_true",
                        help="Full defensive report: subnet info, hosts, banners optional, risks")
    parser.add_argument("--latency", metavar="HOST:PORT",
                        help="Measure TCP latency/jitter, e.g. --latency 192.168.1.1:443")
    parser.add_argument("--wol", metavar="MAC", help="Wake-on-LAN: send magic packet to this MAC")
    parser.add_argument("--broadcast", default="255.255.255.255",
                        help="Broadcast address for --wol (default 255.255.255.255)")
    parser.add_argument("--mac", metavar="MAC", help="Look up MAC vendor from built-in OUI table")
    parser.add_argument("--image-info", metavar="PATH",
                        help="Read a local photo's EXIF/GPS metadata as JSON "
                             "(read on this machine only, nothing is uploaded; "
                             "GPS coordinates stay hidden unless --show-location)")
    parser.add_argument("--show-location", action="store_true",
                        help="With --image-info: reveal the photo's GPS "
                             "coordinates and map links. By using this flag you "
                             "confirm the photo is yours or you have explicit "
                             "permission to inspect it, and you accept full "
                             "legal responsibility; tracking people or violating "
                             "privacy is prohibited. The tool only reads "
                             "metadata already in the file, locally.")
    extra_legal = (" By using this flag you confirm the item is yours "
                   "or you have explicit permission to inspect it, and "
                   "you accept full legal responsibility; tracking "
                   "people or violating privacy is prohibited.")
    parser.add_argument("--strip-image", metavar="PATH",
                        help="Write a metadata-free copy of a JPEG/PNG "
                             "(removes EXIF/GPS/XMP/Photoshop-IRB/comments "
                             "or PNG eXIf/text chunks) and verify it; "
                             "original untouched." + extra_legal)
    parser.add_argument("--output", metavar="PATH",
                        help="Output path for --strip-image "
                             "(default: <name>-clean.<ext>)")
    parser.add_argument("--detect-edit", metavar="PATH",
                        help="Heuristic hints an image was edited/resaved "
                             "(Software tag, date gaps, thumbnail); hints "
                             "only, never proof." + extra_legal)
    parser.add_argument("--media-info", metavar="PATH",
                        help="MP4/MOV (mvhd dates/duration, ©xyz location "
                             "hidden unless --show-location) or MP3 ID3 "
                             "metadata, read locally." + extra_legal)
    parser.add_argument("--doc-info", metavar="PATH",
                        help="PDF Info/XMP or DOCX core.xml metadata "
                             "(author/software/dates), read locally."
                             + extra_legal)
    parser.add_argument("--sha256", metavar="PATH",
                        help="SHA-256 fingerprint of a local file")
    parser.add_argument("--compare", metavar="PATH",
                        help="With --sha256: compare against this second file")
    parser.add_argument("--url-check", metavar="URL",
                        help="Analyse a link locally: tracking parameters, "
                             "known shorteners, punycode, IP host, @ trick, "
                             "clean link. The link is not opened unless "
                             "--follow-redirects." + extra_legal)
    parser.add_argument("--follow-redirects", action="store_true",
                        help="With --url-check: trace redirect hops "
                             "(HEAD requests) to reveal a shortener's "
                             "real destination without rendering it")
    parser.add_argument("--ip-info", nargs="?", const="", metavar="IP",
                        help="Approximate IP country/city/ISP via ipwho.is "
                             "(no IP = your own public IP). Disclosure: "
                             "the queried IP is sent to ipwho.is; location "
                             "is approximate; never track people."
                             + extra_legal)
    parser.add_argument("--pwned-check", action="store_true",
                        help="Check YOUR OWN password (typed at a hidden "
                             "prompt, never stored) against Have I Been "
                             "Pwned using k-anonymity: only the first 5 "
                             "chars of its SHA-1 hash are sent")
    parser.add_argument("--site-check", metavar="HOST",
                        help="Full TLS certificate + security-headers "
                             "check for a site you own/are authorised to "
                             "test (browsers cannot read these "
                             "cross-origin)." + extra_legal)
    parser.add_argument("--email-headers", metavar="PATH",
                        help="Analyse pasted email headers from a file "
                             "('-' for stdin): From/Reply-To/Return-Path "
                             "and SPF/DKIM/DMARC, with mismatch warnings. "
                             "Only messages delivered to you." + extra_legal)
    parser.add_argument("--photo-map", nargs="+", metavar="PATH",
                        help="Timeline/path for several photos from EXIF "
                             "GPS+time (coordinates hidden unless "
                             "--show-location; interactive map is on the "
                             "web). Local only." + extra_legal)
    parser.add_argument("--sun-check", metavar="PATH",
                        help="Sun position/shadow direction at the "
                             "photo's EXIF time+GPS (hidden unless "
                             "--show-location). Astronomy check only."
                             + extra_legal)
    parser.add_argument("--tz-offset", type=float, metavar="HOURS",
                        help="With --sun-check: camera timezone offset "
                             "from UTC, e.g. 3 for Arabia Standard Time")
    parser.add_argument("--ocr", metavar="PATH",
                        help="Extract Arabic/English text with a locally "
                             "installed Tesseract OCR (never uploaded; "
                             "install instructions if missing)."
                             + extra_legal)
    parser.add_argument("--ocr-lang", default="ara+eng", metavar="LANGS",
                        help="With --ocr: Tesseract languages, e.g. ara+eng")
    parser.add_argument("--c2pa", metavar="PATH",
                        help="Detect a C2PA content-credentials manifest "
                             "in the file (presence only, no cryptographic "
                             "verification). Local only." + extra_legal)
    parser.add_argument("--deep-metadata", metavar="PATH",
                        help="Deep metadata: XMP, IPTC, maker-note "
                             "presence, ICC profile, plus ExifTool tags "
                             "if ExifTool is installed locally (GPS hidden "
                             "unless --show-location)." + extra_legal)
    parser.add_argument("--geoclip", metavar="PATH",
                        help="GeoCLIP location GUESS from image content "
                             "if you installed it yourself (pip install "
                             "geoclip; several GB). A guess, never "
                             "evidence; never track or accuse anyone."
                             + extra_legal)
    parser.add_argument("--ai-hints", metavar="PATH",
                        help="AI-generated image indicators from metadata "
                             "(generator markers, PNG parameters, C2PA, "
                             "missing camera tags). Probability hints, "
                             "never proof." + extra_legal)
    parser.add_argument("--reverse-search", action="store_true",
                        help="Show Google Lens/Yandex/TinEye links with "
                             "an upload warning. Nothing is uploaded "
                             "automatically; you upload there yourself."
                             + extra_legal)
    parser.add_argument("--username-search", metavar="USERNAME",
                        help="Check whether a public profile with YOUR "
                             "OWN username (or one whose owner gave you "
                             "explicit permission) exists on ~99 "
                             "well-known sites: one plain request per "
                             "site, found/not-found/unknown reported "
                             "honestly, sites that block automated "
                             "checks stay 'unknown' with a manual link. "
                             "Tracking or harassing people and "
                             "collecting private data are prohibited; "
                             "an account with the same name does not "
                             "mean it is the same person; you accept "
                             "full legal responsibility and the tool's "
                             "author is not responsible for misuse.")
    parser.add_argument("--search-timeout", type=float, default=8.0,
                        metavar="SECONDS",
                        help="Per-site timeout for --username-search "
                             "(default 8, max 15)")
    parser.add_argument("--search-workers", type=int, default=8,
                        metavar="N",
                        help="Parallel site checks for "
                             "--username-search (default 8, max 16; "
                             "keep it low to respect site limits)")
    new_legal = (" Your own data only (or the owner's explicit "
                 "permission); tracking people is prohibited; you accept "
                 "full legal responsibility and the tool's author is not "
                 "responsible for misuse.")
    parser.add_argument("--secret-scan", metavar="PATH",
                        help="Scan a file/directory locally for leaked "
                             "secrets (API keys, tokens, passwords); "
                             "results are masked." + new_legal)
    parser.add_argument("--secret-scan-text", action="store_true",
                        help="Read text from stdin and scan it locally "
                             "for leaked secrets (masked results)."
                             + new_legal)
    parser.add_argument("--decode", metavar="OP",
                        choices=["base64", "hex", "jwt", "xor", "url",
                                 "rot13"],
                        help="Decode text locally: base64, hex, jwt "
                             "(signature NOT verified), xor, url, rot13. "
                             "Text comes from --decode-text or stdin.")
    parser.add_argument("--decode-text", metavar="TEXT",
                        help="Text for --decode (default: read stdin)")
    parser.add_argument("--decode-key", default="", metavar="KEY",
                        help="Key for --decode xor")
    parser.add_argument("--email-check", metavar="EMAIL",
                        help="Check where YOUR OWN email appears "
                             "registered: real checks via Gravatar (MD5 "
                             "hash) and GitHub public search (email sent "
                             "to GitHub), manual links for other sites; "
                             "no login/reset flow is driven and no block "
                             "or captcha is bypassed." + new_legal)
    parser.add_argument("--subdomains", metavar="DOMAIN",
                        help="Passive subdomains of your domain from "
                             "public certificate logs (domain sent to "
                             "crt.sh and Cert Spotter; target itself is "
                             "not contacted)." + new_legal)
    parser.add_argument("--encrypt-file", metavar="PATH",
                        help="Encrypt a file locally (ChaCha20 + "
                             "HMAC-SHA256, PBKDF2 600k; password asked "
                             "hidden). Losing the password loses the "
                             "file. Web AES-GCM files are a different "
                             "format." + new_legal)
    parser.add_argument("--decrypt-file", metavar="PATH",
                        help="Decrypt a CLI .nexenc file locally "
                             "(password asked hidden)." + new_legal)
    parser.add_argument("--gen-password", action="store_true",
                        help="Generate a random password locally "
                             "(CSPRNG; not stored or sent)")
    parser.add_argument("--gen-passphrase", action="store_true",
                        help="Generate a random passphrase locally")
    parser.add_argument("--password-length", type=int, default=20,
                        metavar="N", help="Length for --gen-password")
    parser.add_argument("--password-words", type=int, default=6,
                        metavar="N", help="Words for --gen-passphrase")
    parser.add_argument("--password-strength", action="store_true",
                        help="Estimate strength of a password you type "
                             "hidden (local only, rough estimate)")
    parser.add_argument("--wayback", metavar="DOMAIN_OR_URL",
                        help="List public Wayback Machine snapshots of "
                             "a domain/URL (sent to web.archive.org)."
                             + new_legal)
    pentest_legal = (" STRONG TERMS: your own systems only, or written "
                     "permission. Requires --i-own-this-target.")
    parser.add_argument("--i-own-this-target", action="store_true",
                        help="Ownership declaration required before any "
                             "self-test network check: the target is "
                             "yours or you have written permission.")
    parser.add_argument("--port-scan", metavar="HOST",
                        help="Connect-scan a small port list on YOUR "
                             "host with banners (max 64 ports)."
                             + pentest_legal)
    parser.add_argument("--exposed-files", metavar="URL",
                        help="HEAD-only existence probes for sensitive "
                             "paths on YOUR site; contents are never "
                             "downloaded." + pentest_legal)
    parser.add_argument("--site-grade", metavar="URL",
                        help="Headers/cookies/TLS grade for YOUR site."
                             + pentest_legal)
    parser.add_argument("--takeover-check", metavar="HOST",
                        help="Warn if YOUR subdomain CNAMEs to a "
                             "dangling claimable service. Alert only."
                             + pentest_legal)
    parser.add_argument("--password-audit", action="store_true",
                        help="Audit YOUR password locally (hidden "
                             "input); common list, patterns, entropy.")
    parser.add_argument("--check-breach", action="store_true",
                        help="With --password-audit, also check breaches "
                             "via k-anonymity (5-char SHA-1 prefix only).")
    parser.add_argument("--account-exposure", action="store_true",
                        help="Self-exposure checklist linking username, "
                             "email, password and secret tools.")
    parser.add_argument("--phishing-training", action="store_true",
                        help="Phishing-recognition training scenarios "
                             "for yourself; nothing is sent to anyone.")
    parser.add_argument("--secret-scan-plus", metavar="PATH",
                        help="Strengthened local secret scan: extra "
                             "providers plus high-entropy strings, "
                             "masked results.")
    parser.add_argument("--lan-analysis", metavar="SUBNET",
                        help="Analyse YOUR private LAN (RFC1918, max "
                             "/24): hosts, open ports, weak services."
                             + pentest_legal)
    parser.add_argument("--pentest-report", metavar="URL",
                        help="Combined self-test report for YOUR site "
                             "with severities, fixes and Markdown."
                             + pentest_legal)
    parser.add_argument("--version", action="version",
                        version=f"NEXUS-NET {__version__}")
    parser.add_argument("--signature", action="store_true", help="Display the project signature digest")
    args = parser.parse_args(argv)

    pentest_network = (args.port_scan or args.exposed_files
                       or args.site_grade or args.takeover_check
                       or args.lan_analysis or args.pentest_report)
    pentest_local = (args.password_audit or args.account_exposure
                     or args.phishing_training or args.secret_scan_plus)
    if pentest_network or pentest_local:
        if pentest_network and not args.i_own_this_target:
            parser.error(
                "Refusing: add --i-own-this-target to declare the "
                "target is yours or you have written permission to "
                "test it. Testing others' systems is prohibited.")
        try:
            if args.port_scan:
                _print(scan_ports(args.port_scan, ports=args.ports,
                                  timeout=max(0.2, args.timeout)))
            elif args.exposed_files:
                _print(exposed_files(args.exposed_files))
            elif args.site_grade:
                _print(site_grade(args.site_grade))
            elif args.takeover_check:
                _print(subdomain_takeover(args.takeover_check))
            elif args.lan_analysis:
                _print(lan_analysis(args.lan_analysis,
                                    timeout=max(0.1, args.timeout)))
            elif args.pentest_report:
                _print(pentest_report(args.pentest_report))
            elif args.password_audit:
                import getpass
                pw = getpass.getpass("Your password (hidden, local): ")
                _print(password_audit(pw, check_breach=args.check_breach))
            elif args.account_exposure:
                _print(account_exposure())
            elif args.phishing_training:
                _print(phishing_training())
            elif args.secret_scan_plus:
                _print(secret_scan_plus_path(args.secret_scan_plus))
        except ValueError as error:
            parser.error(str(error))
        return 0
    new_action = (args.secret_scan or args.secret_scan_text or args.decode
                  or args.email_check or args.subdomains
                  or args.encrypt_file or args.decrypt_file
                  or args.gen_password or args.gen_passphrase
                  or args.password_strength or args.wayback)
    if new_action:
        try:
            if args.secret_scan:
                _print(scan_secrets_path(args.secret_scan))
            elif args.secret_scan_text:
                import sys
                from nexus.new_tools import LEGAL_WARNING as _lw
                findings = scan_secrets_text(sys.stdin.read(), "<stdin>")
                _print({"tool": "secret-scan", "findings_count": len(findings),
                        "findings": findings, "legal_warning": _lw})
            elif args.decode:
                text = args.decode_text
                if text is None:
                    import sys
                    text = sys.stdin.read()
                _print(decode_tool(args.decode, text, key=args.decode_key))
            elif args.email_check:
                _print(check_email_registration(
                    args.email_check, timeout=args.search_timeout))
            elif args.subdomains:
                _print(find_subdomains(args.subdomains))
            elif args.encrypt_file:
                import getpass
                pw = getpass.getpass("Encryption password (hidden): ")
                if pw != getpass.getpass("Repeat password: "):
                    parser.error("Passwords do not match.")
                _print(encrypt_file_cli(args.encrypt_file, pw,
                                        output=args.output))
            elif args.decrypt_file:
                import getpass
                pw = getpass.getpass("Decryption password (hidden): ")
                _print(decrypt_file_cli(args.decrypt_file, pw,
                                        output=args.output))
            elif args.gen_password:
                _print(generate_password(length=args.password_length))
            elif args.gen_passphrase:
                _print(generate_password(passphrase=True,
                                         words=args.password_words))
            elif args.password_strength:
                import getpass
                from nexus.new_tools import LEGAL_WARNING as _lw
                pw = getpass.getpass("Your password (hidden, local only): ")
                _print({"tool": "password-strength",
                        **password_strength(pw), "legal_warning": _lw})
            elif args.wayback:
                _print(wayback_history(args.wayback))
        except ValueError as error:
            parser.error(str(error))
        return 0
    if args.username_search:
        try:
            _print(search_username(
                args.username_search,
                timeout=args.search_timeout,
                workers=args.search_workers))
        except ValueError as error:
            parser.error(str(error))
        return 0
    if args.image_info:
        try:
            _print(image_info(args.image_info, show_location=args.show_location))
        except ValueError as error:
            parser.error(str(error))
        return 0
    advanced_action = (
        args.photo_map or args.sun_check or args.ocr or args.c2pa
        or args.deep_metadata or args.geoclip or args.ai_hints
        or args.reverse_search)
    if advanced_action:
        try:
            if args.photo_map:
                _print(photo_timeline(args.photo_map,
                                      show_location=args.show_location))
            elif args.sun_check:
                _print(sun_check(args.sun_check,
                                 show_location=args.show_location,
                                 tz_offset_hours=args.tz_offset))
            elif args.ocr:
                _print(ocr_image(args.ocr, languages=args.ocr_lang))
            elif args.c2pa:
                _print(c2pa_detect(args.c2pa))
            elif args.deep_metadata:
                _print(deep_metadata(args.deep_metadata,
                                     show_location=args.show_location))
            elif args.geoclip:
                _print(geoclip_guess(args.geoclip))
            elif args.ai_hints:
                _print(ai_image_hints(args.ai_hints))
            elif args.reverse_search:
                _print(reverse_search_links())
        except ValueError as error:
            parser.error(str(error))
        return 0
    extra_action = (
        args.strip_image or args.detect_edit or args.media_info
        or args.doc_info or args.sha256 or args.url_check
        or args.ip_info is not None or args.pwned_check
        or args.site_check or args.email_headers)
    if extra_action:
        # Every result JSON carries the bilingual legal_warning field,
        # and each flag's --help text states the terms up front.
        try:
            if args.strip_image:
                _print(strip_image_metadata(args.strip_image,
                                            output=args.output))
            elif args.detect_edit:
                _print(detect_image_edit(args.detect_edit))
            elif args.media_info:
                _print(media_info(args.media_info,
                                  show_location=args.show_location))
            elif args.doc_info:
                _print(document_info(args.doc_info))
            elif args.sha256:
                if args.compare:
                    _print(compare_files(args.sha256, args.compare))
                else:
                    _print({**sha256_file(args.sha256),
                            "legal_warning": LEGAL_WARNING})
            elif args.url_check:
                _print(check_url(args.url_check,
                                 follow=args.follow_redirects))
            elif args.ip_info is not None:
                _print(ip_info(args.ip_info or None))
            elif args.pwned_check:
                import getpass

                password = getpass.getpass(
                    "Your own password (hidden, not stored): ")
                _print(pwned_password(password))
            elif args.site_check:
                _print(site_check(args.site_check))
            elif args.email_headers:
                if args.email_headers == "-":
                    import sys

                    text = sys.stdin.read()
                else:
                    from pathlib import Path

                    header_path = Path(args.email_headers).expanduser()
                    if not header_path.is_file():
                        raise ValueError(
                            f"File not found: {args.email_headers}")
                    text = header_path.read_text(
                        encoding="utf-8", errors="replace")
                _print(email_headers(text))
        except ValueError as error:
            parser.error(str(error))
        return 0
    if args.signature:
        print(get_signature())
        return 0
    try:
        if args.ipv6:
            _print(ipv6_info(args.ipv6))
            return 0
        if args.merge:
            _print(merge_subnets([item.strip() for item in args.merge.split(",") if item.strip()]))
            return 0
        if args.mac:
            _print(mac_vendor(args.mac))
            return 0
        if args.wol:
            _print(wake_on_lan(args.wol, broadcast=args.broadcast))
            return 0
        if args.latency:
            host, _, port = args.latency.rpartition(":")
            if not host or not port.isdigit():
                parser.error("--latency must look like 192.168.1.1:443")
            _print(measure_latency(host, int(port), timeout=max(0.05, args.timeout)))
            return 0
        if not args.subnet:
            parser.print_help()
            return 0
        ports = args.ports or PORT_PROFILES[args.profile or "basic"]
        if args.split is not None:
            _print(split_subnet(args.subnet, args.split))
        elif args.vlsm:
            counts = [int(item) for item in args.vlsm.split(",") if item.strip()]
            _print(vlsm_plan(args.subnet, counts))
        elif args.info:
            _print(subnet_info(args.subnet))
        elif args.report:
            _print(full_report(
                args.subnet, ports=ports, timeout=max(0.05, args.timeout),
                workers=max(1, args.workers), include_hostnames=args.hostnames,
                include_banners=args.banners,
            ))
        else:
            results = discover_hosts(
                args.subnet, ports=ports, timeout=max(0.05, args.timeout),
                workers=max(1, args.workers), include_hostnames=args.hostnames,
            )
            if args.banners:
                from nexus.discovery import grab_banner
                for host in results:
                    host["banners"] = {
                        str(port): grab_banner(host["host"], port, max(0.05, args.timeout))
                        for port in host["open_ports"]
                    }
            if args.risk:
                _print({"hosts": results, **risk_report(results)})
            else:
                _print(results)
    except ValueError as error:
        parser.error(str(error))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
