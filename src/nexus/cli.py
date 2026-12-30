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
    parser.add_argument("--version", action="version",
                        version=f"NEXUS-NET {__version__}")
    parser.add_argument("--signature", action="store_true", help="Display the project signature digest")
    args = parser.parse_args(argv)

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
