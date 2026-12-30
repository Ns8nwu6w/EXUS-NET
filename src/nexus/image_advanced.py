"""Advanced image/location tools for NEXUS-NET (2.4.0).

Local-first and defensive. Photos are read on this machine only and are
never uploaded by this module. The only outward actions are links the
user chooses to open (reverse image search) or optional local programs
the user installed (ExifTool, Tesseract OCR, GeoCLIP).

Honest limits, stated in every result where relevant:
- C2PA: presence/structure detection only, no cryptographic trust
  verification of the manifest signature or certificate chain.
- AI-generated hints: indicators with a probability wording, never proof.
- GeoCLIP: a model guess, never evidence of where a photo was taken.
- Sun/shadow: astronomy from the stated time/place; EXIF clocks can be
  wrong, and shadows also depend on terrain and objects.
"""

from __future__ import annotations

import math
import re
import shutil
import struct
import subprocess
import xml.etree.ElementTree as ET
import zlib
from datetime import datetime, timedelta, timezone
from pathlib import Path

from nexus.extra_tools import LEGAL_WARNING
from nexus.image_info import image_info

ADVANCED_LEGAL_WARNING = LEGAL_WARNING + (
    " Advanced tools: map tiles, reverse-search sites and any model or "
    "OCR download happen only by your explicit action and are disclosed "
    "beforehand; location guesses (e.g. GeoCLIP) are not evidence. / "
    "الأدوات المتقدمة: بلاطات الخريطة ومواقع البحث العكسي وأي تنزيل "
    "لنموذج أو بيانات لغة لا تحدث إلا بفعل صريح منك وبعد إفصاح مسبق، "
    "وتخمينات الموقع (مثل GeoCLIP) ليست دليلًا."
)


def _warn(result: dict) -> dict:
    result.setdefault("legal_warning", ADVANCED_LEGAL_WARNING)
    return result


def _read(path: str) -> tuple[Path, bytes]:
    file_path = Path(path).expanduser()
    if not file_path.is_file():
        raise ValueError(f"File not found: {path}")
    data = file_path.read_bytes()
    if not data:
        raise ValueError(f"File is empty: {path}")
    return file_path, data


# ---------------------------------------------------------------------------
# Shared container parsing (JPEG segments / PNG chunks)
# ---------------------------------------------------------------------------

def jpeg_segments(data: bytes) -> list[tuple[int, bytes]]:
    """Return [(marker, payload)] for JPEG header segments (before SOS)."""
    segments: list[tuple[int, bytes]] = []
    if data[:2] != b"\xff\xd8":
        return segments
    pos = 2
    while pos + 4 <= len(data):
        if data[pos] != 0xFF:
            break
        marker = data[pos + 1]
        if marker == 0xDA:  # start of scan
            break
        if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
            pos += 2
            continue
        (length,) = struct.unpack_from(">H", data, pos + 2)
        if length < 2:
            break
        segments.append((marker, data[pos + 4: pos + 2 + length]))
        pos += 2 + length
    return segments


def png_chunks(data: bytes) -> list[tuple[bytes, bytes]]:
    chunks: list[tuple[bytes, bytes]] = []
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        return chunks
    pos = 8
    while pos + 8 <= len(data):
        (length,) = struct.unpack_from(">I", data, pos)
        chunk_type = data[pos + 4: pos + 8]
        chunks.append((chunk_type, data[pos + 8: pos + 8 + length]))
        pos += 12 + length
    return chunks


def _png_texts(data: bytes) -> dict[str, str]:
    texts: dict[str, str] = {}
    for chunk_type, chunk in png_chunks(data):
        try:
            if chunk_type == b"tEXt" and b"\x00" in chunk:
                key, value = chunk.split(b"\x00", 1)
                texts[key.decode("latin-1")] = value.decode("latin-1", "replace")
            elif chunk_type == b"zTXt" and b"\x00" in chunk:
                key, rest = chunk.split(b"\x00", 1)
                texts[key.decode("latin-1")] = zlib.decompress(
                    rest[1:]).decode("utf-8", "replace")
            elif chunk_type == b"iTXt" and b"\x00" in chunk:
                parts = chunk.split(b"\x00", 5)
                if len(parts) == 6:
                    raw = parts[5]
                    if parts[1] == b"\x01":
                        raw = zlib.decompress(raw)
                    texts[parts[0].decode("latin-1")] = raw.decode(
                        "utf-8", "replace")
        except (zlib.error, UnicodeDecodeError):
            continue
    return texts


XMP_JPEG_ID = b"http://ns.adobe.com/xap/1.0/\x00"
XMP_EXT_ID = b"http://ns.adobe.com/xmp/extension/\x00"


def extract_xmp(data: bytes) -> str | None:
    """Return the XMP packet text from JPEG APP1 or PNG iTXt, if present."""
    for marker, payload in jpeg_segments(data):
        if marker == 0xE1 and payload.startswith(XMP_JPEG_ID):
            return payload[len(XMP_JPEG_ID):].decode("utf-8", "replace")
    texts = _png_texts(data)
    for key, value in texts.items():
        if "XML:com.adobe.xmp" in key:
            return value
    # ISOBMFF / other containers: bounded scan for an xmpmeta packet.
    match = re.search(rb"<x:xmpmeta.*?</x:xmpmeta>", data[:2_000_000],
                      re.DOTALL)
    if match:
        return match.group(0).decode("utf-8", "replace")
    return None


def parse_xmp(xmp: str | None, show_location: bool = False) -> dict:
    """Flatten XMP properties to {prefix:name: value}; redact GPS by default."""
    if not xmp:
        return {}
    fields: dict[str, str] = {}
    try:
        root = ET.fromstring(xmp)
    except ET.ParseError:
        # Fall back to attribute scraping for slightly malformed packets.
        for name, value in re.findall(r'([\w-]+:[\w-]+)="([^"]*)"', xmp):
            fields[name] = value
        return _redact_gps(fields, show_location)
    for element in root.iter():
        for attr, value in element.attrib.items():
            name = _qname(attr)
            if name and not name.startswith("xmlns") and value:
                fields.setdefault(name, value)
        if element.text and element.text.strip() and len(element) == 0:
            name = _qname(element.tag)
            if name:
                fields.setdefault(name, element.text.strip())
    return _redact_gps(fields, show_location)


def _qname(tag: str) -> str:
    if tag.startswith("{"):
        uri, _, local = tag[1:].partition("}")
        prefix = {
            "http://purl.org/dc/elements/1.1/": "dc",
            "http://ns.adobe.com/xap/1.0/": "xmp",
            "http://ns.adobe.com/photoshop/1.0/": "photoshop",
            "http://iptc.org/std/Iptc4xmpCore/1.0/xmlns/": "Iptc4xmpCore",
            "http://ns.adobe.com/exif/1.0/": "exif",
            "http://ns.adobe.com/tiff/1.0/": "tiff",
            "http://ns.google.com/photos/1.0/panorama/": "GPano",
            "http://cipa.jp/exif/1.0/": "exifEX",
            "http://www.w3.org/1999/02/22-rdf-syntax-ns#": "rdf",
        }.get(uri)
        return f"{prefix}:{local}" if prefix else local
    return tag


def _redact_gps(fields: dict, show_location: bool) -> dict:
    if show_location:
        return fields
    out = {}
    for key, value in fields.items():
        if re.search(r"gps|latitude|longitude", key, re.IGNORECASE):
            out[key] = "[hidden — use --show-location / مخفي]"
        else:
            out[key] = value
    return out


# IPTC-IIM dataset names (record 2, the common application record).
IPTC_NAMES = {
    0: "RecordVersion", 3: "ObjectTypeReference", 5: "ObjectName",
    7: "EditStatus", 10: "Urgency", 12: "SubjectReference",
    15: "Category", 20: "SupplementalCategories", 22: "FixtureIdentifier",
    25: "Keywords", 26: "ContentLocationCode", 27: "ContentLocationName",
    30: "ReleaseDate", 35: "ReleaseTime", 37: "ExpirationDate",
    40: "SpecialInstructions", 42: "ActionAdvised", 45: "ReferenceService",
    55: "DateCreated", 60: "TimeCreated", 62: "DigitalCreationDate",
    63: "DigitalCreationTime", 65: "OriginatingProgram", 70: "ProgramVersion",
    75: "ObjectCycle", 80: "Byline", 85: "BylineTitle", 90: "City",
    92: "SubLocation", 95: "ProvinceState", 100: "CountryPrimaryLocationCode",
    101: "CountryPrimaryLocationName", 103: "OriginalTransmissionReference",
    105: "Headline", 110: "Credit", 115: "Source", 116: "CopyrightNotice",
    118: "Contact", 120: "CaptionAbstract", 122: "WriterEditor",
    125: "RasterizedCaption", 130: "ImageType", 131: "ImageOrientation",
    135: "LanguageIdentifier",
}


def extract_iptc(data: bytes) -> dict:
    """Parse IPTC-IIM from a JPEG Photoshop IRB (APP13) block."""
    iptc: dict[str, object] = {}
    for marker, payload in jpeg_segments(data):
        if marker != 0xED or not payload.startswith(b"Photoshop 3.0\x00"):
            continue
        pos = len(b"Photoshop 3.0\x00")
        if pos % 2:
            pos += 1
        while pos + 7 <= len(payload):
            if payload[pos:pos + 4] != b"8BIM":
                nxt = payload.find(b"8BIM", pos)
                if nxt < 0:
                    break
                pos = nxt
            (resource_id,) = struct.unpack_from(">H", payload, pos + 4)
            pos += 6
            name_len = payload[pos] if pos < len(payload) else 0
            pos += 1 + name_len
            if (name_len + 1) % 2:
                pos += 1
            if pos + 4 > len(payload):
                break
            (size,) = struct.unpack_from(">I", payload, pos)
            pos += 4
            block = payload[pos:pos + size]
            if resource_id == 0x0404:
                _parse_iptc_block(block, iptc)
            pos += size + (size % 2)
    return iptc


def _parse_iptc_block(block: bytes, iptc: dict) -> None:
    pos = 0
    while pos + 5 <= len(block):
        if block[pos] != 0x1C:
            pos += 1
            continue
        record, dataset = block[pos + 1], block[pos + 2]
        (length,) = struct.unpack_from(">H", block, pos + 3)
        pos += 5
        if length & 0x8000:  # extended length
            n = length & 0x7FFF
            length = int.from_bytes(block[pos:pos + n], "big")
            pos += n
        value = block[pos:pos + length]
        pos += length
        if record == 2:
            name = IPTC_NAMES.get(dataset, f"Dataset2:{dataset}")
            text = value.decode("utf-8", "replace").strip("\x00").strip()
            if name in iptc:
                prev = iptc[name]
                iptc[name] = prev + [text] if isinstance(prev, list) \
                    else [prev, text]
            else:
                iptc[name] = text


# ---------------------------------------------------------------------------
# 4) C2PA presence detection (honest: no cryptographic verification)
# ---------------------------------------------------------------------------

def c2pa_detect(path: str) -> dict:
    file_path, data = _read(path)
    evidence: list[str] = []
    manifest_labels: list[str] = []
    # JPEG: APP11 (0xEB) JUMBF boxes carrying C2PA manifests.
    for marker, payload in jpeg_segments(data):
        if marker == 0xEB:
            evidence.append("JPEG APP11 segment (JUMBF container)")
            if b"c2pa" in payload:
                evidence.append("APP11 payload mentions 'c2pa'")
        if marker == 0xE1 and b"c2pa" in payload.lower():
            evidence.append("APP1/XMP mentions c2pa (assertion reference)")
    # PNG: caBX chunk holds the JUMBF/C2PA manifest store.
    for chunk_type, chunk in png_chunks(data):
        if chunk_type == b"caBX":
            evidence.append("PNG caBX chunk (C2PA manifest store)")
        if chunk_type in (b"tEXt", b"iTXt", b"zTXt") and b"c2pa" in chunk:
            evidence.append("PNG text chunk mentions c2pa")
    # ISOBMFF (MP4/MOV/HEIC/AVIF): uuid box with C2PA UUID, or c2pa box.
    if data[4:8] == b"ftyp":
        if b"c2pa" in data[:5_000_000]:
            evidence.append("ISOBMFF box/uuid mentions 'c2pa'")
    # Manifest labels inside JUMBF are readable strings like
    # 'c2pa.assertions', 'c2pa.claim', 'c2pa.signature'.
    for label in sorted(set(re.findall(
            rb"c2pa\.[a-zA-Z0-9_.-]{2,60}", data[:10_000_000]))):
        text = label.decode("ascii", "replace").rstrip(".")
        if text not in manifest_labels:
            manifest_labels.append(text)
    present = bool(evidence)
    return _warn({
        "file": file_path.name,
        "c2pa_present": present,
        "evidence": evidence,
        "manifest_labels_found": manifest_labels[:30],
        "cryptographic_verification": "not_performed",
        "limit": (
            "Presence/structure detection only: the manifest signature, "
            "certificate chain and ingredient hashes were NOT "
            "cryptographically verified, so a present manifest is not "
            "proof of authenticity and an absent one is not proof of "
            "manipulation (many tools strip it). Verify with a full "
            "C2PA validator (e.g. c2patool / verify.contentauthenticity."
            "org) before relying on it. / كشف وجود وبنية فقط دون تحقق "
            "تشفيري من التوقيع أو الشهادات أو البصمات، فوجود البيان "
            "ليس إثبات أصالة وغيابه ليس إثبات تلاعب."
        ),
    })


# ---------------------------------------------------------------------------
# 5) Deep metadata: XMP / IPTC / maker notes / ICC / ExifTool if installed
# ---------------------------------------------------------------------------

def _maker_note_info(exif: dict) -> dict:
    note = exif.get("MakerNote")
    if note is None:
        return {"present": False}
    info: dict = {"present": True}
    if isinstance(note, dict) and "bytes" in note:
        info["size_bytes"] = note["bytes"]
    elif isinstance(note, str):
        info["header"] = note[:40]
    make = str(exif.get("Make") or "")
    info["vendor"] = make or None
    info["limit"] = (
        "Maker notes are vendor-proprietary binary; only presence/size "
        "is reported here. Full decoding needs ExifTool. / ملاحظات "
        "المصنّع ثنائية خاصة بالشركة، ويُبلَّغ هنا عن وجودها وحجمها "
        "فقط، وفكّها الكامل يحتاج ExifTool."
    )
    return info


def _icc_description(data: bytes) -> str | None:
    for marker, payload in jpeg_segments(data):
        if marker == 0xE2 and payload.startswith(b"ICC_PROFILE\x00"):
            profile = payload[14:]
            match = re.search(rb"desc.{4}(.{4})", profile, re.DOTALL)
            if match:
                (count,) = struct.unpack(">I", match.group(1))
                start = match.end()
                text = profile[start:start + max(0, count - 1)]
                return text.decode("utf-8", "replace").strip("\x00") or None
            return "ICC profile present (description unreadable)"
    for chunk_type, chunk in png_chunks(data):
        if chunk_type == b"iCCP":
            name = chunk.split(b"\x00", 1)[0]
            return name.decode("latin-1", "replace") or "ICC profile present"
    return None


def exiftool_info(path: str, show_location: bool = False) -> dict:
    """Run a locally installed ExifTool, or explain how to install it."""
    exe = shutil.which("exiftool")
    if not exe:
        return {
            "available": False,
            "install": (
                "ExifTool is not installed on this machine. Install it "
                "yourself, then re-run: Debian/Ubuntu: sudo apt install "
                "libimage-exiftool-perl · macOS: brew install exiftool · "
                "Windows: exiftool.org. Nothing was downloaded by this "
                "tool. / برنامج ExifTool غير مثبّت على هذا الجهاز، "
                "ثبّته بنفسك ثم أعد التشغيل، ولم تنزّل الأداة شيئًا."
            ),
        }
    try:
        proc = subprocess.run(
            [exe, "-j", "-G", "-a", "-s", "-s", "-s", "--", str(path)],
            capture_output=True, text=True, timeout=60, check=False)
        import json
        parsed = json.loads(proc.stdout or "[]")
        tags = parsed[0] if parsed else {}
    except Exception as error:  # pragma: no cover - depends on machine
        return {"available": True, "error": str(error)}
    if not show_location:
        tags = _redact_gps({str(k): v for k, v in tags.items()}, False)
    return {"available": True, "tags": tags}


def deep_metadata(path: str, show_location: bool = False,
                  use_exiftool: bool = True) -> dict:
    file_path, data = _read(path)
    info = image_info(path, show_location=show_location)
    xmp_text = extract_xmp(data)
    result = {
        "file": file_path.name,
        "format": info["format"],
        "xmp_present": xmp_text is not None,
        "xmp": parse_xmp(xmp_text, show_location=show_location),
        "iptc": extract_iptc(data),
        "maker_note": _maker_note_info(info.get("exif") or {}),
        "icc_profile": _icc_description(data),
        "png_text_chunks": {
            k: (v[:500] + "…" if len(v) > 500 else v)
            for k, v in _png_texts(data).items()
            if "XML:com.adobe.xmp" not in k
        },
        "gps": info.get("gps"),
        "limit": (
            "Built-in parsing covers JPEG/PNG XMP, IPTC-IIM, ICC name "
            "and maker-note presence. Proprietary maker-note fields, "
            "HEIC/AVIF internals and some vendor tags need ExifTool. / "
            "التحليل المدمج يغطي XMP وIPTC واسم ملف الألوان ووجود "
            "ملاحظات المصنّع في JPEG/PNG، وما عداها يحتاج ExifTool."
        ),
    }
    if use_exiftool:
        result["exiftool"] = exiftool_info(path, show_location=show_location)
    return _warn(result)


# ---------------------------------------------------------------------------
# 2) Sun position & shadow (NOAA solar calculation, pure stdlib)
# ---------------------------------------------------------------------------

def sun_position(latitude: float, longitude: float,
                 when: datetime) -> dict:
    """Solar azimuth/altitude for a place/time (when must be aware)."""
    if when.tzinfo is None:
        raise ValueError("datetime must include a timezone")
    utc = when.astimezone(timezone.utc)
    # Julian day / century
    jd = utc.timestamp() / 86400.0 + 2440587.5
    t = (jd - 2451545.0) / 36525.0
    geom_long = (280.46646 + t * (36000.76983 + 0.0003032 * t)) % 360
    geom_anom = 357.52911 + t * (35999.05029 - 0.0001537 * t)
    ecc = 0.016708634 - t * (0.000042037 + 0.0000001267 * t)
    rad = math.radians
    sun_eq_ctr = (
        math.sin(rad(geom_anom)) * (1.914602 - t * (0.004817 + 0.000014 * t))
        + math.sin(rad(2 * geom_anom)) * (0.019993 - 0.000101 * t)
        + math.sin(rad(3 * geom_anom)) * 0.000289)
    true_long = geom_long + sun_eq_ctr
    omega = 125.04 - 1934.136 * t
    app_long = true_long - 0.00569 - 0.00478 * math.sin(rad(omega))
    mean_obliq = 23 + (26 + (21.448 - t * (46.815 + t * (0.00059 - t * 0.001813))) / 60) / 60
    obliq_corr = mean_obliq + 0.00256 * math.cos(rad(omega))
    declination = math.degrees(math.asin(
        math.sin(rad(obliq_corr)) * math.sin(rad(app_long))))
    var_y = math.tan(rad(obliq_corr / 2)) ** 2
    eq_time = 4 * math.degrees(
        var_y * math.sin(2 * rad(geom_long))
        - 2 * ecc * math.sin(rad(geom_anom))
        + 4 * ecc * var_y * math.sin(rad(geom_anom)) * math.cos(2 * rad(geom_long))
        - 0.5 * var_y * var_y * math.sin(4 * rad(geom_long))
        - 1.25 * ecc * ecc * math.sin(2 * rad(geom_anom)))
    minutes = utc.hour * 60 + utc.minute + utc.second / 60
    true_solar_time = (minutes + eq_time + 4 * longitude) % 1440
    hour_angle = true_solar_time / 4 - 180
    if hour_angle < -180:
        hour_angle += 360
    lat_r, dec_r, ha_r = rad(latitude), rad(declination), rad(hour_angle)
    cos_zenith = (math.sin(lat_r) * math.sin(dec_r)
                  + math.cos(lat_r) * math.cos(dec_r) * math.cos(ha_r))
    zenith = math.degrees(math.acos(max(-1.0, min(1.0, cos_zenith))))
    altitude = 90 - zenith
    # Azimuth clockwise from north (NOAA formula).
    denom = math.cos(lat_r) * math.sin(rad(zenith))
    if abs(denom) < 1e-9:
        azimuth = 180.0 if hour_angle > 0 else 0.0
    else:
        cos_az = ((math.sin(lat_r) * math.cos(rad(zenith)) - math.sin(dec_r))
                  / denom)
        azimuth = math.degrees(math.acos(max(-1.0, min(1.0, cos_az))))
        if hour_angle > 0:
            azimuth = (azimuth + 180) % 360
        else:
            azimuth = (540 - azimuth) % 360
    # Sunrise/sunset (zenith 90.833°) in UTC minutes for this date.
    cos_ha = (math.cos(rad(90.833)) / (math.cos(lat_r) * math.cos(dec_r))
              - math.tan(lat_r) * math.tan(dec_r))
    sunrise = sunset = None
    if -1 <= cos_ha <= 1:
        ha_sunrise = math.degrees(math.acos(cos_ha))
        sunrise_min = 720 - 4 * (longitude + ha_sunrise) - eq_time
        sunset_min = 720 - 4 * (longitude - ha_sunrise) - eq_time
        base = utc.replace(hour=0, minute=0, second=0, microsecond=0)
        sunrise = (base + timedelta(minutes=sunrise_min)).isoformat()
        sunset = (base + timedelta(minutes=sunset_min)).isoformat()
    shadow_direction = (azimuth + 180) % 360
    shadow_ratio = (1 / math.tan(rad(altitude))) if altitude > 0.5 else None
    return {
        "latitude": latitude, "longitude": longitude,
        "datetime_utc": utc.isoformat(),
        "sun_altitude_deg": round(altitude, 2),
        "sun_azimuth_deg_from_north": round(azimuth, 2),
        "shadow_direction_deg_from_north": round(shadow_direction, 2),
        "shadow_length_per_object_height": (
            round(shadow_ratio, 2) if shadow_ratio else None),
        "is_daylight": altitude > -0.833,
        "sunrise_utc": sunrise, "sunset_utc": sunset,
        "declination_deg": round(declination, 2),
    }


def _parse_exif_datetime(value) -> datetime | None:
    if not value:
        return None
    text = str(value).strip()
    for fmt in ("%Y:%m:%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(text[:19], fmt)
        except ValueError:
            continue
    return None


def sun_check(path: str, show_location: bool = False,
              tz_offset_hours: float | None = None) -> dict:
    """Sun/shadow check from a photo's GPS + EXIF time (location gated)."""
    info = image_info(path, show_location=show_location)
    gps = info.get("gps")
    taken = _parse_exif_datetime(
        (info.get("summary") or {}).get("date_time_original"))
    if not gps or gps.get("hidden"):
        return _warn({
            "file": info["file"], "status": "location_hidden_or_absent",
            "note": (
                "GPS is absent or hidden. Re-run with --show-location "
                "only for your own photo / with explicit permission. / "
                "الموقع غائب أو مخفي، وأعد التشغيل مع إظهار الموقع "
                "لصورتك أو بإذن صريح فقط."),
            "photo_datetime_exif": taken.isoformat() if taken else None,
        })
    if taken is None:
        return _warn({
            "file": info["file"], "status": "no_photo_datetime",
            "note": "No EXIF date/time, so no sun check is possible. / "
                    "لا يوجد تاريخ ووقت في البيانات، فلا يمكن فحص الشمس.",
        })
    offset = tz_offset_hours
    if offset is None:
        offset_raw = (info.get("exif") or {}).get("OffsetTimeOriginal")
        match = re.match(r"([+-])(\d{2}):(\d{2})", str(offset_raw or ""))
        if match:
            offset = (int(match.group(2)) + int(match.group(3)) / 60) * (
                1 if match.group(1) == "+" else -1)
    assumed = offset is None
    if assumed:
        # Solar-time approximation from longitude; stated honestly.
        offset = round(gps["longitude"] / 15 * 2) / 2
    aware = taken.replace(tzinfo=timezone(timedelta(hours=offset)))
    sun = sun_position(gps["latitude"], gps["longitude"], aware)
    verdict = (
        "Sun is above the horizon at the stated time/place."
        if sun["is_daylight"] else
        "Sun is BELOW the horizon at the stated time/place — a bright "
        "daylight scene would contradict the EXIF time/place (clock or "
        "GPS may simply be wrong).")
    return _warn({
        "file": info["file"], "status": "ok",
        "photo_datetime_exif": taken.isoformat(),
        "timezone_offset_hours_used": offset,
        "timezone_assumed_from_longitude": assumed,
        "sun": sun, "verdict_en": verdict,
        "limit": (
            "Astronomy only: it checks whether the claimed time/place "
            "fits the sun, not what shadows in the pixels actually do. "
            "EXIF clocks are often wrong and GPS can be edited. / "
            "حساب فلكي فقط يتحقق من توافق الوقت والمكان المذكورين مع "
            "الشمس، وساعة الكاميرا قد تكون خاطئة والموقع قابلًا للتحرير."),
    })


# ---------------------------------------------------------------------------
# 1) Multi-photo timeline / path (CLI side; the map itself is on the web)
# ---------------------------------------------------------------------------

def _haversine_m(lat1, lon1, lat2, lon2) -> float:
    rad = math.radians
    dlat, dlon = rad(lat2 - lat1), rad(lon2 - lon1)
    a = (math.sin(dlat / 2) ** 2
         + math.cos(rad(lat1)) * math.cos(rad(lat2)) * math.sin(dlon / 2) ** 2)
    return 6371000 * 2 * math.asin(math.sqrt(a))


def photo_timeline(paths: list[str], show_location: bool = False) -> dict:
    entries = []
    for path in paths:
        info = image_info(path, show_location=show_location)
        gps = info.get("gps") or {}
        taken = _parse_exif_datetime(
            (info.get("summary") or {}).get("date_time_original"))
        entry = {
            "file": info["file"],
            "datetime_exif": taken.isoformat() if taken else None,
            "has_gps": bool(gps),
        }
        if show_location and gps and not gps.get("hidden"):
            entry["latitude"] = gps["latitude"]
            entry["longitude"] = gps["longitude"]
        entries.append(entry)
    entries.sort(key=lambda e: e["datetime_exif"] or "9999")
    legs = []
    total_m = 0.0
    located = [e for e in entries if "latitude" in e]
    for prev, cur in zip(located, located[1:]):
        dist = _haversine_m(prev["latitude"], prev["longitude"],
                            cur["latitude"], cur["longitude"])
        total_m += dist
        leg = {"from": prev["file"], "to": cur["file"],
               "distance_m": round(dist, 1)}
        if prev["datetime_exif"] and cur["datetime_exif"]:
            seconds = (datetime.fromisoformat(cur["datetime_exif"])
                       - datetime.fromisoformat(prev["datetime_exif"])
                       ).total_seconds()
            leg["elapsed_seconds"] = seconds
            if seconds > 0:
                leg["avg_speed_kmh"] = round(dist / seconds * 3.6, 1)
        legs.append(leg)
    result = {
        "photos": entries,
        "located_count": len(located),
        "legs": legs,
        "total_path_m": round(total_m, 1) if located else None,
        "note": (
            "Timeline/path from EXIF GPS+time only; edited or missing "
            "metadata makes legs meaningless. The interactive map is in "
            "the web version. / خط زمني ومسار من بيانات GPS والوقت "
            "فقط، والخريطة التفاعلية في نسخة الويب."),
    }
    if not show_location:
        result["location_hidden"] = True
    return _warn(result)


# ---------------------------------------------------------------------------
# 3) OCR via a locally installed Tesseract (web uses lazy-loaded Tesseract.js)
# ---------------------------------------------------------------------------

def ocr_image(path: str, languages: str = "ara+eng") -> dict:
    file_path, _ = _read(path)
    exe = shutil.which("tesseract")
    if not exe:
        return _warn({
            "file": file_path.name, "status": "tesseract_not_installed",
            "install": (
                "Tesseract OCR is not installed on this machine and "
                "nothing was downloaded. Install it yourself: "
                "Debian/Ubuntu: sudo apt install tesseract-ocr "
                "tesseract-ocr-ara · macOS: brew install tesseract "
                "tesseract-lang · Windows: github.com/UB-Mannheim/"
                "tesseract. The web version can lazy-load Tesseract.js "
                "after your explicit consent instead. / محرك OCR غير "
                "مثبّت ولم يُنزَّل شيء، ثبّته بنفسك أو استخدم نسخة "
                "الويب بعد موافقة صريحة على التحميل."),
        })
    proc = subprocess.run(
        [exe, str(file_path), "stdout", "-l", languages],
        capture_output=True, text=True, timeout=180, check=False)
    if proc.returncode != 0:
        return _warn({
            "file": file_path.name, "status": "ocr_failed",
            "error": (proc.stderr or "").strip()[:500],
            "note": "A missing language pack is the usual cause "
                    "(install tesseract-ocr-ara for Arabic). / السبب "
                    "المعتاد غياب حزمة اللغة.",
        })
    return _warn({
        "file": file_path.name, "status": "ok", "languages": languages,
        "text": proc.stdout.strip(),
        "limit": (
            "OCR makes mistakes, especially on handwriting, low "
            "contrast and Arabic diacritics; verify important text. / "
            "التعرف الضوئي يخطئ، خاصة في الخط اليدوي وضعف التباين "
            "والتشكيل العربي، فتحقق من النص المهم."),
    })


# ---------------------------------------------------------------------------
# 6) GeoCLIP (optional, heavy; strict guess-not-evidence wording)
# ---------------------------------------------------------------------------

GEOCLIP_WARNING = (
    "GeoCLIP output is a statistical GUESS from image content, not "
    "evidence of where a photo was taken. It is often wrong by "
    "hundreds of kilometres, especially indoors or for generic scenes. "
    "Never use it to track or accuse anyone. / نتيجة GeoCLIP تخمين "
    "إحصائي من محتوى الصورة وليست دليلًا على مكان التقاطها، وكثيرًا "
    "ما تخطئ بمئات الكيلومترات، فلا تستخدمها لتتبع أحد أو اتهامه."
)


def geoclip_guess(path: str, top_k: int = 5) -> dict:
    file_path, _ = _read(path)
    try:
        from geoclip import GeoCLIP  # type: ignore
    except ImportError:
        return _warn({
            "file": file_path.name, "status": "geoclip_not_installed",
            "warning": GEOCLIP_WARNING,
            "install": (
                "GeoCLIP is not installed (it needs PyTorch and model "
                "weights — several GB — so this tool never downloads "
                "it for you). To enable it yourself in a virtualenv: "
                "pip install geoclip  (pulls torch + transformers; "
                "first run downloads model weights from Hugging Face). "
                "Then re-run: nexus --geoclip photo.jpg. / GeoCLIP غير "
                "مثبّت لأنه يحتاج PyTorch وأوزان نموذج بعدة غيغابايت، "
                "ولا تنزّله الأداة عنك، وثبّته بنفسك إن أردت."),
        })
    try:  # pragma: no cover - only when the user installed GeoCLIP
        model = GeoCLIP()
        top_pred_gps, top_pred_prob = model.predict(str(file_path), top_k=top_k)
        guesses = [
            {"latitude": float(lat), "longitude": float(lon),
             "probability": float(prob)}
            for (lat, lon), prob in zip(top_pred_gps, top_pred_prob)
        ]
    except Exception as error:  # pragma: no cover
        return _warn({"file": file_path.name, "status": "geoclip_failed",
                      "error": str(error)[:500], "warning": GEOCLIP_WARNING})
    return _warn({
        "file": file_path.name, "status": "ok", "guesses": guesses,
        "warning": GEOCLIP_WARNING,
    })


# ---------------------------------------------------------------------------
# 7) AI-generated image indicators (probability, never proof)
# ---------------------------------------------------------------------------

_GENERATOR_MARKERS = [
    ("midjourney", "Midjourney"), ("dall-e", "DALL·E"), ("dalle", "DALL·E"),
    ("stable diffusion", "Stable Diffusion"), ("stablediffusion", "Stable Diffusion"),
    ("automatic1111", "AUTOMATIC1111 (Stable Diffusion)"),
    ("comfyui", "ComfyUI"), ("firefly", "Adobe Firefly"),
    ("imagen", "Google Imagen"), ("flux", "FLUX"),
    ("leonardo", "Leonardo AI"), ("ideogram", "Ideogram"),
    ("trainedalgorithmicmedia", "IPTC DigitalSourceType: trainedAlgorithmicMedia"),
    ("algorithmicmedia", "IPTC DigitalSourceType: algorithmicMedia"),
]


def ai_image_hints(path: str) -> dict:
    file_path, data = _read(path)
    info = image_info(path)
    exif = info.get("exif") or {}
    xmp = extract_xmp(data) or ""
    png_texts = _png_texts(data)
    haystack = " ".join([
        str(exif.get("Software") or ""), xmp,
        " ".join(f"{k} {v}" for k, v in png_texts.items()),
    ]).lower()
    hints: list[dict] = []

    def add(level: str, en: str, ar: str) -> None:
        hints.append({"level": level, "en": en, "ar": ar})

    for marker, name in _GENERATOR_MARKERS:
        if marker in haystack:
            add("strong",
                f"Metadata mentions {name} — a known AI generator marker.",
                f"تذكر البيانات الوصفية {name}، وهي علامة مولّد ذكاء اصطناعي معروف.")
    if "parameters" in {k.lower() for k in png_texts}:
        add("strong",
            "PNG 'parameters' text chunk — the prompt/settings block "
            "Stable Diffusion tools embed.",
            "يوجد نص parameters في PNG، وهو كتلة الإعدادات التي تضمّنها أدوات Stable Diffusion.")
    c2pa = c2pa_detect(path)
    if c2pa["c2pa_present"]:
        add("info",
            "C2PA manifest present — check its assertions with a full "
            "validator; generators and cameras both use C2PA.",
            "يوجد بيان C2PA، فتحقق من تأكيداته بمدقق كامل، فالمولّدات والكاميرات تستخدمه معًا.")
    if not exif.get("Make") and not exif.get("Model"):
        add("weak",
            "No camera Make/Model in EXIF — typical of generated or "
            "re-saved images; also true after messaging apps strip EXIF.",
            "لا اسم كاميرا ولا طراز في EXIF، وهو معتاد في الصور المولّدة أو المعاد حفظها، ويحدث أيضًا بعد حذف تطبيقات المراسلة للبيانات.")
    width, height = info.get("width"), info.get("height")
    if width and height and width % 64 == 0 and height % 64 == 0 \
            and max(width, height) <= 2048:
        add("weak",
            f"Dimensions {width}×{height} are multiples of 64 — common "
            "generator output sizes, but also common after resizing.",
            f"الأبعاد {width}×{height} من مضاعفات 64، وهي مقاسات معتادة لمخرجات المولّدات وللصور المعاد تحجيمها أيضًا.")
    strong = sum(1 for h in hints if h["level"] == "strong")
    weak = sum(1 for h in hints if h["level"] == "weak")
    if strong:
        assessment = "likely_ai_generated_metadata"
    elif weak >= 2:
        assessment = "some_indicators_inconclusive"
    else:
        assessment = "no_metadata_indicators"
    return _warn({
        "file": file_path.name, "assessment": assessment, "hints": hints,
        "limit": (
            "Metadata indicators only — a probability hint, NEVER "
            "proof. Generated images with stripped metadata show "
            "nothing here, and real photos can carry some of these "
            "signs. No pixel-level detector is run. / مؤشرات من "
            "البيانات الوصفية فقط، وهي احتمال لا إثبات أبدًا، فالصورة "
            "المولّدة بعد حذف بياناتها لا تظهر هنا، ولا يُجرى كشف على "
            "مستوى البكسلات."),
    })


# ---------------------------------------------------------------------------
# 8) Reverse image search links (user uploads there themselves; no auto-upload)
# ---------------------------------------------------------------------------

def reverse_search_links() -> dict:
    return _warn({
        "warning": (
            "Reverse search means UPLOADING the photo to Google/Yandex "
            "yourself — the image leaves your device, is processed by "
            "that company, and may be retained under its policy. This "
            "tool never uploads anything automatically; the links below "
            "only open the service, and you decide whether to upload. "
            "Only upload photos you own or may share. / البحث العكسي "
            "يعني رفع الصورة بنفسك إلى Google أو Yandex، فتغادر جهازك "
            "وتعالجها تلك الشركة وقد تحتفظ بها وفق سياستها، ولا ترفع "
            "الأداة شيئًا تلقائيًا، والروابط تفتح الخدمة فقط وأنت "
            "تقرر الرفع، ولا ترفع إلا صورًا تملكها أو يجوز لك مشاركتها."),
        "services": [
            {"name": "Google Lens",
             "url": "https://lens.google.com/upload"},
            {"name": "Yandex Images",
             "url": "https://yandex.com/images/search?rpt=imageview"},
            {"name": "TinEye",
             "url": "https://tineye.com/"},
        ],
    })
