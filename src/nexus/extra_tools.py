"""Extra defensive privacy/security tools for NEXUS-NET (2.4.0).

Everything here is defensive and local-first: files are read on this
machine only and are never uploaded. The only network calls are the
ones the user explicitly triggers (IP lookup, pwned-password range
query, URL redirect tracing, site TLS/header check), and each result
carries the legal warning below.

Use these tools only on files, accounts, links, messages, and sites
you own or have explicit permission to inspect. Tracking people or
violating anyone's privacy is prohibited.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import socket
import ssl
import struct
import urllib.request
import zipfile
from datetime import datetime, timezone
from email import policy
from email.parser import Parser
from email.utils import parseaddr
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse
import xml.etree.ElementTree as ET

LEGAL_WARNING = (
    "Legal notice: use these tools only on files, photos, videos, "
    "documents, passwords, links, messages, and sites you own or have "
    "explicit permission to inspect. You alone bear full legal "
    "responsibility for how you use the results; tracking people or "
    "violating anyone's privacy is prohibited. Files are processed "
    "locally on your machine and are never uploaded. The tool's author "
    "is not responsible for misuse. / "
    "تنبيه قانوني: استخدم هذه الأدوات فقط على ملفات وصور وفيديوهات "
    "ومستندات وكلمات مرور وروابط ورسائل ومواقع تملكها أو لديك إذن "
    "صريح بفحصها. المسؤولية القانونية كاملة عليك وحدك عن كيفية "
    "استخدام النتائج، ويُمنع تتبع الأشخاص أو انتهاك خصوصية أي شخص. "
    "تُعالج الملفات محليًا على جهازك ولا تُرفع إلى أي جهة. صاحب "
    "الأداة غير مسؤول عن أي إساءة استخدام."
)


def _with_warning(result: dict) -> dict:
    result.setdefault("legal_warning", LEGAL_WARNING)
    return result


def _read_file(path: str) -> tuple[Path, bytes]:
    file_path = Path(path).expanduser()
    if not file_path.is_file():
        raise ValueError(f"File not found: {path}")
    data = file_path.read_bytes()
    if not data:
        raise ValueError(f"File is empty: {path}")
    return file_path, data


# ---------------------------------------------------------------------------
# 1) Strip image metadata (JPEG APP1/APP13/COM, PNG eXIf/text chunks)
# ---------------------------------------------------------------------------

_JPEG_DROP = {0xE1: "APP1 (EXIF/XMP)", 0xED: "APP13 (Photoshop IRB)",
              0xFE: "COM (comment)"}
_PNG_DROP = {b"eXIf", b"tEXt", b"zTXt", b"iTXt"}


def _strip_jpeg(data: bytes) -> tuple[bytes, list[str]]:
    if data[:2] != b"\xff\xd8":
        raise ValueError("Not a JPEG file (missing SOI marker).")
    out = bytearray(data[:2])
    removed: list[str] = []
    pos = 2
    while pos + 4 <= len(data):
        if data[pos] != 0xFF:
            raise ValueError("Malformed JPEG segment structure.")
        marker = data[pos + 1]
        if marker == 0xDA:  # start of scan: copy the rest verbatim
            out += data[pos:]
            return bytes(out), removed
        if marker == 0xD9:  # EOI
            out += data[pos:pos + 2]
            return bytes(out), removed
        if marker == 0x01 or 0xD0 <= marker <= 0xD7:
            out += data[pos:pos + 2]
            pos += 2
            continue
        (length,) = struct.unpack_from(">H", data, pos + 2)
        if length < 2 or pos + 2 + length > len(data):
            raise ValueError("Malformed JPEG segment length.")
        if marker in _JPEG_DROP:
            removed.append(_JPEG_DROP[marker])
        else:
            out += data[pos:pos + 2 + length]
        pos += 2 + length
    raise ValueError("Truncated JPEG file (no scan data found).")


def _strip_png(data: bytes) -> tuple[bytes, list[str]]:
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError("Not a PNG file (missing PNG signature).")
    out = bytearray(data[:8])
    removed: list[str] = []
    pos = 8
    seen_iend = False
    while pos + 8 <= len(data):
        (length,) = struct.unpack_from(">I", data, pos)
        chunk_type = data[pos + 4:pos + 8]
        end = pos + 12 + length
        if end > len(data):
            raise ValueError("Truncated PNG chunk.")
        if chunk_type in _PNG_DROP:
            removed.append(chunk_type.decode("ascii"))
        else:
            out += data[pos:end]
        pos = end
        if chunk_type == b"IEND":
            seen_iend = True
            break
    if not seen_iend:
        raise ValueError("Truncated PNG file (no IEND chunk).")
    return bytes(out), removed


def strip_image_bytes(data: bytes) -> tuple[bytes, str, list[str]]:
    """Return (clean_bytes, format, removed_segment_names)."""
    if data[:2] == b"\xff\xd8":
        clean, removed = _strip_jpeg(data)
        return clean, "JPEG", removed
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        clean, removed = _strip_png(data)
        return clean, "PNG", removed
    raise ValueError("Only JPEG and PNG metadata stripping is supported.")


def verify_clean_image(data: bytes) -> dict:
    """Re-scan image bytes and report any metadata segments still present."""
    remaining: list[str] = []
    if data[:2] == b"\xff\xd8":
        pos = 2
        while pos + 4 <= len(data) and data[pos] == 0xFF:
            marker = data[pos + 1]
            if marker in (0xDA, 0xD9):
                break
            if marker == 0x01 or 0xD0 <= marker <= 0xD7:
                pos += 2
                continue
            (length,) = struct.unpack_from(">H", data, pos + 2)
            if marker in _JPEG_DROP:
                remaining.append(_JPEG_DROP[marker])
            pos += 2 + length
    elif data[:8] == b"\x89PNG\r\n\x1a\n":
        pos = 8
        while pos + 8 <= len(data):
            (length,) = struct.unpack_from(">I", data, pos)
            chunk_type = data[pos + 4:pos + 8]
            if chunk_type in _PNG_DROP:
                remaining.append(chunk_type.decode("ascii"))
            pos += 12 + length
            if chunk_type == b"IEND":
                break
    else:
        raise ValueError("Only JPEG and PNG verification is supported.")
    return {"clean": not remaining, "remaining_metadata_segments": remaining}


def strip_image_metadata(path: str, output: str | None = None) -> dict:
    """Write a metadata-free copy of a JPEG/PNG and verify it is clean.

    The original file is never modified. GPS/EXIF/XMP/Photoshop-IRB/
    comment segments (JPEG) and eXIf/text chunks (PNG) are removed;
    image pixel data is copied byte-for-byte (no re-encoding).
    """
    file_path, data = _read_file(path)
    clean, fmt, removed = strip_image_bytes(data)
    check = verify_clean_image(clean)
    if not check["clean"]:
        raise ValueError("Verification failed: metadata segments remain.")
    if output:
        out_path = Path(output).expanduser()
    else:
        out_path = file_path.with_name(
            f"{file_path.stem}-clean{file_path.suffix}")
    if out_path.resolve() == file_path.resolve():
        raise ValueError("Output must differ from the original file.")
    out_path.write_bytes(clean)
    return _with_warning({
        "file": file_path.name,
        "format": fmt,
        "output": str(out_path),
        "original_size_bytes": len(data),
        "clean_size_bytes": len(clean),
        "removed_segments": removed,
        "verification": check,
        "note": ("Pixel data copied without re-encoding; the original "
                 "file was not modified. Other metadata types not "
                 "listed here (e.g. JPEG APP0/APP2 ICC) are kept."),
    })


# ---------------------------------------------------------------------------
# 2) Image-edit heuristics (honest limits: hints, never proof)
# ---------------------------------------------------------------------------

_EDITOR_SOFTWARE = (
    "photoshop", "lightroom", "gimp", "snapseed", "picsart", "canva",
    "affinity", "pixelmator", "paint.net", "acdsee", "capture one",
    "darktable", "rawtherapee", "facetune", "airbrush", "meitu",
    "vsco", "instagram", "adobe",
)


def _parse_exif_datetime(value) -> datetime | None:
    if not isinstance(value, str):
        return None
    for fmt in ("%Y:%m:%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(value.strip()[:19], fmt)
        except ValueError:
            continue
    return None


def detect_image_edit(path: str) -> dict:
    """Heuristic hints that an image may have been edited.

    Honest limits: these are clues only. Editing software tags, date
    gaps, or a missing/stale thumbnail suggest post-processing, but
    their absence does NOT prove an image is original or unedited,
    and their presence does not prove the pixels were altered (a
    re-save or resize also leaves traces). No pixel-level forensics
    (e.g. error-level analysis) is performed.
    """
    from nexus.image_info import image_info

    file_path, data = _read_file(path)
    info = image_info(path, show_location=False)
    exif = info.get("exif", {})
    findings: list[dict] = []

    def add(level: str, en: str, ar: str) -> None:
        findings.append({"level": level, "finding_en": en, "finding_ar": ar})

    software = str(exif.get("Software") or "")
    if software:
        lowered = software.lower()
        if any(name in lowered for name in _EDITOR_SOFTWARE):
            add("strong",
                f"Software tag names an editor: {software!r}. The file "
                "was saved by editing software.",
                f"حقل البرنامج يسمي محررًا: {software!r}. حُفظ الملف "
                "ببرنامج تحرير.")
        else:
            add("info", f"Software tag present: {software!r}.",
                f"يوجد حقل برنامج: {software!r}.")

    # Raw segment scan (JPEG): Photoshop IRB / XMP / comments.
    if data[:2] == b"\xff\xd8":
        pos = 2
        while pos + 4 <= len(data) and data[pos] == 0xFF:
            marker = data[pos + 1]
            if marker in (0xDA, 0xD9):
                break
            if marker == 0x01 or 0xD0 <= marker <= 0xD7:
                pos += 2
                continue
            (length,) = struct.unpack_from(">H", data, pos + 2)
            segment = data[pos + 4:pos + 2 + length]
            if marker == 0xED:
                add("strong",
                    "Photoshop IRB block (APP13) present — saved by "
                    "Photoshop or compatible editor.",
                    "يوجد بلوك Photoshop IRB ‏(APP13) — حُفظ بفوتوشوب "
                    "أو محرر متوافق.")
            elif marker == 0xE1 and b"ns.adobe.com/xap" in segment[:64]:
                add("medium",
                    "XMP packet present (APP1) — metadata was written "
                    "by an editor/cataloguer (common after editing, "
                    "also after innocent tagging).",
                    "توجد حزمة XMP ‏(APP1) — كُتبت البيانات الوصفية "
                    "بمحرر أو مفهرس (شائع بعد التحرير، وأيضًا بعد "
                    "وسم بريء).")
            elif marker == 0xFE:
                add("info", "JPEG comment segment (COM) present.",
                    "يوجد تعليق JPEG ‏(COM).")
            pos += 2 + length

    original = _parse_exif_datetime(exif.get("DateTimeOriginal"))
    modified = _parse_exif_datetime(exif.get("DateTime"))
    digitized = _parse_exif_datetime(exif.get("DateTimeDigitized"))
    if original and modified and modified > original:
        gap = modified - original
        if gap.total_seconds() > 3600:
            add("medium",
                f"ModifyDate is {gap} after DateTimeOriginal — the "
                "file was re-saved well after capture.",
                f"تاريخ التعديل بعد تاريخ التصوير بمقدار {gap} — "
                "أُعيد حفظ الملف بعد الالتقاط بمدة.")
    if original and digitized and abs((digitized - original).total_seconds()) > 3600:
        add("medium",
            "DateTimeDigitized differs from DateTimeOriginal by over "
            "an hour, which is unusual for an untouched camera file.",
            "تاريخ الرقمنة يختلف عن تاريخ التصوير بأكثر من ساعة، "
            "وهو غير معتاد في ملف كاميرا لم يُمس.")
    if not exif:
        add("info",
            "No EXIF metadata at all. Messaging apps and editors often "
            "strip it; this alone proves nothing either way.",
            "لا توجد بيانات EXIF أصلًا. تطبيقات المراسلة والمحررات "
            "تحذفها غالبًا؛ وهذا وحده لا يثبت شيئًا في أي اتجاه.")
    elif not exif.get("Make") and not exif.get("Model"):
        add("weak",
            "EXIF exists but camera Make/Model are missing — possible "
            "re-save by software that dropped camera tags.",
            "يوجد EXIF لكن اسم الكاميرا وطرازها مفقودان — احتمال "
            "إعادة حفظ ببرنامج أسقط وسوم الكاميرا.")

    # Thumbnail presence (IFD1 JPEGInterchangeFormat) for JPEG EXIF.
    thumbnail = _jpeg_thumbnail_present(data)
    if thumbnail is True:
        add("info",
            "An EXIF thumbnail is embedded. (A stale thumbnail that "
            "differs from the main image is a classic edit clue; this "
            "tool does not compare pixels.)",
            "توجد مصغرة EXIF مضمّنة. (المصغرة القديمة المختلفة عن "
            "الصورة الرئيسة دليل تحرير كلاسيكي؛ هذه الأداة لا تقارن "
            "البكسلات.)")
    elif thumbnail is False and exif:
        add("weak",
            "EXIF present but no embedded thumbnail — many editors "
            "drop it on save (some cameras never write one).",
            "يوجد EXIF بلا مصغرة مضمّنة — محررات كثيرة تسقطها عند "
            "الحفظ (وبعض الكاميرات لا تكتبها أصلًا).")

    strong = sum(1 for f in findings if f["level"] == "strong")
    medium = sum(1 for f in findings if f["level"] == "medium")
    if strong or medium >= 2:
        verdict = "likely_edited_or_resaved"
    elif medium or any(f["level"] == "weak" for f in findings):
        verdict = "some_hints_inconclusive"
    else:
        verdict = "no_hints_found"
    return _with_warning({
        "file": file_path.name,
        "format": info.get("format"),
        "verdict": verdict,
        "findings": findings,
        "limits": (
            "Heuristics only — NOT proof. Absence of hints does not "
            "prove the image is original/unedited, and hints do not "
            "prove pixels were altered (resize/re-save/tagging leave "
            "similar traces). No pixel forensics (ELA etc.) is done. / "
            "هيورستك فقط — ليست إثباتًا. غياب المؤشرات لا يثبت أن "
            "الصورة أصلية، ووجودها لا يثبت تعديل البكسلات (تغيير "
            "الحجم أو إعادة الحفظ أو الوسم تترك آثارًا مشابهة). "
            "لا يُجرى تحليل جنائي للبكسلات."),
    })


def _jpeg_thumbnail_present(data: bytes) -> bool | None:
    """True/False if JPEG EXIF IFD1 thumbnail tag exists, else None."""
    if data[:2] != b"\xff\xd8":
        return None
    pos = 2
    tiff = None
    while pos + 4 <= len(data) and data[pos] == 0xFF:
        marker = data[pos + 1]
        if marker in (0xDA, 0xD9):
            break
        if marker == 0x01 or 0xD0 <= marker <= 0xD7:
            pos += 2
            continue
        (length,) = struct.unpack_from(">H", data, pos + 2)
        segment = data[pos + 4:pos + 2 + length]
        if marker == 0xE1 and segment[:6] == b"Exif\x00\x00":
            tiff = segment[6:]
            break
        pos += 2 + length
    if not tiff or len(tiff) < 8 or tiff[:2] not in (b"II", b"MM"):
        return None
    endian = "<" if tiff[:2] == b"II" else ">"
    try:
        (ifd0,) = struct.unpack_from(endian + "I", tiff, 4)
        (count,) = struct.unpack_from(endian + "H", tiff, ifd0)
        (next_ifd,) = struct.unpack_from(endian + "I", tiff,
                                         ifd0 + 2 + count * 12)
        if not next_ifd or next_ifd + 2 > len(tiff):
            return False
        (count1,) = struct.unpack_from(endian + "H", tiff, next_ifd)
        for i in range(count1):
            entry = next_ifd + 2 + i * 12
            if entry + 2 > len(tiff):
                break
            (tag,) = struct.unpack_from(endian + "H", tiff, entry)
            if tag in (0x0201, 0x0202):  # JPEGInterchangeFormat(/Length)
                return True
        return False
    except struct.error:
        return None


# ---------------------------------------------------------------------------
# 3) Media info: MP4/MOV (mvhd, ©xyz location) and MP3 (ID3)
# ---------------------------------------------------------------------------

_MAC_EPOCH = 2082844800  # seconds between 1904-01-01 and 1970-01-01
_ISO6709 = re.compile(
    r"([+-]\d{2,3}(?:\.\d+)?)([+-]\d{3}(?:\.\d+)?)([+-]\d+(?:\.\d+)?)?/?")


def _mp4_boxes(data: bytes, start: int, end: int):
    pos = start
    while pos + 8 <= end:
        (size,) = struct.unpack_from(">I", data, pos)
        box_type = data[pos + 4:pos + 8]
        header = 8
        if size == 1 and pos + 16 <= end:
            (size,) = struct.unpack_from(">Q", data, pos + 8)
            header = 16
        elif size == 0:
            size = end - pos
        if size < header or pos + size > end:
            break
        yield box_type, pos + header, pos + size
        pos += size


def _mac_time(value: int) -> str | None:
    if not value:
        return None
    try:
        return datetime.fromtimestamp(
            value - _MAC_EPOCH, tz=timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        return None


def _parse_mp4(data: bytes) -> dict:
    info: dict = {"tracks": []}
    location = None

    def walk(start: int, end: int, depth: int = 0) -> None:
        nonlocal location
        if depth > 8:
            return
        for box_type, body, box_end in _mp4_boxes(data, start, end):
            name = box_type.decode("latin-1")
            payload = data[body:box_end]
            if name == "mvhd" and len(payload) >= 20:
                version = payload[0]
                if version == 1 and len(payload) >= 32:
                    created, modified = struct.unpack_from(">QQ", payload, 4)
                    timescale, duration = struct.unpack_from(">IQ", payload, 20)
                else:
                    created, modified, timescale, duration = struct.unpack_from(
                        ">IIII", payload, 4)
                info["created_utc"] = _mac_time(created)
                info["modified_utc"] = _mac_time(modified)
                if timescale:
                    info["duration_s"] = round(duration / timescale, 3)
            elif name == "tkhd" and len(payload) >= 8:
                width, height = struct.unpack_from(">II", payload,
                                                   len(payload) - 8)
                if width or height:
                    info["tracks"].append({
                        "width": width >> 16, "height": height >> 16})
            elif name == "hdlr" and len(payload) >= 12:
                handler = payload[8:12].decode("latin-1")
                info.setdefault("handlers", []).append(
                    {"vide": "video", "soun": "audio", "text": "text",
                     "meta": "metadata"}.get(handler, handler))
            elif name in ("©xyz", "©too", "©nam", "©day", "©cmt",
                          "©wrt", "©gen", "desc", "ldes"):
                text = _ilst_text(payload)
                if name == "©xyz":
                    location = text
                elif text:
                    info.setdefault("tags", {})[name] = text
            elif name in ("moov", "trak", "mdia", "udta", "ilst",
                          "minf", "stbl", "edts", "dinf"):
                walk(body, box_end, depth + 1)
            elif name == "meta":
                walk(body + 4, box_end, depth + 1)  # version/flags first
            elif box_type[0:1] == b"\xa9" or name.startswith("©"):
                text = _ilst_text(payload)
                if text:
                    info.setdefault("tags", {})[name] = text

    walk(0, len(data))
    if location is None:  # fallback: raw ISO-6709 scan near a ©xyz marker
        marker = data.find(b"\xa9xyz")
        if marker >= 0:
            snippet = data[marker:marker + 128].decode("latin-1", "replace")
            match = _ISO6709.search(snippet)
            if match:
                location = match.group(0)
    if location:
        match = _ISO6709.search(location)
        if match:
            info["_location"] = {
                "latitude": float(match.group(1)),
                "longitude": float(match.group(2)),
                "altitude_m": float(match.group(3)) if match.group(3) else None,
                "raw": location.strip(),
            }
    if not info["tracks"]:
        del info["tracks"]
    return info


def _ilst_text(payload: bytes) -> str | None:
    """Extract text from an iTunes-style metadata item payload."""
    # ilst item: contains a 'data' box (type flags + locale + value).
    for box_type, body, box_end in _mp4_boxes(payload, 0, len(payload)):
        if box_type == b"data" and box_end - body > 8:
            raw = payload[body + 8:box_end]
            return raw.decode("utf-8", "replace").strip("\x00 ") or None
    text = payload.decode("utf-8", "replace").strip("\x00 ")
    printable = "".join(c for c in text if c.isprintable() or c in "+-./")
    return printable or None


_ID3_FRAMES = {
    "TIT2": "title", "TPE1": "artist", "TALB": "album", "TYER": "year",
    "TDRC": "date", "TCON": "genre", "TCOM": "composer", "TPE2": "album_artist",
    "TRCK": "track", "TPOS": "disc", "TENC": "encoded_by", "TSSE": "encoder",
    "TCOP": "copyright", "TPUB": "publisher", "TEXT": "lyricist",
}


def _decode_id3_text(raw: bytes) -> str:
    if not raw:
        return ""
    encoding, body = raw[0], raw[1:]
    codec = {0: "latin-1", 1: "utf-16", 2: "utf-16-be", 3: "utf-8"}.get(
        encoding, "utf-8")
    return body.decode(codec, "replace").strip("\x00 ").replace("\x00", "; ")


def _parse_mp3(data: bytes) -> dict:
    info: dict = {"tags": {}}
    if data[:3] == b"ID3" and len(data) >= 10:
        major = data[3]
        size = ((data[6] & 0x7F) << 21 | (data[7] & 0x7F) << 14
                | (data[8] & 0x7F) << 7 | (data[9] & 0x7F))
        info["id3_version"] = f"2.{major}.{data[4]}"
        pos, end = 10, min(10 + size, len(data))
        header = 6 if major == 2 else 10
        while pos + header <= end:
            if major == 2:
                frame_id = data[pos:pos + 3].decode("latin-1")
                frame_size = int.from_bytes(data[pos + 3:pos + 6], "big")
            else:
                frame_id = data[pos:pos + 4].decode("latin-1")
                raw_size = data[pos + 4:pos + 8]
                if major == 4:
                    frame_size = ((raw_size[0] & 0x7F) << 21
                                  | (raw_size[1] & 0x7F) << 14
                                  | (raw_size[2] & 0x7F) << 7
                                  | (raw_size[3] & 0x7F))
                else:
                    frame_size = int.from_bytes(raw_size, "big")
            if not frame_id.strip("\x00") or frame_size <= 0:
                break
            body = data[pos + header:pos + header + frame_size]
            if frame_id in _ID3_FRAMES:
                info["tags"][_ID3_FRAMES[frame_id]] = _decode_id3_text(body)
            elif frame_id == "COMM" and len(body) > 4:
                info["tags"]["comment"] = _decode_id3_text(
                    body[:1] + body[4:].split(b"\x00", 1)[-1]
                    if body[0] in (0, 3) else body)
            elif frame_id == "APIC":
                info["tags"]["cover_art"] = "present"
            elif frame_id.startswith("T"):
                info["tags"][frame_id] = _decode_id3_text(body)
            pos += header + frame_size
    if len(data) >= 128 and data[-128:-125] == b"TAG":
        tail = data[-128:]
        def field(start: int, stop: int) -> str:
            return tail[start:stop].decode("latin-1", "replace").strip("\x00 ")
        info["id3v1"] = {k: v for k, v in {
            "title": field(3, 33), "artist": field(33, 63),
            "album": field(63, 93), "year": field(93, 97),
            "comment": field(97, 127)}.items() if v}
    return info


def media_info(path: str, show_location: bool = False) -> dict:
    """Metadata for MP4/MOV video or MP3 audio, read locally.

    Any embedded location (MP4 ©xyz) stays hidden unless
    ``show_location`` is True (explicit consent to the legal terms).
    """
    file_path, data = _read_file(path)
    if data[4:8] == b"ftyp" or file_path.suffix.lower() in (
            ".mp4", ".mov", ".m4v", ".m4a"):
        fmt, parsed = "MP4/MOV", _parse_mp4(data)
    elif data[:3] == b"ID3" or data[:2] in (b"\xff\xfb", b"\xff\xf3",
                                             b"\xff\xf2") or \
            file_path.suffix.lower() == ".mp3":
        fmt, parsed = "MP3", _parse_mp3(data)
    else:
        raise ValueError(
            "Unsupported media file: only MP4/MOV and MP3 are parsed.")
    location = parsed.pop("_location", None)
    result = {"file": file_path.name, "format": fmt,
              "size_bytes": len(data), **parsed}
    if location:
        if show_location:
            lat, lon = location["latitude"], location["longitude"]
            result["location"] = {
                **location,
                "google_maps": ("https://www.google.com/maps/search/"
                                f"?api=1&query={lat},{lon}"),
                "openstreetmap": (f"https://www.openstreetmap.org/"
                                  f"?mlat={lat}&mlon={lon}#map=16/{lat}/{lon}"),
            }
        else:
            result["location"] = {
                "present": True, "hidden": True,
                "note": ("This file contains embedded location data "
                         "(©xyz), hidden by default. Re-run with "
                         "--show-location only if you own this file or "
                         "have explicit permission and accept full "
                         "legal responsibility."),
            }
    else:
        result["location"] = None
        result["location_note"] = "No embedded location found in this file."
    return _with_warning(result)


# ---------------------------------------------------------------------------
# 4) Document info: PDF (Info/XMP) and DOCX (core.xml/app.xml)
# ---------------------------------------------------------------------------

def _pdf_string(raw: bytes) -> str:
    raw = raw.strip()
    if raw.startswith(b"<") and raw.endswith(b">"):
        hex_text = re.sub(rb"\s+", b"", raw[1:-1])
        if len(hex_text) % 2:
            hex_text += b"0"
        try:
            decoded = bytes.fromhex(hex_text.decode("ascii"))
        except ValueError:
            return ""
        if decoded[:2] in (b"\xfe\xff", b"\xff\xfe"):
            return decoded.decode("utf-16", "replace").strip()
        return decoded.decode("latin-1", "replace").strip()
    if raw.startswith(b"(") and raw.endswith(b")"):
        body = raw[1:-1]
        body = (body.replace(b"\\(", b"(").replace(b"\\)", b")")
                .replace(b"\\\\", b"\\").replace(b"\\n", b"\n")
                .replace(b"\\r", b"").replace(b"\\t", b"\t"))
        if body[:2] in (b"\xfe\xff", b"\xff\xfe"):
            return body.decode("utf-16", "replace").strip()
        return body.decode("utf-8", "replace").strip()
    return raw.decode("latin-1", "replace").strip()


def _pdf_date(value: str) -> str:
    match = re.match(r"D:(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?",
                     value or "")
    if not match:
        return value
    year, month, day, hour, minute, second = (
        match.group(i) or "01" if i <= 3 else match.group(i) or "00"
        for i in range(1, 7))
    return f"{year}-{month}-{day}T{hour}:{minute}:{second}"


_PDF_INFO_KEYS = {
    b"Title": "title", b"Author": "author", b"Creator": "creator_tool",
    b"Producer": "producer", b"Subject": "subject", b"Keywords": "keywords",
    b"CreationDate": "created", b"ModDate": "modified",
    b"Trapped": "trapped",
}


def _parse_pdf(data: bytes) -> dict:
    info: dict = {}
    version = re.match(rb"%PDF-(\d+\.\d+)", data)
    if version:
        info["pdf_version"] = version.group(1).decode()
    info["encrypted"] = b"/Encrypt" in data
    info["pages_approx"] = len(re.findall(rb"/Type\s*/Page[^s]", data)) or None
    fields: dict = {}
    for key, name in _PDF_INFO_KEYS.items():
        pattern = (rb"/" + key + rb"\s*(\((?:\\.|[^()\\])*\)|<[0-9A-Fa-f\s]*>)")
        match = re.search(pattern, data)
        if match:
            value = _pdf_string(match.group(1))
            if value:
                fields[name] = (_pdf_date(value)
                                if name in ("created", "modified") else value)
    if fields:
        info["info_dictionary"] = fields
    xmp_match = re.search(rb"<x:xmpmeta.*?</x:xmpmeta>", data, re.S)
    if xmp_match:
        xmp = xmp_match.group(0).decode("utf-8", "replace")
        xmp_fields = {}
        patterns = {
            "creator_tool": r"<xmp:CreatorTool>([^<]+)</xmp:CreatorTool>",
            "created": r"<xmp:CreateDate>([^<]+)</xmp:CreateDate>",
            "modified": r"<xmp:ModifyDate>([^<]+)</xmp:ModifyDate>",
            "producer": r"<pdf:Producer>([^<]+)</pdf:Producer>",
            "title": r"<dc:title>.*?<rdf:li[^>]*>([^<]+)</rdf:li>",
            "author": r"<dc:creator>.*?<rdf:li[^>]*>([^<]+)</rdf:li>",
        }
        for name, pattern in patterns.items():
            found = re.search(pattern, xmp, re.S)
            if found:
                xmp_fields[name] = found.group(1).strip()
        # Attribute-style XMP (xmp:CreateDate="...").
        for name, attr in (("creator_tool", "xmp:CreatorTool"),
                           ("created", "xmp:CreateDate"),
                           ("modified", "xmp:ModifyDate"),
                           ("producer", "pdf:Producer")):
            if name not in xmp_fields:
                found = re.search(attr + r'="([^"]+)"', xmp)
                if found:
                    xmp_fields[name] = found.group(1).strip()
        if xmp_fields:
            info["xmp"] = xmp_fields
    info["note"] = (
        "Metadata in compressed object streams or encrypted PDFs may "
        "not be readable this way; 'not found' does not prove the "
        "metadata is absent.")
    return info


def _parse_docx(data: bytes, file_path: Path) -> dict:
    import io

    info: dict = {}
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise ValueError("Not a valid DOCX (ZIP) file.") from None
    names = set(archive.namelist())
    local = {"dc": "http://purl.org/dc/elements/1.1/",
             "cp": "http://schemas.openxmlformats.org/package/2006/metadata/core-properties",
             "dcterms": "http://purl.org/dc/terms/",
             "ep": "http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"}
    if "docProps/core.xml" in names:
        root = ET.fromstring(archive.read("docProps/core.xml"))
        mapping = {"title": "dc:title", "author": "dc:creator",
                   "last_modified_by": "cp:lastModifiedBy",
                   "created": "dcterms:created",
                   "modified": "dcterms:modified",
                   "keywords": "cp:keywords", "category": "cp:category",
                   "description": "dc:description",
                   "revision": "cp:revision", "version": "cp:version"}
        fields = {}
        for name, tag in mapping.items():
            element = root.find(tag, local)
            if element is not None and element.text:
                fields[name] = element.text.strip()
        if fields:
            info["core_properties"] = fields
    if "docProps/app.xml" in names:
        root = ET.fromstring(archive.read("docProps/app.xml"))
        mapping = {"application": "ep:Application", "company": "ep:Company",
                   "pages": "ep:Pages", "words": "ep:Words",
                   "characters": "ep:Characters"}
        fields = {}
        for name, tag in mapping.items():
            element = root.find(tag, local)
            if element is not None and element.text:
                fields[name] = element.text.strip()
        if fields:
            info["app_properties"] = fields
    if not info:
        info["note"] = "No docProps/core.xml or app.xml metadata found."
    return info


def document_info(path: str) -> dict:
    """Author/software/date metadata for a local PDF or DOCX file."""
    file_path, data = _read_file(path)
    if data[:5] == b"%PDF-":
        fmt, parsed = "PDF", _parse_pdf(data)
    elif data[:2] == b"PK":
        fmt, parsed = "DOCX", _parse_docx(data, file_path)
    else:
        raise ValueError("Unsupported document: only PDF and DOCX are parsed.")
    return _with_warning({"file": file_path.name, "format": fmt,
                          "size_bytes": len(data), **parsed})


# ---------------------------------------------------------------------------
# 5) SHA-256 of a file, and comparison of two files
# ---------------------------------------------------------------------------

def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str) -> dict:
    file_path = Path(path).expanduser()
    if not file_path.is_file():
        raise ValueError(f"File not found: {path}")
    digest = hashlib.sha256()
    size = 0
    with file_path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
            size += len(chunk)
    return {"file": file_path.name, "size_bytes": size,
            "sha256": digest.hexdigest()}


def compare_files(path_a: str, path_b: str) -> dict:
    first, second = sha256_file(path_a), sha256_file(path_b)
    return _with_warning({
        "file_a": first, "file_b": second,
        "identical": first["sha256"] == second["sha256"],
        "note": ("Identical SHA-256 means byte-for-byte identical "
                 "content (names/dates may still differ)."),
    })


# ---------------------------------------------------------------------------
# 6) URL check: tracking params, shorteners, punycode, IP, @ trick
# ---------------------------------------------------------------------------

TRACKING_PARAMS = {
    "fbclid", "gclid", "dclid", "gclsrc", "msclkid", "mc_cid", "mc_eid",
    "igshid", "igsh", "twclid", "yclid", "ysclid", "rb_clickid", "_ga",
    "_gl", "spm", "vero_id", "vero_conv", "wickedid", "oly_anon_id",
    "oly_enc_id", "s_cid", "ref_src", "ref_url", "si", "feature",
    "mkt_tok", "trk", "trkCampaign", "sc_campaign", "sc_channel",
    "sc_medium", "sc_source", "hmb_campaign", "hmb_medium", "hmb_source",
    "pk_campaign", "pk_kwd", "piwik_campaign", "piwik_kwd", "at_medium",
    "at_campaign", "guccounter", "guce_referrer", "guce_referrer_sig",
    "gbraid", "wbraid", "gad_source", "gad_medium", "gad_campaignid",
    "srsltid", "ttclid", "li_fat_id", "epik", "qclid", "rdt_cid",
}
TRACKING_PREFIXES = ("utm_", "pk_", "mtm_", "matomo_", "hsa_", "ad_")

SHORTENER_HOSTS = {
    "bit.ly", "t.co", "tinyurl.com", "goo.gl", "ow.ly", "is.gd", "v.gd",
    "buff.ly", "rb.gy", "cutt.ly", "shorturl.at", "qr.ae", "2u.pw",
    "s.id", "rebrand.ly", "bl.ink", "short.io", "t.ly", "tiny.cc",
    "lnkd.in", "dlvr.it", "ift.tt", "soo.gd", "clck.ru", "u.to",
    "shorten.tv", "x.co", "yourls.org", "migre.me", "shorte.st",
    "adf.ly", "bc.vc", "ouo.io", "exe.io", "za.gl", "gg.gg", "tr.im",
    "cli.gs", "qr.net", "trib.al", "flip.it", "hubs.ly", "bit.do",
    "mcaf.ee", "su.pr", "snip.ly", "po.st", "shar.es", "aka.ms",
    "go.microsoft.com", "aka.ms", "fb.me", "youtu.be", "amzn.to",
    "ebay.to", "w.wiki", "redd.it", "pin.it", "spoti.fi",
}


def _is_tracking_param(name: str) -> bool:
    lowered = name.lower()
    return lowered in TRACKING_PARAMS or lowered.startswith(TRACKING_PREFIXES)


def check_url(url: str, follow: bool = False, _fetcher=None) -> dict:
    """Analyse a link locally; never opens it unless ``follow`` is set.

    With ``follow=True`` (CLI only — browsers cannot read cross-origin
    redirect chains) each redirect hop is requested with HEAD/GET and
    listed, so a shortener's real destination is revealed without
    rendering the page. Only follow links you are authorised to probe.
    """
    raw = (url or "").strip()
    if not raw:
        raise ValueError("Empty URL.")
    assumed_scheme = False
    candidate = raw
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", candidate):
        candidate = "https://" + candidate
        assumed_scheme = True
    parsed = urlparse(candidate)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Not a valid http(s) URL: {url!r}")
    host = parsed.hostname.lower()
    warnings: list[dict] = []

    def warn(level: str, en: str, ar: str) -> None:
        warnings.append({"level": level, "warning_en": en, "warning_ar": ar})

    if assumed_scheme:
        warn("info", "No scheme given; https:// was assumed for analysis.",
             "لم يُعطَ مخطط؛ افترضنا https:// للتحليل.")
    if parsed.scheme == "http":
        warn("medium", "Plain http (not https): traffic is unencrypted.",
             "http عادي (ليس https): الحركة غير مشفرة.")
    if parsed.username or parsed.password:
        warn("high",
            f"@ trick: text before @ ({parsed.username!r}) is NOT the "
            f"site — the real host is {host!r}. Classic phishing disguise.",
            f"خدعة @: النص قبل @ ‏({parsed.username!r}) ليس الموقع — "
            f"المضيف الحقيقي {host!r}. تمويه تصيّد كلاسيكي.")
    is_ip = False
    try:
        ip = ipaddress.ip_address(host)
        is_ip = True
        warn("medium",
            f"Host is a raw IP address ({ip}) instead of a domain name — "
            "common in phishing/malware links; legitimate services "
            "rarely link this way.",
            f"المضيف عنوان IP خام ({ip}) بدل اسم نطاق — شائع في روابط "
            "التصيد والبرمجيات الخبيثة؛ الخدمات الشرعية نادرًا ما تربط هكذا.")
        if ip.is_private or ip.is_loopback or ip.is_link_local:
            warn("high",
                "IP is private/loopback/link-local — the link points "
                "inside a local network.",
                "الـIP خاص/محلي — الرابط يشير داخل شبكة محلية.")
    except ValueError:
        pass
    if "xn--" in host:
        decoded = host
        try:
            decoded = host.encode("ascii").decode("idna")
        except (UnicodeError, ValueError):
            pass
        warn("medium",
            f"Punycode host ({host}) decodes to {decoded!r} — check it "
            "is not a look-alike of a brand you trust (homograph attack).",
            f"مضيف Punycode ‏({host}) يفك إلى {decoded!r} — تأكد أنه "
            "ليس شبيهًا بعلامة تثق بها (هجوم الحروف المتشابهة).")
    registrable = ".".join(host.split(".")[-2:]) if not is_ip else host
    is_shortener = host in SHORTENER_HOSTS or registrable in SHORTENER_HOSTS
    if is_shortener:
        warn("medium",
            f"Known URL shortener ({host}): the real destination is "
            "hidden until the link is followed. In the browser it "
            "cannot be revealed (cross-origin limits); use the CLI "
            "--url-check --follow-redirects to trace it safely.",
            f"مختصر روابط معروف ({host}): الوجهة الحقيقية مخفية حتى "
            "يُتبع الرابط. في المتصفح لا يمكن كشفها (حدود النطاقات)؛ "
            "استخدم CLI ‏--url-check --follow-redirects لتتبعها بأمان.")
    labels = host.split(".")
    if not is_ip and len(labels) >= 5:
        warn("low",
            f"Many subdomains ({len(labels) - 2}) — sometimes used to "
            "bury the real domain; read the host right-to-left.",
            f"نطاقات فرعية كثيرة ({len(labels) - 2}) — تُستخدم أحيانًا "
            "لدفن النطاق الحقيقي؛ اقرأ المضيف من اليمين لليسار.")
    if parsed.port and parsed.port not in (80, 443):
        warn("low", f"Unusual port {parsed.port}.",
             f"منفذ غير معتاد {parsed.port}.")

    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    tracking = [name for name, _ in pairs if _is_tracking_param(name)]
    kept = [(n, v) for n, v in pairs if not _is_tracking_param(n)]
    clean = urlunparse((parsed.scheme, parsed.netloc.split("@")[-1],
                        parsed.path, "", urlencode(kept), ""))
    if tracking:
        warn("info",
            f"{len(tracking)} tracking parameter(s) found: "
            + ", ".join(sorted(set(tracking)))
            + ". The clean link below drops them.",
            f"وُجدت {len(tracking)} معاملة تتبع: "
            + ", ".join(sorted(set(tracking)))
            + ". الرابط النظيف أدناه يحذفها.")

    result = {
        "input": raw,
        "scheme": parsed.scheme,
        "host": host,
        "is_ip_host": is_ip,
        "is_shortener": is_shortener,
        "tracking_parameters": sorted(set(tracking)),
        "clean_url": clean,
        "warnings": warnings,
        "note": ("Analysis is local; the link was not opened. A clean "
                 "result does not guarantee the destination is safe."),
    }
    if follow:
        result["redirect_chain"] = _follow_redirects(candidate, _fetcher)
    return _with_warning(result)


def _fetch_head(url: str, timeout: float = 8.0) -> tuple[int, str | None]:
    """One HTTP request without following redirects; returns (status, Location)."""
    import http.client

    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Refusing to fetch non-http(s) URL: {url!r}")
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    conn_cls = (http.client.HTTPSConnection if parsed.scheme == "https"
                else http.client.HTTPConnection)
    conn = conn_cls(parsed.hostname, parsed.port, timeout=timeout)
    try:
        conn.request("HEAD", path, headers={
            "User-Agent": "NEXUS-NET/2.7.0 (+defensive link check)",
            "Accept": "*/*", "Connection": "close"})
        response = conn.getresponse()
        response.read(1024)
        return response.status, response.getheader("Location")
    finally:
        conn.close()


def _follow_redirects(url: str, fetcher=None, max_hops: int = 10) -> list[dict]:
    fetch = fetcher or _fetch_head
    chain: list[dict] = []
    current = url
    for _ in range(max_hops + 1):
        try:
            status, location = fetch(current)
        except Exception as error:  # network/TLS failure: report, stop
            chain.append({"url": current, "error": str(error)})
            break
        chain.append({"url": current, "status": status,
                      "location": location})
        if status in (301, 302, 303, 307, 308) and location:
            from urllib.parse import urljoin
            current = urljoin(current, location)
            continue
        break
    else:
        chain.append({"url": current,
                      "error": f"Stopped after {max_hops} redirects."})
    return chain


# ---------------------------------------------------------------------------
# 7) Approximate IP info via ipwho.is (explicit, disclosed network call)
# ---------------------------------------------------------------------------

def ip_info(ip: str | None = None, _opener=None) -> dict:
    """Approximate public-IP geolocation/ISP via https://ipwho.is.

    Disclosure: calling this sends the queried IP (and, as with any
    request, your own public IP) to ipwho.is. Results are approximate
    (usually city-level at best, often wrong with VPN/mobile IPs).
    Never use this to track people.
    """
    target = (ip or "").strip()
    if target:
        try:
            ipaddress.ip_address(target)
        except ValueError:
            raise ValueError(f"Not a valid IP address: {ip!r}") from None
    url = f"https://ipwho.is/{target}" if target else "https://ipwho.is/"
    opener = _opener or urllib.request.urlopen
    request = urllib.request.Request(
        url, headers={"User-Agent": "NEXUS-NET/2.7.0"})
    with opener(request, timeout=10) as response:
        payload = json.loads(response.read().decode("utf-8", "replace"))
    if not payload.get("success", True):
        raise ValueError(payload.get("message") or "ipwho.is lookup failed.")
    connection = payload.get("connection") or {}
    timezone_info = payload.get("timezone") or {}
    return _with_warning({
        "ip": payload.get("ip"),
        "type": payload.get("type"),
        "country": payload.get("country"),
        "region": payload.get("region"),
        "city": payload.get("city"),
        "latitude_approx": payload.get("latitude"),
        "longitude_approx": payload.get("longitude"),
        "isp": connection.get("isp"),
        "org": connection.get("org"),
        "asn": connection.get("asn"),
        "timezone": timezone_info.get("id"),
        "disclosure": (
            "The queried IP was sent to ipwho.is for this lookup (your "
            "own public IP is visible to that service, as with any "
            "request). Location is approximate — city-level at best "
            "and often wrong for VPN/mobile IPs. Never use this to "
            "track people. / أُرسل الـIP المستعلم عنه إلى ipwho.is "
            "(وعنوانك العام ظاهر لتلك الخدمة كما في أي طلب). الموقع "
            "تقريبي — على مستوى المدينة في أفضل حال وغالبًا خاطئ مع "
            "VPN أو الجوال. ممنوع استخدامه لتتبع الأشخاص."),
    })


# ---------------------------------------------------------------------------
# 8) Pwned-password check via HIBP k-anonymity (SHA-1 prefix only)
# ---------------------------------------------------------------------------

def pwned_password(password: str, _opener=None) -> dict:
    """Check YOUR OWN password against Have I Been Pwned.

    k-anonymity: only the first 5 hex chars of the SHA-1 hash are
    sent; the password and full hash never leave this machine, and
    nothing is stored. 'Not found' does not guarantee a password is
    strong or safe — use a unique passphrase + MFA regardless.
    """
    if not password:
        raise ValueError("Empty password.")
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    opener = _opener or urllib.request.urlopen
    request = urllib.request.Request(
        f"https://api.pwnedpasswords.com/range/{prefix}",
        headers={"User-Agent": "NEXUS-NET/2.7.0", "Add-Padding": "true"})
    with opener(request, timeout=10) as response:
        body = response.read().decode("utf-8", "replace")
    count = 0
    for line in body.splitlines():
        candidate, _, occurrences = line.partition(":")
        if candidate.strip().upper() == suffix:
            count = int(occurrences.strip() or 0)
            break
    return _with_warning({
        "pwned": count > 0,
        "occurrences": count,
        "note": (
            "Only the first 5 characters of the SHA-1 hash were sent "
            "to Have I Been Pwned (k-anonymity); the password itself "
            "never left this machine and nothing was stored. Check "
            "only your own passwords. Not found ≠ guaranteed safe: "
            "use a unique passphrase and MFA. / أُرسلت أول 5 خانات "
            "فقط من بصمة SHA-1 إلى Have I Been Pwned؛ كلمة المرور "
            "نفسها لم تغادر جهازك ولم يُحفظ شيء. افحص كلمات مرورك "
            "أنت فقط. عدم الوجود لا يعني أمانًا مضمونًا: استخدم "
            "عبارة مرور فريدة وتحققًا بخطوتين."),
    })


# ---------------------------------------------------------------------------
# 9) Site TLS certificate + security headers (full check; CLI only —
#    browsers cannot read certificates/headers cross-origin)
# ---------------------------------------------------------------------------

_SECURITY_HEADERS = {
    "strict-transport-security": ("HSTS", "Forces HTTPS; prevents downgrade."),
    "content-security-policy": ("CSP", "Limits script/resource origins (XSS defence)."),
    "x-frame-options": ("X-Frame-Options", "Clickjacking defence (or CSP frame-ancestors)."),
    "x-content-type-options": ("X-Content-Type-Options", "Stops MIME sniffing (nosniff)."),
    "referrer-policy": ("Referrer-Policy", "Controls referrer leakage."),
    "permissions-policy": ("Permissions-Policy", "Limits browser feature access."),
}


def grade_security_headers(headers: dict) -> dict:
    """Grade a {lowercase-name: value} header mapping."""
    present, missing = {}, []
    for name, (label, why) in _SECURITY_HEADERS.items():
        value = headers.get(name)
        if value:
            present[label] = {"value": value, "why": why}
        else:
            missing.append({"header": label, "why": why})
    csp = headers.get("content-security-policy", "")
    if "frame-ancestors" in csp and "X-Frame-Options" not in present:
        present["X-Frame-Options"] = {
            "value": "(via CSP frame-ancestors)",
            "why": _SECURITY_HEADERS["x-frame-options"][1]}
        missing = [m for m in missing if m["header"] != "X-Frame-Options"]
    return {"present": present, "missing": missing,
            "score": f"{len(present)}/{len(_SECURITY_HEADERS)}"}


def _cert_summary(cert: dict, verify_error: str | None) -> dict:
    def flatten(rdns) -> dict:
        out = {}
        for rdn in rdns or ():
            for key, value in rdn:
                out[key] = value
        return out

    summary = {
        "subject": flatten(cert.get("subject")),
        "issuer": flatten(cert.get("issuer")),
        "not_before": cert.get("notBefore"),
        "not_after": cert.get("notAfter"),
        "serial_number": cert.get("serialNumber"),
        "subject_alt_names": [value for kind, value in
                              cert.get("subjectAltName", ())
                              if kind == "DNS"],
        "verified": verify_error is None,
    }
    if verify_error:
        summary["verify_error"] = verify_error
    not_after = cert.get("notAfter")
    if not_after:
        try:
            expiry = datetime.strptime(
                not_after, "%b %d %H:%M:%S %Y %Z").replace(
                    tzinfo=timezone.utc)
            summary["days_until_expiry"] = (
                expiry - datetime.now(timezone.utc)).days
            summary["expired"] = summary["days_until_expiry"] < 0
        except ValueError:
            pass
    return summary


def site_check(host: str, timeout: float = 8.0) -> dict:
    """Full TLS + security-header check for a site you own/are allowed
    to test. (The web UI cannot do this: browsers do not expose
    certificates or response headers cross-origin.)"""
    target = (host or "").strip()
    parsed = urlparse(target if "://" in target else f"https://{target}")
    hostname = parsed.hostname
    if not hostname:
        raise ValueError(f"Not a valid host or URL: {host!r}")
    port = parsed.port or 443

    verify_error = None
    cert: dict = {}
    tls_version = cipher = None
    context = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as tls:
                cert = tls.getpeercert() or {}
                tls_version, cipher = tls.version(), tls.cipher()
    except ssl.SSLCertVerificationError as error:
        verify_error = str(error)
        insecure = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        insecure.check_hostname = False
        insecure.verify_mode = ssl.CERT_NONE
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with insecure.wrap_socket(sock, server_hostname=hostname) as tls:
                # getpeercert() is empty without verification; decode DER.
                der = tls.getpeercert(binary_form=True)
                tls_version, cipher = tls.version(), tls.cipher()
        cert = _decode_der_cert(der)

    headers: dict = {}
    status = None
    import http.client

    conn = http.client.HTTPSConnection(
        hostname, port, timeout=timeout,
        context=ssl._create_unverified_context())
    try:
        conn.request("GET", parsed.path or "/", headers={
            "User-Agent": "NEXUS-NET/2.7.0 (+defensive site check)",
            "Accept": "*/*", "Connection": "close"})
        response = conn.getresponse()
        status = response.status
        for name, value in response.getheaders():
            headers[name.lower()] = value
        response.read(4096)
    finally:
        conn.close()

    return _with_warning({
        "host": hostname,
        "port": port,
        "tls_version": tls_version,
        "cipher": cipher[0] if cipher else None,
        "certificate": _cert_summary(cert, verify_error),
        "http_status": status,
        "server_header": headers.get("server"),
        "security_headers": grade_security_headers(headers),
        "note": ("Check only sites you own or are authorised to test. "
                 "A good score here does not guarantee the site is "
                 "secure overall."),
    })


def _decode_der_cert(der: bytes | None) -> dict:
    if not der:
        return {}
    import tempfile, os

    pem = ssl.DER_cert_to_PEM_cert(der)
    with tempfile.NamedTemporaryFile(
            "w", suffix=".pem", delete=False) as handle:
        handle.write(pem)
        path = handle.name
    try:
        return ssl._ssl._test_decode_cert(path)  # noqa: SLF001
    except Exception:
        return {}
    finally:
        os.unlink(path)


# ---------------------------------------------------------------------------
# 10) Pasted email headers: From/Reply-To/Return-Path/SPF/DKIM/DMARC
# ---------------------------------------------------------------------------

def _header_domain(value: str | None) -> str | None:
    if not value:
        return None
    _, address = parseaddr(value)
    if "@" in address:
        return address.rsplit("@", 1)[1].strip().strip(">").lower() or None
    match = re.search(r"@([\w.-]+)", value)
    return match.group(1).lower() if match else None


def email_headers(text: str) -> dict:
    """Analyse headers of a message that was delivered to YOU.

    Authentication-Results (SPF/DKIM/DMARC) are only trustworthy when
    written by your own mail provider; a sender can forge a fake
    header block. Mismatched domains are warnings, not proof of
    phishing (mailing lists/forwarders legitimately differ).
    """
    if not text or not text.strip():
        raise ValueError("Empty email headers.")
    message = Parser(policy=policy.default).parsestr(text)
    fields = {}
    for name in ("From", "Reply-To", "Return-Path", "To", "Subject",
                 "Date", "Message-ID"):
        value = message.get(name)
        if value is not None:
            fields[name.lower().replace("-", "_")] = str(value).strip()
    domains = {name: _header_domain(fields.get(name))
               for name in ("from", "reply_to", "return_path")}
    message_id_domain = _header_domain(fields.get("message_id"))

    auth: dict = {}
    for header in message.get_all("Authentication-Results", []):
        for mechanism in ("spf", "dkim", "dmarc"):
            match = re.search(mechanism + r"\s*=\s*(\w+)", str(header), re.I)
            if match and mechanism not in auth:
                auth[mechanism] = match.group(1).lower()
    received_spf = message.get("Received-SPF")
    if received_spf and "spf" not in auth:
        match = re.match(r"\s*(\w+)", str(received_spf))
        if match:
            auth["spf"] = match.group(1).lower()

    warnings: list[dict] = []

    def warn(level: str, en: str, ar: str) -> None:
        warnings.append({"level": level, "warning_en": en, "warning_ar": ar})

    from_domain = domains["from"]
    if from_domain and domains["reply_to"] and \
            domains["reply_to"] != from_domain:
        warn("medium",
            f"Reply-To domain ({domains['reply_to']}) differs from "
            f"From domain ({from_domain}) — replies go elsewhere. "
            "Common in phishing; also used legitimately by some services.",
            f"نطاق Reply-To ‏({domains['reply_to']}) يختلف عن نطاق "
            f"From ‏({from_domain}) — الردود تذهب لجهة أخرى. شائع في "
            "التصيد، وتستخدمه بعض الخدمات شرعيًا أيضًا.")
    if from_domain and domains["return_path"] and \
            domains["return_path"] != from_domain:
        warn("low",
            f"Return-Path domain ({domains['return_path']}) differs "
            f"from From domain ({from_domain}) — normal for mailing "
            "services, worth noting otherwise.",
            f"نطاق Return-Path ‏({domains['return_path']}) يختلف عن "
            f"نطاق From ‏({from_domain}) — طبيعي مع خدمات الإرسال، "
            "ويستحق الانتباه في غيرها.")
    if from_domain and message_id_domain and \
            message_id_domain != from_domain:
        warn("low",
            f"Message-ID domain ({message_id_domain}) differs from "
            f"From domain ({from_domain}).",
            f"نطاق Message-ID ‏({message_id_domain}) يختلف عن نطاق "
            f"From ‏({from_domain}).")
    for mechanism in ("spf", "dkim", "dmarc"):
        result = auth.get(mechanism)
        if result in ("fail", "softfail", "permerror"):
            warn("high",
                f"{mechanism.upper()} result is {result!r} — the "
                "sending server was not authorised / signature invalid.",
                f"نتيجة {mechanism.upper()} هي {result!r} — الخادم "
                "المرسل غير مصرّح أو التوقيع غير صالح.")
        elif result is None:
            warn("info",
                f"No {mechanism.upper()} result found in "
                "Authentication-Results.",
                f"لا توجد نتيجة {mechanism.upper()} في "
                "Authentication-Results.")
    if not fields.get("from"):
        warn("medium", "No From header found — paste the full headers.",
             "لا يوجد ترويسة From — الصق الترويسات كاملة.")

    return _with_warning({
        "fields": fields,
        "domains": {**domains, "message_id": message_id_domain},
        "authentication": auth,
        "received_hops": len(message.get_all("Received", [])),
        "warnings": warnings,
        "note": (
            "Analyse only messages delivered to you. "
            "Authentication-Results are trustworthy only when written "
            "by your own provider; headers can be forged. Domain "
            "mismatches are warnings, not proof of phishing. / "
            "حلّل فقط رسائل وصلتك أنت. نتائج المصادقة موثوقة فقط إذا "
            "كتبها مزود بريدك؛ الترويسات قابلة للتزوير. اختلاف "
            "النطاقات تحذير لا إثبات تصيد."),
    })
