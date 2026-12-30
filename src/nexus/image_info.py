"""Local image metadata (EXIF/GPS) reader.

Reads a photo on this machine only; nothing is uploaded anywhere.
JPEG/TIFF/PNG EXIF is parsed with the standard library, so no extra
dependency is required. If Pillow happens to be installed it is used
only to fill in format/dimensions for other image types.
"""

from __future__ import annotations

import struct
from pathlib import Path

# TIFF/EXIF tag names (subset covering the common, useful tags).
TAG_NAMES = {
    0x0100: "ImageWidth", 0x0101: "ImageLength", 0x0102: "BitsPerSample",
    0x0103: "Compression", 0x0106: "PhotometricInterpretation",
    0x010A: "FillOrder", 0x010D: "DocumentName", 0x010E: "ImageDescription",
    0x010F: "Make", 0x0110: "Model", 0x0112: "Orientation",
    0x0115: "SamplesPerPixel", 0x011A: "XResolution", 0x011B: "YResolution",
    0x011C: "PlanarConfiguration", 0x0128: "ResolutionUnit",
    0x012D: "TransferFunction", 0x0131: "Software", 0x0132: "DateTime",
    0x013B: "Artist", 0x013E: "WhitePoint", 0x013F: "PrimaryChromaticities",
    0x0211: "YCbCrCoefficients", 0x0213: "YCbCrPositioning",
    0x0214: "ReferenceBlackWhite", 0x02BC: "XMLPacket",
    0x8298: "Copyright", 0x8769: "ExifIFDPointer", 0x8825: "GPSInfoIFDPointer",
    # EXIF IFD
    0x829A: "ExposureTime", 0x829D: "FNumber", 0x8822: "ExposureProgram",
    0x8827: "ISOSpeedRatings", 0x8830: "SensitivityType",
    0x9000: "ExifVersion", 0x9003: "DateTimeOriginal",
    0x9004: "DateTimeDigitized", 0x9010: "OffsetTime",
    0x9011: "OffsetTimeOriginal", 0x9012: "OffsetTimeDigitized",
    0x9101: "ComponentsConfiguration", 0x9102: "CompressedBitsPerPixel",
    0x9201: "ShutterSpeedValue", 0x9202: "ApertureValue",
    0x9203: "BrightnessValue", 0x9204: "ExposureBiasValue",
    0x9205: "MaxApertureValue", 0x9206: "SubjectDistance",
    0x9207: "MeteringMode", 0x9208: "LightSource", 0x9209: "Flash",
    0x920A: "FocalLength", 0x9214: "SubjectArea", 0x927C: "MakerNote",
    0x9286: "UserComment", 0x9290: "SubSecTime", 0x9291: "SubSecTimeOriginal",
    0x9292: "SubSecTimeDigitized", 0xA000: "FlashPixVersion",
    0xA001: "ColorSpace", 0xA002: "PixelXDimension", 0xA003: "PixelYDimension",
    0xA005: "InteroperabilityIFDPointer", 0xA20B: "FlashEnergy",
    0xA20E: "FocalPlaneXResolution", 0xA20F: "FocalPlaneYResolution",
    0xA210: "FocalPlaneResolutionUnit", 0xA217: "SensingMethod",
    0xA300: "FileSource", 0xA301: "SceneType", 0xA401: "CustomRendered",
    0xA402: "ExposureMode", 0xA403: "WhiteBalance", 0xA404: "DigitalZoomRatio",
    0xA405: "FocalLengthIn35mmFilm", 0xA406: "SceneCaptureType",
    0xA407: "GainControl", 0xA408: "Contrast", 0xA409: "Saturation",
    0xA40A: "Sharpness", 0xA40C: "SubjectDistanceRange",
    0xA420: "ImageUniqueID", 0xA430: "CameraOwnerName",
    0xA431: "BodySerialNumber", 0xA432: "LensSpecification",
    0xA433: "LensMake", 0xA434: "LensModel", 0xA435: "LensSerialNumber",
}

GPS_TAG_NAMES = {
    0: "GPSVersionID", 1: "GPSLatitudeRef", 2: "GPSLatitude",
    3: "GPSLongitudeRef", 4: "GPSLongitude", 5: "GPSAltitudeRef",
    6: "GPSAltitude", 7: "GPSTimeStamp", 8: "GPSSatellites",
    9: "GPSStatus", 10: "GPSMeasureMode", 11: "GPSDOP",
    12: "GPSSpeedRef", 13: "GPSSpeed", 14: "GPSTrackRef", 15: "GPSTrack",
    16: "GPSImgDirectionRef", 17: "GPSImgDirection", 18: "GPSMapDatum",
    19: "GPSDestLatitudeRef", 20: "GPSDestLatitude",
    21: "GPSDestLongitudeRef", 22: "GPSDestLongitude",
    23: "GPSDestBearingRef", 24: "GPSDestBearing", 25: "GPSDestDistanceRef",
    26: "GPSDestDistance", 27: "GPSProcessingMethod", 28: "GPSAreaInformation",
    29: "GPSDateStamp", 30: "GPSDifferential", 31: "GPSHPositioningError",
}

LOCATION_LEGAL_WARNING = (
    "Legal notice: use image-location lookup only on photos you own or "
    "have explicit permission to inspect. You alone bear full legal "
    "responsibility for how you use this information; tracking people or "
    "violating anyone's privacy is prohibited. This tool only reads "
    "metadata already stored in the file, locally on your machine; it "
    "does not collect or send the photo anywhere. Opening a map link "
    "sends only the coordinates to that map service, by your own action. "
    "The tool's author is not responsible for misuse. / "
    "تنبيه قانوني: استخدم البحث عن موقع الصورة فقط على صور تملكها أو "
    "لديك إذن صريح بفحصها. المسؤولية القانونية كاملة عليك وحدك، "
    "ويُمنع تتبع الأشخاص أو انتهاك خصوصية أي شخص. الأداة تقرأ فقط "
    "بيانات موجودة أصلًا في الملف محليًا على جهازك، ولا تجمع الصورة "
    "ولا ترسلها؛ وفتح رابط خريطة يرسل الإحداثيات فقط إلى خدمة "
    "الخرائط بضغطتك. صاحب الأداة غير مسؤول عن أي إساءة استخدام."
)

_TYPE_SIZES = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8, 11: 4, 12: 8}
_TYPE_FMT = {1: "B", 3: "H", 4: "I", 6: "b", 8: "h", 9: "i", 11: "f", 12: "d"}


def _decode_value(data: bytes, endian: str, typ: int, count: int, raw: bytes):
    """Decode one TIFF field value into a JSON-friendly Python value."""
    if typ == 2:  # ASCII
        return raw.split(b"\x00", 1)[0].decode("utf-8", "replace").strip()
    if typ in (5, 10):  # RATIONAL / SRATIONAL
        fmt = endian + ("II" if typ == 5 else "ii")
        values = []
        for i in range(count):
            num, den = struct.unpack_from(fmt, raw, i * 8)
            values.append(round(num / den, 8) if den else 0.0)
        return values[0] if count == 1 else values
    if typ in _TYPE_FMT:
        fmt = endian + str(count) + _TYPE_FMT[typ]
        values = list(struct.unpack_from(fmt, raw, 0))
        return values[0] if count == 1 else values
    # UNDEFINED / unknown: keep short printable text, else byte length.
    text = raw.split(b"\x00", 1)[0]
    if text and all(32 <= b < 127 for b in text):
        return text.decode("ascii")
    return {"bytes": len(raw)}


def _parse_ifd(data: bytes, endian: str, offset: int, names: dict) -> dict:
    """Parse one TIFF IFD at ``offset``; returns {tag_name: value}."""
    result: dict = {}
    if offset <= 0 or offset + 2 > len(data):
        return result
    (count,) = struct.unpack_from(endian + "H", data, offset)
    for i in range(count):
        entry = offset + 2 + i * 12
        if entry + 12 > len(data):
            break
        tag, typ, num = struct.unpack_from(endian + "HHI", data, entry)
        size = _TYPE_SIZES.get(typ, 1) * num
        if size <= 4:
            raw = data[entry + 8: entry + 8 + size]
        else:
            (value_offset,) = struct.unpack_from(endian + "I", data, entry + 8)
            raw = data[value_offset: value_offset + size]
            if len(raw) < size:
                continue
        name = names.get(tag, f"Tag0x{tag:04X}")
        try:
            result[name] = _decode_value(data, endian, typ, num, raw)
        except (struct.error, ZeroDivisionError):
            continue
    return result


def _parse_tiff(data: bytes) -> dict:
    """Parse a TIFF block (the payload after JPEG's ``Exif\\0\\0``)."""
    if len(data) < 8 or data[:2] not in (b"II", b"MM"):
        return {}
    endian = "<" if data[:2] == b"II" else ">"
    magic, ifd0_offset = struct.unpack_from(endian + "HI", data, 2)
    if magic != 42:
        return {}
    tags = _parse_ifd(data, endian, ifd0_offset, TAG_NAMES)
    exif_offset = tags.pop("ExifIFDPointer", None)
    gps_offset = tags.pop("GPSInfoIFDPointer", None)
    if isinstance(exif_offset, int):
        tags.update(_parse_ifd(data, endian, exif_offset, TAG_NAMES))
    gps = {}
    if isinstance(gps_offset, int):
        gps = _parse_ifd(data, endian, gps_offset, GPS_TAG_NAMES)
    tags.pop("InteroperabilityIFDPointer", None)
    return {"exif": tags, "gps_tags": gps}


def _jpeg_exif_and_size(data: bytes):
    """Return (tiff_bytes_or_None, (width, height)_or_None) for a JPEG."""
    tiff = None
    size = None
    pos = 2
    while pos + 4 <= len(data):
        if data[pos] != 0xFF:
            break
        marker = data[pos + 1]
        if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
            pos += 2
            continue
        if marker == 0xDA:  # start of scan: metadata is behind us
            break
        (length,) = struct.unpack_from(">H", data, pos + 2)
        segment = data[pos + 4: pos + 2 + length]
        if marker == 0xE1 and segment[:6] == b"Exif\x00\x00":
            tiff = segment[6:]
        elif marker in (0xC0, 0xC1, 0xC2) and len(segment) >= 5:
            height, width = struct.unpack_from(">HH", segment, 1)
            size = (width, height)
        pos += 2 + length
    return tiff, size


def _png_exif_and_size(data: bytes):
    tiff = None
    size = None
    pos = 8
    while pos + 8 <= len(data):
        (length,) = struct.unpack_from(">I", data, pos)
        chunk_type = data[pos + 4: pos + 8]
        chunk = data[pos + 8: pos + 8 + length]
        if chunk_type == b"IHDR" and len(chunk) >= 8:
            size = struct.unpack_from(">II", chunk, 0)
        elif chunk_type == b"eXIf":
            tiff = chunk
        pos += 12 + length
    return tiff, size


def _detect_format(data: bytes) -> str:
    if data[:3] == b"\xff\xd8\xff":
        return "JPEG"
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return "PNG"
    if data[:6] in (b"GIF87a", b"GIF89a"):
        return "GIF"
    if data[:2] == b"BM":
        return "BMP"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "WebP"
    if data[:2] in (b"II", b"MM") and data[2:4] in (b"*\x00", b"\x00*"):
        return "TIFF"
    if data[4:8] == b"ftyp" and data[8:12] in (b"heic", b"heix", b"mif1", b"avif"):
        return "HEIC/AVIF"
    return "unknown"


def _basic_size(fmt: str, data: bytes):
    try:
        if fmt == "GIF" and len(data) >= 10:
            return struct.unpack_from("<HH", data, 6)
        if fmt == "BMP" and len(data) >= 26:
            width, height = struct.unpack_from("<ii", data, 18)
            return width, abs(height)
    except struct.error:
        return None
    return None


def _dms_to_decimal(values, ref) -> float | None:
    if not isinstance(values, (list, tuple)) or len(values) != 3:
        return None
    degrees, minutes, seconds = (float(v) for v in values)
    decimal = degrees + minutes / 60 + seconds / 3600
    if str(ref).upper() in ("S", "W"):
        decimal = -decimal
    return round(decimal, 8)


def image_info(path: str, show_location: bool = False) -> dict:
    """Return file info + EXIF + GPS for one local image, as a dict.

    The file is read locally only. GPS coordinates stay hidden unless
    ``show_location`` is True (the caller's explicit consent to the
    legal terms in LOCATION_LEGAL_WARNING); without it only the fact
    that GPS data exists is reported. Raises ValueError with a clear
    message when the file is missing or is not a readable image.
    """
    file_path = Path(path).expanduser()
    if not file_path.is_file():
        raise ValueError(f"Image file not found: {path}")
    data = file_path.read_bytes()
    if not data:
        raise ValueError(f"Image file is empty: {path}")

    fmt = _detect_format(data)
    tiff = None
    size = None
    if fmt == "JPEG":
        tiff, size = _jpeg_exif_and_size(data)
    elif fmt == "PNG":
        tiff, size = _png_exif_and_size(data)
    elif fmt == "TIFF":
        tiff = data
    else:
        size = _basic_size(fmt, data)

    parsed = _parse_tiff(tiff) if tiff else {"exif": {}, "gps_tags": {}}
    exif, gps_tags = parsed["exif"], parsed["gps_tags"]

    if size is None and exif.get("PixelXDimension") and exif.get("PixelYDimension"):
        size = (exif["PixelXDimension"], exif["PixelYDimension"])

    # Optional Pillow enrichment for formats the stdlib parser skips.
    pillow_note = None
    if fmt in ("unknown", "HEIC/AVIF", "WebP") or size is None:
        try:
            from PIL import Image  # type: ignore

            with Image.open(file_path) as img:
                if fmt == "unknown":
                    fmt = img.format or fmt
                if size is None:
                    size = img.size
                if not exif:
                    raw = img.getexif()
                    for tag_id, value in raw.items():
                        name = TAG_NAMES.get(tag_id, f"Tag0x{tag_id:04X}")
                        exif[name] = str(value) if not isinstance(
                            value, (int, float, str)) else value
        except ImportError:
            pillow_note = ("Pillow is not installed; EXIF was read with the "
                           "built-in parser (JPEG/TIFF/PNG). Install Pillow "
                           "for other formats: pip install Pillow")
        except Exception:
            if fmt == "unknown":
                raise ValueError(f"Not a recognized image file: {path}") from None

    latitude = _dms_to_decimal(gps_tags.get("GPSLatitude"),
                                gps_tags.get("GPSLatitudeRef"))
    longitude = _dms_to_decimal(gps_tags.get("GPSLongitude"),
                                 gps_tags.get("GPSLongitudeRef"))
    gps = None
    if latitude is not None and longitude is not None:
        gps = {"latitude": latitude, "longitude": longitude}
        if isinstance(gps_tags.get("GPSAltitude"), (int, float)):
            altitude = float(gps_tags["GPSAltitude"])
            if gps_tags.get("GPSAltitudeRef") == 1:
                altitude = -altitude
            gps["altitude_m"] = altitude
        if gps_tags.get("GPSDateStamp"):
            gps["date"] = gps_tags["GPSDateStamp"]

    summary = {
        "make": exif.get("Make"),
        "model": exif.get("Model"),
        "lens_make": exif.get("LensMake"),
        "lens_model": exif.get("LensModel"),
        "software": exif.get("Software"),
        "date_time_original": exif.get("DateTimeOriginal") or exif.get("DateTime"),
        "iso": exif.get("ISOSpeedRatings"),
        "f_number": exif.get("FNumber"),
        "exposure_time_s": exif.get("ExposureTime"),
        "focal_length_mm": exif.get("FocalLength"),
        "focal_length_35mm": exif.get("FocalLengthIn35mmFilm"),
        "orientation": exif.get("Orientation"),
    }
    summary = {k: v for k, v in summary.items() if v is not None}

    if gps and show_location:
        lat, lon = gps["latitude"], gps["longitude"]
        gps = {
            **gps,
            "google_maps": (
                f"https://www.google.com/maps/search/?api=1&query={lat},{lon}"
            ),
            "openstreetmap": (
                f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}"
                f"#map=16/{lat}/{lon}"
            ),
            "legal_warning": LOCATION_LEGAL_WARNING,
        }
        shown_gps, shown_gps_tags = gps, gps_tags
        privacy_note = (
            "GPS coordinates reveal where this photo was taken. Strip EXIF "
            "before sharing if that matters."
        )
    elif gps:
        shown_gps = {
            "present": True,
            "hidden": True,
            "note": (
                "This image contains GPS location data, hidden by default. "
                "Re-run with --show-location only if you own this photo or "
                "have explicit permission to inspect it and accept full "
                "legal responsibility (see legal_warning)."
            ),
            "legal_warning": LOCATION_LEGAL_WARNING,
        }
        shown_gps_tags = {"hidden": True}
        privacy_note = (
            "This image contains GPS location data (hidden). Anyone you "
            "share the original file with could extract where it was "
            "taken; strip EXIF before sharing if that matters."
        )
    else:
        shown_gps = None
        shown_gps_tags = {"hidden": True} if gps_tags and not show_location else gps_tags
        privacy_note = "No GPS location found in this image."

    result = {
        "file": file_path.name,
        "format": fmt,
        "size_bytes": len(data),
        "width": size[0] if size else None,
        "height": size[1] if size else None,
        "summary": summary,
        "gps": shown_gps,
        "exif": exif,
        "gps_tags": shown_gps_tags,
        "privacy_note": privacy_note,
    }
    if pillow_note:
        result["note"] = pillow_note
    return result
