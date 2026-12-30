"""Tests for the 2.4.0 advanced image/location tools."""

import struct
import zlib
from datetime import datetime, timezone

import pytest

from nexus.image_advanced import (
    ai_image_hints,
    c2pa_detect,
    deep_metadata,
    extract_iptc,
    extract_xmp,
    geoclip_guess,
    ocr_image,
    parse_xmp,
    photo_timeline,
    reverse_search_links,
    sun_check,
    sun_position,
)


def _jpeg_segment(marker: int, payload: bytes) -> bytes:
    return b"\xff" + bytes([marker]) + struct.pack(">H", len(payload) + 2) + payload


def _tiff_with_gps(lat_dms, lat_ref, lon_dms, lon_ref, taken: str) -> bytes:
    """Minimal little-endian TIFF: IFD0 -> ExifIFD + GPS IFD."""
    # Layout: header(8) IFD0, ExifIFD, GPS IFD, then external values.
    def ifd(entries):
        out = struct.pack("<H", len(entries))
        for tag, typ, count, value in entries:
            out += struct.pack("<HHI", tag, typ, count) + value
        return out + struct.pack("<I", 0)

    def inline(raw: bytes) -> bytes:
        return raw.ljust(4, b"\x00")[:4]

    header = b"II*\x00" + struct.pack("<I", 8)
    # Sizes: IFD0 has 3 entries, ExifIFD 1, GPS 4.
    ifd0_size = 2 + 3 * 12 + 4
    exif_size = 2 + 1 * 12 + 4
    gps_size = 2 + 4 * 12 + 4
    exif_off = 8 + ifd0_size
    gps_off = exif_off + exif_size
    values_off = gps_off + gps_size

    make = b"TestCam\x00"
    taken_raw = taken.encode() + b"\x00"
    lat_raw = b"".join(struct.pack("<II", int(v * 100), 100) for v in lat_dms)
    lon_raw = b"".join(struct.pack("<II", int(v * 100), 100) for v in lon_dms)
    # External values in order: make, taken, lat, lon.
    make_off = values_off
    taken_off = make_off + len(make)
    lat_off = taken_off + len(taken_raw)
    lon_off = lat_off + len(lat_raw)

    ifd0 = ifd([
        (0x010F, 2, len(make), struct.pack("<I", make_off)),
        (0x8769, 4, 1, struct.pack("<I", exif_off)),
        (0x8825, 4, 1, struct.pack("<I", gps_off)),
    ])
    exif_ifd = ifd([(0x9003, 2, len(taken_raw), struct.pack("<I", taken_off))])
    gps_ifd = ifd([
        (1, 2, 2, inline(lat_ref.encode() + b"\x00")),
        (2, 5, 3, struct.pack("<I", lat_off)),
        (3, 2, 2, inline(lon_ref.encode() + b"\x00")),
        (4, 5, 3, struct.pack("<I", lon_off)),
    ])
    return header + ifd0 + exif_ifd + gps_ifd + make + taken_raw + lat_raw + lon_raw


def make_gps_jpeg(path, lat_dms=(24, 42, 49.0), lat_ref="N",
                  lon_dms=(46, 40, 31.0), lon_ref="E",
                  taken="2026:06:21 12:00:00", extra_segments=b""):
    tiff = _tiff_with_gps(lat_dms, lat_ref, lon_dms, lon_ref, taken)
    data = (b"\xff\xd8"
            + _jpeg_segment(0xE1, b"Exif\x00\x00" + tiff)
            + extra_segments
            + b"\xff\xd9")
    path.write_bytes(data)
    return path


XMP = (
    '<x:xmpmeta xmlns:x="adobe:ns:meta/">'
    '<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
    '<rdf:Description rdf:about="" '
    'xmlns:dc="http://purl.org/dc/elements/1.1/" '
    'xmlns:photoshop="http://ns.adobe.com/photoshop/1.0/" '
    'xmlns:exif="http://ns.adobe.com/exif/1.0/" '
    'photoshop:Headline="Test headline" '
    'exif:GPSLatitude="24,42.816N">'
    '<dc:creator><rdf:Seq><rdf:li>Test Author</rdf:li></rdf:Seq></dc:creator>'
    '</rdf:Description></rdf:RDF></x:xmpmeta>'
)


def _xmp_segment() -> bytes:
    return _jpeg_segment(0xE1, b"http://ns.adobe.com/xap/1.0/\x00" + XMP.encode())


def _iptc_segment() -> bytes:
    def dataset(num: int, text: str) -> bytes:
        raw = text.encode()
        return b"\x1c\x02" + bytes([num]) + struct.pack(">H", len(raw)) + raw

    block = dataset(5, "Object Name") + dataset(25, "keyword-one") \
        + dataset(90, "Riyadh") + dataset(120, "A caption")
    irb = b"8BIM" + struct.pack(">H", 0x0404) + b"\x00\x00" \
        + struct.pack(">I", len(block)) + block
    if len(block) % 2:
        irb += b"\x00"
    return _jpeg_segment(0xED, b"Photoshop 3.0\x00\x00" + irb)


def _png(path, texts: dict, extra_chunks=b""):
    def chunk(typ: bytes, payload: bytes) -> bytes:
        return (struct.pack(">I", len(payload)) + typ + payload
                + struct.pack(">I", zlib.crc32(typ + payload) & 0xFFFFFFFF))

    ihdr = struct.pack(">IIBBBBB", 1024, 1024, 8, 2, 0, 0, 0)
    data = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr)
    for key, value in texts.items():
        data += chunk(b"tEXt", key.encode() + b"\x00" + value.encode())
    data += extra_chunks + chunk(b"IEND", b"")
    path.write_bytes(data)
    return path


# --- 2) Sun -----------------------------------------------------------------

def test_sun_position_riyadh_summer_noon():
    # Riyadh, 21 June, 12:00 Arabia time (UTC+3): sun high, roughly south.
    when = datetime(2026, 6, 21, 12, 0, tzinfo=timezone.utc).replace(
        tzinfo=timezone.utc)
    from datetime import timedelta
    when = datetime(2026, 6, 21, 12, 0,
                    tzinfo=timezone(timedelta(hours=3)))
    sun = sun_position(24.7136, 46.6753, when)
    assert sun["sun_altitude_deg"] > 75
    assert sun["is_daylight"] is True
    assert sun["shadow_length_per_object_height"] < 0.3
    assert sun["sunrise_utc"] and sun["sunset_utc"]


def test_sun_position_night():
    from datetime import timedelta
    when = datetime(2026, 6, 21, 2, 0,
                    tzinfo=timezone(timedelta(hours=3)))
    sun = sun_position(24.7136, 46.6753, when)
    assert sun["is_daylight"] is False
    assert sun["shadow_length_per_object_height"] is None


def test_sun_check_gated_and_revealed(tmp_path):
    photo = make_gps_jpeg(tmp_path / "a.jpg")
    hidden = sun_check(str(photo))
    assert hidden["status"] == "location_hidden_or_absent"
    shown = sun_check(str(photo), show_location=True, tz_offset_hours=3)
    assert shown["status"] == "ok"
    assert shown["sun"]["is_daylight"] is True
    assert "legal_warning" in shown


# --- 1) Timeline --------------------------------------------------------------

def test_photo_timeline_hidden_and_shown(tmp_path):
    a = make_gps_jpeg(tmp_path / "a.jpg", taken="2026:06:21 12:00:00")
    b = make_gps_jpeg(tmp_path / "b.jpg", lat_dms=(24, 43, 49.0),
                      taken="2026:06:21 12:30:00")
    hidden = photo_timeline([str(b), str(a)])
    assert hidden["location_hidden"] is True
    assert all("latitude" not in p for p in hidden["photos"])
    assert hidden["photos"][0]["file"] == "a.jpg"  # sorted by time
    shown = photo_timeline([str(b), str(a)], show_location=True)
    assert shown["located_count"] == 2
    assert shown["total_path_m"] > 1500  # ~1 arc-minute of latitude
    assert shown["legs"][0]["elapsed_seconds"] == 1800


# --- 4) C2PA ------------------------------------------------------------------

def test_c2pa_absent_and_present(tmp_path):
    plain = make_gps_jpeg(tmp_path / "plain.jpg")
    assert c2pa_detect(str(plain))["c2pa_present"] is False
    app11 = _jpeg_segment(0xEB, b"JP\x00\x10c2pa.assertions c2pa.claim")
    signed = make_gps_jpeg(tmp_path / "signed.jpg", extra_segments=app11)
    result = c2pa_detect(str(signed))
    assert result["c2pa_present"] is True
    assert result["cryptographic_verification"] == "not_performed"
    assert any("c2pa.assertions" in label
               for label in result["manifest_labels_found"])


def test_c2pa_png_cabx(tmp_path):
    def chunk(typ, payload):
        return (struct.pack(">I", len(payload)) + typ + payload
                + struct.pack(">I", zlib.crc32(typ + payload) & 0xFFFFFFFF))

    png = _png(tmp_path / "x.png", {}, extra_chunks=chunk(b"caBX", b"c2pa"))
    assert c2pa_detect(str(png))["c2pa_present"] is True


# --- 5) Deep metadata -----------------------------------------------------------

def test_deep_metadata_xmp_iptc_and_gps_redaction(tmp_path):
    photo = make_gps_jpeg(tmp_path / "deep.jpg",
                          extra_segments=_xmp_segment() + _iptc_segment())
    result = deep_metadata(str(photo), use_exiftool=False)
    assert result["xmp_present"] is True
    assert result["xmp"]["photoshop:Headline"] == "Test headline"
    assert "hidden" in result["xmp"]["exif:GPSLatitude"]
    assert result["iptc"]["City"] == "Riyadh"
    assert result["iptc"]["CaptionAbstract"] == "A caption"
    shown = deep_metadata(str(photo), show_location=True, use_exiftool=False)
    assert shown["xmp"]["exif:GPSLatitude"] == "24,42.816N"


def test_extract_helpers(tmp_path):
    photo = make_gps_jpeg(tmp_path / "h.jpg",
                          extra_segments=_xmp_segment() + _iptc_segment())
    data = photo.read_bytes()
    assert extract_xmp(data) is not None
    assert "Test Author" in parse_xmp(extract_xmp(data)).values()
    assert extract_iptc(data)["Keywords"] == "keyword-one"


# --- 7) AI hints ----------------------------------------------------------------

def test_ai_hints_stable_diffusion_png(tmp_path):
    png = _png(tmp_path / "sd.png",
               {"parameters": "a cat, Steps: 20, Sampler: Euler"})
    result = ai_image_hints(str(png))
    assert result["assessment"] == "likely_ai_generated_metadata"
    assert any(h["level"] == "strong" for h in result["hints"])


def test_ai_hints_camera_photo_no_strong(tmp_path):
    photo = make_gps_jpeg(tmp_path / "cam.jpg")
    result = ai_image_hints(str(photo))
    assert result["assessment"] != "likely_ai_generated_metadata"


# --- 3/6/8) OCR / GeoCLIP / reverse --------------------------------------------

def test_ocr_missing_or_ok(tmp_path):
    photo = make_gps_jpeg(tmp_path / "o.jpg")
    result = ocr_image(str(photo))
    assert result["status"] in ("ok", "tesseract_not_installed", "ocr_failed")
    if result["status"] == "tesseract_not_installed":
        assert "install" in result


def test_geoclip_not_installed_is_honest(tmp_path, monkeypatch):
    import builtins
    real_import = builtins.__import__

    def fake_import(name, *args, **kwargs):
        if name == "geoclip":
            raise ImportError("no geoclip")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    photo = make_gps_jpeg(tmp_path / "g.jpg")
    result = geoclip_guess(str(photo))
    assert result["status"] == "geoclip_not_installed"
    assert "GUESS" in result["warning"]


def test_reverse_search_links_no_upload():
    result = reverse_search_links()
    urls = [s["url"] for s in result["services"]]
    assert any("lens.google.com" in u for u in urls)
    assert any("yandex" in u for u in urls)
    assert "never uploads" in result["warning"]


def test_missing_file_raises():
    with pytest.raises(ValueError):
        c2pa_detect("/nonexistent/photo.jpg")
