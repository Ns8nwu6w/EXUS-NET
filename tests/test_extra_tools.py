"""Tests for the 2.3.0 extra defensive tools (known inputs only)."""

import hashlib
import io
import json
import struct
import zipfile

import pytest

from nexus.extra_tools import (
    check_url,
    compare_files,
    detect_image_edit,
    document_info,
    email_headers,
    grade_security_headers,
    ip_info,
    media_info,
    pwned_password,
    sha256_bytes,
    sha256_file,
    strip_image_bytes,
    strip_image_metadata,
    verify_clean_image,
)


def _gps_photo(path, software="TestSoft 1.0"):
    pytest.importorskip("PIL")
    from PIL import Image
    from PIL.TiffImagePlugin import IFDRational as R

    img = Image.new("RGB", (320, 240), (10, 60, 90))
    ex = img.getexif()
    ex[271] = "TestCam"
    ex[272] = "Model X100"
    ex[305] = software
    ex[0x8769] = {36867: "2026:12:30 08:59:58"}
    ex[0x8825] = {
        1: "N", 2: (R(24, 1), R(42, 1), R(4896, 100)),
        3: "E", 4: (R(46, 1), R(40, 1), R(3108, 100)),
    }
    img.save(path, exif=ex.tobytes())
    return path


def test_strip_jpeg_gps_photo_and_verify(tmp_path):
    from nexus.image_info import image_info

    photo = _gps_photo(tmp_path / "photo.jpg")
    before = image_info(str(photo), show_location=True)
    assert before["gps"]["latitude"] == pytest.approx(24.7136, abs=1e-6)

    result = strip_image_metadata(str(photo))
    assert result["verification"] == {
        "clean": True, "remaining_metadata_segments": []}
    assert any("APP1" in name for name in result["removed_segments"])
    assert result["clean_size_bytes"] < result["original_size_bytes"]
    assert "legal" in result["legal_warning"].lower()

    cleaned = image_info(result["output"], show_location=True)
    assert cleaned["gps"] is None
    assert cleaned["exif"] == {}
    assert (cleaned["width"], cleaned["height"]) == (320, 240)
    # Original untouched.
    assert image_info(str(photo), show_location=True)["gps"] is not None
    with pytest.raises(ValueError):
        strip_image_metadata(str(photo), output=str(photo))


def test_strip_png_text_and_exif_chunks(tmp_path):
    pytest.importorskip("PIL")
    from PIL import Image
    from PIL.PngImagePlugin import PngInfo

    info = PngInfo()
    info.add_text("Author", "Secret Person")
    info.add_text("GPS", "24.7136,46.6753")
    path = tmp_path / "img.png"
    Image.new("RGB", (20, 20)).save(path, pnginfo=info)
    data = path.read_bytes()
    assert b"Secret Person" in data

    clean, fmt, removed = strip_image_bytes(data)
    assert fmt == "PNG"
    assert "tEXt" in removed
    assert b"Secret Person" not in clean
    assert b"24.7136" not in clean
    assert verify_clean_image(clean)["clean"] is True
    with pytest.raises(ValueError):
        strip_image_bytes(b"GIF89a....")


def test_detect_edit_software_and_honest_limits(tmp_path):
    edited = _gps_photo(tmp_path / "edited.jpg",
                        software="Adobe Photoshop 25.0")
    result = detect_image_edit(str(edited))
    assert result["verdict"] == "likely_edited_or_resaved"
    assert any(f["level"] == "strong" for f in result["findings"])
    assert "NOT proof" in result["limits"]

    plain = _gps_photo(tmp_path / "plain.jpg", software="TestCam FW 1.0")
    result = detect_image_edit(str(plain))
    assert result["verdict"] != "likely_edited_or_resaved"


def _box(box_type: bytes, payload: bytes) -> bytes:
    return struct.pack(">I", 8 + len(payload)) + box_type + payload


def _make_mp4(path):
    mac_created = 2082844800 + 1767139200  # 2026-01-01T00:00:00Z approx
    mvhd = _box(b"mvhd", b"\x00\x00\x00\x00" + struct.pack(
        ">IIII", mac_created, mac_created, 1000, 65000) + b"\x00" * 80)
    tkhd = _box(b"tkhd", b"\x00" * 76 + struct.pack(">II", 1920 << 16,
                                                    1080 << 16))
    xyz_data = _box(b"data", struct.pack(">II", 1, 0)
                    + "+24.7136+046.6753+612/".encode())
    xyz = _box("©xyz".encode("latin-1"), xyz_data)
    too = _box("©too".encode("latin-1"),
               _box(b"data", struct.pack(">II", 1, 0) + b"TestEncoder"))
    meta = _box(b"meta", b"\x00\x00\x00\x00" + _box(b"ilst", xyz + too))
    moov = _box(b"moov", mvhd + _box(b"trak", tkhd) + _box(b"udta", meta))
    ftyp = _box(b"ftyp", b"isom\x00\x00\x02\x00isomiso2")
    path.write_bytes(ftyp + moov)
    return path


def test_media_mp4_location_hidden_then_shown(tmp_path):
    video = _make_mp4(tmp_path / "clip.mp4")
    hidden = media_info(str(video))
    assert hidden["format"] == "MP4/MOV"
    assert hidden["duration_s"] == 65.0
    assert hidden["tracks"] == [{"width": 1920, "height": 1080}]
    assert hidden["location"]["hidden"] is True
    assert "24.7136" not in json.dumps(hidden)

    shown = media_info(str(video), show_location=True)
    assert shown["location"]["latitude"] == pytest.approx(24.7136)
    assert shown["location"]["longitude"] == pytest.approx(46.6753)
    assert "google.com/maps" in shown["location"]["google_maps"]


def test_media_mp3_id3(tmp_path):
    def frame(frame_id: bytes, text: str) -> bytes:
        body = b"\x03" + text.encode("utf-8")
        return frame_id + struct.pack(">I", len(body)) + b"\x00\x00" + body

    frames = (frame(b"TIT2", "Test Song") + frame(b"TPE1", "Test Artist")
              + frame(b"TDRC", "2026"))
    syncsafe = bytes([(len(frames) >> shift) & 0x7F
                      for shift in (21, 14, 7, 0)])
    path = tmp_path / "song.mp3"
    path.write_bytes(b"ID3\x03\x00\x00" + syncsafe + frames
                     + b"\xff\xfb" + b"\x00" * 200)
    info = media_info(str(path))
    assert info["format"] == "MP3"
    assert info["tags"]["title"] == "Test Song"
    assert info["tags"]["artist"] == "Test Artist"
    assert info["location"] is None


def test_document_pdf_known_metadata(tmp_path):
    pdf = (
        b"%PDF-1.7\n"
        b"1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n"
        b"2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n"
        b"3 0 obj<</Type/Page/Parent 2 0 R>>endobj\n"
        b"4 0 obj<</Title (Quarterly Report) /Author (Jane Tester) "
        b"/Creator (TestWriter 2.0) /Producer (TestPDF) "
        b"/CreationDate (D:20260101120000Z) "
        b"/ModDate (D:20260102120000Z)>>endobj\n"
        b"5 0 obj<</Type/Metadata/Subtype/XML/Length 220>>stream\n"
        b'<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF '
        b'xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
        b"<rdf:Description><xmp:CreatorTool>TestWriter 2.0"
        b"</xmp:CreatorTool></rdf:Description></rdf:RDF></x:xmpmeta>\n"
        b"endstream endobj\ntrailer<</Info 4 0 R>>\n%%EOF\n")
    path = tmp_path / "doc.pdf"
    path.write_bytes(pdf)
    info = document_info(str(path))
    assert info["format"] == "PDF"
    assert info["pdf_version"] == "1.7"
    assert info["info_dictionary"]["author"] == "Jane Tester"
    assert info["info_dictionary"]["creator_tool"] == "TestWriter 2.0"
    assert info["info_dictionary"]["created"].startswith("2026-01-01")
    assert info["xmp"]["creator_tool"] == "TestWriter 2.0"


def test_document_docx_core_xml(tmp_path):
    core = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<cp:coreProperties '
        'xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
        'xmlns:dc="http://purl.org/dc/elements/1.1/" '
        'xmlns:dcterms="http://purl.org/dc/terms/">'
        "<dc:title>Secret Plan</dc:title><dc:creator>Jane Tester</dc:creator>"
        "<cp:lastModifiedBy>John Editor</cp:lastModifiedBy>"
        "<dcterms:created>2026-01-01T12:00:00Z</dcterms:created>"
        "<dcterms:modified>2026-01-02T12:00:00Z</dcterms:modified>"
        "</cp:coreProperties>")
    app = (
        '<?xml version="1.0"?>'
        '<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">'
        "<Application>TestWord</Application><Company>TestCo</Company>"
        "<Pages>3</Pages></Properties>")
    path = tmp_path / "doc.docx"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("docProps/core.xml", core)
        archive.writestr("docProps/app.xml", app)
        archive.writestr("word/document.xml", "<w:document/>")
    info = document_info(str(path))
    assert info["format"] == "DOCX"
    assert info["core_properties"]["author"] == "Jane Tester"
    assert info["core_properties"]["last_modified_by"] == "John Editor"
    assert info["app_properties"]["application"] == "TestWord"


def test_sha256_known_and_compare(tmp_path):
    # Well-known SHA-256 of "abc".
    assert sha256_bytes(b"abc") == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    first = tmp_path / "a.bin"
    second = tmp_path / "b.bin"
    third = tmp_path / "c.bin"
    first.write_bytes(b"abc")
    second.write_bytes(b"abc")
    third.write_bytes(b"abd")
    assert sha256_file(str(first))["sha256"] == hashlib.sha256(b"abc").hexdigest()
    assert compare_files(str(first), str(second))["identical"] is True
    assert compare_files(str(first), str(third))["identical"] is False


def test_url_tracking_shortener_and_clean():
    result = check_url(
        "https://bit.ly/abc?utm_source=news&utm_medium=email"
        "&fbclid=XYZ&id=42#frag")
    assert result["is_shortener"] is True
    assert result["tracking_parameters"] == ["fbclid", "utm_medium",
                                              "utm_source"]
    assert result["clean_url"] == "https://bit.ly/abc?id=42"
    assert any("shortener" in w["warning_en"] for w in result["warnings"])


def test_url_at_trick_ip_and_punycode():
    trick = check_url("https://www.bank.example@evil.example/login")
    assert trick["host"] == "evil.example"
    assert any(w["level"] == "high" and "@" in w["warning_en"]
               for w in trick["warnings"])

    ip_link = check_url("http://192.168.1.50/admin?gclid=1")
    assert ip_link["is_ip_host"] is True
    assert ip_link["clean_url"] == "http://192.168.1.50/admin"

    puny = check_url("https://xn--80ak6aa92e.example/")
    assert any("Punycode" in w["warning_en"] for w in puny["warnings"])
    with pytest.raises(ValueError):
        check_url("ftp://example.com/file")


def test_url_follow_redirects_with_fake_fetcher():
    hops = {
        "https://bit.ly/abc": (301, "https://tracker.example/r"),
        "https://tracker.example/r": (302, "https://real.example/page"),
        "https://real.example/page": (200, None),
    }
    result = check_url("https://bit.ly/abc", follow=True,
                       _fetcher=lambda url: hops[url])
    chain = result["redirect_chain"]
    assert [hop["status"] for hop in chain] == [301, 302, 200]
    assert chain[-1]["url"] == "https://real.example/page"


def test_email_headers_mismatch_and_auth():
    headers = (
        "From: Bank Alerts <alerts@bank.example>\n"
        "Reply-To: help@evil.example\n"
        "Return-Path: <bounce@mailer.example>\n"
        "To: me@example.com\n"
        "Subject: Verify now\n"
        "Message-ID: <abc123@evil.example>\n"
        "Authentication-Results: mx.example.com; spf=fail "
        "dkim=pass dmarc=fail\n"
        "Received: from evil.example by mx.example.com\n")
    result = email_headers(headers)
    assert result["domains"]["from"] == "bank.example"
    assert result["domains"]["reply_to"] == "evil.example"
    assert result["authentication"] == {"spf": "fail", "dkim": "pass",
                                         "dmarc": "fail"}
    assert result["received_hops"] == 1
    levels = [w["level"] for w in result["warnings"]]
    assert levels.count("high") == 2  # spf + dmarc fail
    assert "medium" in levels  # reply-to mismatch


def test_email_headers_clean():
    headers = (
        "From: a@example.com\nReply-To: a@example.com\n"
        "Return-Path: <a@example.com>\n"
        "Authentication-Results: mx; spf=pass dkim=pass dmarc=pass\n")
    result = email_headers(headers)
    assert result["warnings"] == []


def test_pwned_password_k_anonymity_only_prefix_sent():
    password = "correct horse battery staple"
    digest = hashlib.sha1(password.encode()).hexdigest().upper()
    seen = {}

    class FakeResponse(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def fake_opener(request, timeout=10):
        seen["url"] = request.full_url
        body = f"0000000000000000000000000000000000:1\r\n{digest[5:]}:42\r\n"
        return FakeResponse(body.encode())

    result = pwned_password(password, _opener=fake_opener)
    assert result["pwned"] is True
    assert result["occurrences"] == 42
    assert seen["url"].endswith("/range/" + digest[:5])
    assert digest[5:] not in seen["url"]
    assert password not in seen["url"]


def test_ip_info_with_fake_opener_and_disclosure():
    payload = {
        "success": True, "ip": "203.0.113.7", "type": "IPv4",
        "country": "Testland", "region": "Test Region", "city": "Test City",
        "latitude": 24.7, "longitude": 46.7,
        "connection": {"isp": "Test ISP", "org": "Test Org", "asn": 64500},
        "timezone": {"id": "Asia/Riyadh"},
    }

    class FakeResponse(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    seen = {}

    def fake_opener(request, timeout=10):
        seen["url"] = request.full_url
        return FakeResponse(json.dumps(payload).encode())

    result = ip_info("203.0.113.7", _opener=fake_opener)
    assert seen["url"] == "https://ipwho.is/203.0.113.7"
    assert result["city"] == "Test City"
    assert result["isp"] == "Test ISP"
    assert "ipwho.is" in result["disclosure"]
    with pytest.raises(ValueError):
        ip_info("not-an-ip", _opener=fake_opener)


def test_grade_security_headers():
    graded = grade_security_headers({
        "strict-transport-security": "max-age=31536000",
        "x-content-type-options": "nosniff",
        "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
    })
    assert graded["score"] == "4/6"  # HSTS, CSP, XCTO, frame via CSP
    missing = {item["header"] for item in graded["missing"]}
    assert missing == {"Referrer-Policy", "Permissions-Policy"}


def test_cli_extra_tools(tmp_path, capsys):
    from nexus.cli import main

    photo = _gps_photo(tmp_path / "photo.jpg")
    assert main(["--strip-image", str(photo)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["verification"]["clean"] is True

    assert main(["--url-check",
                 "https://example.com/?utm_source=x&id=1"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["clean_url"] == "https://example.com/?id=1"

    data_file = tmp_path / "data.bin"
    data_file.write_bytes(b"abc")
    assert main(["--sha256", str(data_file)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["sha256"].startswith("ba7816bf")

    header_file = tmp_path / "headers.txt"
    header_file.write_text(
        "From: a@bank.example\nReply-To: b@evil.example\n"
        "Authentication-Results: mx; spf=pass dkim=pass dmarc=pass\n")
    assert main(["--email-headers", str(header_file)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["domains"]["reply_to"] == "evil.example"
