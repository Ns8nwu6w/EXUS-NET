import hashlib

import pytest

from nexus.signature import get_signature, verify_signature
from nexus.discovery import validate_subnet


def test_signature_is_sha256():
    signature = get_signature()
    assert len(signature) == 64
    assert signature == hashlib.sha256(b"xu_51").hexdigest()


def test_signature_verification():
    assert verify_signature(get_signature())


def test_invalid_signature():
    assert not verify_signature("invalid")


def test_private_subnet():
    network = validate_subnet("192.168.1.0/24")
    assert network.num_addresses == 256


def test_public_subnet_rejected():
    with pytest.raises(ValueError):
        validate_subnet("8.8.8.0/24")


def test_large_subnet_rejected():
    with pytest.raises(ValueError):
        validate_subnet("10.0.0.0/16")


def test_subnet_info():
    from nexus.discovery import subnet_info

    info = subnet_info("192.168.1.10/24")
    assert info["network_address"] == "192.168.1.0"
    assert info["broadcast_address"] == "192.168.1.255"
    assert info["usable_hosts"] == 254


def test_split_subnet_into_quarters():
    from nexus.discovery import split_subnet

    parts = split_subnet("192.168.1.0/24", 26)
    assert [part["cidr"] for part in parts] == [
        "192.168.1.0/26",
        "192.168.1.64/26",
        "192.168.1.128/26",
        "192.168.1.192/26",
    ]
    assert parts[0]["first_usable"] == "192.168.1.1"
    assert parts[0]["last_usable"] == "192.168.1.62"
    assert parts[-1]["broadcast_address"] == "192.168.1.255"
    assert all(part["usable_hosts"] == 62 for part in parts)


def test_split_subnet_same_prefix():
    from nexus.discovery import split_subnet

    parts = split_subnet("10.0.0.0/24", 24)
    assert len(parts) == 1
    assert parts[0]["cidr"] == "10.0.0.0/24"


def test_split_subnet_invalid_prefix():
    from nexus.discovery import split_subnet

    with pytest.raises(ValueError):
        split_subnet("192.168.1.0/24", 23)
    with pytest.raises(ValueError):
        split_subnet("192.168.1.0/24", 33)


def test_cli_split(capsys):
    import json

    from nexus.cli import main

    assert main(["--subnet", "192.168.1.0/24", "--split", "27"]) == 0
    parts = json.loads(capsys.readouterr().out)
    assert len(parts) == 8
    assert parts[1]["cidr"] == "192.168.1.32/27"


def test_discover_hosts_parallel(monkeypatch):
    from nexus import discovery

    monkeypatch.setattr(
        discovery,
        "check_host",
        lambda host, port, timeout=0.5: host.endswith(".1") and port == 80,
    )
    results = discovery.discover_hosts("192.168.1.0/30", ports=(80, 443), workers=4)
    assert results == [{"host": "192.168.1.1", "open_ports": [80]}]


def test_port_profiles_and_risk():
    from nexus.discovery import PORT_PROFILES, port_risk, risk_report

    assert 443 in PORT_PROFILES["web"]
    assert port_risk(23)["risk"] == "critical"
    assert port_risk(443)["risk"] == "low"
    report = risk_report([{"host": "192.168.1.5", "open_ports": [443, 23]}])
    assert report["counts"]["critical"] == 1
    assert report["findings"][0]["port"] == 23  # worst first


def test_ipv6_info():
    from nexus.discovery import ipv6_info

    info = ipv6_info("fd00::1/64")
    assert info["cidr"] == "fd00::/64"
    assert info["total_addresses"] == 2**64
    assert info["type"].startswith("unique-local")
    with pytest.raises(ValueError):
        ipv6_info("2001:4860::/64")  # public IPv6 rejected


def test_merge_subnets():
    from nexus.discovery import merge_subnets

    merged = merge_subnets(["192.168.1.0/25", "192.168.1.128/25"])
    assert merged["exact_merge"] == ["192.168.1.0/24"]
    assert merged["supernet"] == "192.168.1.0/24"


def test_vlsm_plan():
    from nexus.discovery import vlsm_plan

    plan = vlsm_plan("192.168.1.0/24", [10, 50, 20])
    cidrs = [item["cidr"] for item in plan["allocations"]]
    assert cidrs == ["192.168.1.0/26", "192.168.1.64/27", "192.168.1.96/28"]
    assert plan["free_addresses"] == 256 - (64 + 32 + 16)
    with pytest.raises(ValueError):
        vlsm_plan("192.168.1.0/24", [200, 100])


def test_mac_vendor_and_magic_packet():
    from nexus.discovery import mac_vendor, magic_packet

    info = mac_vendor("B8:27:EB:12:34:56")
    assert info["vendor"] == "Raspberry Pi"
    assert info["multicast"] is False
    packet = magic_packet("b8:27:eb:12:34:56")
    assert len(packet) == 102
    assert packet[:6] == b"\xff" * 6
    assert packet[6:12] == bytes.fromhex("b827eb123456")
    with pytest.raises(ValueError):
        mac_vendor("not-a-mac")


def test_wake_on_lan_sends(monkeypatch):
    from nexus import discovery

    sent = {}

    class FakeSocket:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def setsockopt(self, *args):
            pass

        def sendto(self, data, address):
            sent["data"] = data
            sent["address"] = address

    monkeypatch.setattr(discovery.socket, "socket", lambda *a, **k: FakeSocket())
    result = discovery.wake_on_lan("b8:27:eb:12:34:56", broadcast="192.168.1.255")
    assert result["sent"] is True
    assert sent["address"] == ("192.168.1.255", 9)
    assert len(sent["data"]) == 102


def test_latency_and_banner(monkeypatch):
    from nexus import discovery

    monkeypatch.setattr(discovery, "check_host", lambda h, p, t=1.0: True)
    result = discovery.measure_latency("192.168.1.1", 443, samples=3)
    assert result["reachable"] is True
    assert result["samples"] == 3
    assert result["avg_ms"] >= 0
    with pytest.raises(ValueError):
        discovery.measure_latency("8.8.8.8", 443)  # public host rejected
    with pytest.raises(ValueError):
        discovery.grab_banner("8.8.8.8", 80)


def test_full_report(monkeypatch):
    from nexus import discovery

    monkeypatch.setattr(
        discovery, "check_host",
        lambda host, port, timeout=0.5: host.endswith(".1") and port in (22, 23),
    )
    report = discovery.full_report("192.168.1.0/30", ports=(22, 23, 443), workers=4)
    assert report["hosts_found"] == 1
    assert report["risk_counts"]["critical"] == 1
    assert report["subnet"]["cidr"] == "192.168.1.0/30"


def test_cli_new_features(capsys):
    import json

    from nexus.cli import main

    assert main(["--ipv6", "fd00::/64"]) == 0
    assert json.loads(capsys.readouterr().out)["cidr"] == "fd00::/64"
    assert main(["--subnet", "192.168.1.0/24", "--vlsm", "50,20"]) == 0
    assert len(json.loads(capsys.readouterr().out)["allocations"]) == 2
    assert main(["--mac", "b8:27:eb:00:00:01"]) == 0
    assert json.loads(capsys.readouterr().out)["vendor"] == "Raspberry Pi"
    assert main(["--merge", "192.168.1.0/25,192.168.1.128/25"]) == 0
    assert json.loads(capsys.readouterr().out)["supernet"] == "192.168.1.0/24"


def test_version_is_2_5_0():
    import nexus

    assert nexus.__version__ == "3.2.0"


def test_ipv6_documentation_range_rejected():
    from nexus.discovery import ipv6_info

    with pytest.raises(ValueError):
        ipv6_info("2001:db8::/64")  # documentation range, not ULA


def test_parse_ports_invalid_value():
    import argparse

    from nexus.cli import parse_ports

    with pytest.raises(argparse.ArgumentTypeError):
        parse_ports("22,abc")


def _make_test_photo(path):
    PIL = pytest.importorskip("PIL")
    from PIL import Image
    from PIL.TiffImagePlugin import IFDRational as R

    img = Image.new("RGB", (640, 480), (30, 90, 140))
    ex = img.getexif()
    ex[271] = "TestCam"
    ex[272] = "Model X100"
    ex[305] = "TestSoft 1.0"
    ex[0x8769] = {
        36867: "2026:12:30 08:59:58",
        33434: R(1, 125),
        33437: R(28, 10),
        34855: 200,
        37386: R(35, 1),
        42036: "Test Lens 35mm",
    }
    ex[0x8825] = {
        1: "N", 2: (R(24, 1), R(42, 1), R(4896, 100)),
        3: "E", 4: (R(46, 1), R(40, 1), R(3108, 100)),
        5: 0, 6: R(612, 1), 29: "2026:12:30",
    }
    img.save(path, exif=ex.tobytes())
    return path


def test_image_info_exif_and_gps(tmp_path):
    from nexus.image_info import image_info

    photo = _make_test_photo(tmp_path / "photo.jpg")
    hidden = image_info(str(photo))
    assert hidden["gps"] == {"present": True, "hidden": True,
                             "note": hidden["gps"]["note"],
                             "legal_warning": hidden["gps"]["legal_warning"]}
    assert "24.7136" not in str(hidden) and "46.6753" not in str(hidden)
    assert hidden["gps_tags"] == {"hidden": True}
    info = image_info(str(photo), show_location=True)
    assert info["format"] == "JPEG"
    assert (info["width"], info["height"]) == (640, 480)
    assert info["summary"]["make"] == "TestCam"
    assert info["summary"]["model"] == "Model X100"
    assert info["summary"]["lens_model"] == "Test Lens 35mm"
    assert info["summary"]["iso"] == 200
    assert info["summary"]["f_number"] == 2.8
    assert info["gps"]["latitude"] == pytest.approx(24.7136, abs=1e-6)
    assert info["gps"]["longitude"] == pytest.approx(46.6753, abs=1e-6)
    assert info["gps"]["altitude_m"] == 612.0
    assert "google.com/maps" in info["gps"]["google_maps"]
    assert "openstreetmap.org" in info["gps"]["openstreetmap"]
    assert "legal" in info["gps"]["legal_warning"].lower()


def test_cli_image_info(tmp_path, capsys):
    import json

    from nexus.cli import main

    photo = _make_test_photo(tmp_path / "photo.jpg")
    assert main(["--image-info", str(photo)]) == 0
    out = capsys.readouterr().out
    info = json.loads(out)
    assert info["summary"]["model"] == "Model X100"
    assert info["gps"]["hidden"] is True and "latitude" not in info["gps"]
    assert "24.7136" not in out and "46.6753" not in out
    assert main(["--image-info", str(photo), "--show-location"]) == 0
    info = json.loads(capsys.readouterr().out)
    assert info["gps"]["latitude"] == pytest.approx(24.7136, abs=1e-6)
    assert info["gps"]["longitude"] == pytest.approx(46.6753, abs=1e-6)


def test_image_info_missing_file():
    from nexus.image_info import image_info

    with pytest.raises(ValueError):
        image_info("/nonexistent/photo.jpg")


def test_image_info_no_gps(tmp_path):
    PIL = pytest.importorskip("PIL")
    from PIL import Image

    from nexus.image_info import image_info

    path = tmp_path / "plain.jpg"
    Image.new("RGB", (10, 10)).save(path)
    for show in (False, True):
        info = image_info(str(path), show_location=show)
        assert info["gps"] is None
        assert "No GPS location" in info["privacy_note"]
