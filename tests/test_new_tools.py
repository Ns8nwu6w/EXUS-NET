"""Tests for the ten 2.8.0 tools (CLI side).  No network: HTTP helpers
are monkeypatched.  All secrets below are synthetic fixtures."""

import base64
import json

import pytest

from nexus import new_tools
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

# Synthetic, never-real fixtures.
FAKE_AWS = "AKIA" + "IOSFODNN7EXAMPLE"[:16]
FAKE_GH = "ghp_" + "A" * 36
FAKE_PW_LINE = 'password = "correct-horse-99"'


def test_secret_scan_finds_and_masks():
    text = f"key={FAKE_AWS}\ntoken {FAKE_GH}\n{FAKE_PW_LINE}\n"
    findings = scan_secrets_text(text)
    rules = {f["rule"] for f in findings}
    assert "aws-access-key" in rules
    assert "github-token" in rules
    assert "generic-assignment" in rules
    blob = json.dumps(findings, ensure_ascii=False)
    assert FAKE_AWS not in blob
    assert FAKE_GH not in blob
    assert "correct-horse-99" not in blob
    assert "AKIA…" in blob  # first chars only


def test_secret_scan_ignores_placeholders():
    assert scan_secrets_text('password = "changeme"\napi_key = "your_key_here"') == []


def test_secret_scan_directory(tmp_path):
    (tmp_path / "config.txt").write_text(f"aws={FAKE_AWS}\n")
    (tmp_path / "clean.txt").write_text("hello world\n")
    (tmp_path / "blob.bin").write_bytes(b"\x00\x01" + FAKE_AWS.encode())
    result = scan_secrets_path(str(tmp_path))
    assert result["files_scanned"] == 2
    assert result["findings_count"] == 1
    assert result["findings"][0]["line"] == 1


def test_decode_base64_hex_url_rot13():
    assert decode_tool("base64", base64.b64encode("مرحبا".encode()).decode())["output"] == "مرحبا"
    assert decode_tool("hex", "48656c6c6f")["output"] == "Hello"
    assert decode_tool("url", "a%20b+c")["output"] == "a b c"
    assert decode_tool("rot13", "uryyb")["output"] == "hello"


def test_decode_jwt_warns_no_signature_check():
    def enc(obj):
        return base64.urlsafe_b64encode(
            json.dumps(obj).encode()).decode().rstrip("=")
    token = f"{enc({'alg': 'none'})}.{enc({'sub': '123', 'name': 'Test'})}.fakesig"
    result = decode_tool("jwt", token)
    assert '"sub": "123"' in result["output"]
    assert "WITHOUT verifying" in result["warning"]


def test_decode_xor_roundtrip_text():
    key = "K3y"
    plain = "hello xor world"
    cipher = bytes(b ^ key.encode()[i % len(key)]
                   for i, b in enumerate(plain.encode()))
    encoded = base64.b64encode(cipher).decode()
    assert decode_tool("xor", encoded, key=key)["output"] == plain


def test_decode_rejects_garbage():
    with pytest.raises(ValueError):
        decode_tool("hex", "zzzz")
    with pytest.raises(ValueError):
        decode_tool("jwt", "only.two")
    with pytest.raises(ValueError):
        decode_tool("nope", "x")


def test_email_check_classifies(monkeypatch):
    def fake_get(url, timeout, headers=None):
        if "gravatar" in url:
            return 404, b""
        if "github" in url:
            return 200, json.dumps({"total_count": 1}).encode()
        raise AssertionError(url)
    monkeypatch.setattr(new_tools, "_http_get", fake_get)
    result = check_email_registration("me@example.com")
    by_site = {r["site"]: r["status"] for r in result["results"]}
    assert by_site["Gravatar"] == "not_found"
    assert by_site["GitHub"] == "found"
    assert by_site["Google"] == "manual"
    assert "example.com" == result["email_domain"]
    # The full email is never echoed back in results.
    assert "me@example.com" not in json.dumps(result)


def test_email_check_unknown_on_block(monkeypatch):
    monkeypatch.setattr(new_tools, "_http_get",
                        lambda url, timeout, headers=None: (403, b""))
    result = check_email_registration("me@example.com")
    by_site = {r["site"]: r["status"] for r in result["results"]}
    assert by_site["GitHub"] == "unknown"
    with pytest.raises(ValueError):
        check_email_registration("not-an-email")


def test_subdomains_from_ct_logs(monkeypatch):
    def fake_get(url, timeout, headers=None):
        if "crt.sh" in url:
            return 200, json.dumps([
                {"name_value": "www.example.com\n*.api.example.com"},
                {"name_value": "other.org"},
            ]).encode()
        return 200, json.dumps([
            {"dns_names": ["mail.example.com", "example.com"]}]).encode()
    monkeypatch.setattr(new_tools, "_http_get", fake_get)
    result = find_subdomains("https://www.example.com/path")
    assert result["domain"] == "example.com"
    assert result["subdomains"] == [
        "api.example.com", "example.com", "mail.example.com",
        "www.example.com"]


def test_file_encrypt_decrypt_roundtrip(tmp_path):
    source = tmp_path / "note.txt"
    source.write_bytes("سرّي secret data 123".encode())
    encrypted = encrypt_file_cli(str(source), "pw-strong-1")
    blob = (tmp_path / "note.txt.nexenc").read_bytes()
    assert b"secret data" not in blob
    out = tmp_path / "back.txt"
    decrypt_file_cli(encrypted["output"], "pw-strong-1", output=str(out))
    assert out.read_bytes() == "سرّي secret data 123".encode()
    with pytest.raises(ValueError):
        decrypt_file_cli(encrypted["output"], "wrong-password",
                         output=str(tmp_path / "nope.txt"))
    assert not (tmp_path / "nope.txt").exists()


def test_chacha20_rfc8439_vector():
    # RFC 8439 section 2.4.2 test vector (keystream XOR of plaintext).
    key = bytes(range(32))
    nonce = bytes.fromhex("000000000000004a00000000")
    # Counter starts at 1 in our construction, matching the RFC example
    # only for block function; check block function against RFC 2.3.2.
    block_key = bytes(range(32))
    block_nonce = bytes.fromhex("000000090000004a00000000")
    block = new_tools._chacha20_block(block_key, 1, block_nonce)
    assert block.hex() == (
        "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
        "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e")


def test_password_generation_and_strength():
    generated = generate_password(length=24)
    assert len(generated["value"]) == 24
    assert generated["entropy_bits"] > 100
    phrase = generate_password(passphrase=True, words=6)
    assert len(phrase["value"].split("-")) == 6
    assert phrase["entropy_bits"] > 40
    assert password_strength("password123")["score_0_to_4"] <= 1
    assert password_strength("Xq9!mZ2#vL8&pR4w")["score_0_to_4"] >= 3
    with pytest.raises(ValueError):
        generate_password(length=4)


def test_wayback_history(monkeypatch):
    rows = [["timestamp", "original", "statuscode", "mimetype"],
            ["20200101000000", "https://example.com/", "200", "text/html"],
            ["20210101000000", "https://example.com/about", "200",
             "text/html"]]
    monkeypatch.setattr(
        new_tools, "_http_get",
        lambda url, timeout, headers=None: (200, json.dumps(rows).encode()))
    result = wayback_history("example.com")
    assert result["count"] == 2
    assert result["snapshots"][0]["date"] == "2020-01-01"
    assert result["snapshots"][0]["snapshot_url"].startswith(
        "https://web.archive.org/web/20200101000000/")
