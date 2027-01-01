"""Post-quantum encryption page (2.8.0): vendored typage, gated, local."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INDEX = (ROOT / "index.html").read_text(encoding="utf-8")


def test_typage_vendored_locally_with_license():
    bundle = ROOT / "vendor" / "typage" / "age.js"
    license_file = ROOT / "vendor" / "typage" / "LICENSE"
    assert bundle.is_file() and bundle.stat().st_size > 50_000
    assert "mlkem768x25519" in bundle.read_text(encoding="utf-8", errors="ignore")
    text = license_file.read_text(encoding="utf-8")
    assert "age-encryption" in text and "@noble/post-quantum" in text


def test_pq_page_registered_and_gated():
    assert '"post-quantum-encryption","newtools","newtools:10"' in INDEX
    assert 'id="nt-pq"' in INDEX
    assert 'vendor/typage/age.js?v=3.8.0' in INDEX
    # No CDN for the crypto library.
    assert "cdn" not in INDEX.split("vendor/typage/age.js")[0].rsplit("ntLoadScript", 1)[-1]


def test_private_key_not_stored_and_warnings_present():
    pq_js = INDEX.split("/* 11) Post-quantum encryption")[1].split("/* Gate + wiring */")[0]
    assert "localStorage" not in pq_js and "sessionStorage" not in pq_js
    assert "ML-KEM-768 + X25519" in INDEX
    assert "ضياع المفتاح الخاص أو كلمة المرور يعني ضياع الملف" in INDEX
    assert "AES-256" in INDEX
