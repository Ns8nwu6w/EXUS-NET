"""Structural layer (3.1.0): favorites/recent, smart search, settings,
terms/privacy/status pages, PWA, lazy libraries. Additive only."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INDEX = (ROOT / "index.html").read_text(encoding="utf-8")


def test_version_300():
    assert "Version 3.4.0" in INDEX


def test_favorites_recent_and_counters():
    for marker in ["exus-fav", "exus-recent", "ex-star", "ex-count",
                   "المفضلة", "استخدمتها أخيرًا"]:
        assert marker in INDEX


def test_smart_search_synonyms_and_shortcuts():
    assert "window.__homeSearch" in INDEX
    assert "SYN" in INDEX and "موقع" in INDEX
    assert "ctrlKey" in INDEX and "exSearchBtn" in INDEX and "exTop" in INDEX


def test_settings_history_never_stores_secrets():
    assert "exus-prefs" in INDEX and "exus-history" in INDEX
    assert "HIST_SAFE" in INDEX
    # History text is whitelisted to safe network tools only.
    safe = INDEX.split("HIST_SAFE=new Set(")[1].split(")")[0]
    for slug in ["secret-scan", "password-check", "image-info",
                 "post-quantum-encryption", "file-encryption"]:
        assert slug not in safe
    assert "لا تُحفظ أبدًا أسرار أو مفاتيح أو كلمات مرور أو مواقع صور" in INDEX


def test_terms_privacy_status_pages():
    for marker in ['makeExtra("settings")', 'makeExtra("terms")',
                   'makeExtra("privacy")', 'makeExtra("status")',
                   "الشروط العامة", "الخصوصية", "حالة الأدوات", "STATUS_KIND"]:
        assert marker in INDEX


def test_pwa_manifest_and_service_worker():
    manifest = json.loads((ROOT / "manifest.webmanifest").read_text(encoding="utf-8"))
    assert manifest["name"] == "NEXUS-NET"
    assert manifest["display"] == "standalone"
    assert manifest["background_color"] == "#050505"
    assert (ROOT / "icon.svg").is_file()
    sw = (ROOT / "sw.js").read_text(encoding="utf-8")
    assert "nexus-net-3.4.0" in sw
    # External disclosed sends are never intercepted.
    assert "url.origin !== self.location.origin" in sw
    assert 'rel="manifest"' in INDEX
    assert "serviceWorker" in INDEX


def test_heavy_libraries_lazy_not_eager():
    assert '<script src="vendor/exifr/full.umd.js' not in INDEX
    assert '<script src="vendor/leaflet/leaflet.js' not in INDEX
    assert '<script src="vendor/suncalc/suncalc.js' not in INDEX
    assert "LIB_FOR" in INDEX and "lazyFor" in INDEX


def test_result_actions_examples_related_progress():
    for marker in ["نسخ النتيجة", "تصدير النتيجة نصًا", "مثال جاهز",
                   "أدوات ذات صلة", "exProgress", "EXAMPLES"]:
        assert marker in INDEX
