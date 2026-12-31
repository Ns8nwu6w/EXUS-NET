"""3.7.0: global app structural polish, presentation only."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INDEX = (ROOT / "index.html").read_text(encoding="utf-8")
LAYER = INDEX.split("3.7.0 global app layer")[1]


def test_version_360_everywhere():
    assert "Version 3.7.0" in INDEX
    assert "nexus-net-3.7.0" in (ROOT / "sw.js").read_text(encoding="utf-8")
    assert json.loads((ROOT / "version.json").read_text(encoding="utf-8")) == {
        "version": "3.7.0", "updated": "2026-12-31"}
    assert 'version = "3.7.0"' in (ROOT / "pyproject.toml").read_text(encoding="utf-8")


def test_splash_progress_offline_and_profile_entry():
    for marker in ['id="gaSplash"', "gaSplash", "gaProgress", "gaOffline",
                   "ga-profile-btn", "#/profile", "prefers-reduced-motion"]:
        assert marker in LAYER


def test_unified_bottom_navigation():
    for nav in ['data-ga-nav="home"', 'data-ga-nav="search"',
                'data-ga-nav="profile"', 'data-ga-nav="settings"',
                'data-ga-nav="menu"', "aria-current"]:
        assert nav in LAYER
    for label in ["الرئيسة", "بحث", "ملفي", "الإعدادات", "القائمة"]:
        assert label in LAYER


def test_home_trust_chips_and_consistent_states():
    for marker in ["ga-chips", "62 أداة", "محلي في جهازك قدر الإمكان",
                   "ga-empty", ":focus-visible", "env(safe-area-inset-bottom)"]:
        assert marker in LAYER


def test_install_icons_and_shortcuts():
    man = json.loads((ROOT / "manifest.webmanifest").read_text(encoding="utf-8"))
    purposes = {i["purpose"] for i in man["icons"]}
    assert purposes == {"any", "maskable"}
    assert len(man["shortcuts"]) == 3
    assert (ROOT / "icon-maskable.svg").exists()
    assert 'apple-touch-icon" href="icon.svg"' in INDEX
    assert "viewport-fit=cover" in INDEX


def test_no_new_tools_or_gate_changes_in_layer():
    # presentation layer must not introduce external sends or new gates
    for banned in ["fetch(", "XMLHttpRequest", "sendBeacon"]:
        assert banned not in LAYER
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "3.7.0" in readme and "Global app structural polish" in readme
