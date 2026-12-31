"""Trust layer (3.4.0): about/contact/changelog/faq/guide, footer,
update notice, status last-checked, friendly errors, confirmations,
accessibility, share image and search metadata. Additive only."""
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INDEX = (ROOT / "index.html").read_text(encoding="utf-8")
LAYER = INDEX.split("3.4.0 trust layer")[1]


def test_version_330_everywhere():
    assert "Version 3.7.0" in INDEX
    assert "nexus-net-3.7.0" in (ROOT / "sw.js").read_text(encoding="utf-8")
    assert json.loads((ROOT / "version.json").read_text(encoding="utf-8")) == {
        "version": "3.7.0", "updated": "2026-12-31"}
    assert 'version = "3.7.0"' in (ROOT / "pyproject.toml").read_text(encoding="utf-8")


def test_trust_pages_and_no_personal_email():
    for marker in ['"contact","changelog","faq","guide"', "من نحن", "تواصل معنا",
                   "سجل التغييرات", "الأسئلة الشائعة", "دليل الاستخدام",
                   "لا ننشر بريدًا شخصيًا", "/issues"]:
        assert marker in LAYER
    # no email address is published anywhere in the trust layer
    assert not re.search(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", LAYER)
    for route in ["#/contact", "#/faq", "#/guide", "#/changelog"]:
        assert route in LAYER


def test_changelog_entries_with_dates():
    entries = re.findall(r'\["(\d+\.\d+\.\d+)","(\d{4}-\d{2}-\d{2})"', LAYER)
    assert len(entries) >= 13
    assert entries[0] == ("3.7.0", "2026-12-31")
    assert ("3.4.0", "2026-12-30") in entries
    assert ("3.2.0", "2026-12-30") in entries


def test_footer_version_terms_privacy_source_licenses():
    for marker in ["trust-footer", "trust-badge", "#/terms", "#/privacy",
                   "/blob/main/LICENSE", "المصدر على GitHub", "آخر تحديث"]:
        assert marker in LAYER


def test_update_notice_and_status_last_checked():
    for marker in ["exUpdate", "حدّث الآن", "version.json?t=", "__exShowUpdate",
                   "updatefound", "SKIP_WAITING", "status-checked",
                   "آخر فحص لحالة الأدوات", "exus-status-checked"]:
        assert marker in LAYER
    assert "SKIP_WAITING" in (ROOT / "sw.js").read_text(encoding="utf-8")


def test_friendly_errors_retry_and_confirmations():
    for marker in ["friendlyError", "إعادة المحاولة", "ex-retry",
                   "exConfirm", "تأكيد قبل المتابعة",
                   "#exClearHist,#exClearAll,#locShow,#mediaLocBtn",
                   "showModal"]:
        assert marker in LAYER


def test_accessibility_basics():
    for marker in ["skip-link", "تخطَّ إلى المحتوى", "aria-live",
                   "aria-current", ":focus-visible{outline:3px",
                   "min-height:48px", "sr-only"]:
        assert marker in LAYER


def test_share_image_and_search_metadata():
    for marker in ['property="og:title"', 'property="og:image"',
                   "og-image.svg", 'name="twitter:card"',
                   'rel="canonical"', "application/ld+json",
                   'name="robots" content="index,follow"']:
        assert marker in INDEX
    og = (ROOT / "og-image.svg").read_text(encoding="utf-8")
    assert 'viewBox="0 0 1200 630"' in og and "NEXUS-NET" in og
    robots = (ROOT / "robots.txt").read_text(encoding="utf-8")
    assert "Allow: /" in robots and "sitemap.xml" in robots
    sitemap = (ROOT / "sitemap.xml").read_text(encoding="utf-8")
    assert "https://ns8nwu6w.github.io/EXUS-NET/" in sitemap
    assert "<lastmod>2026-12-30</lastmod>" in sitemap


def test_no_tool_pages_or_gates_removed():
    tools = INDEX.split("const TOOLS=[")[1].split("];")[0]
    assert len(re.findall(r'\["[a-z0-9-]+","', tools)) == 62
    for gate in ["extraGate", "advGate", "userGate", "newGate", "ptGate"]:
        assert gate in INDEX
