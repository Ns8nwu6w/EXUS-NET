"""4.2.0: global-site structural polish, additive only."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INDEX = (ROOT / "index.html").read_text(encoding="utf-8")


def test_version():
    assert "Version 4.2.0" in INDEX
    assert "nexus-net-4.2.0" in (ROOT / "sw.js").read_text(encoding="utf-8")
    assert json.loads((ROOT / "version.json").read_text()) == {
        "version": "4.2.0", "updated": "2027-01-01"}


def test_quick_actions_and_search():
    for marker in ["exQuick", "ex-clear", "ex-empty", "أفحص صورة",
                   "أشفّر ملفًا", "#/account", "#/shop",
                   "ما لقينا أداة بهذه الكلمة"]:
        assert marker in INDEX, marker


def test_collapsible_lazy_accessible():
    for marker in ["ex-group-head", "aria-expanded", "content-visibility:auto",
                   "prefers-reduced-motion", ":focus-visible"]:
        assert marker in INDEX, marker


def test_no_regression_markers():
    for marker in ["انضم إلى القناة وسوف تحصل على ألف عملة",
                   "هدية رسمية تفتح كل الأدوات", "12 كلمة"]:
        assert marker in INDEX, marker
