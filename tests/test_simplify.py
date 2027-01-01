"""Simplification layer (3.2.0): collapsible merged categories, short
names, one icon per tool, wizard shortcuts, search chips, simple mode.
Additive only; no tool/gate/link changes."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INDEX = (ROOT / "index.html").read_text(encoding="utf-8")
LAYER = INDEX.split("3.2.0 simplification layer")[1]


def test_version_320():
    assert "Version 4.3.0" in INDEX
    assert "nexus-net-4.3.0" in (ROOT / "sw.js").read_text(encoding="utf-8")


def test_collapsible_merged_categories():
    for marker in ["side-toggle", "side-items", "aria-expanded", "FOLD",
                   "الشبكة والمنافذ", "الصورة والموقع", "الخصوصية والحسابات",
                   "أدوات متنوعة", "expandCurrent"]:
        assert marker in LAYER


def test_short_names_and_distinct_icons_for_all_62():
    short = LAYER.split("const SHORT={")[1].split("};")[0]
    icons = LAYER.split("const TOOL_ICONS={")[1].split("};")[0]
    short_slugs = re.findall(r'"([a-z0-9-]+)":\[', short)
    icon_slugs = re.findall(r'"([a-z0-9-]+)":\'', icons)
    assert len(short_slugs) == 62 and len(set(short_slugs)) == 62
    assert len(icon_slugs) == 62 and len(set(icon_slugs)) == 62
    assert set(short_slugs) == set(icon_slugs)
    # every icon drawing is distinct
    drawings = re.findall(r":'([^']+)'", icons)
    assert len(set(drawings)) == 62
    for name in ["معلومات الصورة", "تشفير ما بعد الكم", "تقرير اختبار موقعي"]:
        assert name in short


def test_wizard_chips_and_simple_mode():
    for marker in ["ماذا تريد أن تفعل؟", "أفحص صورة", "أشفر ملفًا",
                   "أفحص موقعي", "أبحث عن حساب", "ex-chip", "أمثلة بحث جاهزة",
                   "exus-mode", "TOP12", "البسيط يعرض أهم 12 أداة"]:
        assert marker in LAYER
    top12 = LAYER.split("const TOP12=[")[1].split("];")[0]
    assert len(re.findall(r'"[a-z0-9-]+"', top12)) == 12
    # simple is the default and search still covers every tool
    assert 'store.get("exus-mode","simple")' in LAYER
    assert "prevSearch(query,silent)" in LAYER


def test_no_tool_pages_or_gates_removed():
    # all 62 tool routes still registered in the shell registry
    tools = INDEX.split("const TOOLS=[")[1].split("];")[0]
    assert len(re.findall(r'\["[a-z0-9-]+","', tools)) == 62
    for gate in ["extraGate", "advGate", "userGate", "newGate", "ptGate"]:
        assert gate in INDEX
