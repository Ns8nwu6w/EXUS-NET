"""3.5.0: local profile page + Dexie database + MiniSearch offline search."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INDEX = (ROOT / "index.html").read_text(encoding="utf-8")
LAYER = INDEX.split("3.5.0 local profile layer")[1]


def test_version_350_everywhere():
    assert "Version 4.4.0" in INDEX
    assert "nexus-net-4.4.0" in (ROOT / "sw.js").read_text(encoding="utf-8")
    assert json.loads((ROOT / "version.json").read_text(encoding="utf-8")) == {
        "version": "4.4.0", "updated": "2027-01-01"}
    assert 'version = "4.4.0"' in (ROOT / "pyproject.toml").read_text(encoding="utf-8")


def test_libraries_bundled_locally_with_licenses():
    for path in ["vendor/dexie/dexie.min.js", "vendor/dexie/LICENSE",
                 "vendor/minisearch/minisearch.min.js", "vendor/minisearch/LICENSE"]:
        assert (ROOT / path).is_file() and (ROOT / path).stat().st_size > 500
    assert "Apache License" in (ROOT / "vendor/dexie/LICENSE").read_text(encoding="utf-8")
    assert "Permission is hereby granted" in (
        ROOT / "vendor/minisearch/LICENSE").read_text(encoding="utf-8")
    assert 'src="vendor/dexie/dexie.min.js?v=3.8.0"' in LAYER
    assert 'src="vendor/minisearch/minisearch.min.js?v=3.8.0"' in LAYER
    assert "https://cdn" not in LAYER and "unpkg" not in LAYER


def test_profile_page_honest_not_an_account():
    for marker in ["ملفي في هذا الجهاز", "#/profile", "هذا ليس حسابًا",
                   "لا بريد ولا كلمة مرور", "لا يتزامن", "مسحت بيانات المتصفح",
                   "تصدير ملفي ملفًا", "استيراد ملفي من ملف", "مسح ملفي",
                   "window.confirm", "pfExport", "pfImport", "pfClear",
                   "My profile on this device", "This is not an account"]:
        assert marker in LAYER


def test_dexie_migration_and_tables():
    for marker in ['new Dexie("exus-profile")', 'kv:"key"', 'notes:"++id,created"',
                   'history:"++id,time,slug"', "migrated", "exus-fav", "exus-recent",
                   "exus-prefs", "exus-history", "syncToDb"]:
        assert marker in LAYER


def test_minisearch_arabic_offline():
    for marker in ["new MiniSearch", "processTerm", "prefix:true", "fuzzy:0.2",
                   "const SYN=", "function norm(", "buildIndex", "pfSearchExtra",
                   "نتائج أخرى من الدليل والأسئلة وملاحظاتك"]:
        assert marker in LAYER


def test_docs_updated():
    for marker in ["قاعدة Dexie", "بحث MiniSearch", "هل «ملفي» حساب؟",
                   "ملفي في هذا الجهاز</h3>", "3.5.0"]:
        assert marker in INDEX
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "3.5.0" in readme and "Dexie" in readme and "MiniSearch" in readme
