"""4.3.0: official Discord gift unlocks every tool, manual check only."""
import json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
INDEX = (ROOT / "index.html").read_text(encoding="utf-8")

def test_version_bumped():
    assert "Version 4.4.0" in INDEX
    assert "nexus-net-4.4.0" in (ROOT / "sw.js").read_text(encoding="utf-8")
    assert json.loads((ROOT / "version.json").read_text()) == {"version": "4.4.0", "updated": "2027-01-01"}

def test_gift_offer_wording():
    for text in ["باقات الهدية الرسمية تفتح كل الأدوات", "باقة شهر", "10 ريالات", "3.99 دولار",
                 "تتحقق الإدارة يدويًا", "لا دفع تلقائي ولا تحقق تلقائي",
                 "لا تُسترد بعد قبولها وتفعيل الباقة إلا بحسب قواعد Discord",
                 "لا ترسل كلمة مرورك أو أي توكن", "data-gift-box", "data-packages"]:
        assert text in INDEX
    assert "https://discord.gg/3avdDAAmg5" in INDEX

def test_gift_in_guide_faq_readme_changelog():
    assert "giftFaqQ" in INDEX and "giftT" in INDEX
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "4.4.0" in readme and "باقات الهدية الرسمية" in readme
    assert '["3.9.0","2027-01-01","هدية رسمية' in INDEX
