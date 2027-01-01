"""4.0.0: official Discord gift unlocks every tool, manual check only."""
import json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
INDEX = (ROOT / "index.html").read_text(encoding="utf-8")

def test_version_bumped():
    assert "Version 4.0.0" in INDEX
    assert "nexus-net-4.0.0" in (ROOT / "sw.js").read_text(encoding="utf-8")
    assert json.loads((ROOT / "version.json").read_text()) == {"version": "4.0.0", "updated": "2027-01-01"}

def test_gift_offer_wording():
    for text in ["هدية رسمية تفتح كل الأدوات", "100 ريال", "49 دولارًا", "مالك كل الأدوات",
                 "تتحقق الإدارة يدويًا", "لا يوجد دفع تلقائي ولا بوابة دفع",
                 "لا تُسترد بعد قبولها وفتح الأدوات إلا بحسب قواعد Discord",
                 "لا ترسل كلمة مرورك أو أي توكن", "data-gift-box"]:
        assert text in INDEX
    assert "https://discord.gg/3avdDAAmg5" in INDEX

def test_gift_in_guide_faq_readme_changelog():
    assert "giftFaqQ" in INDEX and "giftT" in INDEX
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "4.0.0" in readme and "هدية رسمية تفتح كل الأدوات" in readme
    assert '["3.9.0","2027-01-01","هدية رسمية' in INDEX
