"""4.3.0: harder coins, 95% locked, five timed gift packages."""
import json, re
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
INDEX = (ROOT / "index.html").read_text(encoding="utf-8")
LAYER = INDEX.split("3.8.0 game coins layer")[1]

def test_version():
    assert "Version 4.3.0" in INDEX
    assert json.loads((ROOT/"version.json").read_text())["version"] == "4.3.0"

def test_five_packages_prices():
    for frag in ['id:"day",days:1,sar:3,usd:"0.99"','id:"week",days:7,sar:5,usd:"1.99"',
                 'id:"month",days:30,sar:10,usd:"3.99"','id:"quarter",days:90,sar:25,usd:"9.99"',
                 'id:"year",days:365,sar:79,usd:"29.99"']:
        assert frag in LAYER
    assert "data-packages" in LAYER and "data-pass-code" in LAYER

def test_pass_expiry_and_activation():
    assert "passUntil" in LAYER and "passActive()" in LAYER
    assert "activatePass" in LAYER and "usedCodes" in LAYER
    assert "864e5" in LAYER  # expiry in days, local countdown
    # no plain activation codes in the site, hashes only
    assert not re.search(r"EXUS-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}(?!-XXXX)", INDEX.replace("EXUS-XXXX-XXXX-XXXX",""))

def test_harder_coins():
    assert "coins:50" in LAYER and "earn(10)" in LAYER  # daily
    assert "earn(1000)" in LAYER  # join bonus unchanged
    assert "const ALL_PRICE=25000" in LAYER
