"""4.3.0: harder coins, 95% locked, five timed gift packages."""
import json, re
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
INDEX = (ROOT / "index.html").read_text(encoding="utf-8")
LAYER = INDEX.split("3.8.0 game coins layer")[1]

def test_version():
    assert "Version 4.4.0" in INDEX
    assert json.loads((ROOT/"version.json").read_text())["version"] == "4.4.0"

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
    # unique signed codes bound to the buyer's account; public key only
    assert "PASS_PUB" in LAYER and "EXUS2" in LAYER
    assert "data-pass-acct" in LAYER and "localAccountId" in LAYER
    assert "payload.acct!==acct" in LAYER
    for old_hash in ["fb592454","96cb7a97","93eef8ef","939bf7ef","85b90ef6"]:
        assert old_hash not in INDEX  # shared codes cancelled
    assert '"d":' not in LAYER.split("PASS_PUB")[1][:200]  # no private key

def test_harder_coins():
    assert "coins:50" in LAYER and "earn(10)" in LAYER  # daily
    assert "earn(1000)" in LAYER  # join bonus unchanged
    assert "const ALL_PRICE=25000" in LAYER
