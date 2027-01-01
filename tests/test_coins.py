"""3.8.0: EXUS game coins — 3 free tools, 59 coin tools, local balance."""
import json, re
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
INDEX = (ROOT / "index.html").read_text(encoding="utf-8")
LAYER = INDEX.split("3.8.0 game coins layer")[1]

def _list(name):
    m = re.search(r'const %s=\[(.*?)\];' % name, LAYER, re.S)
    return re.findall(r'"([^"]+)"', m.group(1))

def _slugs():
    tools = INDEX.split("const TOOLS=[")[1].split("\n];")[0]
    return re.findall(r'\n \["([^"]+)",', tools)

def test_version_bumped():
    assert "Version 4.3.0" in INDEX
    assert "nexus-net-4.3.0" in (ROOT / "sw.js").read_text(encoding="utf-8")
    assert json.loads((ROOT / "version.json").read_text()) == {"version": "4.3.0", "updated": "2027-01-01"}

def test_three_free_fifty_nine_coin_tools():
    slugs, free = _slugs(), _list("FREE")
    assert len(slugs) == 62 and len(set(slugs)) == 62
    assert len(free) == 3 and set(free) <= set(slugs)
    assert len([s for s in slugs if s not in free]) == 59

def test_prices_and_all_access():
    assert "const ALL_PRICE=25000" in LAYER
    assert "return 3000" in LAYER and "return 1500" in LAYER and "return 500" in LAYER
    premium, advanced = _list("PREMIUM"), _list("ADVANCED")
    assert set(premium) <= set(_slugs()) and set(advanced) <= set(_slugs())
    assert not (set(premium) & set(_list("FREE")))

def test_local_balance_dexie_and_missions():
    assert "exus-coins-v1" in LAYER and 'new Dexie("exus-profile")' in LAYER
    assert "coins:50" in LAYER and "claimDaily" in LAYER
    assert "state.visits.length<3" in LAYER and "state.uses.length<3" in LAYER

def test_shop_discord_and_honest_limit():
    assert 'data-page="shop"' in LAYER or 'dataset.page="shop"' in LAYER
    assert "https://discord.gg/3avdDAAmg5" in LAYER
    assert "ليس حماية دفع حقيقية" in LAYER
    assert "راقي" in LAYER
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "3.8.0" in readme and "عملات EXUS" in readme
