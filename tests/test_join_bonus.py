"""4.3.0: join Discord channel, claim 1000 coins once per device."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INDEX = (ROOT / "index.html").read_text(encoding="utf-8")
README = (ROOT / "README.md").read_text(encoding="utf-8")


def test_join_bonus_wording_and_honest_limit():
    for text in ["انضم إلى القناة وسوف تحصل على ألف عملة",
                 "استلم 1000 عملة", "data-join-box",
                 "لا يستطيع التحقق من عضويتك في Discord تلقائيًا",
                 "https://discord.gg/3avdDAAmg5"]:
        assert text in INDEX


def test_join_bonus_once_only():
    assert "joinBonus:false" in INDEX
    assert "state.joinBonus=p.joinBonus===true" in INDEX
    assert "state.joinBonus=q.joinBonus===true" in INDEX
    assert "function claimJoin(){if(state.joinBonus)return;state.joinBonus=true;earn(1000);}" in INDEX
    assert "data-coin-join-home" in INDEX


def test_join_bonus_docs_and_version():
    assert "joinFaqQ" in INDEX and "4.4.0" in INDEX
    assert "4.1.0 — Join the channel" in README
    assert '"version":"4.4.0"' in (ROOT / "version.json").read_text(encoding="utf-8")
