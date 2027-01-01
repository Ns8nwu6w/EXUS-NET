"""4.3.0: local account (12 words + 6-digit PIN) and security audit fixes."""
import json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
INDEX=(ROOT/"index.html").read_text(encoding="utf-8")

def test_version():
    assert "Version 4.3.0" in INDEX
    assert "nexus-net-4.3.0" in (ROOT/"sw.js").read_text()
    assert json.loads((ROOT/"version.json").read_text())["version"]=="4.3.0"

def test_account_crypto_design():
    for t in ["exus-account-v1","PBKDF2","600000","AES-GCM","getRandomValues",
              "validPhrase","accountId","lockUntil","acct-hidden","#/account",
              "عبارة الاسترداد","رمز التحقق من 6 أرقام","لا خادم حسابات",
              "من يملكها يملك الحساب","exus-account-backup"]:
        assert t in INDEX,t
    # phrase never stored plain: only cipher field persisted
    assert "cipher:b64(cipher)" in INDEX
    assert "phrase:pendingPhrase" not in INDEX

def test_wordlist_2048():
    import re
    m=re.search(r'const WORDS="([a-z ]+)"\.split',INDEX)
    words=m.group(1).split()
    assert len(words)==2048 and words[0]=="abandon" and words[-1]=="zoo"
    assert len(set(words))==2048

def test_audit_fixes():
    assert "Content-Security-Policy" in INDEX
    assert 'name="referrer" content="no-referrer"' in INDEX
    assert "esc(profile.photo)" in INDEX
    assert "f.size>1048576" in INDEX
    assert "Math.min(1000000" in INDEX  # coin clamp
    assert 'url.pathname.endsWith("/version.json")' in (ROOT/"sw.js").read_text()
    assert 'target="_blank" rel="noopener noreferrer"' in INDEX
    assert 'href="javascript:' not in INDEX
    assert "eval(" not in INDEX
