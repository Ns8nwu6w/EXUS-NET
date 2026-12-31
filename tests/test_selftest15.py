"""3.7.0: fifteen more self-testing tools, human wording throughout."""
import json
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[1]
INDEX = (ROOT / "index.html").read_text(encoding="utf-8")
README = (ROOT / "README.md").read_text(encoding="utf-8")

NEW = ["osv-deps", "retire-js", "email-spoofing", "lookalike-domains",
       "tech-fingerprint", "exposure-probe", "graphql-check",
       "cors-clickjack", "csp-check", "cert-expiry", "dns-health",
       "cloud-storage-check", "repo-scorecard", "webrtc-leak", "jwt-cookies"]


def test_version_370():
    assert "Version 3.7.0" in INDEX
    assert "nexus-net-3.7.0" in (ROOT / "sw.js").read_text(encoding="utf-8")
    assert json.loads((ROOT / "version.json").read_text(encoding="utf-8")) == {
        "version": "3.7.0", "updated": "2026-12-31"}


def test_all_fifteen_registered_with_pages():
    for i, slug in enumerate(NEW):
        assert f'["{slug}","pentest","pentest:{10 + i}"' in INDEX, slug
        assert f'id="pt-' in INDEX
    tools = INDEX.split("const TOOLS=[")[1].split("];")[0]
    assert len(re.findall(r'\["[a-z0-9-]+","', tools)) == 62


def test_human_wording_no_robotic_phrase():
    for text in (INDEX, README):
        assert "الشروط القوية" not in text
        assert "شروط قوية" not in text
        assert "strong terms" not in text.lower()
    assert "قبل أن تبدأ، اقرأ هذا الكلام على مهلك" in INDEX
    assert "أنا أفحص أشيائي أنا فقط" in INDEX
    assert "تمام، افتح لي الأدوات" in INDEX


def test_disclosed_sends_and_limits():
    for marker in ["api.osv.dev", "cloudflare-dns.com", "crt.sh", "rdap.org",
                   "api.securityscorecards.dev", "stun.l.google.com",
                   "s3.amazonaws.com", "api.hackertarget.com"]:
        assert marker in INDEX, marker
    # gentle caps are in the code, not just the copy
    assert "slice(0,50)" in INDEX      # OSV deps cap
    assert "slice(0,24)" in INDEX      # lookalikes cap
    assert "slice(0,10)" in INDEX      # buckets cap


def test_no_exploitation_surface():
    layer = INDEX.split("3.7.0: fifteen more checks")[1].split("PENTEST-END")[0]
    for banned in ["passwords.txt", "wordlist", "brute", "exploit("]:
        assert banned not in layer.lower()
