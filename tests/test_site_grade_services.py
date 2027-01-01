"""3.5.0: site grade via Mozilla Observatory + HackerTarget, disclosed."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INDEX = (ROOT / "index.html").read_text(encoding="utf-8")


def test_services_wired():
    assert "observatory-api.mdn.mozilla.net/api/v2/scan?host=" in INDEX
    assert "api.hackertarget.com/httpheaders/?q=" in INDEX
    assert "Promise.allSettled([ptObservatory(t.host),ptHackerTarget(t.home)])" in INDEX


def test_disclosure_and_consent_gate():
    for needle in ("ptGradeConsent", "ptReportConsent", "Mozilla Observatory",
                   "HackerTarget", "إقرار", "موافقة"):
        assert needle in INDEX
    # buttons start disabled until explicit consent
    assert 'id="ptGradeBtn" data-pt="t3btn" disabled' in INDEX
    assert 'id="ptReportBtn" data-pt="t10btn" disabled' in INDEX
    # no query/fragment/credentials are sent
    assert "home:u.origin+u.pathname" in INDEX
    assert "u.username||u.password" in INDEX


def test_honest_fallback_and_version():
    assert "فشلت الخدمتان معًا، ولم تُختلق نتيجة" in INDEX
    assert "فشلت خدمة واحدة، وتظهر نتيجة الأخرى بصدق" in INDEX
    assert "Version 4.1.0" in INDEX
    assert "nexus-net-4.1.0" in (ROOT / "sw.js").read_text(encoding="utf-8")
