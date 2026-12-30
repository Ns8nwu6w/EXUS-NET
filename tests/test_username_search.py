"""Tests for the 2.5.0 username-search tool (mocked network only)."""

import pytest

from nexus.username_search import (
    SITES,
    Site,
    check_site,
    classify,
    clean_username,
    search_username,
)


def test_clean_username_accepts_and_strips_at():
    assert clean_username("torvalds") == "torvalds"
    assert clean_username(" @some.name-1_2 ") == "some.name-1_2"
    assert clean_username("a") == "a"


@pytest.mark.parametrize("bad", [
    "", "  ", "@", "has space", "a/b", "a?b", "../etc", "a..b",
    "-leading", "trailing-", ".dot", "dot.", "x" * 65,
    "name<script>", "اسم", "a@b",
])
def test_clean_username_rejects_bad(bad):
    with pytest.raises(ValueError):
        clean_username(bad)


def test_site_list_is_large_unique_and_https():
    assert len(SITES) >= 50
    names = [site.name for site in SITES]
    assert len(names) == len(set(names))
    for site in SITES:
        assert site.profile.startswith("https://")
        assert "{u}" in site.profile
        assert site.mode in ("status", "marker", "manual", "roblox")
        url = site.profile_url("some.name")
        assert "some.name" in url or "some%2Ename" in url


def test_profile_url_encodes_username():
    site = Site("Example", "https://example.com/{u}")
    assert site.profile_url("a b/c") == "https://example.com/a%20b%2Fc"


def test_classify_status_mode():
    site = Site("Example", "https://example.com/{u}")
    assert classify(site, "x", 200, "https://example.com/x", "")[0] \
        == "found"
    assert classify(site, "x", 404, "https://example.com/x", "")[0] \
        == "not_found"
    assert classify(site, "x", 410, "https://example.com/x", "")[0] \
        == "not_found"
    for code in (401, 403, 429, 500, 503):
        assert classify(site, "x", code, "https://example.com/x",
                        "")[0] == "unknown"


def test_classify_login_redirect_is_unknown_not_found():
    site = Site("Example", "https://example.com/{u}")
    verdict, _ = classify(site, "x", 200,
                          "https://example.com/accounts/login/", "hi")
    assert verdict == "unknown"


def test_classify_marker_mode_needs_marker():
    site = Site("Example", "https://example.com/{u}", mode="marker",
                present=("profile_header",),
                missing=("could not be found",))
    assert classify(site, "x", 200, "u", "...profile_header...")[0] \
        == "found"
    assert classify(site, "x", 200, "u", "could not be found")[0] \
        == "not_found"
    assert classify(site, "x", 200, "u", "generic page")[0] == "unknown"


def test_classify_missing_exact_api_body():
    site = Site("Example", "https://example.com/{u}",
                missing_exact=("[]", "null"))
    assert classify(site, "x", 200, "u", "[]")[0] == "not_found"
    assert classify(site, "x", 200, "u", " null ")[0] == "not_found"
    assert classify(site, "x", 200, "u", '[{"id":1}]')[0] == "found"


def test_classify_roblox_exact_name_only():
    site = Site("Roblox", "https://example.com/{u}", mode="roblox")
    body = '{"data":[{"name":"Torvalds"},{"name":"torvalds2"}]}'
    assert classify(site, "torvalds", 200, "u", body)[0] == "found"
    assert classify(site, "torvald", 200, "u", body)[0] == "not_found"
    assert classify(site, "torvalds", 200, "u", "not json")[0] \
        == "unknown"


def test_manual_site_makes_no_request():
    site = Site("Example", "https://example.com/{u}", mode="manual",
                note="login wall")

    def fetch(url, timeout):  # pragma: no cover - must not be called
        raise AssertionError("manual sites must not be fetched")

    result = check_site(site, "someone", fetch=fetch)
    assert result["status"] == "unknown"
    assert result["url"] == "https://example.com/someone"


def test_network_error_is_unknown():
    site = Site("Example", "https://example.com/{u}")

    def fetch(url, timeout):
        raise TimeoutError("slow")

    result = check_site(site, "someone", fetch=fetch)
    assert result["status"] == "unknown"
    assert "TimeoutError" in result["reason"]


def test_search_username_with_mocked_fetch():
    sites = [
        Site("Found", "https://found.example/{u}"),
        Site("Missing", "https://missing.example/{u}"),
        Site("Blocked", "https://blocked.example/{u}"),
        Site("Manual", "https://manual.example/{u}", mode="manual"),
    ]
    answers = {
        "https://found.example/torvalds": (200, "u", "profile"),
        "https://missing.example/torvalds": (404, "u", ""),
        "https://blocked.example/torvalds": (403, "u", "captcha"),
    }
    result = search_username(
        "@torvalds", fetch=lambda url, timeout: answers[url],
        sites=sites)
    assert result["username"] == "torvalds"
    assert result["sites_checked"] == 4
    assert result["counts"] == {"found": 1, "not_found": 1,
                                "unknown": 2}
    assert result["found"][0]["site"] == "Found"
    assert "same person" in result["honest_limits"]
    assert "legal" in result["legal_warning"].lower()
    assert "المسؤولية القانونية" in result["legal_warning"]


def test_search_username_rejects_bad_name_before_fetching():
    def fetch(url, timeout):  # pragma: no cover - must not be called
        raise AssertionError("must validate first")

    with pytest.raises(ValueError):
        search_username("bad/name", fetch=fetch)
