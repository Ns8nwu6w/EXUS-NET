"""Username lookup across well-known sites for NEXUS-NET (2.5.0).

Checks whether a public profile URL for a username exists on a built-in
list of well-known sites, so you can audit your *own* username (or one
you have the owner's explicit permission to check). One plain GET per
site with a clear User-Agent, short timeouts and limited concurrency;
no login, no private data, no captcha/block bypass. Sites that block
automated checks, require login, or answer ambiguously are reported
honestly as "unknown" with a link for manual checking.

The site list below was written by hand for this project from the
well-known public profile URL patterns of each service. It was
inspired by the idea behind Sherlock (sherlock-project/sherlock,
MIT) and Maigret (soxoj/maigret, MIT); no code or site data was
copied from either project.

Legal terms: search only your own username, or a username whose
owner gave you explicit permission. Tracking or harassing people and
collecting private data are prohibited. Results are public links
only; an account with the same name does not mean it is the same
person. You alone bear full legal responsibility for how you use the
results; the tool's author is not responsible for misuse.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from urllib.parse import quote, urlparse

LEGAL_WARNING = (
    "Legal notice: search only your own username, or a username whose "
    "owner gave you explicit permission. Tracking or harassing people "
    "and collecting private data are prohibited. Results are public "
    "profile links only; an account with the same name does not mean "
    "it is the same person. You alone bear full legal responsibility "
    "for how you use the results; the tool's author is not responsible "
    "for misuse. / "
    "تنبيه قانوني: ابحث عن اسم المستخدم الخاص بك فقط، أو عن اسم "
    "لديك إذن صريح من صاحبه. يُمنع تتبع الأشخاص أو التحرش بهم أو "
    "جمع بيانات خاصة عنهم. النتائج روابط حسابات عامة فقط، ووجود "
    "حساب بالاسم نفسه لا يعني أنه الشخص نفسه. المسؤولية القانونية "
    "كاملة عليك وحدك عن كيفية استخدام النتائج، وصاحب الأداة غير "
    "مسؤول عن أي إساءة استخدام."
)

USER_AGENT = (
    "NEXUS-NET/2.5.0 username-check "
    "(own-username lookup; +https://github.com/Ns8nwu6w/EXUS-NET)"
)

_USERNAME_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,62}[A-Za-z0-9])?$")


def clean_username(value: str) -> str:
    """Validate and normalise a username, or raise ValueError."""
    name = (value or "").strip()
    if name.startswith("@"):
        name = name[1:]
    if not name or len(name) > 64 or ".." in name \
            or not _USERNAME_RE.match(name):
        raise ValueError(
            "Invalid username: use 1-64 letters, digits, '.', '_' or "
            "'-', starting and ending with a letter or digit "
            "(example: torvalds). / اسم مستخدم غير صحيح: استخدم من "
            "خانة إلى 64 خانة من الأحرف والأرقام و(.) و(_) و(-)، "
            "على أن يبدأ وينتهي بحرف أو رقم.")
    return name


@dataclass(frozen=True)
class Site:
    name: str
    profile: str            # public profile URL template, {u} = username
    check: str | None = None  # URL actually requested (default: profile)
    mode: str = "status"    # status | marker | manual | roblox
    present: tuple = ()     # body markers that confirm existence
    missing: tuple = ()     # body markers that confirm absence
    missing_exact: tuple = ()  # whole-body values meaning absence
    note: str = ""

    def profile_url(self, username: str) -> str:
        return self.profile.format(u=quote(username, safe=""))

    def check_url(self, username: str) -> str:
        return (self.check or self.profile).format(
            u=quote(username, safe=""))


def _s(name, profile, check=None, mode="status", present=(), missing=(),
       missing_exact=(), note=""):
    return Site(name, profile, check, mode, tuple(present),
                tuple(missing), tuple(missing_exact), note)


# Hand-built list of well-known public profile URL patterns.
# mode="status": HTTP 200 = found, 404/410 = not found, anything else
#   (401/403/429/5xx/login redirect/network error) = unknown.
# mode="marker": the site answers 200 either way, so existence needs a
#   known marker in the page; without one the result stays unknown.
# mode="manual": the site blocks automated checks or has no reliable
#   public signal; no request is made, only a link is offered.
SITES = [
    _s("GitHub", "https://github.com/{u}",
       "https://api.github.com/users/{u}"),
    _s("GitLab", "https://gitlab.com/{u}",
       "https://gitlab.com/api/v4/users?username={u}",
       missing_exact=("[]",)),
    _s("Bitbucket", "https://bitbucket.org/{u}/"),
    _s("Codeberg", "https://codeberg.org/{u}"),
    _s("SourceForge", "https://sourceforge.net/u/{u}/profile/"),
    _s("Sourcehut", "https://git.sr.ht/~{u}"),
    _s("Launchpad", "https://launchpad.net/~{u}"),
    _s("X (Twitter)", "https://x.com/{u}", mode="manual",
       note="blocks automated checks; open the link yourself"),
    _s("Instagram", "https://www.instagram.com/{u}/", mode="manual",
       note="login wall for automated checks; open the link yourself"),
    _s("Facebook", "https://www.facebook.com/{u}", mode="manual",
       note="login wall for automated checks; open the link yourself"),
    _s("LinkedIn", "https://www.linkedin.com/in/{u}", mode="manual",
       note="login wall for automated checks; open the link yourself"),
    _s("TikTok", "https://www.tiktok.com/@{u}", mode="manual",
       note="blocks automated checks; open the link yourself"),
    _s("Threads", "https://www.threads.net/@{u}", mode="manual",
       note="login wall for automated checks; open the link yourself"),
    _s("Snapchat", "https://www.snapchat.com/add/{u}"),
    _s("YouTube", "https://www.youtube.com/@{u}"),
    _s("Reddit", "https://www.reddit.com/user/{u}"),
    _s("Twitch", "https://www.twitch.tv/{u}", mode="manual",
       note="answers the same page either way; open the link yourself"),
    _s("Kick", "https://kick.com/{u}"),
    _s("Rumble", "https://rumble.com/user/{u}"),
    _s("Dailymotion", "https://www.dailymotion.com/{u}", mode="manual",
       note="answers the same page either way; open the link yourself"),
    _s("Vimeo", "https://vimeo.com/{u}"),
    _s("Steam", "https://steamcommunity.com/id/{u}", mode="marker",
       present=("profile_header", "actual_persona_name"),
       missing=("The specified profile could not be found",)),
    _s("Telegram", "https://t.me/{u}", mode="marker",
       present=("tgme_page_title",)),
    _s("Pinterest", "https://www.pinterest.com/{u}/"),
    _s("Medium", "https://medium.com/@{u}"),
    _s("DEV Community", "https://dev.to/{u}",
       "https://dev.to/api/users/by_username?url={u}"),
    _s("Hashnode", "https://hashnode.com/@{u}",
       missing=("User not found",)),
    _s("Hacker News", "https://news.ycombinator.com/user?id={u}",
       "https://hacker-news.firebaseio.com/v0/user/{u}.json",
       missing_exact=("null",)),
    _s("Stack Overflow",
       "https://stackoverflow.com/users?tab=Reputation&filter=all"
       "&search={u}", mode="manual",
       note="profiles use numeric ids; this opens a name search"),
    _s("Keybase", "https://keybase.io/{u}",
       "https://keybase.io/_/api/1.0/user/lookup.json?username={u}",
       mode="marker", present=('"basics"',)),
    _s("Spotify", "https://open.spotify.com/user/{u}", mode="manual",
       note="no reliable public signal; open the link yourself"),
    _s("SoundCloud", "https://soundcloud.com/{u}"),
    _s("Mixcloud", "https://www.mixcloud.com/{u}/"),
    _s("Bandcamp", "https://{u}.bandcamp.com/",
       missing=("doesn't exist",)),
    _s("Last.fm", "https://www.last.fm/user/{u}"),
    _s("Flickr", "https://www.flickr.com/people/{u}/"),
    _s("500px", "https://500px.com/p/{u}", mode="manual",
       note="answers the same page either way; open the link yourself"),
    _s("Unsplash", "https://unsplash.com/@{u}"),
    _s("VSCO", "https://vsco.co/{u}/gallery"),
    _s("Behance", "https://www.behance.net/{u}"),
    _s("Dribbble", "https://dribbble.com/{u}"),
    _s("DeviantArt", "https://www.deviantart.com/{u}"),
    _s("ArtStation", "https://www.artstation.com/{u}"),
    _s("Sketchfab", "https://sketchfab.com/{u}"),
    _s("CodePen", "https://codepen.io/{u}"),
    _s("Replit", "https://replit.com/@{u}"),
    _s("npm", "https://www.npmjs.com/~{u}"),
    _s("PyPI", "https://pypi.org/user/{u}/"),
    _s("Docker Hub", "https://hub.docker.com/u/{u}",
       "https://hub.docker.com/v2/users/{u}/"),
    _s("crates.io", "https://crates.io/users/{u}",
       "https://crates.io/api/v1/users/{u}"),
    _s("RubyGems", "https://rubygems.org/profiles/{u}"),
    _s("Packagist", "https://packagist.org/users/{u}/"),
    _s("NuGet", "https://www.nuget.org/profiles/{u}"),
    _s("Roblox", "https://www.roblox.com/search/users?keyword={u}",
       "https://users.roblox.com/v1/users/search?keyword={u}&limit=10",
       mode="roblox",
       note="exact-name match in Roblox user search"),
    _s("Mastodon (mastodon.social)", "https://mastodon.social/@{u}",
       note="one instance only; the same name may exist elsewhere"),
    _s("Bluesky", "https://bsky.app/profile/{u}.bsky.social",
       "https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile"
       "?actor={u}.bsky.social",
       missing=("Profile not found",),
       note="checks the default {u}.bsky.social handle"),
    _s("VK", "https://vk.com/{u}"),
    _s("Quora", "https://www.quora.com/profile/{u}"),
    _s("WordPress.com", "https://{u}.wordpress.com/"),
    _s("Tumblr", "https://{u}.tumblr.com/"),
    _s("Blogger", "https://{u}.blogspot.com/"),
    _s("Substack", "https://{u}.substack.com/"),
    _s("Patreon", "https://www.patreon.com/{u}"),
    _s("Ko-fi", "https://ko-fi.com/{u}"),
    _s("Buy Me a Coffee", "https://buymeacoffee.com/{u}"),
    _s("Linktree", "https://linktr.ee/{u}"),
    _s("Carrd", "https://{u}.carrd.co/"),
    _s("About.me", "https://about.me/{u}"),
    _s("Gravatar", "https://gravatar.com/{u}"),
    _s("Product Hunt", "https://www.producthunt.com/@{u}"),
    _s("Indie Hackers", "https://www.indiehackers.com/{u}"),
    _s("HackerRank", "https://www.hackerrank.com/profile/{u}",
       mode="marker", present=("| HackerRank",)),
    _s("LeetCode", "https://leetcode.com/u/{u}/"),
    _s("Codeforces", "https://codeforces.com/profile/{u}",
       "https://codeforces.com/api/user.info?handles={u}",
       missing=("not found",)),
    _s("Kaggle", "https://www.kaggle.com/{u}"),
    _s("HackerEarth", "https://www.hackerearth.com/@{u}"),
    _s("Topcoder", "https://profiles.topcoder.com/{u}", mode="manual",
       note="answers the same page either way; open the link yourself"),
    _s("Exercism", "https://exercism.org/profiles/{u}"),
    _s("TryHackMe", "https://tryhackme.com/p/{u}"),
    _s("Bugcrowd", "https://bugcrowd.com/{u}"),
    _s("HackerOne", "https://hackerone.com/{u}"),
    _s("Chess.com", "https://www.chess.com/member/{u}",
       "https://api.chess.com/pub/player/{u}"),
    _s("Lichess", "https://lichess.org/@/{u}",
       "https://lichess.org/api/user/{u}"),
    _s("Duolingo", "https://www.duolingo.com/profile/{u}"),
    _s("Quizlet", "https://quizlet.com/{u}"),
    _s("Wattpad", "https://www.wattpad.com/user/{u}"),
    _s("Letterboxd", "https://letterboxd.com/{u}/"),
    _s("Trakt", "https://trakt.tv/users/{u}"),
    _s("MyAnimeList", "https://myanimelist.net/profile/{u}"),
    _s("AniList", "https://anilist.co/user/{u}/"),
    _s("OpenStreetMap", "https://www.openstreetmap.org/user/{u}"),
    _s("Wikipedia (EN)", "https://en.wikipedia.org/wiki/User:{u}",
       "https://en.wikipedia.org/w/api.php?action=query&list=users"
       "&ususers={u}&format=json",
       mode="marker", present=('"userid"',),
       missing=('"missing"',)),
    _s("Fandom", "https://community.fandom.com/wiki/User:{u}"),
    _s("Archive.org", "https://archive.org/details/@{u}"),
    _s("Imgur", "https://imgur.com/user/{u}", mode="manual",
       note="answers the same page either way; open the link yourself"),
    _s("Giphy", "https://giphy.com/{u}"),
    _s("Newgrounds", "https://{u}.newgrounds.com/"),
    _s("Speedrun.com", "https://www.speedrun.com/users/{u}"),
    _s("NameMC (Minecraft)", "https://namemc.com/profile/{u}"),
]

_LOGIN_HINTS = ("/login", "/accounts/login", "/signin", "/sign-in",
                "/auth/login", "login.php")


def _default_fetch(url: str, timeout: float):
    """One GET; returns (status, final_url, body_text_truncated)."""
    request = urllib.request.Request(url, headers={
        "User-Agent": USER_AGENT,
        "Accept": "text/html,application/json;q=0.9,*/*;q=0.5",
    })
    try:
        with urllib.request.urlopen(request, timeout=timeout) as resp:
            body = resp.read(262144).decode("utf-8", "replace")
            return resp.status, resp.geturl(), body
    except urllib.error.HTTPError as error:
        try:
            body = error.read(262144).decode("utf-8", "replace")
        except Exception:
            body = ""
        return error.code, error.geturl() or url, body


def classify(site: Site, username: str, status, final_url: str,
             body: str) -> tuple[str, str]:
    """Return (found|not_found|unknown, short reason). Pure function."""
    if status in (404, 410):
        return "not_found", f"HTTP {status}"
    text = body or ""
    if status in (200, 400):
        for marker in site.missing:
            if marker in text:
                return ("not_found",
                        "page/API says the profile does not exist")
    if status != 200:
        return "unknown", f"HTTP {status} (blocked, limited, or error)"
    if text.strip() in site.missing_exact:
        return "not_found", "empty API result"
    path = urlparse(final_url or "").path.lower()
    if any(hint in path for hint in _LOGIN_HINTS):
        return "unknown", "redirected to a login page"
    if site.mode == "roblox":
        try:
            data = json.loads(text).get("data", [])
        except (ValueError, AttributeError):
            return "unknown", "unexpected API answer"
        for entry in data:
            if str(entry.get("name", "")).lower() == username.lower():
                return "found", "exact name in Roblox user search"
        return "not_found", "no exact name in Roblox user search"
    if site.mode == "marker":
        for marker in site.present:
            if marker in text:
                return "found", "profile marker present in page"
        return "unknown", "page gives no reliable signal"
    return "found", "HTTP 200 profile page"


def check_site(site: Site, username: str, fetch=None,
               timeout: float = 8.0) -> dict:
    result = {"site": site.name, "url": site.profile_url(username)}
    if site.note:
        result["note"] = site.note
    if site.mode == "manual":
        result.update(status="unknown",
                      reason="manual check only: " + (site.note or
                      "open the link yourself"))
        return result
    fetch = fetch or _default_fetch
    try:
        status, final_url, body = fetch(site.check_url(username), timeout)
    except Exception as error:  # DNS, TLS, timeout, reset...
        result.update(status="unknown",
                      reason=f"request failed ({type(error).__name__})")
        return result
    verdict, reason = classify(site, username, status, final_url, body)
    result.update(status=verdict, reason=reason, http_status=status)
    return result


def search_username(username: str, fetch=None, timeout: float = 8.0,
                    workers: int = 8, sites=None) -> dict:
    """Check one username across the site list. One request per site."""
    name = clean_username(username)
    chosen = list(sites) if sites is not None else list(SITES)
    workers = max(1, min(int(workers), 16))
    timeout = max(1.0, min(float(timeout), 15.0))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(
            lambda site: check_site(site, name, fetch=fetch,
                                    timeout=timeout), chosen))
    counts = {"found": 0, "not_found": 0, "unknown": 0}
    for item in results:
        counts[item["status"]] += 1
    return {
        "username": name,
        "sites_checked": len(chosen),
        "counts": counts,
        "found": [r for r in results if r["status"] == "found"],
        "not_found": [r for r in results if r["status"] == "not_found"],
        "unknown": [r for r in results if r["status"] == "unknown"],
        "honest_limits": (
            "'found' means a public profile page/API answered for this "
            "exact name; it does not mean it is the same person. "
            "'unknown' means the site blocked the automated check, "
            "needs login, rate-limited, or gave no reliable signal — "
            "open the link yourself to check manually. Discord has no "
            "public username profile URL, so it cannot be checked "
            "this way."),
        "legal_warning": LEGAL_WARNING,
    }
