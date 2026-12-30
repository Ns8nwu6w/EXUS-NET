"""Ten new defensive tools for NEXUS-NET 2.7.0 (CLI side).

Inspired by well-known open-source projects (Gitleaks, CyberChef, Holehe,
Subfinder, hat.sh, zxcvbn, ArchiveBox/waymore, ffmpeg.wasm); no code is
copied from any of them.  Everything here is Python standard library only.
Local tools never send data anywhere; the three network tools
(email-registration check, subdomain lookup, Wayback history) send only
what the user explicitly passes, to the disclosed public services, with a
clear User-Agent, and report found / not found / unknown honestly.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import string
import struct
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

LEGAL_WARNING = (
    "Use only on your own files, email, domains and data, or with the "
    "owner's explicit permission. Tracking people is prohibited. You "
    "alone bear full legal responsibility; the tool's author is not "
    "responsible for misuse. / الاستخدام على ملفاتك وبريدك ونطاقاتك "
    "وبياناتك أنت فقط، أو بإذن صريح من صاحبها. ممنوع تتبع الأشخاص. "
    "المسؤولية القانونية كاملة عليك وحدك، وصاحب الأداة غير مسؤول عن "
    "أي إساءة استخدام."
)

USER_AGENT = "NEXUS-NET/2.7.0 (+defensive check; own data only)"


def _result(payload: dict) -> dict:
    return {**payload, "legal_warning": LEGAL_WARNING}


# --------------------------------------------------------------------------
# 1) Leaked-secret scan (Gitleaks-style patterns, written from scratch)
# --------------------------------------------------------------------------

# (rule id, Arabic label, English label, regex with the secret in group 1
#  or the whole match when there is no group)
_SECRET_RULES = [
    ("aws-access-key", "مفتاح وصول AWS", "AWS access key",
     re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    ("github-token", "توكن GitHub", "GitHub token",
     re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,255})\b")),
    ("github-pat", "توكن GitHub دقيق الصلاحيات", "GitHub fine-grained PAT",
     re.compile(r"\b(github_pat_[A-Za-z0-9_]{22,255})\b")),
    ("gitlab-token", "توكن GitLab", "GitLab token",
     re.compile(r"\b(glpat-[A-Za-z0-9_\-]{20,})\b")),
    ("openai-key", "مفتاح OpenAI", "OpenAI API key",
     re.compile(r"\b(sk-(?:proj-)?[A-Za-z0-9_\-]{20,})\b")),
    ("anthropic-key", "مفتاح Anthropic", "Anthropic API key",
     re.compile(r"\b(sk-ant-[A-Za-z0-9_\-]{20,})\b")),
    ("google-api-key", "مفتاح Google API", "Google API key",
     re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b")),
    ("slack-token", "توكن Slack", "Slack token",
     re.compile(r"\b(xox[baprs]-[A-Za-z0-9\-]{10,})\b")),
    ("stripe-key", "مفتاح Stripe", "Stripe secret key",
     re.compile(r"\b([sr]k_(?:live|test)_[A-Za-z0-9]{16,})\b")),
    ("jwt", "توكن JWT", "JWT token",
     re.compile(r"\b(eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,})\b")),
    ("private-key", "مفتاح خاص PEM", "PEM private key",
     re.compile(r"(-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----)")),
    ("bearer", "توكن Bearer", "Bearer token",
     re.compile(r"(?i)\bBearer\s+([A-Za-z0-9_\-\.]{16,})")),
    ("generic-assignment", "إسناد سرّي (كلمة مرور/مفتاح/توكن)",
     "Secret assignment (password/key/token)",
     re.compile(
         r"(?i)\b(?:password|passwd|pwd|api[_-]?key|secret|token|"
         r"access[_-]?key|auth)\b\s*[:=]\s*[\"']?([^\s\"',;]{8,})")),
    ("basic-auth-url", "رابط فيه كلمة مرور", "URL with embedded password",
     re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.-]*://[^\s/:@]+:([^\s/@]{4,})@")),
]

_PLACEHOLDERS = {
    "example", "changeme", "your-password", "your_password", "password",
    "xxxxxxxx", "placeholder", "redacted", "null", "none", "true",
    "false", "test", "demo", "sample", "todo", "insert", "replace",
}


def _mask(secret: str) -> str:
    """Show only the first and last few characters."""
    if len(secret) <= 8:
        return secret[:1] + "…" if secret else "…"
    return f"{secret[:4]}…{secret[-3:]} (len {len(secret)})"


def _looks_placeholder(value: str) -> bool:
    low = value.strip().lower()
    if low in _PLACEHOLDERS:
        return True
    if any(word in low for word in ("example", "changeme", "placeholder",
                                     "your_", "your-", "<", "${", "{{")):
        return True
    if len(set(low)) <= 2:  # xxxxxxxx, 00000000, ...
        return True
    return False


def scan_secrets_text(text: str, source: str = "<text>") -> list[dict]:
    """Scan pasted text for leaked secrets.  Fully local."""
    findings = []
    lines = text.splitlines()
    for rule_id, ar, en, pattern in _SECRET_RULES:
        for match in pattern.finditer(text):
            secret = match.group(1) if match.groups() else match.group(0)
            if rule_id == "generic-assignment" and _looks_placeholder(secret):
                continue
            line_no = text.count("\n", 0, match.start()) + 1
            findings.append({
                "rule": rule_id,
                "label_ar": ar,
                "label_en": en,
                "source": source,
                "line": line_no,
                "masked": _mask(secret),
                "line_preview": _mask_line(lines[line_no - 1], secret)
                if line_no <= len(lines) else "",
            })
    # De-duplicate the same secret reported by two rules on one line,
    # keeping the more specific (earlier) rule.
    seen, unique = set(), []
    for finding in findings:
        key = (finding["source"], finding["line"], finding["masked"])
        if key not in seen:
            seen.add(key)
            unique.append(finding)
    unique.sort(key=lambda f: (f["source"], f["line"]))
    return unique


def _mask_line(line: str, secret: str) -> str:
    return line.replace(secret, _mask(secret)).strip()[:200]


_SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv",
              ".pytest_cache", "dist", "build"}
_MAX_FILE_BYTES = 2_000_000
_MAX_FILES = 2000


def scan_secrets_path(path: str) -> dict:
    """Scan a file or a directory tree for leaked secrets.  Local only."""
    root = Path(path).expanduser()
    if not root.exists():
        raise ValueError(f"Path not found: {path}")
    files = []
    if root.is_file():
        files = [root]
    else:
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
            for name in sorted(filenames):
                files.append(Path(dirpath) / name)
                if len(files) >= _MAX_FILES:
                    break
    findings, scanned, skipped = [], 0, 0
    for file_path in files[:_MAX_FILES]:
        try:
            if file_path.stat().st_size > _MAX_FILE_BYTES:
                skipped += 1
                continue
            raw = file_path.read_bytes()
        except OSError:
            skipped += 1
            continue
        if b"\x00" in raw[:4096]:
            skipped += 1
            continue
        scanned += 1
        findings.extend(scan_secrets_text(
            raw.decode("utf-8", errors="replace"), str(file_path)))
    return _result({
        "tool": "secret-scan",
        "path": str(root),
        "files_scanned": scanned,
        "files_skipped_binary_or_large": skipped,
        "findings_count": len(findings),
        "findings": findings,
        "note": ("Masked results only (first/last characters). Pattern "
                 "matching can miss secrets and can false-positive; "
                 "rotate any real secret you find. Nothing was sent "
                 "anywhere."),
    })


# --------------------------------------------------------------------------
# 2) Mini decoder (CyberChef-style operations, written from scratch)
# --------------------------------------------------------------------------

def _b64decode_loose(text: str) -> bytes:
    cleaned = re.sub(r"\s+", "", text).replace("-", "+").replace("_", "/")
    cleaned += "=" * (-len(cleaned) % 4)
    return base64.b64decode(cleaned, validate=False)


def decode_tool(operation: str, text: str, key: str = "") -> dict:
    """Base64 / Hex / JWT / XOR / URL / ROT13 decoding.  Fully local."""
    op = operation.strip().lower()
    data = text.strip()
    if not data:
        raise ValueError("Nothing to decode.")
    warning = None
    if op in ("base64", "b64"):
        try:
            raw = _b64decode_loose(data)
        except (binascii.Error, ValueError) as error:
            raise ValueError(f"Invalid Base64: {error}") from None
        output = raw.decode("utf-8", errors="replace")
    elif op == "hex":
        cleaned = re.sub(r"[\s:,]|0x", "", data)
        try:
            raw = bytes.fromhex(cleaned)
        except ValueError as error:
            raise ValueError(f"Invalid hex: {error}") from None
        output = raw.decode("utf-8", errors="replace")
    elif op == "jwt":
        parts = data.split(".")
        if len(parts) != 3:
            raise ValueError("A JWT has three dot-separated parts.")
        try:
            header = json.loads(_b64decode_loose(parts[0]))
            payload = json.loads(_b64decode_loose(parts[1]))
        except (ValueError, binascii.Error) as error:
            raise ValueError(f"Invalid JWT encoding: {error}") from None
        output = json.dumps({"header": header, "payload": payload},
                            indent=2, ensure_ascii=False)
        warning = ("Decoded WITHOUT verifying the signature. Anyone can "
                   "forge these claims; never trust them until a server "
                   "verifies the signature with its key. / فُكّ دون "
                   "التحقق من التوقيع؛ أي شخص يستطيع تزوير هذه "
                   "الادعاءات فلا تثق بها حتى يتحقق خادم من التوقيع.")
    elif op == "xor":
        if not key:
            raise ValueError("XOR needs a key (--decode-key).")
        key_bytes = key.encode("utf-8")
        try:
            raw = _b64decode_loose(data) if re.fullmatch(
                r"[A-Za-z0-9+/=_\-\s]+", data) and len(data) % 4 == 0 \
                else data.encode("utf-8")
        except (binascii.Error, ValueError):
            raw = data.encode("utf-8")
        output = bytes(b ^ key_bytes[i % len(key_bytes)]
                       for i, b in enumerate(raw)).decode(
                           "utf-8", errors="replace")
        warning = ("XOR with a repeating key is obfuscation, not real "
                   "encryption. / XOR بمفتاح مكرر إخفاء لا تشفير حقيقي.")
    elif op == "url":
        output = urllib.parse.unquote_plus(data)
    elif op == "rot13":
        output = codecs.decode(data, "rot_13")
    else:
        raise ValueError(
            "Unknown operation; use base64, hex, jwt, xor, url or rot13.")
    return _result({"tool": "decode", "operation": op, "output": output,
                    "warning": warning})


# --------------------------------------------------------------------------
# 3) Where is your email registered (Holehe-style, own email only)
# --------------------------------------------------------------------------

# Sites checked for real through public endpoints that allow plain
# requests.  Everything else is a manual link only: no request is made,
# no login/reset flow is driven, no captcha or block is bypassed.
_EMAIL_MANUAL_SITES = [
    ("Google", "https://accounts.google.com/"),
    ("Microsoft", "https://account.microsoft.com/"),
    ("Apple", "https://appleid.apple.com/"),
    ("Facebook", "https://www.facebook.com/login/identify/"),
    ("Instagram", "https://www.instagram.com/accounts/password/reset/"),
    ("X (Twitter)", "https://x.com/account/begin_password_reset"),
    ("LinkedIn", "https://www.linkedin.com/uas/request-password-reset"),
    ("Amazon", "https://www.amazon.com/ap/forgotpassword"),
    ("Netflix", "https://www.netflix.com/LoginHelp"),
    ("PayPal", "https://www.paypal.com/authflow/password-recovery/"),
    ("Adobe", "https://account.adobe.com/"),
    ("Dropbox", "https://www.dropbox.com/forgot"),
    ("Spotify", "https://www.spotify.com/password-reset/"),
    ("Discord", "https://discord.com/login"),
    ("Telegram", "https://web.telegram.org/"),
    ("Snapchat", "https://accounts.snapchat.com/accounts/password_reset_options"),
    ("TikTok", "https://www.tiktok.com/login"),
    ("YouTube", "https://accounts.google.com/"),
    ("Steam", "https://help.steampowered.com/en/wizard/HelpWithLoginInfo"),
    ("Epic Games", "https://www.epicgames.com/id/login"),
]


def _http_get(url: str, timeout: float, headers: dict | None = None):
    request = urllib.request.Request(
        url, headers={"User-Agent": USER_AGENT, **(headers or {})})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, response.read(200_000)
    except urllib.error.HTTPError as error:
        return error.code, error.read(200_000) if error.fp else b""


def check_email_registration(email: str, timeout: float = 8.0) -> dict:
    """Check where YOUR OWN email appears registered.

    Real checks use public endpoints only (Gravatar profile by MD5 hash,
    GitHub user search by public email).  The email itself is sent to
    GitHub's public search API; only its MD5 hash goes to Gravatar.
    Other sites are manual links — nothing is sent to them.
    """
    email = email.strip().lower()
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        raise ValueError("Enter a valid email address (your own).")
    timeout = max(1.0, min(timeout, 15.0))
    rows = []

    md5 = hashlib.md5(email.encode()).hexdigest()  # noqa: S324 - Gravatar id
    try:
        status, _ = _http_get(
            f"https://www.gravatar.com/avatar/{md5}?d=404", timeout)
        rows.append({
            "site": "Gravatar",
            "status": "found" if status == 200 else
                      "not_found" if status == 404 else "unknown",
            "detail": "Public avatar/profile exists for this email's MD5 "
                      "hash (only the hash was sent).",
            "url": f"https://gravatar.com/{md5}",
        })
    except (urllib.error.URLError, TimeoutError, OSError):
        rows.append({"site": "Gravatar", "status": "unknown",
                     "detail": "Request failed or timed out.",
                     "url": f"https://gravatar.com/{md5}"})

    query = urllib.parse.quote(f"{email} in:email")
    try:
        status, body = _http_get(
            f"https://api.github.com/search/users?q={query}",
            timeout, {"Accept": "application/vnd.github+json"})
        if status == 200:
            total = json.loads(body).get("total_count", 0)
            rows.append({
                "site": "GitHub",
                "status": "found" if total else "not_found",
                "detail": ("A GitHub account publicly lists this email."
                           if total else
                           "No GitHub account publicly lists this email "
                           "(a private-email account would not show)."),
                "url": "https://github.com/settings/emails",
            })
        else:
            rows.append({"site": "GitHub", "status": "unknown",
                         "detail": f"GitHub API answered HTTP {status} "
                                   "(rate limit or block; not bypassed).",
                         "url": "https://github.com/settings/emails"})
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        rows.append({"site": "GitHub", "status": "unknown",
                     "detail": "Request failed or timed out.",
                     "url": "https://github.com/settings/emails"})

    for name, url in _EMAIL_MANUAL_SITES:
        rows.append({
            "site": name, "status": "manual",
            "detail": "Not checked automatically (login/reset flows and "
                      "bot protection are never driven or bypassed). "
                      "Open the link yourself; your email is not in it.",
            "url": url,
        })
    return _result({
        "tool": "email-registration-check",
        "email_domain": email.split("@", 1)[1],
        "disclosure": ("Your email was sent to GitHub's public search API "
                       "and its MD5 hash to Gravatar, by this command. "
                       "Nothing was sent to the manual-link sites."),
        "results": rows,
    })


# --------------------------------------------------------------------------
# 4) Passive subdomain discovery (Subfinder-style, public CT logs)
# --------------------------------------------------------------------------

def _clean_domain(domain: str) -> str:
    domain = domain.strip().lower()
    domain = re.sub(r"^https?://", "", domain).split("/")[0].split(":")[0]
    domain = domain.removeprefix("*.").removeprefix("www.")
    if not re.fullmatch(r"[a-z0-9.\-]+\.[a-z]{2,}", domain):
        raise ValueError("Enter a valid domain, e.g. example.com")
    return domain


def find_subdomains(domain: str, timeout: float = 15.0) -> dict:
    """Passive subdomains from public certificate-transparency logs.

    Sends the domain to crt.sh and Cert Spotter (disclosed).  No DNS
    brute force, no probing of the target itself.
    """
    domain = _clean_domain(domain)
    timeout = max(2.0, min(timeout, 30.0))
    found: set[str] = set()
    sources = {}

    try:
        status, body = _http_get(
            "https://crt.sh/?q=" + urllib.parse.quote(f"%.{domain}")
            + "&output=json", timeout)
        if status == 200:
            for entry in json.loads(body):
                for name in str(entry.get("name_value", "")).splitlines():
                    name = name.strip().lower().removeprefix("*.")
                    if name.endswith("." + domain) or name == domain:
                        found.add(name)
            sources["crt.sh"] = "ok"
        else:
            sources["crt.sh"] = f"HTTP {status}"
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        sources["crt.sh"] = "failed/timeout"

    try:
        status, body = _http_get(
            "https://api.certspotter.com/v1/issuances?domain="
            + urllib.parse.quote(domain)
            + "&include_subdomains=true&expand=dns_names", timeout)
        if status == 200:
            for entry in json.loads(body):
                for name in entry.get("dns_names", []):
                    name = str(name).strip().lower().removeprefix("*.")
                    if name.endswith("." + domain) or name == domain:
                        found.add(name)
            sources["certspotter"] = "ok"
        else:
            sources["certspotter"] = f"HTTP {status} (free quota?)"
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        sources["certspotter"] = "failed/timeout"

    subdomains = sorted(found)
    return _result({
        "tool": "subdomains",
        "domain": domain,
        "disclosure": ("The domain was sent to crt.sh and Cert Spotter "
                       "public certificate logs. The target itself was "
                       "not contacted or probed."),
        "sources": sources,
        "count": len(subdomains),
        "subdomains": subdomains[:1000],
        "note": ("Passive history only: a listed name may no longer "
                 "resolve, and names without public certificates are "
                 "invisible here."),
    })


# --------------------------------------------------------------------------
# 6) Local file encryption (hat.sh-style; CLI: ChaCha20 + HMAC, stdlib)
# --------------------------------------------------------------------------

# Web format is AES-256-GCM + PBKDF2 (WebCrypto).  Python's stdlib has no
# AES, so the CLI uses ChaCha20 (RFC 8439) with encrypt-then-MAC
# HMAC-SHA256 and PBKDF2-HMAC-SHA256 (600k iterations).  The two formats
# are NOT interchangeable; each header says which it is.  That limit is
# stated in the UI and README.
_CLI_MAGIC = b"NEXENC1\n"
_PBKDF2_ITERATIONS = 600_000


def _chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    constants = b"expand 32-byte k"
    state = list(struct.unpack("<4I", constants)
                 + struct.unpack("<8I", key)
                 + (counter,)
                 + struct.unpack("<3I", nonce))

    def quarter(a, b, c, d, s):
        s[a] = (s[a] + s[b]) & 0xFFFFFFFF
        s[d] ^= s[a]
        s[d] = ((s[d] << 16) | (s[d] >> 16)) & 0xFFFFFFFF
        s[c] = (s[c] + s[d]) & 0xFFFFFFFF
        s[b] ^= s[c]
        s[b] = ((s[b] << 12) | (s[b] >> 20)) & 0xFFFFFFFF
        s[a] = (s[a] + s[b]) & 0xFFFFFFFF
        s[d] ^= s[a]
        s[d] = ((s[d] << 8) | (s[d] >> 24)) & 0xFFFFFFFF
        s[c] = (s[c] + s[d]) & 0xFFFFFFFF
        s[b] ^= s[c]
        s[b] = ((s[b] << 7) | (s[b] >> 25)) & 0xFFFFFFFF

    work = state[:]
    for _ in range(10):
        quarter(0, 4, 8, 12, work)
        quarter(1, 5, 9, 13, work)
        quarter(2, 6, 10, 14, work)
        quarter(3, 7, 11, 15, work)
        quarter(0, 5, 10, 15, work)
        quarter(1, 6, 11, 12, work)
        quarter(2, 7, 8, 13, work)
        quarter(3, 4, 9, 14, work)
    return struct.pack("<16I", *[(work[i] + state[i]) & 0xFFFFFFFF
                                 for i in range(16)])


def _chacha20(key: bytes, nonce: bytes, data: bytes) -> bytes:
    out = bytearray()
    counter = 1
    for offset in range(0, len(data), 64):
        block = _chacha20_block(key, counter, nonce)
        chunk = data[offset:offset + 64]
        out.extend(b ^ block[i] for i, b in enumerate(chunk))
        counter += 1
    return bytes(out)


def _derive(password: str, salt: bytes) -> tuple[bytes, bytes]:
    material = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt,
        _PBKDF2_ITERATIONS, dklen=64)
    return material[:32], material[32:]


def encrypt_file_cli(path: str, password: str,
                     output: str | None = None) -> dict:
    if not password:
        raise ValueError("A password is required.")
    source = Path(path).expanduser()
    if not source.is_file():
        raise ValueError(f"File not found: {path}")
    plaintext = source.read_bytes()
    salt, nonce = os.urandom(16), os.urandom(12)
    enc_key, mac_key = _derive(password, salt)
    ciphertext = _chacha20(enc_key, nonce, plaintext)
    header = _CLI_MAGIC + salt + nonce
    tag = hmac.new(mac_key, header + ciphertext, hashlib.sha256).digest()
    destination = Path(output).expanduser() if output else \
        source.with_name(source.name + ".nexenc")
    destination.write_bytes(header + tag + ciphertext)
    return _result({
        "tool": "file-encrypt", "input": str(source),
        "output": str(destination),
        "algorithm": "ChaCha20 + HMAC-SHA256, PBKDF2-HMAC-SHA256 "
                     f"{_PBKDF2_ITERATIONS} iterations (CLI format; the "
                     "web tool uses AES-256-GCM and the formats are not "
                     "interchangeable)",
        "warning": "If you lose the password the file is lost forever; "
                   "there is no recovery. / ضياع كلمة المرور يعني ضياع "
                   "الملف نهائيًا؛ لا يوجد استرداد.",
    })


def decrypt_file_cli(path: str, password: str,
                     output: str | None = None) -> dict:
    if not password:
        raise ValueError("A password is required.")
    source = Path(path).expanduser()
    if not source.is_file():
        raise ValueError(f"File not found: {path}")
    blob = source.read_bytes()
    header_len = len(_CLI_MAGIC) + 16 + 12
    if not blob.startswith(_CLI_MAGIC) or len(blob) < header_len + 32:
        raise ValueError(
            "Not a CLI .nexenc file (web AES-GCM files must be decrypted "
            "in the web tool).")
    header = blob[:header_len]
    salt, nonce = header[len(_CLI_MAGIC):len(_CLI_MAGIC) + 16], \
        header[len(_CLI_MAGIC) + 16:header_len]
    tag, ciphertext = blob[header_len:header_len + 32], blob[header_len + 32:]
    enc_key, mac_key = _derive(password, salt)
    expected = hmac.new(mac_key, header + ciphertext,
                        hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise ValueError("Wrong password or corrupted file "
                         "(authentication failed; nothing written).")
    plaintext = _chacha20(enc_key, nonce, ciphertext)
    if output:
        destination = Path(output).expanduser()
    elif source.name.endswith(".nexenc"):
        destination = source.with_name(source.name[:-len(".nexenc")])
    else:
        destination = source.with_name(source.name + ".decrypted")
    destination.write_bytes(plaintext)
    return _result({"tool": "file-decrypt", "input": str(source),
                    "output": str(destination), "bytes": len(plaintext)})


# --------------------------------------------------------------------------
# 7) Password / passphrase generator + strength (zxcvbn-style estimate)
# --------------------------------------------------------------------------

_WORDS = (
    "amber anchor apple arch arrow atlas autumn baker bamboo beacon birch "
    "breeze bridge brook canyon cedar cipher cliff clover cobalt comet "
    "copper coral creek crystal dawn delta desert dolphin dragon dune "
    "eagle ember emerald falcon feather fern flint forest frost galaxy "
    "garden garnet glacier harbor harvest hazel heron horizon island "
    "ivory jasper juniper karma lagoon lantern laurel lemon lighthouse "
    "lilac linen lotus magnet mango maple marble meadow meteor mint "
    "mirror monarch moonstone mosaic moss nectar nightingale oasis "
    "obsidian ocean olive onyx opal orchard osprey otter pearl pebble "
    "pepper pine pioneer planet plume polar pond prairie quartz quill "
    "rain raven reed ridge river robin rocket rowan ruby saddle sage "
    "sahara salmon sandstone sapphire satin savanna scarlet sequoia "
    "shadow shell sienna silver sky slate snow solar sparrow spice "
    "spruce star stone storm stream summit sun surf swallow talon "
    "tamarind tangerine temple thistle thunder tide timber topaz trail "
    "tulip tundra turtle twilight umber valley vanilla velvet verdant "
    "violet viper volcano walnut wander wave whisper willow wind "
    "winter wisteria wolf wonder woodland yarrow yellow zephyr zenith "
    "zinc zircon"
).split()

_COMMON = {
    "password", "123456", "123456789", "qwerty", "abc123", "letmein",
    "admin", "welcome", "monkey", "dragon", "football", "iloveyou",
    "sunshine", "master", "shadow", "superman", "trustno1", "passw0rd",
}


def password_strength(password: str) -> dict:
    """Rough entropy estimate with pattern penalties.  Local only."""
    if not password:
        raise ValueError("Enter a password to evaluate.")
    pool = 0
    if any(c.islower() for c in password):
        pool += 26
    if any(c.isupper() for c in password):
        pool += 26
    if any(c.isdigit() for c in password):
        pool += 10
    if any(c in string.punctuation for c in password):
        pool += len(string.punctuation)
    if any(ord(c) > 127 for c in password):
        pool += 50
    pool = max(pool, 2)
    bits = len(password) * math.log2(pool)
    notes = []
    lowered = password.lower()
    if lowered in _COMMON or any(word in lowered for word in _COMMON):
        bits = min(bits, 12)
        notes.append("Contains a very common password/word.")
    if re.search(r"(.)\1{2,}", password):
        bits *= 0.8
        notes.append("Repeated characters weaken it.")
    sequences = ("abcdefghijklmnopqrstuvwxyz", "0123456789",
                 "qwertyuiop", "asdfghjkl", "zxcvbnm")
    for seq in sequences:
        for i in range(len(seq) - 3):
            if seq[i:i + 4] in lowered or seq[i:i + 4][::-1] in lowered:
                bits *= 0.75
                notes.append("Contains a keyboard/alphabet sequence.")
                break
        else:
            continue
        break
    if re.search(r"(19|20)\d\d", password):
        bits *= 0.9
        notes.append("Contains a year-like number.")
    bits = max(1.0, bits)
    # Offline fast-hash guessing at 1e10 guesses/second (rough).
    seconds = (2 ** bits) / 1e10
    if seconds < 60:
        crack = "seconds"
    elif seconds < 3600:
        crack = "minutes"
    elif seconds < 86400:
        crack = "hours"
    elif seconds < 86400 * 365:
        crack = "days to months"
    elif seconds < 86400 * 365 * 1000:
        crack = "years to centuries"
    else:
        crack = "far beyond a human lifetime"
    score = 0 if bits < 28 else 1 if bits < 36 else 2 if bits < 60 \
        else 3 if bits < 90 else 4
    return {
        "entropy_bits_estimate": round(bits, 1),
        "score_0_to_4": score,
        "offline_crack_time_estimate": crack,
        "notes": notes,
        "caveat": ("Rough estimate only (inspired by zxcvbn-style "
                   "reasoning, not zxcvbn itself). Reuse across sites "
                   "matters more than any score."),
    }


def generate_password(length: int = 20, passphrase: bool = False,
                      words: int = 6) -> dict:
    """Cryptographically random password/passphrase.  Local only."""
    if passphrase:
        if not 3 <= words <= 12:
            raise ValueError("Passphrase words must be between 3 and 12.")
        chosen = [secrets.choice(_WORDS) for _ in range(words)]
        value = "-".join(chosen)
        bits = words * math.log2(len(_WORDS))
        return _result({
            "tool": "password-generate", "kind": "passphrase",
            "value": value, "wordlist_size": len(_WORDS),
            "entropy_bits": round(bits, 1),
            "strength": password_strength(value),
            "note": "Generated locally with a CSPRNG; not stored or sent. "
                    "Store it in a password manager.",
        })
    if not 8 <= length <= 128:
        raise ValueError("Length must be between 8 and 128.")
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+[]{}"
    while True:
        value = "".join(secrets.choice(alphabet) for _ in range(length))
        if (any(c.islower() for c in value)
                and any(c.isupper() for c in value)
                and any(c.isdigit() for c in value)
                and any(c in string.punctuation for c in value)):
            break
    return _result({
        "tool": "password-generate", "kind": "password", "value": value,
        "entropy_bits": round(length * math.log2(len(alphabet)), 1),
        "strength": password_strength(value),
        "note": "Generated locally with a CSPRNG; not stored or sent. "
                "Store it in a password manager.",
    })


# --------------------------------------------------------------------------
# 9) Wayback Machine history (ArchiveBox/waymore-style, public archive)
# --------------------------------------------------------------------------

def wayback_history(target: str, timeout: float = 25.0,
                    limit: int = 200) -> dict:
    """Snapshots of a domain/URL from web.archive.org (public content).

    Sends the domain/URL to the Internet Archive (disclosed).
    """
    target = target.strip()
    if not target:
        raise ValueError("Enter a domain or URL.")
    if "://" not in target:
        domain = _clean_domain(target)
        query = f"{domain}/*"
        match_type = "domain"
    else:
        parsed = urllib.parse.urlparse(target)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError("Enter a valid http(s) URL or a domain.")
        query = target
        match_type = "exact"
    timeout = max(2.0, min(timeout, 30.0))
    limit = max(1, min(limit, 1000))
    url = ("https://web.archive.org/cdx/search/cdx?url="
           + urllib.parse.quote(query, safe="")
           + f"&output=json&fl=timestamp,original,statuscode,mimetype"
             f"&filter=statuscode:200&collapse=timestamp:8&limit={limit}"
           + (f"&matchType={match_type}" if match_type == "domain" else ""))
    try:
        status, body = _http_get(url, timeout)
    except (urllib.error.URLError, TimeoutError, OSError):
        status, body = 0, b""
    if status != 200:
        # CDX can be very slow for large domains; fall back to the
        # availability API (closest snapshot) and say so honestly.
        fallback_url = ("https://archive.org/wayback/available?url="
                        + urllib.parse.quote(
                            target if "://" in target else domain, safe=""))
        try:
            fb_status, fb_body = _http_get(fallback_url, timeout)
            closest = (json.loads(fb_body).get("archived_snapshots", {})
                       .get("closest", {})) if fb_status == 200 else {}
        except (urllib.error.URLError, TimeoutError, OSError, ValueError):
            closest = {}
        if closest.get("available"):
            timestamp = closest.get("timestamp", "")
            return _result({
                "tool": "wayback-history", "target": target,
                "disclosure": ("The domain/URL was sent to web.archive.org "
                               "(Internet Archive) public index."),
                "count": 1,
                "snapshots": [{
                    "timestamp": timestamp,
                    "date": f"{timestamp[:4]}-{timestamp[4:6]}-{timestamp[6:8]}",
                    "original_url": target,
                    "snapshot_url": closest.get("url", ""),
                    "status": closest.get("status"), "mime": None,
                }],
                "note": ("The full CDX index timed out or failed, so this "
                         "is only the closest snapshot from the "
                         "availability API, not the full history. Try "
                         "again later for the full list."),
            })
        raise ValueError(
            "Archive request failed (CDX timeout/failure and no closest "
            "snapshot available); try again later.")
    try:
        rows = json.loads(body)
    except ValueError:
        rows = []
    snapshots = []
    for row in rows[1:] if rows else []:
        timestamp, original = row[0], row[1]
        snapshots.append({
            "timestamp": timestamp,
            "date": f"{timestamp[:4]}-{timestamp[4:6]}-{timestamp[6:8]}",
            "original_url": original,
            "snapshot_url": f"https://web.archive.org/web/{timestamp}/{original}",
            "status": row[2] if len(row) > 2 else None,
            "mime": row[3] if len(row) > 3 else None,
        })
    return _result({
        "tool": "wayback-history",
        "target": target,
        "disclosure": ("The domain/URL was sent to web.archive.org "
                       "(Internet Archive) public index."),
        "count": len(snapshots),
        "snapshots": snapshots,
        "note": ("Public archive index only; a missing snapshot does not "
                 "prove a page never existed, and archived content may "
                 "be incomplete."),
    })
