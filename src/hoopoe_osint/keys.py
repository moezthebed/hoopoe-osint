"""The API-key store and the wizard that fills it.

Keys are typed into a hidden prompt. They are never accepted as command-line arguments, never printed,
and never written into a case. On Windows the file is encrypted for the current user (DPAPI). On other
systems it is a file only the owner can read. Neither protects against a program running as that user.
"""

from __future__ import annotations

import dataclasses
import getpass
import json
import os
from pathlib import Path
import re
import stat
import urllib.parse
import webbrowser

from . import net
from .sources import holds


class KeyStoreError(Exception):
    """The key store or an entered value is not usable."""


@dataclasses.dataclass(frozen=True)
class KeySpec:
    name: str
    label: str
    signup_url: str
    key_url: str
    cost: str
    gives: str
    pattern: str
    steps: str


# Order is the order the wizard asks in: free and most useful first.
KEYS = {spec.name: spec for spec in (
    KeySpec("GITHUB_TOKEN", "GitHub", "https://github.com/signup",
            "https://github.com/settings/personal-access-tokens/new", "Free",
            "Public profiles at a higher request limit",
            r"(?:gh[a-z]_[A-Za-z0-9]{20,255}|github_pat_[A-Za-z0-9_]{20,255})",
            "Fine-grained token, 'Public repositories' access, no extra permissions, 90-day expiry."),
    KeySpec("VIRUSTOTAL_API_KEY", "VirusTotal", "https://www.virustotal.com/gui/join-us",
            "https://www.virustotal.com/gui/my-apikey", "Free (not for commercial work)",
            "Reputation of domains and IP addresses", r"[0-9a-fA-F]{64}",
            "Sign in, open your profile menu, choose 'API key', copy it."),
    KeySpec("CENSYS_PAT", "Censys", "https://accounts.censys.io/register",
            "https://accounts.censys.io/settings/personal-access-tokens", "Free: 100 credits a month",
            "Open services and certificates seen on an IP address", r"[A-Za-z0-9_.\-]{16,200}",
            "Create New Token on the Personal Access Tokens page. Copy it right away."),
    KeySpec("ABUSEIPDB_API_KEY", "AbuseIPDB", "https://www.abuseipdb.com/register?plan=free",
            "https://www.abuseipdb.com/account/api/keys", "Free: 1,000 checks a day",
            "Abuse reports about an IP address", r"[0-9a-fA-F]{40,128}",
            "Account > API > Create Key."),
    KeySpec("URLSCAN_API_KEY", "urlscan.io", "https://urlscan.io/user/signup",
            "https://urlscan.io/user/profile/", "Free",
            "Past public scans of a website (works without a key at lower limits)",
            r"[0-9a-fA-F\-]{32,64}", "Settings & API > New API key."),
    KeySpec("IPINFO_TOKEN", "IPinfo Lite", "https://ipinfo.io/signup",
            "https://ipinfo.io/dashboard/lite", "Free, unlimited",
            "Country and network owner of an IP address", r"[A-Za-z0-9]{8,64}",
            "Copy the token shown on the dashboard."),
    KeySpec("SHODAN_API_KEY", "Shodan", "https://account.shodan.io/register",
            "https://account.shodan.io/", "Free plan with every account; US$49 once for more",
            "Internet-facing services on an IP address, and subdomains", r"[A-Za-z0-9]{32}",
            "Your API key is on the Account overview page."),
    KeySpec("HIBP_API_KEY", "Have I Been Pwned", "https://haveibeenpwned.com/Subscription",
            "https://haveibeenpwned.com/API/Key", "From US$4.39 a month, billed yearly (Core 1)",
            "Breaches affecting an email address or a domain you have verified", r"[0-9a-fA-F]{32}",
            "Subscribe to Core 1, then copy the key. Verify your own domain in the dashboard."),
)}


# name -> (URL, header, prefix, describe)
_CHECKS = {
    "GITHUB_TOKEN": ("https://api.github.com/rate_limit", "Authorization", "Bearer ", lambda d: "token accepted", "rate.limit"),
    "VIRUSTOTAL_API_KEY": ("https://www.virustotal.com/api/v3/domains/example.com", "x-apikey", "", lambda d: "key accepted", "data.id"),
    "CENSYS_PAT": ("https://api.platform.censys.io/v3/accounts/users/credits", "Authorization", "Bearer ",
                   lambda d: f"token accepted, {(d.get('result') or {}).get('balance', 'unknown')} credits left", "result.balance"),
    "ABUSEIPDB_API_KEY": ("https://api.abuseipdb.com/api/v2/check?ipAddress=127.0.0.1", "Key", "", lambda d: "key accepted", "data.abuseConfidenceScore"),
    "URLSCAN_API_KEY": ("https://urlscan.io/api/v1/quotas", "API-Key", "", lambda d: "key accepted", "limits"),
    "IPINFO_TOKEN": ("https://api.ipinfo.io/lite/8.8.8.8?token={key}", None, "", lambda d: "token accepted", "asn"),
    "SHODAN_API_KEY": ("https://api.shodan.io/api-info?key={key}", None, "",
                       lambda d: f"key accepted, plan '{d.get('plan')}', {d.get('query_credits')} query credits left", "query_credits"),
    "HIBP_API_KEY": ("https://haveibeenpwned.com/api/v3/subscription/status", "hibp-api-key", "",
                     lambda d: f"key accepted, plan '{d.get('SubscriptionName')}'", "SubscriptionName"),
}


def store_path() -> Path:
    if os.name == "nt":
        return Path.home() / ".hoopoe" / "keys.dpapi"
    return Path.home() / ".config" / "hoopoe" / "keys.json"


def _dpapi(data: bytes, *, protect: bool) -> bytes:
    import ctypes
    from ctypes import wintypes

    class Blob(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)      # type: ignore[attr-defined]
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)      # type: ignore[attr-defined]
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    call = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    call.argtypes = [ctypes.POINTER(Blob), ctypes.c_void_p, ctypes.POINTER(Blob), ctypes.c_void_p,
                     ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(Blob)]
    call.restype = wintypes.BOOL
    buffer = ctypes.create_string_buffer(data, len(data))
    source = Blob(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char)))
    result = Blob()
    ui_forbidden = 0x1
    if not call(ctypes.byref(source), None, None, None, None, ui_forbidden, ctypes.byref(result)):
        raise KeyStoreError("Windows could not " + ("encrypt" if protect else "decrypt") +
                            " the key store for this user")
    try:
        return ctypes.string_at(result.pbData, result.cbData)
    finally:
        kernel32.LocalFree(ctypes.cast(result.pbData, ctypes.c_void_p))


def load(path: Path | None = None) -> dict[str, str]:
    path = path or store_path()
    if path.is_symlink():
        raise KeyStoreError("key store must not be a symlink")
    if not path.exists():
        return {}
    if os.name != "nt":
        info = path.stat()
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077:      # type: ignore[attr-defined]
            raise KeyStoreError(f"key store must be owned by you with mode 0600: {path}")
    raw = path.read_bytes()
    if os.name == "nt":
        raw = _dpapi(raw, protect=False)
    try:
        data = json.loads(raw)
    except ValueError as exc:
        raise KeyStoreError("key store is damaged; run setup again") from exc
    if not isinstance(data, dict) or any(k not in KEYS or not isinstance(v, str) for k, v in data.items()):
        raise KeyStoreError("key store holds unexpected entries; run setup again")
    return data


def save(keys: dict[str, str], path: Path | None = None) -> None:
    path = path or store_path()
    if path.is_symlink():
        raise KeyStoreError("key store must not be a symlink")
    for name, value in keys.items():
        validate(name, value)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    data = json.dumps(keys, sort_keys=True).encode("utf-8")
    if os.name == "nt":
        data = _dpapi(data, protect=True)
    temporary = path.with_name(path.name + ".new")
    temporary.unlink(missing_ok=True)
    fd = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)
    os.replace(temporary, path)


def validate(name: str, value: str) -> str:
    spec = KEYS.get(name)
    if spec is None:
        raise KeyStoreError("unknown key name")
    if not isinstance(value, str) or not re.fullmatch(spec.pattern, value):
        # Never echo the value: it may be a real key with one bad character.
        raise KeyStoreError(f"that does not look like a {spec.label} key")
    return value


def status() -> dict[str, bool]:
    held = load()
    return {name: name in held for name in KEYS}


def check(name: str, value: str, *, fetch=net.get) -> tuple[bool, str]:
    """Ask the provider whether a key works. The message never contains the key."""
    url, header, prefix, describe, needs = _CHECKS[name]
    try:
        code, body = fetch(url.replace("{key}", urllib.parse.quote(value, safe="")), {header: prefix + value} if header else {})
    except net.NetError as exc:
        return False, str(exc)
    if code in (400, 401, 403):     # providers disagree on which of these means "bad key"
        return False, f"HTTP {code}: the key was not accepted"
    if code != 200:
        return False, f"HTTP {code}: try again later"
    try:
        answer = json.loads(body)
        if not holds(answer, needs):
            raise ValueError
        message = describe(answer)
    except (AttributeError, KeyError, TypeError, ValueError):
        return False, "the answer was not what this service normally sends, so the key could not be confirmed"
    return True, re.sub(r"[^\x20-\x7e]", "?", message.replace(value, "[KEY REMOVED]"))[:200]


def setup(only: list[str] | None = None, *, prompt=getpass.getpass, out=print,
          open_page=webbrowser.open, checker=check, path: Path | None = None) -> int:
    """Walk through each provider. Saves after every accepted key."""
    held = load(path)
    out("Hoopoe key setup. Nothing you paste is shown on screen.")
    out("For each provider: paste the key and press Enter, type o to open the sign-up page,")
    out("k to open the page that shows your key, or just press Enter to skip.\n")
    saved = 0
    for name in only or list(KEYS):
        spec = KEYS[name]
        out(f"--- {spec.label}   [{spec.cost}]{'   (already saved)' if name in held else ''}")
        out(f"    Gives:    {spec.gives}")
        out(f"    Sign up:  {spec.signup_url}")
        out(f"    Key page: {spec.key_url}")
        out(f"    Steps:    {spec.steps}")
        while True:
            value = prompt(f"    {spec.label} key (hidden): ").strip()
            if not value:
                out("    Skipped.\n")
                break
            if value.lower() in ("o", "k"):
                open_page(spec.signup_url if value.lower() == "o" else spec.key_url)
                continue
            try:
                validate(name, value)
            except KeyStoreError as exc:
                out(f"    Not saved: {exc}. Try again, or press Enter to skip.")
                continue
            if checker is not None:
                ok, message = checker(name, value)
                out(f"    Test: {message}")
                if not ok:
                    out("    Not saved. Try again, or press Enter to skip.")
                    continue
            held[name] = value
            save(held, path)
            saved += 1
            out(f"    Saved ({len(value)} characters).\n")
            break
    out(f"Done. {saved} key(s) saved this time; {len(held)} of {len(KEYS)} providers are set up.")
    return saved
