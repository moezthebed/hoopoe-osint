"""Targets and the case file: who asked, why, for what, and until when.

A case names exact targets. There are no wildcards. Every single lookup is checked against the case
at the moment it runs, so nothing downstream (a pivot, an AI, a typo) can widen it.

Two sources go one step past the exact names, and only for a domain: the IP addresses it points to
(--no-follow turns that off), and whether similar names exist in public DNS (--skip lookalikes).
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import json
from pathlib import Path
import re
import unicodedata

UTC = dt.UTC
KINDS = ("domain", "host", "email", "username", "phone")
PERSON_KINDS = frozenset({"email", "username", "phone"})
PERSON_BASIS = {
    "self": "These are my own accounts",
    "consent": "The person gave me consent",
    "employer": "The organisation that owns the accounts authorised this",
    "legal": "A documented legal basis applies",
}
MAX_FOLLOWED_HOSTS = 5
_FIELDS = {"schema_version", "case_id", "created_at", "expires_at", "delete_after", "purpose", "authority",
           "accountable", "person_basis", "commercial", "licensed", "follow_dns", "targets"}


class ScopeError(Exception):
    """The request is outside the case, or the case is not valid."""


def now() -> dt.datetime:
    return dt.datetime.now(UTC)


def stamp(moment: dt.datetime | None = None) -> str:
    return (moment or now()).astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def parse_time(value: object) -> dt.datetime:
    try:
        moment = dt.datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        raise ScopeError("times must be ISO 8601, for example 2030-01-31T00:00:00Z") from None
    if moment.tzinfo is None:
        raise ScopeError("times need a timezone, for example 2030-01-31T00:00:00Z")
    return moment


def _domain(value: str) -> str:
    plain = value.rstrip(".").lower()
    try:
        name = plain.encode("idna").decode("ascii")
        # Python follows the 2003 rules, which turn some letters into others: "faß" would become "fass", a different domain.
        changed = not plain.isascii() and name.encode("ascii").decode("idna") != unicodedata.normalize("NFC", plain)
    except UnicodeError:
        raise ScopeError("that is not a valid domain name") from None
    if changed:
        raise ScopeError("that name holds a letter that can be read as a different domain. Write the xn-- form your browser or registrar shows")
    labels = name.split(".")
    if (len(name) > 253 or len(labels) < 2 or labels[-1].isdigit() or
            any(not re.fullmatch(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?", label) for label in labels)):
        raise ScopeError("that is not a valid domain name")
    return name


def canonical(kind: str, value: str) -> str:
    if kind not in KINDS or not isinstance(value, str) or not value or value != value.strip():
        raise ScopeError("targets need a kind and a value")
    if kind == "domain":
        return _domain(value)
    if kind == "host":
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            raise ScopeError("a host must be one IP address; use domain for a name") from None
        if getattr(address, "scope_id", None):
            raise ScopeError("a host must be one IP address without a zone")
        return str(address)
    if kind == "email":
        local, _, domain = value.rpartition("@")
        if not re.fullmatch(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}", local):
            raise ScopeError("that is not a valid email address")
        return f"{local}@{_domain(domain)}"
    if kind == "username":
        name = value.removeprefix("@")
        if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,63}", name) or ".." in name:
            raise ScopeError("a username can use letters, numbers, dots, dashes and underscores")
        return name
    digits = re.sub(r"[ ().-]", "", value)
    if not re.fullmatch(r"\+[1-9][0-9]{6,14}", digits):
        raise ScopeError("write phone numbers in international form, for example +61 2 5550 1234")
    return digits


def detect(value: str) -> tuple[str, str]:
    """Work out what kind of target a word is."""
    value = value.strip()
    if value.startswith("+"):
        return "phone", canonical("phone", value)
    if value.startswith("@"):
        return "username", canonical("username", value)
    if "@" in value:
        return "email", canonical("email", value)
    try:
        return "host", canonical("host", value)
    except ScopeError:
        pass
    if "." in value:
        return "domain", canonical("domain", value)
    return "username", canonical("username", value)


_WEB = re.compile(r"https?://([^/\s:]+)\S*", re.I)
_PHONE = re.compile(r"(?<!\w)\+[1-9][0-9 ().-]{6,20}[0-9]")
_EMAIL = re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}")
_IPV4 = re.compile(r"(?<![\w.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![\w.]*\w)")
_HANDLE = re.compile(r"(?<![\w@/.])@([A-Za-z0-9_][A-Za-z0-9._-]{0,63})")
_NAME = re.compile(r"(?<![\w@.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}(?![\w@-])", re.I)
_QUOTED = re.compile(r"\busernames?\s+[\"'“]?([A-Za-z0-9_][A-Za-z0-9._-]{0,63})", re.I)


def extract(text: str) -> list[tuple[str, str]]:
    """Find explicit targets in plain English. Pattern matching only: no AI, and nothing is guessed."""
    found: list[tuple[str, str]] = []

    def take(kind, pattern, group=0):
        nonlocal text
        for match in list(pattern.finditer(text)):
            try:
                item = (kind, canonical(kind, match.group(group).rstrip(".")))
            except ScopeError:
                continue
            if item not in found:
                found.append(item)
        text = pattern.sub(" ", text)

    take("domain", _WEB, 1)
    take("phone", _PHONE)
    take("email", _EMAIL)
    take("host", _IPV4)
    take("username", _QUOTED, 1)
    take("username", _HANDLE, 1)
    take("domain", _NAME)
    return found


def new_case(targets: list[tuple[str, str]], *, purpose: str, authority: str, accountable: str,
             person_basis: str | None = None, days: int = 30, keep_days: int = 90, commercial: bool = False,
             licensed: list[str] | None = None, follow_dns: bool = True, case_id: str | None = None,
             created: dt.datetime | None = None) -> dict:
    created = created or now()
    first = re.sub(r"[^a-z0-9]+", "-", targets[0][1].lower()).strip("-")[:40] if targets else "case"
    if targets and targets[0][0] in PERSON_KINDS:
        first = targets[0][0]       # keep personal identifiers out of folder names
    case = {
        "schema_version": 1,
        "case_id": case_id or f"{created:%Y%m%d-%H%M%S}-{first}",
        "created_at": stamp(created),
        "expires_at": stamp(created + dt.timedelta(days=days)),
        "delete_after": stamp(created + dt.timedelta(days=days + keep_days)),
        "purpose": purpose, "authority": authority, "accountable": accountable, "person_basis": person_basis,
        "commercial": commercial, "licensed": licensed or [], "follow_dns": follow_dns,
        "targets": [{"kind": kind, "value": canonical(kind, value)} for kind, value in dict.fromkeys(targets)],
    }
    return check_case(case, at=created)


def _strict_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ScopeError(f"the case file repeats the field {key!r}")
        result[key] = value
    return result


def check_case(case: object, *, at: dt.datetime | None = None, allow_expired: bool = False) -> dict:
    if not isinstance(case, dict) or set(case) != _FIELDS:
        raise ScopeError("the case file does not have exactly the documented fields")
    if case["schema_version"] != 1:
        raise ScopeError("this version reads schema_version 1 case files")
    if not isinstance(case["case_id"], str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{2,79}", case["case_id"]):
        raise ScopeError("case_id must be 3 to 80 letters, numbers, dashes or underscores")
    for field, label in (("purpose", "a purpose"), ("authority", "the authority for it"),
                         ("accountable", "an accountable person or role")):
        value = case[field]
        if not isinstance(value, str) or not 3 <= len(value.strip()) <= 500 or re.search(r"[\x00-\x1f\x7f]", value):
            raise ScopeError(f"the case needs {label}, in one line of 3 to 500 characters")
    for field in ("commercial", "follow_dns"):
        if type(case[field]) is not bool:
            raise ScopeError(f"{field} must be true or false")
    if not isinstance(case["licensed"], list) or any(not isinstance(x, str) for x in case["licensed"]):
        raise ScopeError("licensed must be a list of source names")
    created, expires, delete = (parse_time(case[f]) for f in ("created_at", "expires_at", "delete_after"))
    if not created < expires <= delete:
        raise ScopeError("case dates must run created, then expires, then delete_after")
    if not allow_expired and expires <= (at or now()):
        raise ScopeError("this case has expired; make a new one")
    targets = case["targets"]
    if not isinstance(targets, list) or not 1 <= len(targets) <= 50:
        raise ScopeError("a case needs 1 to 50 exact targets")
    seen = set()
    for item in targets:
        if not isinstance(item, dict) or set(item) != {"kind", "value"}:
            raise ScopeError("each target needs exactly a kind and a value")
        if canonical(item["kind"], item["value"]) != item["value"] or (item["kind"], item["value"]) in seen:
            raise ScopeError("targets must be in standard form and listed once")
        seen.add((item["kind"], item["value"]))
    if any(kind in PERSON_KINDS for kind, _ in seen):
        if case["person_basis"] not in PERSON_BASIS:
            raise ScopeError("emails, usernames and phone numbers belong to people; the case needs a basis: "
                             + ", ".join(PERSON_BASIS))
    elif case["person_basis"] is not None and case["person_basis"] not in PERSON_BASIS:
        raise ScopeError("person_basis must be one of: " + ", ".join(PERSON_BASIS))
    return case


def load_case(path: Path, *, allow_expired: bool = False) -> dict:
    try:
        raw = path.read_bytes()
    except OSError:
        raise ScopeError(f"no case file at {path}") from None
    if len(raw) > 64 * 1024:
        raise ScopeError("the case file is too large")
    try:
        case = json.loads(raw, object_pairs_hook=_strict_object)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ScopeError("the case file is not valid JSON") from None
    return check_case(case, allow_expired=allow_expired)


def authorise(case: dict, kind: str, value: str, *, followed: frozenset[str] = frozenset()) -> str:
    """The gate every lookup passes through. `followed` holds IPs that an in-scope domain resolved to."""
    if parse_time(case["expires_at"]) <= now():
        raise ScopeError("this case has expired")
    value = canonical(kind, value)
    if {"kind": kind, "value": value} in case["targets"]:
        return value
    if kind == "host" and case["follow_dns"] and value in followed:
        return value
    raise ScopeError(f"{kind} {value} is not in this case")
