"""What a public breach list says: which breach, when, and what kinds of data leaked.

Lists describe a breach as a whole. They hold labels such as "Passwords", never the leaked data itself, and
they cannot show which of those details belonged to one address. The wording here has to keep that doubt.
"""

from __future__ import annotations

import re
from typing import Any

# Worth acting on soon. A breach that leaked none of these, and says so, is less urgent.
SERIOUS = ("password", "security question", "government", "passport", "national id", "social security", "driver", "bank account",
           "credit card", "auth token", "date of birth", "dates of birth", "health", "biometric", "taxation", "private message", "pins")
IDENTITY = ("government", "passport", "national id", "social security", "driver")
MONEY = ("bank account", "credit card")
MALWARE = "malware logs"
STORAGE = {"plaintext": "not protected", "easytocrack": "easy to crack", "hardtocrack": "hard to crack"}
MOST_LINES = 12


def same(name: str) -> str:
    """One breach is spelled "ACME" in one list and "Acme" in another. Compare only letters and digits."""
    return "".join(c for c in name.casefold() if c.isalnum()) or name


def year(value: object) -> str | None:
    return str(value) if re.fullmatch(r"(19|20)\d\d", str(value)) else None


def _is(labels: list[str], words: tuple[str, ...]) -> bool:
    return any(word in label.lower() for label in labels for word in words)


def _labels(breach: dict) -> list[str]:
    return [str(x) for x in breach["detail"].get("exposed", [])]


def has_password(breach: dict) -> bool:
    return any("password" in x.lower() and "hint" not in x.lower() for x in _labels(breach))


def from_malware(breach: dict) -> bool:
    return breach["detail"].get("kind") == MALWARE or "stealerlog" in same(breach["value"])


def _small(label: str) -> str:
    return label[:1].lower() + label[1:] if label[1:2].islower() else label


def _others(labels: list[str]) -> list[str]:
    return [_small(x) for x in labels if x.lower() not in ("email addresses", "passwords")]


def _join(items: list[str], limit: int = 6) -> str:
    return ", ".join(items[:limit]) + (f" and {len(items) - limit} more" if len(items) > limit else "")


def lines(found: list[dict]) -> list[str]:
    """One line for each breach: those with passwords first, then the newest."""
    def when(b):
        return b["dates"][0][:4] if b["dates"] else ""

    out = []
    for b in sorted(found, key=lambda b: (not has_password(b), -int(when(b) or 0), b["value"])):
        labels = _labels(b)
        leaked = ", ".join((["passwords"] if any(x.lower() == "passwords" for x in labels) else []) + _others(labels))
        notes = ", ".join(x for x in (when(b), b["detail"].get("status", "")) if x)
        out.append(b["value"] + (f" ({notes})" if notes else "") + ": " + (leaked or ("email address only" if labels else "the list does not say what leaked")))
    return out[:MOST_LINES] + ([f"and {len(out) - MOST_LINES} more, under \"Everything found\""] if len(out) > MOST_LINES else [])


def explain(found: list[dict]) -> dict[str, Any]:
    """Severity, reason and advice for the breaches that list one address or one website."""
    passwords = [b for b in found if has_password(b)]
    silent = [b for b in found if not _labels(b)]
    everything = [x for b in found for x in _labels(b)]
    why = []
    if passwords:
        why.append("Passwords were part of what leaked." if len(found) == 1 else
                   f"{len(passwords)} of them exposed passwords: {_join([b['value'] for b in passwords])}.")
        nowhere = [b["value"] for b in passwords if "website" not in b["detail"] and "kind" not in b["detail"]]
        if nowhere:
            why.append(f"{_join(nowhere)} {'names' if len(nowhere) == 1 else 'name'} no website, so nothing shows which {'password was in it' if len(nowhere) == 1 else 'passwords were in them'}.")
    counts: dict[str, int] = {}
    for label in _others(everything):
        counts[label] = counts.get(label, 0) + 1
    rest = sorted(counts, key=lambda x: (not _is([x], SERIOUS), -counts[x], x))
    if rest:
        why.append(f"{'Also leaked' if passwords else 'What leaked'}: {_join(rest)}.")
    if silent:
        why.append("The list does not say what leaked." if len(found) == 1 else f"For {len(silent)} of them, the list does not say what leaked.")
    singles = [set(b["sources"]) for b in found if len(b["sources"]) == 1]
    if len({s for one in singles for s in one}) > 1:
        why.append("Two lists were used and can name one breach differently, so the real number may be lower.")

    advice = []
    if _is(everything, IDENTITY):
        advice.append("Ask whoever issued any leaked ID whether it needs replacing.")
    if _is(everything, MONEY):
        advice.append("Tell the bank, and watch for payments nobody recognises.")
    return {"severity": "medium" if silent or _is(everything, SERIOUS) else "low", "why": why, "advice": advice,
            "passwords": bool(passwords), "silent": bool(silent), "lines": lines(found)}
