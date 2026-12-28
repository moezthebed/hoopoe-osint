"""Names that could be mistaken for a domain, and what public DNS says about each one.

Criminals register names like these to send convincing email. Hoopoe only asks whether each name exists
and has a mail server. It never opens the site, and it never adds the name to the case.
"""

from __future__ import annotations

import secrets

SHORTEST = 5        # below this, most similar names belong to someone with no connection
MOST = 90
_TWO_PART = {"ac", "asn", "co", "com", "edu", "go", "gov", "id", "ne", "net", "or", "org"}     # as in com.au and co.uk
_SHAPES = (("rn", "m"), ("m", "rn"), ("vv", "w"), ("w", "vv"), ("cl", "d"), ("d", "cl"), ("l", "1"), ("1", "l"), ("i", "1"),
           ("i", "l"), ("l", "i"), ("o", "0"), ("0", "o"), ("s", "5"), ("e", "3"))
_ENDINGS = ("com", "net", "org", "co", "com.au", "net.au", "au", "co.uk", "io", "info", "online", "shop")
_WORDS = ("login", "secure", "support", "mail", "account", "pay", "billing", "portal")


def split(name: str) -> tuple[str, str] | None:
    """('example', 'com.au') for a name someone can register, or None for anything below it."""
    labels = name.split(".")
    ending = 2 if len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in _TWO_PART else 1
    return (labels[0], ".".join(labels[1:])) if len(labels) == ending + 1 else None


def why_not(name: str) -> str | None:
    parts = split(name)
    if parts is None:
        return "this only applies to a registered name, not a name under it"
    if parts[0].startswith("xn--"):
        return "this does not cover names with accents or other scripts yet"
    if len(parts[0]) < SHORTEST:
        return f"names shorter than {SHORTEST} letters have too many innocent neighbours"
    return None


def variants(name: str) -> dict[str, str]:
    """Similar names in order of how convincing they are, each with what was changed."""
    parts = split(name)
    if parts is None or why_not(name):
        return {}
    word, ending = parts
    places = range(len(word))
    made = [(word[:i] + new + word[i + len(old):], ending, "a letter that looks alike")
            for old, new in _SHAPES for i in places if word.startswith(old, i)]
    made += [(f"{word}-{extra}", ending, "an added word") for extra in _WORDS]
    made += [(word, other, "a different ending") for other in _ENDINGS]
    made += [(word.replace("-", ""), ending, "a missing hyphen")] if "-" in word else []
    made += [(word[:i] + word[i + 1:], ending, "a missing letter") for i in places]
    made += [(word[:i] + word[i + 1] + word[i] + word[i + 2:], ending, "two letters swapped") for i in places[:-1]]
    made += [(word[:i] + word[i] + word[i:], ending, "a doubled letter") for i in places]
    found: dict[str, str] = {}
    for label, end, change in made:
        full = f"{label}.{end}"
        if full != name and 0 < len(label) <= 63 and not label.startswith("-") and not label.endswith("-"):
            found.setdefault(full, change)
    return dict(list(found.items())[:MOST])


def tests(name: str) -> dict[str, str]:
    """One made-up name for each ending. An ending that says yes to it would say yes to anything."""
    endings = dict.fromkeys(v.partition(".")[2] for v in variants(name))
    return {end: f"zz{secrets.token_hex(6)}.{end}" for end in endings}
