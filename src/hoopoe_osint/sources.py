"""Every web source Hoopoe can ask, as data.

A source is a fixed set of HTTPS GETs plus a parser that turns the answers into observations. Sources
ask a third party what it already holds. None of them connects to the target or starts a scan.

`origin` names the dataset a source reads. Two sources with the same origin count once when Hoopoe
works out corroboration, because repeating one dataset twice is not a second opinion.
"""

from __future__ import annotations

import dataclasses
import datetime as dt
import hashlib
import html
import ipaddress
import json
import re
from typing import Any
from collections.abc import Callable
import urllib.parse

from . import breaches, lookalike

MAX_LIST = 300
UNSTATED = "unstated"      # the origin of a list that does not say where its data comes from


@dataclasses.dataclass(frozen=True)
class Obs:
    """One fact as a source stated it. `state` is 'observed', or 'possible' for a weak link."""
    type: str
    value: str
    detail: dict = dataclasses.field(default_factory=dict)
    state: str = "observed"
    when: str | None = None
    proof: tuple[str, ...] = ()         # labels of the requests that show it; empty means all of them
    origins: tuple[str, ...] = ()       # datasets behind it, when they differ from the source's own


class Unusable(Exception):
    """A source answered, but not in a way that shows anything. The message is safe to store."""


@dataclasses.dataclass(frozen=True)
class Req:
    label: str
    url: str
    headers: dict = dataclasses.field(default_factory=dict)
    redirects: bool = False
    empty: tuple[int, ...] = (404,)     # status codes that mean "nothing held"
    form: str = "json"
    refused: Callable[[Any], str | None] | None = None      # reads a failure that came with HTTP 200
    needs: str = ""                     # what a real answer always holds, such as "data.score" or "results[]"


@dataclasses.dataclass(frozen=True)
class Source:
    name: str
    kind: str
    title: str
    origin: str
    grade: str                          # authoritative | aggregator | community
    build: Callable[[str, str], list[Req]]
    parse: Callable[[str, dict[str, Any]], list[Obs]]
    cite: Callable[[str], str]          # page a person can open; never contains a key
    key: str | None = None
    key_required: bool = True
    terms: str = "check"                # ok | check | paid | non-commercial
    note: str = ""
    control: bool = False               # test with a made-up name first
    ipv4_only: bool = False
    licence_name: str = ""              # what to list under "licensed" to allow it in commercial cases
    bundle: bool = False                # many small questions: ask them together and save the answers in one file
    unsuitable: Callable[[str], str | None] | None = None           # why this target cannot be asked about
    remark: Callable[[str, dict[str, Any]], str] | None = None      # what the answers leave out


def holds(answer: Any, needs: str) -> bool:
    """Whether an answer has the part a result would be in. Without it, "nothing found" would be a guess."""
    if needs == "null":
        return True         # this source says "nobody" with a bare null
    for name in filter(None, needs.removesuffix("[]").split(".")):
        if not isinstance(answer, dict) or name not in answer:
            return False
        answer = answer[name]
    return isinstance(answer, list) if needs.endswith("[]") else answer is not None


def q(value: str) -> str:
    # A colon is legal here, and registries refuse IPv6 addresses that have it escaped.
    return urllib.parse.quote(value, safe=":")


def text(value: object, limit: int = 300) -> str:
    """Make untrusted text safe to store as one line."""
    plain = html.unescape(re.sub(r"<[^>]{0,2000}>", " ", str(value)))
    plain = "".join(c if c.isprintable() else " " for c in plain)
    plain = re.sub(r"\s+", " ", plain).strip()
    return plain[:limit - 1] + "…" if len(plain) > limit else plain


def pick(obj: object, *names: str) -> dict:
    if not isinstance(obj, dict):
        return {}
    result = {}
    for name in names:
        value = obj.get(name)
        if value in (None, "", [], {}):
            continue
        result[name] = text(value) if isinstance(value, str) else value
    return result


def rows(value: object) -> list[dict]:
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def day(value: object) -> str | None:
    """A date from the formats sources use, or None."""
    if isinstance(value, (int, float)) and not isinstance(value, bool) and value > 0:
        try:
            return dt.datetime.fromtimestamp(value / 1000 if value > 1e11 else value, dt.UTC).date().isoformat()
        except (OverflowError, OSError, ValueError):
            return None
    found = re.match(r"(\d{4})-?(\d{2})-?(\d{2})", str(value or ""))
    if not found:
        return None
    try:
        return dt.date(*map(int, found.groups())).isoformat()
    except ValueError:
        return None


# ---------------------------------------------------------------- domains

DNS_TYPES = {"A": 1, "NS": 2, "MX": 15, "TXT": 16, "AAAA": 28, "DS": 43, "CAA": 257}


def _dns_refused(data: Any) -> str | None:
    """A DNS server that failed has not said that a record is missing. 0 is an answer and 3 is "no such name"."""
    status = data.get("Status") if isinstance(data, dict) else None
    return None if status in (0, 3) else f"the DNS lookup failed (code {text(status, 10)})"


def _dns(name: str, kind: str, label: str | None = None) -> Req:
    return Req(label or kind, f"https://dns.google/resolve?name={q(name)}&type={kind}", empty=(), refused=_dns_refused)


def _answers(data: object, kind: str) -> list[str]:
    if not isinstance(data, dict) or data.get("Status") not in (0, 3):
        return []
    return [str(a.get("data", "")).strip().strip('"').replace('" "', "") for a in rows(data.get("Answer"))
            if a.get("type") == DNS_TYPES[kind]]


def _dns_build(name: str, key: str) -> list[Req]:
    requests = [_dns(name, kind) for kind in ("A", "AAAA", "MX", "NS", "TXT", "CAA", "DS")]
    labels = name.split(".")
    # DMARC is inherited, so look at the name and then each parent above it.
    requests += [_dns("_dmarc." + ".".join(labels[i:]), "TXT", f"DMARC{i}") for i in range(min(len(labels) - 1, 4))]
    requests.append(_dns("_mta-sts." + name, "TXT", "MTASTS"))
    return requests


def _dns_parse(name: str, got: dict[str, Any]) -> list[Obs]:
    if isinstance(got.get("A"), dict) and got["A"].get("Status") == 3:
        return [Obs("dns.missing", name, {"meaning": "this name does not exist in DNS"}, proof=("A",))]
    out = []
    for kind in ("A", "AAAA"):
        for value in _answers(got.get(kind), kind):
            try:
                out.append(Obs("ip", str(ipaddress.ip_address(value)), {"record": kind}, proof=(kind,)))
            except ValueError:
                continue
    for value in _answers(got.get("MX"), "MX"):
        priority, _, server = value.partition(" ")
        server = server.rstrip(".").lower()
        out.append(Obs("mail.server", server or "none (null MX: accepts no mail)", {"priority": text(priority, 10)}, proof=("MX",)))
    out += [Obs("dns.ns", value.rstrip(".").lower(), proof=("NS",)) for value in _answers(got.get("NS"), "NS")]
    if "TXT" in got:
        records = _answers(got["TXT"], "TXT")
        spf = [r for r in records if r.lower().startswith("v=spf1")]
        out += [Obs("mail.spf", text(r, 500), proof=("TXT",)) for r in spf] or [Obs("mail.spf", "none", proof=("TXT",))]
        out += [Obs("dns.txt", text(r), proof=("TXT",)) for r in records if r not in spf]
    dmarc_labels = [label for label in got if label.startswith("DMARC")]
    for label in sorted(dmarc_labels):
        found = [r for r in _answers(got[label], "TXT") if r.lower().startswith("v=dmarc1")]
        if found:
            out.append(Obs("mail.dmarc", text(found[0], 500),
                           {"found_at": "_dmarc." + ".".join(name.split(".")[int(label[5:]):])}, proof=(label,)))
            break
    else:
        # Only claim absence when every level was actually answered.
        if len(dmarc_labels) == min(name.count("."), 4):
            out.append(Obs("mail.dmarc", "none", proof=tuple(dmarc_labels)))
    if "CAA" in got:
        out += [Obs("dns.caa", text(r), proof=("CAA",)) for r in _answers(got["CAA"], "CAA")] or [Obs("dns.caa", "none", proof=("CAA",))]
    if "DS" in got:
        out.append(Obs("dns.dnssec", "signed" if _answers(got["DS"], "DS") else "unsigned", proof=("DS",)))
    if any(r.lower().startswith("v=stsv1") for r in _answers(got.get("MTASTS"), "TXT")):
        out.append(Obs("mail.mta-sts", "published", proof=("MTASTS",)))
    return out


def _lookalike_build(name: str, key: str) -> list[Req]:
    return [_dns(made_up, "MX", f"test:{ending}") for ending, made_up in lookalike.tests(name).items()] + \
           [dataclasses.replace(_dns(other, "MX", other), refused=None) for other in lookalike.variants(name)]


def _lookalike_endings(got: dict[str, Any], status: int) -> set[str]:
    return {label[5:] for label, data in got.items() if label.startswith("test:") and data.get("Status") == status}


def _lookalike_parse(name: str, got: dict[str, Any]) -> list[Obs]:
    """An MX question answers two things at once: whether the name exists, and whether it has a mail server."""
    out, tested = [], _lookalike_endings(got, 3)
    if not any(o in got and got[o].get("Status") in (0, 3) and o.partition(".")[2] in tested for o in lookalike.variants(name)):
        raise Unusable("DNS gave no usable answer for any similar name")
    for other, change in lookalike.variants(name).items():
        if other not in got or got[other].get("Status") != 0 or other.partition(".")[2] not in tested:
            continue
        servers = [s for s in (v.partition(" ")[2].rstrip(".").lower() for v in _answers(got[other], "MX")) if s]
        own = any(s == name or s.endswith("." + name) for s in servers)
        out.append(Obs("lookalike", other, {"change": change, "mail_server": text(", ".join(servers[:3]), 200) or "none",
                                            **({"note": "its mail goes to this domain's own servers"} if own else {})}, proof=(other,)))
    return out


def _lookalike_remark(name: str, got: dict[str, Any]) -> str:
    unclear = sum(got[o].get("Status") not in (0, 3) for o in lookalike.variants(name) if o in got)
    open_ended = sorted(_lookalike_endings(got, 0))
    return "; ".join(x for x in (
        f"{unclear} similar name{' has' if unclear == 1 else 's have'} broken DNS, so nothing is known about {'it' if unclear == 1 else 'them'}" if unclear else "",
        f"names ending in {', '.join('.' + o for o in open_ended)} were not used, because a made-up one existed too" if open_ended else "") if x)


def _vcard_name(entity: dict) -> str:
    card = entity.get("vcardArray")
    if isinstance(card, list) and len(card) == 2 and isinstance(card[1], list):
        for item in card[1]:
            if isinstance(item, list) and len(item) > 3 and item[0] == "fn":
                return text(item[3], 120)
    return ""


def _rdap_domain(name: str, got: dict[str, Any]) -> list[Obs]:
    d = got["rdap"]
    if not any(k in d for k in ("objectClassName", "ldhName", "events", "entities")):
        raise Unusable("the answer was not a registration record")
    out = []
    for entity in rows(d.get("entities")):
        if "registrar" in (entity.get("roles") or []) and _vcard_name(entity):
            out.append(Obs("registrar", _vcard_name(entity)))
    names = {"registration": "registered", "expiration": "expires", "last changed": "registration changed"}
    for event in rows(d.get("events")):
        if event.get("eventAction") in names and day(event.get("eventDate")):
            date = day(event["eventDate"])
            out.append(Obs("registration.date", f"{names[event['eventAction']]} {date}",
                           {"event": names[event["eventAction"]]}, when=date))
    out += [Obs("registration.status", text(s, 80)) for s in d.get("status") or [] if isinstance(s, str)]
    return out


def _hostnames(name: str, names) -> list[str]:
    result = set()
    for item in names:
        host = str(item).strip().lower().rstrip(".").removeprefix("*.")
        if (host == name or host.endswith("." + name)) and re.fullmatch(r"[a-z0-9_.-]{1,253}", host):
            result.add(host)
    return sorted(result)


def _crtsh(name: str, got: dict[str, Any]) -> list[Obs]:
    seen: dict[str, str] = {}
    for cert in rows(got["certs"]):
        for host in _hostnames(name, str(cert.get("name_value", "")).splitlines()):
            seen[host] = max(seen.get(host, ""), day(cert.get("not_before")) or "")
    return [Obs("hostname", host, {"via": "public certificate log"}, when=date or None)
            for host, date in sorted(seen.items())[:MAX_LIST]]


def _certspotter(name: str, got: dict[str, Any]) -> list[Obs]:
    seen: dict[str, str] = {}
    issuers = set()
    for cert in rows(got["certs"]):
        issuers.add(text((cert.get("issuer") or {}).get("friendly_name", ""), 80))
        for host in _hostnames(name, cert.get("dns_names") or []):
            seen[host] = max(seen.get(host, ""), day(cert.get("not_before")) or "")
    return [Obs("hostname", host, {"via": "public certificate log"}, when=date or None)
            for host, date in sorted(seen.items())[:MAX_LIST]] + \
           [Obs("certificate.issuer", issuer) for issuer in sorted(issuers - {""})]


def _wayback(name: str, got: dict[str, Any]) -> list[Obs]:
    out = []
    for label, word in (("first", "first archived"), ("last", "last archived")):
        table = got.get(label)
        if isinstance(table, list) and len(table) > 1 and isinstance(table[1], list) and day(table[1][0]):
            out.append(Obs("archive", f"{word} {day(table[1][0])}",
                           {"copy": f"https://web.archive.org/web/{text(table[1][0], 14)}/{name}"}, when=day(table[1][0]), proof=(label,)))
    return out


def _urlscan(name: str, got: dict[str, Any]) -> list[Obs]:
    results = rows(got["search"].get("results"))
    pages = [(r.get("page") or {}, r) for r in results]
    out = [Obs("hostname", host, {"via": "past public website scan"})
           for host in _hostnames(name, [p.get("domain", "") for p, _ in pages])]
    seen = set()
    for page, result in pages:
        address, when = text(page.get("ip", ""), 60), day((result.get("task") or {}).get("time"))
        if address and address not in seen:
            seen.add(address)
            out.append(Obs("past.ip", address, pick(page, "server", "country", "asnname"), when=when))
    return out[:MAX_LIST]


def _breach(name: object, exposed: list, when: str | None, *, records: object = None, **detail: object) -> Obs:
    """One breach. Only facts the list states are kept, so an empty field never reads as an answer."""
    kept: dict[str, Any] = {k: text(v, 100) for k, v in detail.items() if v}
    labels = [text(x, 60) for x in exposed if str(x).strip()][:40]
    return Obs("breach", text(name, 120), {**({"exposed": labels} if labels else {}), **kept,
                                           **({"records": f"{records:,}"} if isinstance(records, int) and records > 0 else {})}, when=when)


def _hibp(subject: str, got: dict[str, Any]) -> list[Obs]:
    out = []
    for b in rows(got["breaches"]):
        status = "thought to be made up" if b.get("IsFabricated") else "a mailing list, not a hacked website" if b.get("IsSpamList") else \
            "not verified" if b.get("IsVerified") is False else ""
        out.append(_breach(b.get("Title") or b.get("Name"), b.get("DataClasses") or [], day(b.get("BreachDate")), website=b.get("Domain"),
                           records=b.get("PwnCount"), status=status, kind=breaches.MALWARE if b.get("IsStealerLog") else ""))
    return out


def _hibp_domain(name: str, got: dict[str, Any]) -> list[Obs]:
    aliases = got["aliases"]
    if not isinstance(aliases, dict) or not aliases or not all(isinstance(names, list) for names in aliases.values()):
        raise Unusable("the answer was not a list of mailboxes")
    return [Obs("breach.mailbox", f"{text(alias, 64)}@{name}", {"breaches": [text(b, 60) for b in names][:30]})
            for alias, names in sorted(aliases.items()) if isinstance(names, list)][:MAX_LIST]


def _virustotal(subject: str, got: dict[str, Any]) -> list[Obs]:
    a = (got["report"].get("data") or {}).get("attributes") or {}
    stats = a.get("last_analysis_stats") or {}
    out = []
    if stats:
        bad, odd = int(stats.get("malicious", 0)), int(stats.get("suspicious", 0))
        total = sum(v for v in stats.values() if isinstance(v, int))
        out.append(Obs("reputation", f"{bad} of {total} security vendors call it malicious"
                       + (f", {odd} suspicious" if odd else ""),
                       {"malicious": bad, "suspicious": odd, "vendors": total}, when=day(a.get("last_analysis_date"))))
    if a.get("as_owner"):
        out.append(Obs("network.owner", text(a["as_owner"], 120), pick(a, "country"), origins=("registry",)))
    return out


def _shodan_dns(name: str, got: dict[str, Any]) -> list[Obs]:
    names = [f"{s}.{name}" for s in got["dns"].get("subdomains") or [] if isinstance(s, str)]
    return [Obs("hostname", host, {"via": "Shodan DNS history"}) for host in _hostnames(name, names)][:MAX_LIST]


def _ransomlook(name: str, got: dict[str, Any]) -> list[Obs]:
    d = got["search"]
    exact = re.compile(r"(?<![\w.-])(?:https?://)?(?:www\.)?" + re.escape(name) + r"(?![\w-]|\.\w)", re.I)
    out = []
    for post in rows(d.get("posts")):
        blob = f"{post.get('post_title', '')} {post.get('description', '')}"
        if exact.search(blob):
            # The leak-site address is deliberately not kept.
            in_title = bool(exact.search(str(post.get("post_title", ""))))
            out.append(Obs("ransomware.post", text(post.get("post_title"), 160),
                           {"group": text(post.get("group_name") or post.get("group") or "not stated", 80),
                            "matched": "title" if in_title else "text of the post"},
                           "observed" if in_title else "possible", when=day(post.get("discovered"))))
    return out[:30]


def _github_code(name: str, got: dict[str, Any]) -> list[Obs]:
    out = []
    for item in rows(got["code"].get("items")):
        repo = text((item.get("repository") or {}).get("full_name", ""), 140)
        out.append(Obs("code.mention", f"{repo}: {text(item.get('path', ''), 160)}",
                       {"link": text(item.get("html_url", ""), 500)}, "possible"))
    return out


# ---------------------------------------------------------------- IP addresses

def _ptr(address: str, got: dict[str, Any]) -> list[Obs]:
    return [Obs("hostname", str(a.get("data", "")).rstrip(".").lower(), {"via": "reverse DNS"})
            for a in rows(got["ptr"].get("Answer")) if a.get("type") == 12]


def _internetdb(address: str, got: dict[str, Any]) -> list[Obs]:
    d = got["host"]
    return ([Obs("service", f"port {p}", {"port": p}) for p in d.get("ports") or [] if isinstance(p, int)] +
            [Obs("vulnerability", text(v, 30), {"why": "Shodan matched a software version; not tested"}, "possible")
             for v in d.get("vulns") or [] if re.fullmatch(r"CVE-\d{4}-\d{4,}", str(v))] +
            [Obs("host.tag", text(t, 40)) for t in d.get("tags") or []])


def _service(port, product="", version="", transport="", when=None, protocol="") -> Obs:
    words = " ".join(x for x in (text(product, 60), text(version, 30)) if x)
    return Obs("service", f"port {port}", {k: v for k, v in (("port", port), ("software", words),
               ("protocol", text(protocol or transport, 20))) if v}, when=when)


def _shodan_host(address: str, got: dict[str, Any]) -> list[Obs]:
    d = got["host"]
    out = [_service(s.get("port"), s.get("product") or "", s.get("version") or "", s.get("transport") or "",
                    day(s.get("timestamp"))) for s in rows(d.get("data")) if isinstance(s.get("port"), int)]
    out += [Obs("vulnerability", text(v, 30), {"why": "Shodan matched a software version; not tested"}, "possible")
            for v in d.get("vulns") or [] if re.fullmatch(r"CVE-\d{4}-\d{4,}", str(v))]
    if d.get("org"):
        out.append(Obs("network.owner", text(d["org"], 120), pick(d, "asn", "country_code"), origins=("registry",)))
    return out


def _censys(address: str, got: dict[str, Any]) -> list[Obs]:
    host = (got["host"].get("result") or {}).get("resource") or {}
    out = [_service(s.get("port"), protocol=s.get("protocol") or "", when=day(s.get("scan_time")))
           for s in rows(host.get("services")) if isinstance(s.get("port"), int)]
    system = host.get("autonomous_system") or {}
    if system.get("name"):
        out.append(Obs("network.owner", text(system["name"], 120), pick(system, "asn", "country_code"), origins=("registry",)))
    return out


def _abuseipdb(address: str, got: dict[str, Any]) -> list[Obs]:
    d = got["check"].get("data") or {}
    return [Obs("abuse", f"{d.get('totalReports', 0)} abuse reports in 90 days, score {d.get('abuseConfidenceScore', 0)} of 100",
                {"score": d.get("abuseConfidenceScore", 0), **pick(d, "usageType", "isp")}, when=day(d.get("lastReportedAt")))]


def _greynoise(address: str, got: dict[str, Any]) -> list[Obs]:
    d = got["ip"]
    if not d.get("noise") and not d.get("riot"):
        return []
    what = "a known common business service" if d.get("riot") else "seen scanning the internet"
    return [Obs("reputation", f"{what}; classed {text(d.get('classification', 'unknown'), 20)}",
                {"malicious": 1 if d.get("classification") == "malicious" else 0, **pick(d, "name")},
                when=day(d.get("last_seen")))]


def _rdap_ip(address: str, got: dict[str, Any]) -> list[Obs]:
    d = got["rdap"]
    out = [Obs("network.block", text(f"{d.get('startAddress', '?')} to {d.get('endAddress', '?')}"),
               pick(d, "name", "country"))]
    for entity in rows(d.get("entities")):
        if "registrant" in (entity.get("roles") or []) and _vcard_name(entity):
            out.append(Obs("network.owner", _vcard_name(entity)))
    return out


def _ripe(address: str, got: dict[str, Any]) -> list[Obs]:
    out = []
    network = (got.get("network") or {}).get("data") or {}
    if network.get("prefix"):
        out.append(Obs("network.route", f"{text(network['prefix'], 60)} announced by "
                       + ", ".join(f"AS{text(a, 12)}" for a in network.get("asns") or ["?"]), proof=("network",)))
    abuse = (got.get("abuse") or {}).get("data") or {}
    out += [Obs("abuse.contact", text(c, 120), proof=("abuse",)) for c in abuse.get("abuse_contacts") or []]
    return out


def _ipinfo(address: str, got: dict[str, Any]) -> list[Obs]:
    d = got["ip"]
    return [Obs("network.owner", text(d["as_name"], 120), pick(d, "asn", "country", "as_domain"), origins=("registry",))] if d.get("as_name") else []


def _tor(address: str, got: dict[str, Any]) -> list[Obs]:
    listed = str(got["list"]).split()
    if not any(re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", line) for line in listed):
        raise Unusable("the answer was not a list of addresses")
    if address in listed:
        return [Obs("tor.exit", "listed as a Tor exit")]
    return []


# ---------------------------------------------------------------- email

def _xposed(address: str, got: dict[str, Any]) -> list[Obs]:
    found = got["analytics"]["ExposedBreaches"]         # a missing field is a broken answer, not "no breaches"
    if found and not isinstance(found["breaches_details"], list):
        raise Unusable("the answer was not a list of breaches")
    out, named = [], set()
    for b in rows(found["breaches_details"]) if found else []:
        labels = str(b.get("xposed_data") or "").split(";")
        stored = breaches.STORAGE.get(str(b.get("password_risk")).lower()) if any("password" in x.lower() for x in labels) else None
        out.append(_breach(b["breach"], labels, breaches.year(b.get("xposed_date")), website=b.get("domain"), records=b.get("xposed_records"),
                           status="not verified" if b.get("verified") == "No" else "",
                           **{"passwords, as XposedOrNot rates them": stored}))
        named.add(b["breach"])
    summary = got["analytics"].get("BreachesSummary") or {}
    out += [_breach(name, [], None) for name in str(summary.get("site") or "").split(";") if name and name not in named]
    return out[:MAX_LIST]


def _links(items) -> list[Obs]:
    """Accounts that a profile itself points to, as site:name when the site is recognised."""
    out = []
    for url in items:
        known = account_from_url(str(url))
        out.append(Obs("self.link", known or text(url, 300), {"recognised": bool(known)}))
    return out


def _gravatar(subject: str, got: dict[str, Any]) -> list[Obs]:
    d = got["profile"]
    out = [Obs("account", text(d.get("profile_url", "https://gravatar.com"), 300),
               {"site": "Gravatar", **pick(d, "display_name", "location", "job_title", "company", "description")},
               "observed" if "@" in subject else "possible")]
    return out + _links(a.get("url", "") for a in rows(d.get("verified_accounts")))


def _pgp(address: str, got: dict[str, Any]) -> list[Obs]:
    if "BEGIN PGP PUBLIC KEY BLOCK" not in got["key"]:
        raise Unusable("the answer was not an encryption key")
    return [Obs("pgp.key", "a public encryption key is published for this address")]


def _mail_domain(address: str, got: dict[str, Any]) -> list[Obs]:
    servers = [v.partition(" ")[2].rstrip(".").lower() for v in _answers(got["MX"], "MX")]
    return [Obs("mail.server", s) for s in servers if s] or [Obs("mail.server", "none: this domain publishes no mail server")]


# ---------------------------------------------------------------- usernames

_PROFILE_URLS = (
    ("GitHub", r"github\.com/([\w-]+)/?$"), ("GitLab", r"gitlab\.com/([\w.-]+)/?$"),
    ("DEV", r"dev\.to/(\w+)/?$"), ("X", r"(?:twitter|x)\.com/(\w+)/?$"), ("Keybase", r"keybase\.io/(\w+)/?$"),
    ("Bluesky", r"bsky\.app/profile/([\w-]+)\.bsky\.social/?$"), ("Telegram", r"t\.me/(\w+)/?$"),
    ("Hacker News", r"news\.ycombinator\.com/user\?id=([\w-]+)$"), ("Reddit", r"reddit\.com/(?:u|user)/([\w-]+)/?$"),
    ("Mastodon", r"mastodon\.social/@(\w+)/?$"), ("SoundCloud", r"soundcloud\.com/([\w-]+)/?$"),
)


def account_from_url(url: str) -> str | None:
    for site, pattern in _PROFILE_URLS:
        found = re.match(r"https?://(?:www\.)?" + pattern, url.strip(), re.I)
        if found:
            return f"{site}:{found.group(1).lower()}"
    return None


def _site(slug, title, url, page, read, *, also=None, form="json", empty=(404,), key=None, redirects=False, who=(), needs=""):
    """A username site. `read(name, data)` returns (fields, links) or None when there is no such account.

    `also` is a second address, for sites that keep organisations apart from people. `who` names the fields that
    repeat the account name. An answer that does not name the account we asked about is not a match.
    """
    def parse(name, got):
        label = next(iter(got))
        if got[label] is None:
            return []
        if who and not any(_same(str(got[label].get(field) or "").removesuffix(".bsky.social"), name) for field in who):
            raise Unusable("the answer did not name this account")
        result = read(name, got[label])
        if result is None:
            return []
        fields, links = result
        created = day(fields.pop("created", None))
        return [Obs("account", fields.pop("profile", None) or page(name), {"site": title, **fields}, "possible", when=created, proof=(label,))] + _links(links)

    return Source(f"user-{slug}", "username", f"{title} account", slug, "community",
                  lambda s, k: [Req(label, make(s), {"Authorization": f"Bearer {k}"} if k else {}, redirects, empty, form, needs=needs)
                                for label, make in (("profile", url), ("organisation", also)) if make],
                  parse, page, key=key, key_required=False, control=True)


def _same(a: object, b: str) -> bool:
    return str(a or "").lower() == b.lower()


def _read_github(name, d):
    links = [f"https://x.com/{d['twitter_username']}"] if d.get("twitter_username") else []
    if str(d.get("blog") or "").startswith("http"):
        links.append(d["blog"])
    return {**pick(d, "name", "company", "location", "bio", "public_repos", "followers"), "created": d.get("created_at")}, links


def _read_dev(name, d):
    links = [f"https://{host}/{d[f]}" for f, host in (("github_username", "github.com"), ("twitter_username", "x.com")) if d.get(f)]
    return {**pick(d, "name", "summary", "location")}, links


def _read_keybase(name, d):
    if "them" not in d and d["status"]["name"] == "INPUT_ERROR":
        return None         # Keybase does not allow such a name, so nobody has it
    if not isinstance(d["them"], list):
        raise Unusable("the answer was not a list of accounts")
    person = next((p for p in rows(d.get("them")) if _same((p.get("basics") or {}).get("username"), name)), None)
    if person is None:
        return None
    proofs = rows((person.get("proofs_summary") or {}).get("all"))
    return ({**pick(person.get("profile"), "full_name", "location", "bio"),
             "created": (person.get("basics") or {}).get("ctime")}, [p.get("service_url", "") for p in proofs])


def _read_mastodon(name, d):
    links = [found.group(1) for f in rows(d.get("fields")) if f.get("verified_at")
             for found in [re.search(r'href="(https://[^"]+)"', str(f.get("value")))] if found]
    return {**pick(d, "display_name", "note", "followers_count"), "created": d.get("created_at")}, links


def _read_telegram(name, page):
    found = re.search(r'property="og:title" content="([^"]*)"', page)
    if "tgme_page" not in page or not found:
        raise Unusable("the answer was not a Telegram page")
    if "tgme_page_title" not in page or found.group(1).startswith("Telegram: "):
        return None
    return {"name": text(found.group(1), 120)}, []


def _read_steam(name, page):
    found = re.search(r"<steamID><!\[CDATA\[(.*?)\]\]>", page)
    if found and "<steamID64>" in page:
        return {"name": text(found.group(1), 120)}, []
    if "<error>" not in page:
        raise Unusable("the answer was not a Steam profile")
    return None


def _read_soundcloud(name, page):
    found = re.search(r'property="og:title" content="([^"]+)"', page)
    if not found:
        raise Unusable("the answer was not a SoundCloud page")
    return {"name": text(found.group(1), 120)}, []


SITES = [
    _site("github", "GitHub", lambda s: f"https://api.github.com/users/{q(s)}", lambda s: f"https://github.com/{q(s)}",
          _read_github, key="GITHUB_TOKEN", who=("login",)),
    _site("gitlab", "GitLab", lambda s: f"https://gitlab.com/api/v4/users?username={q(s)}", lambda s: f"https://gitlab.com/{q(s)}",
          lambda n, d: next(((pick(u, "name", "state"), []) for u in rows(d) if _same(u.get("username"), n)), None), needs="[]"),
    _site("codeberg", "Codeberg", lambda s: f"https://codeberg.org/api/v1/users/{q(s)}", lambda s: f"https://codeberg.org/{q(s)}",
          lambda n, d: ({**pick(d, "full_name", "location", "description"), "created": d.get("created")},
                        [d["website"]] if d.get("website") else []), who=("login", "username")),
    _site("launchpad", "Launchpad", lambda s: f"https://api.launchpad.net/1.0/~{q(s)}", lambda s: f"https://launchpad.net/~{q(s)}",
          lambda n, d: ({**pick(d, "display_name"), "created": d.get("date_created")}, []), who=("name",)),
    _site("dockerhub", "Docker Hub", lambda s: f"https://hub.docker.com/v2/users/{q(s)}/", lambda s: f"https://hub.docker.com/u/{q(s)}",
          lambda n, d: ({**pick(d, "full_name", "location", "company"), "created": d.get("date_joined")}, []), redirects=True, who=("username", "orgname")),
    _site("npm", "npm", lambda s: f"https://registry.npmjs.org/-/v1/search?size=20&text=maintainer:{q(s)}",
          lambda s: f"https://www.npmjs.com/~{q(s)}",
          lambda n, d: ({"packages": d.get("total")}, []) if any(_same(m.get("username"), n) for o in rows(d.get("objects"))
                        for m in rows((o.get("package") or {}).get("maintainers"))) else None, needs="objects[]"),
    _site("huggingface", "Hugging Face", lambda s: f"https://huggingface.co/api/users/{q(s)}/overview",
          lambda s: f"https://huggingface.co/{q(s)}", lambda n, d: ({**pick(d, "fullname"), "created": d.get("createdAt")}, []), redirects=True,
          also=lambda s: f"https://huggingface.co/api/organizations/{q(s)}/overview", who=("user", "name")),
    _site("stackoverflow", "Stack Overflow", lambda s: f"https://api.stackexchange.com/2.3/users?site=stackoverflow&pagesize=30&inname={q(s)}",
          lambda s: f"https://stackoverflow.com/users?tab=Reputation&filter=all&search={q(s)}",
          lambda n, d: next((({**pick(u, "reputation", "location"), "profile": text(u.get("link", "")), "created": u.get("creation_date")}, [])
                             for u in rows(d.get("items")) if _same(u.get("display_name"), n)), None), needs="items[]"),
    _site("devto", "DEV", lambda s: f"https://dev.to/api/users/by_username?url={q(s)}", lambda s: f"https://dev.to/{q(s)}", _read_dev, who=("username",)),
    _site("hackernews", "Hacker News", lambda s: f"https://hacker-news.firebaseio.com/v0/user/{q(s)}.json",
          lambda s: f"https://news.ycombinator.com/user?id={q(s)}",
          lambda n, d: ({**pick(d, "about", "karma"), "created": d.get("created")}, []), who=("id",), needs="null"),
    _site("codeforces", "Codeforces", lambda s: f"https://codeforces.com/api/user.info?handles={q(s)}",
          lambda s: f"https://codeforces.com/profile/{q(s)}", empty=(400, 404),
          read=lambda n, d: next(((pick(u, "country", "organization") | {"created": u.get("registrationTimeSeconds")}, [])
                                  for u in rows(d.get("result")) if _same(u.get("handle"), n)), None), needs="result[]"),
    _site("bluesky", "Bluesky", lambda s: f"https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor={q(s)}.bsky.social",
          lambda s: f"https://bsky.app/profile/{q(s)}.bsky.social", empty=(400, 404),
          read=lambda n, d: ({**pick(d, "displayName", "description", "followersCount"), "created": d.get("createdAt")}, []), who=("handle",)),
    _site("mastodon", "Mastodon", lambda s: f"https://mastodon.social/api/v1/accounts/lookup?acct={q(s)}",
          lambda s: f"https://mastodon.social/@{q(s)}", _read_mastodon, who=("username",)),
    _site("telegram", "Telegram", lambda s: f"https://t.me/{q(s)}", lambda s: f"https://t.me/{q(s)}", _read_telegram, form="text"),
    _site("keybase", "Keybase", lambda s: f"https://keybase.io/_/api/1.0/user/lookup.json?fields=basics,profile,proofs_summary&usernames={q(s)}",
          lambda s: f"https://keybase.io/{q(s)}", _read_keybase),
    _site("wikipedia", "Wikipedia", lambda s: "https://en.wikipedia.org/w/api.php?action=query&list=users&format=json"
          f"&usprop=editcount%7Cregistration&ususers={q(s)}", lambda s: f"https://en.wikipedia.org/wiki/User:{q(s)}",
          lambda n, d: next((({**pick(u, "editcount"), "created": u.get("registration")}, [])
                             for u in rows((d.get("query") or {}).get("users")) if u.get("userid")), None), needs="query.users[]"),
    _site("lichess", "Lichess", lambda s: f"https://lichess.org/api/user/{q(s)}", lambda s: f"https://lichess.org/@/{q(s)}",
          lambda n, d: ({**pick(d.get("profile"), "bio", "location", "flag"), "created": d.get("createdAt")}, []), who=("id", "username")),
    _site("chesscom", "Chess.com", lambda s: f"https://api.chess.com/pub/player/{q(s.lower())}",
          lambda s: f"https://www.chess.com/member/{q(s)}",
          lambda n, d: ({**pick(d, "name", "location", "followers"), "created": d.get("joined")}, []), who=("username",)),
    _site("steam", "Steam", lambda s: f"https://steamcommunity.com/id/{q(s)}/?xml=1", lambda s: f"https://steamcommunity.com/id/{q(s)}",
          _read_steam, form="text"),
    _site("soundcloud", "SoundCloud", lambda s: f"https://soundcloud.com/{q(s)}", lambda s: f"https://soundcloud.com/{q(s)}",
          _read_soundcloud, form="text"),
]


# ---------------------------------------------------------------- registry

def _one(label, make, **options):
    """Build function for a source with a single request; header values may use the key."""
    header = options.pop("header", None)
    prefix = options.pop("prefix", "")
    accept = options.pop("accept", None)

    def build(subject, key):
        headers = {"Accept": accept} if accept else {}
        if header and key:
            headers[header] = prefix + key
        return [Req(label, make(subject, key), headers, **options)]
    return build


_GH = {"header": "Authorization", "prefix": "Bearer ", "accept": "application/vnd.github+json"}

SOURCES = {s.name: s for s in [
    Source("dns", "domain", "Live DNS and email protection records", "dns", "authoritative", _dns_build, _dns_parse,
           lambda s: f"https://dns.google/query?name={q(s)}"),
    Source("lookalikes", "domain", "Registered names that look like this one", "dns", "authoritative", _lookalike_build, _lookalike_parse,
           lambda s: f"https://dns.google/query?name={q(s)}", bundle=True, unsuitable=lookalike.why_not, remark=_lookalike_remark),
    Source("registration", "domain", "Domain registration", "registry", "authoritative",
           _one("rdap", lambda s, k: f"https://rdap.org/domain/{q(s)}", redirects=True, accept="application/rdap+json, application/json"),
           _rdap_domain, lambda s: f"https://rdap.org/domain/{q(s)}"),
    Source("crtsh", "domain", "Certificate logs (crt.sh)", "certificate-logs", "aggregator",
           _one("certs", lambda s, k: f"https://crt.sh/?q={q(s)}&output=json&exclude=expired", needs="[]"), _crtsh,
           lambda s: f"https://crt.sh/?q={q(s)}"),
    Source("certspotter", "domain", "Certificate logs (Cert Spotter)", "certificate-logs", "aggregator",
           _one("certs", lambda s, k: f"https://api.certspotter.com/v1/issuances?domain={q(s)}&include_subdomains=true"
                                      "&expand=dns_names&expand=issuer", needs="[]"), _certspotter,
           lambda s: "https://sslmate.com/certspotter/"),
    Source("wayback", "domain", "Internet Archive history", "internet-archive", "aggregator",
           lambda s, k: [Req("first", f"https://web.archive.org/cdx/search/cdx?url={q(s)}&output=json&limit=1&fl=timestamp,original", needs="[]"),
                         Req("last", f"https://web.archive.org/cdx/search/cdx?url={q(s)}&output=json&limit=-1&fl=timestamp,original", needs="[]")],
           _wayback, lambda s: f"https://web.archive.org/web/*/{q(s)}"),
    Source("urlscan", "domain", "Past public website scans", "urlscan", "aggregator",
           _one("search", lambda s, k: f"https://urlscan.io/api/v1/search?q={q('page.domain:' + s)}&size=100", header="API-Key", needs="results[]"),
           _urlscan, lambda s: f"https://urlscan.io/domain/{q(s)}", key="URLSCAN_API_KEY", key_required=False),
    Source("site-breaches", "domain", "Known breaches of this website", "breach-catalogues", "aggregator",
           _one("breaches", lambda s, k: f"https://haveibeenpwned.com/api/v3/breaches?Domain={q(s)}", needs="[]"), _hibp,
           lambda s: "https://haveibeenpwned.com/PwnedWebsites"),
    Source("ransomware-posts", "domain", "Ransomware leak-site posts naming this domain", "ransomlook", "aggregator",
           _one("search", lambda s, k: f"https://www.ransomlook.io/api/search?q={q(s)}", needs="posts[]"), _ransomlook,
           lambda s: "https://www.ransomlook.io/", terms="ok", note="Data: RansomLook, CC BY 4.0"),
    Source("virustotal-domain", "domain", "VirusTotal reputation", "virustotal", "aggregator",
           _one("report", lambda s, k: f"https://www.virustotal.com/api/v3/domains/{q(s)}", header="x-apikey", needs="data.attributes.last_analysis_stats"),
           _virustotal, lambda s: f"https://www.virustotal.com/gui/domain/{q(s)}", key="VIRUSTOTAL_API_KEY",
           terms="non-commercial", licence_name="virustotal", note="The free key may not be used in commercial work"),
    Source("shodan-dns", "domain", "Subdomains Shodan has seen", "shodan", "aggregator",
           _one("dns", lambda s, k: f"https://api.shodan.io/dns/domain/{q(s)}?key={q(k)}", needs="subdomains[]"), _shodan_dns,
           lambda s: f"https://www.shodan.io/domain/{q(s)}", key="SHODAN_API_KEY", terms="paid", licence_name="shodan",
           note="Uses 1 Shodan query credit"),
    Source("github-code", "domain", "Public code that mentions this domain", "github", "community",
           _one("code", lambda s, k: "https://api.github.com/search/code?per_page=30&q=" + q(f'"{s}"'), needs="items[]", **_GH),
           _github_code, lambda s: "https://github.com/search?type=code&q=" + q(f'"{s}"'), key="GITHUB_TOKEN"),
    Source("domain-mailboxes", "domain", "Breached mailboxes on a domain you verified", "breach-catalogues", "aggregator",
           _one("aliases", lambda s, k: f"https://haveibeenpwned.com/api/v3/breacheddomain/{q(s)}", header="hibp-api-key"),
           _hibp_domain, lambda s: "https://haveibeenpwned.com/DomainSearch", key="HIBP_API_KEY", terms="paid", licence_name="hibp"),

    Source("reverse-dns", "host", "Reverse DNS", "dns", "authoritative",
           _one("ptr", lambda s, k: "https://dns.google/resolve?type=PTR&name=" + q(ipaddress.ip_address(s).reverse_pointer), empty=(), refused=_dns_refused),
           _ptr, lambda s: f"https://dns.google/query?name={q(s)}&rr_type=PTR"),
    Source("ip-registration", "host", "IP address registration", "registry", "authoritative",
           _one("rdap", lambda s, k: f"https://rdap.org/ip/{q(s)}", redirects=True, needs="startAddress", accept="application/rdap+json, application/json"),
           _rdap_ip, lambda s: f"https://rdap.org/ip/{q(s)}"),
    Source("routing", "host", "Internet routing and abuse contact", "ripe-stat", "aggregator",
           lambda s, k: [Req("network", f"https://stat.ripe.net/data/network-info/data.json?resource={q(s)}", needs="data"),
                         Req("abuse", f"https://stat.ripe.net/data/abuse-contact-finder/data.json?resource={q(s)}", needs="data")],
           _ripe, lambda s: f"https://stat.ripe.net/{q(s)}"),
    Source("internetdb", "host", "Open ports Shodan has seen (InternetDB)", "shodan", "aggregator",
           _one("host", lambda s, k: f"https://internetdb.shodan.io/{q(s)}", needs="ports[]"), _internetdb,
           lambda s: f"https://internetdb.shodan.io/{q(s)}", terms="non-commercial", licence_name="shodan-internetdb",
           note="Shodan lists commercial InternetDB use under its Enterprise plan"),
    Source("greynoise", "host", "Internet scanning activity", "greynoise", "aggregator",
           _one("ip", lambda s, k: f"https://api.greynoise.io/v3/community/{q(s)}", needs="noise"), _greynoise,
           lambda s: f"https://viz.greynoise.io/ip/{q(s)}", terms="non-commercial", licence_name="greynoise",
           note="Free access is offered for non-commercial purposes", ipv4_only=True),
    Source("tor-exits", "host", "Tor exit list", "tor-project", "authoritative",
           _one("list", lambda s, k: "https://check.torproject.org/torbulkexitlist", form="text"), _tor,
           lambda s: "https://check.torproject.org/torbulkexitlist"),
    Source("shodan-host", "host", "Services Shodan has seen", "shodan", "aggregator",
           _one("host", lambda s, k: f"https://api.shodan.io/shodan/host/{q(s)}?key={q(k)}", needs="data[]"), _shodan_host,
           lambda s: f"https://www.shodan.io/host/{q(s)}", key="SHODAN_API_KEY", terms="paid", licence_name="shodan"),
    Source("censys-host", "host", "Services Censys has seen", "censys", "aggregator",
           _one("host", lambda s, k: f"https://api.platform.censys.io/v3/global/asset/host/{q(s)}", header="Authorization",
                prefix="Bearer ", accept="application/vnd.censys.api.v3.host.v1+json", needs="result.resource"), _censys,
           lambda s: f"https://platform.censys.io/hosts/{q(s)}", key="CENSYS_PAT", note="Uses 1 Censys credit"),
    Source("virustotal-ip", "host", "VirusTotal reputation", "virustotal", "aggregator",
           _one("report", lambda s, k: f"https://www.virustotal.com/api/v3/ip_addresses/{q(s)}", header="x-apikey", needs="data.attributes.last_analysis_stats"),
           _virustotal, lambda s: f"https://www.virustotal.com/gui/ip-address/{q(s)}", key="VIRUSTOTAL_API_KEY",
           terms="non-commercial", licence_name="virustotal", note="The free key may not be used in commercial work"),
    Source("abuseipdb", "host", "Abuse reports", "abuseipdb", "community",
           _one("check", lambda s, k: f"https://api.abuseipdb.com/api/v2/check?ipAddress={q(s)}&maxAgeInDays=90", header="Key", needs="data.abuseConfidenceScore"),
           _abuseipdb, lambda s: f"https://www.abuseipdb.com/check/{q(s)}", key="ABUSEIPDB_API_KEY"),
    Source("ipinfo", "host", "Network owner and country", "ipinfo", "aggregator",
           _one("ip", lambda s, k: f"https://api.ipinfo.io/lite/{q(s)}?token={q(k)}", needs="ip"), _ipinfo,
           lambda s: f"https://ipinfo.io/{q(s)}", key="IPINFO_TOKEN"),

    Source("email-breaches", "email", "Breaches listing this address (XposedOrNot)", "breach-catalogues", "aggregator",
           _one("analytics", lambda s, k: f"https://api.xposedornot.com/v1/breach-analytics?email={q(s)}"), _xposed,
           lambda s: "https://xposedornot.com/", terms="non-commercial", licence_name="xposedornot",
           note="Free for unpaid work that credits XposedOrNot"),
    Source("hibp-email", "email", "Breaches listing this address (Have I Been Pwned)", "breach-catalogues", "aggregator",
           _one("breaches", lambda s, k: f"https://haveibeenpwned.com/api/v3/breachedaccount/{q(s)}?truncateResponse=false",
                header="hibp-api-key", needs="[]"), _hibp, lambda s: "https://haveibeenpwned.com/", key="HIBP_API_KEY",
           terms="paid", licence_name="hibp"),
    Source("email-gravatar", "email", "Gravatar profile for this address", "gravatar", "aggregator",
           _one("profile", lambda s, k: "https://api.gravatar.com/v3/profiles/" + hashlib.sha256(s.lower().encode()).hexdigest(), needs="hash"),
           _gravatar, lambda s: "https://gravatar.com/" + hashlib.sha256(s.lower().encode()).hexdigest()),
    Source("pgp-key", "email", "Published encryption key", "openpgp-keyserver", "authoritative",
           _one("key", lambda s, k: f"https://keys.openpgp.org/vks/v1/by-email/{q(s)}", form="text"), _pgp,
           lambda s: "https://keys.openpgp.org/"),
    Source("mail-domain", "email", "Mail servers for this address", "dns", "authoritative",
           lambda s, k: [_dns(s.rpartition("@")[2], "MX")], _mail_domain,
           lambda s: "https://dns.google/query?rr_type=MX&name=" + q(s.rpartition("@")[2])),

    *SITES,
    Source("user-gravatar", "username", "Gravatar account", "gravatar", "community",
           _one("profile", lambda s, k: f"https://api.gravatar.com/v3/profiles/{q(s)}", needs="hash"), _gravatar,
           lambda s: f"https://gravatar.com/{q(s)}", control=True),
]}


def for_kind(kind: str) -> list[Source]:
    return [s for s in SOURCES.values() if s.kind == kind]


def decode(body: bytes, form: str) -> Any:
    raw = body.decode("utf-8", "replace")
    return raw if form == "text" else json.loads(raw)
