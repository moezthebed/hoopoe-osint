"""A complete investigation of a made-up bakery. No network: canned answers go through the real code."""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
import re
import urllib.parse

from . import analyse, investigate, report, scope, store

DOMAIN, ADDRESS, EMAIL, NAME = "kestrel-bakery.example", "203.0.113.10", "orders@kestrel-bakery.example", "kestrelbakes"
AUTHORITY = "Requested by the owner (made-up example)"

_DNS = {
    (DOMAIN, "A"): [(1, ADDRESS)], (DOMAIN, "MX"): [(15, "10 mail.kestrel-bakery.example.")],
    (DOMAIN, "NS"): [(2, "ns1.dns-host.example."), (2, "ns2.dns-host.example.")],
    (DOMAIN, "TXT"): [(16, "v=spf1 include:_spf.mail-host.example ~all"), (16, "shop-verification=4471")],
    ("_dmarc." + DOMAIN, "TXT"): [(16, "v=DMARC1; p=none; rua=mailto:reports@kestrel-bakery.example")],
    ("kestre1-bakery.example", "MX"): [(15, "10 mx.bulk-mail.example.")], ("kestrel-bakery-login.example", "MX"): [(15, "0 .")],
    ("10.113.0.203.in-addr.arpa", "PTR"): [(12, "web1.kestrel-bakery.example.")],
}
_CERTS = [("kestrel-bakery.example\nwww.kestrel-bakery.example", "2026-11-02"), ("shop.kestrel-bakery.example", "2026-11-02"),
          ("staging.kestrel-bakery.example", "2026-08-14"), ("vpn.kestrel-bakery.example", "2026-05-20")]
_ACCOUNTS = {
    "api.github.com": {"login": NAME, "name": "Kestrel Bakery", "created_at": "2021-03-04T00:00:00Z", "public_repos": 3, "blog": "https://keybase.io/kestrelbakes"},
    "keybase.io": {"them": [{"basics": {"username": NAME, "ctime": 1617235200}, "profile": {"full_name": "Kestrel Bakery"},
                             "proofs_summary": {"all": [{"service_url": "https://github.com/kestrelbakes"}]}}]},
    "dev.to": {"username": NAME, "name": "K. Estrel", "github_username": "kestrel-photos", "summary": "Bird photographer"},
    "mastodon.social": {"username": NAME, "display_name": "kestrelbakes", "created_at": "2022-11-08T00:00:00Z", "fields": []},
}


def fetch(url: str, headers=None, *, redirects=False, timeout=0):
    parts = urllib.parse.urlsplit(url)
    host, path, ask = parts.hostname, urllib.parse.unquote(parts.path), {k: v[0] for k, v in urllib.parse.parse_qs(parts.query).items()}

    def ok(value):
        return 200, value.encode() if isinstance(value, str) else json.dumps(value).encode()

    if host == "dns.google":
        found = _DNS.get((ask["name"], ask["type"]), [])
        return ok({"Status": 0 if found or ask["name"] == DOMAIN else 3, "Answer": [{"name": ask["name"], "type": t, "data": d} for t, d in found]})
    if host == "rdap.org" and path.startswith("/domain/"):
        return ok({"status": ["active"], "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar Ltd"]]]}],
                   "events": [{"eventAction": "registration", "eventDate": "2016-02-11T00:00:00Z"}, {"eventAction": "expiration", "eventDate": scope.stamp(scope.now() + dt.timedelta(days=26, hours=1))}]})
    if host == "rdap.org":
        return ok({"startAddress": "203.0.113.0", "endAddress": "203.0.113.255", "name": "EXAMPLE-NET",
                   "entities": [{"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Example Hosting"]]]}]})
    if host == "crt.sh":
        return ok([{"name_value": n, "not_before": d} for n, d in _CERTS])
    if host == "api.certspotter.com":
        return ok([{"dns_names": n.split("\n"), "not_before": d, "issuer": {"friendly_name": "Example CA"}} for n, d in _CERTS[:3]])
    if host == "web.archive.org":
        return ok([["timestamp", "original"], ["20160309101500" if ask["limit"] == "1" else "20261215083000", "http://kestrel-bakery.example/"]])
    if host == "urlscan.io":
        return ok({"results": [{"page": {"domain": "old-shop.kestrel-bakery.example", "ip": "198.51.100.7", "server": "nginx"}, "task": {"time": "2025-06-01T00:00:00Z"}}]})
    if host == "www.ransomlook.io":
        return ok({"posts": []})
    if host == "stat.ripe.net" and "network-info" in path:
        return ok({"data": {"asns": ["64500"], "prefix": "203.0.113.0/24"}})
    if host == "stat.ripe.net":
        return ok({"data": {"abuse_contacts": ["abuse@example-hosting.example"]}})
    if host == "internetdb.shodan.io":
        return ok({"ports": [22, 80, 443, 3306], "tags": [], "vulns": ["CVE-2021-41773", "CVE-2019-0217"]})
    if host == "www.cisa.gov":
        return ok({"catalogVersion": "demo", "vulnerabilities": [{"cveID": "CVE-2021-41773", "vulnerabilityName": "Apache HTTP Server Path Traversal Vulnerability"}]})
    if host == "api.first.org":
        return ok({"data": [{"cve": "CVE-2021-41773", "epss": "0.94"}, {"cve": "CVE-2019-0217", "epss": "0.06"}]})
    if host == "check.torproject.org":
        return ok("192.0.2.1\n192.0.2.2\n")
    if host == "api.xposedornot.com":
        def leak(name, when, exposed, risk):
            return {"breach": name, "xposed_date": when, "xposed_data": exposed, "password_risk": risk, "verified": "Yes",
                    "domain": name.lower() + ".example", "xposed_records": 48210}
        return ok({"BreachesSummary": {"site": "ExampleForum;ExampleRecipes"}, "ExposedBreaches": {"breaches_details": [
            leak("ExampleForum", "2019", "Email addresses;Usernames;Passwords", "easytocrack"),
            leak("ExampleRecipes", "2023", "Email addresses;Names;Phone numbers", "unknown")]}})
    if host == "steamcommunity.com":        # a site that says yes to every name, to show the made-up name test
        return ok("<profile><steamID64>1</steamID64><steamID><![CDATA[player]]></steamID></profile>")
    if host == "hub.docker.com":
        return 429, b"{}"
    if host in _ACCOUNTS and re.search(rf"(^|[/=@]){NAME}($|[/&?])", path + "?" + urllib.parse.unquote(parts.query)):
        return ok(_ACCOUNTS[host])
    empty = {"hacker-news.firebaseio.com": "null", "gitlab.com": "[]", "haveibeenpwned.com": "[]", "registry.npmjs.org": '{"objects":[]}',
             "api.stackexchange.com": '{"items":[]}', "en.wikipedia.org": '{"query":{"users":[{"missing":""}]}}', "keybase.io": '{"them":[]}', "t.me": '<div class="tgme_page"><meta property="og:title" content="Telegram: Contact @kestrelbakes">'}
    return (200, empty[host].encode()) if host in empty else (404, b"{}")


def build(root: Path | None = None, *, progress=lambda text: None) -> store.Case:
    targets = [("domain", DOMAIN), ("email", EMAIL), ("username", NAME)]
    data = scope.new_case(targets, purpose="Yearly check of what outsiders can see about the bakery", authority=AUTHORITY,
                          accountable="Demo analyst", person_basis="employer", case_id=f"demo-{scope.now():%Y%m%d-%H%M%S}")
    case = store.Case.create(data, root)
    investigate.Runner(case, held={}, fetch=fetch, tools=False, progress=progress, public_only=False).run()
    return case


def is_demo(case: store.Case) -> bool:
    """True for a made-up case, so a report written again keeps its label."""
    return case.data["authority"] == AUTHORITY


def write(case: store.Case, **options) -> dict:
    return report.write(case, analyse.analyse(case), tlp="CLEAR", demo=True, **options)
