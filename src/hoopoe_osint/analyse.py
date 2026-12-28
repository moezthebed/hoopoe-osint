"""Turn recorded observations into findings. Rules only: the same case always gives the same result."""

from __future__ import annotations

import datetime as dt
import hashlib
import re

from . import breaches as breachlist
from . import lookalike, scope
from .sources import UNSTATED

SEVERITIES = ("high", "medium", "low", "info")
# Facts that add up inside one finding. One more of these is news, even when the finding itself is old.
GROWING = {"service", "vulnerability", "breach", "breach.mailbox", "ransomware.post", "hostname", "code.mention", "account", "lookalike"}
RISKY_PORTS = {
    2375: ("high", "Docker control"), 445: ("high", "Windows file sharing"), 6379: ("high", "Redis database"),
    9200: ("high", "Elasticsearch"), 11211: ("high", "Memcached"), 27017: ("high", "MongoDB"),
    1433: ("high", "SQL Server"), 3306: ("high", "MySQL"), 5432: ("high", "PostgreSQL"),
    23: ("medium", "Telnet"), 3389: ("medium", "Remote Desktop"), 5900: ("medium", "VNC remote control"), 21: ("low", "FTP"),
}
TELLING_NAMES = {"admin", "backup", "citrix", "db", "dev", "git", "gitlab", "internal", "intranet", "jenkins", "jira", "old",
                 "owa", "rdp", "remote", "sql", "stage", "staging", "test", "uat", "vpn"}


def _join(items, limit=6) -> str:
    items = [str(i) for i in items]
    return ", ".join(items[:limit]) + (f" and {len(items) - limit} more" if len(items) > limit else "")


def _count(number: int, one: str, many: str | None = None) -> str:
    return f"{number} {one if number == 1 else many or one + 's'}"


def datasets(fact: dict) -> int:
    """How many separate datasets back a fact. A list that does not say where its data comes from adds nothing."""
    return len([o for o in fact["origins"] if o != UNSTATED]) or 1


def confidence(fact: dict) -> tuple[str, str]:
    """How sure, and why. Origins are counted, not mentions."""
    origins = datasets(fact)
    if fact["fact"] == "vulnerability":
        return "Low", "matched from a software version, not tested"
    if fact.get("identity") == "conflict":
        return "Low", "another profile points to a different account, so this may be someone else"
    if fact.get("identity") == "linked":
        return "Medium", "another profile found here links to this account"
    if fact["state"] == "possible":
        if fact["fact"] == "account":
            return "Low", "only the name matches; that does not show it is the same person"
        return ("Medium", f"weak link, seen in {origins} separate datasets") if origins > 1 else ("Low", "a weak link from one dataset")
    if "authoritative" in fact["grades"]:
        return "High", "stated by the authoritative record"
    if origins > 1:
        return "High", f"{origins} separate datasets agree"
    if "aggregator" in fact["grades"]:
        if fact["origins"] == [UNSTATED]:
            return "Medium", "a list that does not say where its data comes from"
        extra = "" if len(fact["sources"]) < 2 else "; another list agrees, but does not say where its data comes from" if UNSTATED in fact["origins"] \
            else f"; {len(fact['sources'])} sources, but they read the same dataset"
        return "Medium", "one dataset" + extra
    return "Low", "one community source"


def merge(entries: list[dict], run: int) -> list[dict]:
    """Join identical statements from different sources, keeping every source and evidence number."""
    facts: dict[tuple, dict] = {}
    for e in entries:
        if e["type"] != "observation" or e["run"] != run:
            continue
        key = (e["target"], e["fact"], breachlist.same(e["value"]) if e["fact"] == "breach" else e["value"])
        f = facts.setdefault(key, {"kind": e["kind"], "target": e["target"], "fact": e["fact"], "value": e["value"], "detail": {},
                                   "state": "possible", "sources": [], "origins": [], "grades": [], "evidence": [], "dates": []})
        leaked = list(dict.fromkeys([*f["detail"].get("exposed", []), *e["detail"].get("exposed", [])]))
        f["detail"] = {**e["detail"], **f["detail"], **({"exposed": leaked} if leaked else {})}
        f["value"] = min(f["value"], e["value"], key=lambda v: (-len(v), v))        # the longer spelling reads better
        if e["state"] == "observed":
            f["state"] = "observed"
        origins = e.get("origins") or [e["origin"]]        # version 1.0 logs hold a single origin
        for name, value in (("sources", e["source"]), *(("origins", o) for o in origins), ("grades", e["grade"])):
            if value not in f[name]:
                f[name].append(value)
        f["evidence"] = sorted({*f["evidence"], *e["evidence"]})
        if e["when"] and e["when"] not in f["dates"]:
            f["dates"].append(e["when"])
    result = list(facts.values())
    _identity(result)
    for f in result:
        f["dates"] = sorted([d for d in f["dates"] if len(d) == 10] or f["dates"])      # a full date beats a year
        f["confidence"], f["basis"] = confidence(f)
    return sorted(result, key=lambda f: (f["target"], f["fact"], f["value"]))


def _identity(facts: list[dict]) -> None:
    """Same name is not same person. Use the links people put on their own profiles to join or separate accounts."""
    accounts: dict[tuple[str, str], list[dict]] = {}
    for f in facts:
        if f["fact"] == "account":
            accounts.setdefault((f["target"], f["detail"].get("site", "")), []).append(f)
    source_site = {(f["target"], s): f["detail"].get("site", "") for f in facts if f["fact"] == "account" for s in f["sources"]}
    for link in facts:
        if link["fact"] != "self.link" or not link["detail"].get("recognised"):
            continue
        site, _, handle = link["value"].partition(":")
        there = accounts.get((link["target"], site), [])
        for source in link["sources"]:
            here = accounts.get((link["target"], source_site.get((link["target"], source), "")), [])
            if not here or not there or here == there:
                continue
            same = handle == link["target"].lower()
            for f in here + there if same else here:
                if same and f.get("identity") != "conflict":
                    f["identity"] = "linked"
                elif not same:
                    f["identity"] = "conflict"
                    f["detail"]["conflict"] = f"its owner links to {site} user {handle}, not {link['target']}"


def findings(facts: list[dict], cves: list[dict], today: dt.date) -> list[dict]:
    out: list[dict] = []

    def add(rule, severity, target, title, why, action, support, force=None, lines=(), grows=(None, None)):
        support = [s for s in support if s]
        evidence = sorted({e for s in support for e in s["evidence"]})
        best = min(support, key=lambda s: ("High", "Medium", "Low").index(s["confidence"])) if support else None
        level, basis = force or (best["confidence"], best["basis"])
        out.append({"id": "F-" + hashlib.sha256(f"{rule}|{target}".encode()).hexdigest()[:6], "rule": rule, "severity": severity,
                    "target": target, "title": title, "why": why, "action": action, "confidence": level, "basis": basis,
                    "evidence": evidence, "sources": sorted({x for s in support for x in s["sources"]}),
                    "items": sorted({s["value"] for s in support if s["fact"] in GROWING}), "lines": list(lines),
                    "measure": grows[0], "step": grows[1]})      # a number that can climb while the words stay the same

    by: dict[str, dict[str, list[dict]]] = {}
    for f in facts:
        by.setdefault(f["target"], {}).setdefault(f["fact"], []).append(f)
    priority = {c["cve"]: c for c in cves}

    for target, have in by.items():
        kind = next(iter(have.values()))[0]["kind"]

        def first(name, have=have):
            return (have.get(name) or [None])[0]

        if kind == "domain":
            mail = [m for m in have.get("mail.server", []) if not m["value"].startswith("none")]
            apex = bool(have.get("dns.ns"))
            if first("dns.missing"):
                add("no-dns", "info", target, "This name does not exist in DNS", "Nothing answers at this name now.",
                    "Check the spelling. If the name should exist, check its registration and DNS hosting.", [first("dns.missing")])
            dmarc = first("mail.dmarc")
            if dmarc and (mail or apex):
                policy = re.search(r"(?:^|;)\s*p\s*=\s*(\w+)", dmarc["value"], re.I)
                if dmarc["value"] == "none":
                    add("dmarc-missing", "medium" if mail else "low", target, "Anyone can send email pretending to be this domain",
                        "There is no DMARC record, so receiving mail systems have no instruction to reject forgeries.",
                        "Publish a DMARC record. Start with p=none and reports, then move to p=quarantine and p=reject.", [dmarc])
                elif policy and policy.group(1).lower() == "none":
                    add("dmarc-monitor", "medium" if mail else "low", target, "Forged email is reported but not blocked",
                        "The DMARC policy is p=none, which only asks for reports.",
                        "When the reports look clean, move to p=quarantine and then p=reject.", [dmarc])
            spf = have.get("mail.spf", [])
            if spf and spf[0]["value"] == "none" and mail:
                add("spf-missing", "medium", target, "No list of servers allowed to send this domain's email",
                    "There is no SPF record, which makes forged email harder to spot.",
                    "Publish an SPF record listing the services that send your email, ending in -all or ~all.", spf)
            elif len(spf) > 1:
                add("spf-many", "medium", target, "Email sender checks are broken by duplicate records",
                    "Mail systems must treat more than one SPF record as an error.", "Merge them into a single SPF record.", spf)
            elif spf and re.search(r"(?:^|\s)\+?all\b", spf[0]["value"]):
                add("spf-open", "high", target, "Any server in the world may send this domain's email",
                    "The SPF record ends in +all, which approves every sender.", "Replace +all with -all or ~all.", spf)
            dnssec, caa = first("dns.dnssec"), first("dns.caa")
            if apex and dnssec and dnssec["value"] == "unsigned":
                add("dnssec", "info", target, "DNS answers are not signed", "DNSSEC would let resolvers detect altered DNS answers.",
                    "Consider turning on DNSSEC at your DNS host and registrar.", [dnssec])
            if apex and caa and caa["value"] == "none":
                add("caa", "info", target, "Any certificate company may issue certificates for this domain",
                    "There is no CAA record naming the issuers you use.", "Publish CAA records for the issuers you use.", [caa])
            expiry = next((f for f in have.get("registration.date", []) if f["detail"].get("event") == "expires"), None)
            if expiry:
                left = (dt.date.fromisoformat(expiry["dates"][-1]) - today).days
                if left < 60:
                    add("expiry", "high" if left < 14 else "medium", target,
                        "The domain registration has expired" if left < 0 else f"The domain registration ends in {_count(left, 'day')}",
                        "If it lapses, the website and email stop and someone else could register it.",
                        "Renew it now and turn on automatic renewal.", [expiry])
            status = have.get("registration.status", [])
            if status and not any("transfer prohibited" in s["value"].lower() for s in status):
                add("transfer-lock", "low", target, "No transfer lock is shown on the registration",
                    "A lock makes it harder to move the domain away without permission.",
                    "Ask your registrar to turn on the transfer lock.", status[:1])
            hosts = have.get("hostname", [])
            telling = [h for h in hosts if h["value"] != target and
                       set(re.split(r"[.-]", h["value"].removesuffix("." + target))) & TELLING_NAMES]
            if telling:
                add("telling-names", "low", target, f"{_count(len(telling), 'public name')} may lead to internal or test systems",
                    f"Anyone can read these names in public records: {_join([h['value'] for h in telling])}.",
                    "Check that each one is still needed, patched, and closed to the public if it is internal.", telling)
            posts = have.get("ransomware.post", [])
            if posts:
                named = [p for p in posts if p["state"] == "observed"]
                add("ransomware", "high" if named else "medium", target,
                    f"Ransomware leak sites name this domain in {_count(len(posts), 'post')}",
                    f"Group stated: {_join(sorted({p['detail'].get('group', 'not stated') for p in posts}))}. "
                    "These are criminals' claims, and a mention can also mean a supplier or customer was hit.",
                    "Treat it as a possible incident. Check with the accountable person before contacting anyone else.", named or posts)
            code = have.get("code.mention", [])
            if code:
                add("code-mentions", "info", target, f"{_count(len(code), 'public code file')} on GitHub mention this domain",
                    "Most mentions are harmless. Some expose configuration, internal names or passwords.",
                    "Look through the list for anything your organisation did not mean to publish.", code)

            closest = {other: i for i, other in enumerate(lookalike.variants(target))}
            similar = sorted(have.get("lookalike", []), key=lambda s: closest.get(s["value"], len(closest)))
            mail = [s for s in similar if s["detail"].get("mail_server") != "none" and not s["detail"].get("note")]
            sure = ("High", "DNS shows that these names exist; it does not show who is behind them")
            if mail:
                rest, one = len(similar) - len(mail), len(mail) == 1
                add("lookalike-mail", "low", target, f"{_count(len(mail), 'similar name')} {'is' if len(mail) == 1 else 'are'} registered with a mail server",
                    f"{'It' if one else 'They'} could be used to send or receive convincing email: {_join([s['value'] for s in mail])}."
                    + (f" {_count(rest, 'more similar name')} {'exists' if rest == 1 else 'exist'} without one." if rest else "")
                    + (" It" if one else " Some") + " may be yours or belong to an unrelated business.",
                    "Find out who holds it. If you do not trust it, add it to your mail filter's block list, and report it if it copies you." if one else
                    "Find out who holds each one. Add those you do not trust to your mail filter's block list, and report any that copy you.", mail, sure)
            elif similar:
                add("lookalike", "info", target, f"{_count(len(similar), 'similar name')} {'is' if len(similar) == 1 else 'are'} registered",
                    f"{_join([s['value'] for s in similar])}. None was seen with an outside mail server, but a name can still hold a fake website.",
                    "Run this case again later. A mail server that appears on one of them is worth a closer look.", similar, sure)

        breaches = have.get("breach", [])
        told = breachlist.explain(breaches)
        if breaches and kind == "domain":
            add("site-breach", "medium", target, f"This website appears in {_count(len(breaches), 'publicly known breach', 'publicly known breaches')}",
                " ".join(told["why"]), "Confirm that users were told" + (" and that passwords from that time were reset." if told["passwords"] or told["silent"] else "."),
                breaches, lines=told["lines"])
        elif breaches:
            change = "Change the passwords used there, and anywhere they were reused." if told["passwords"] else "Change any password reused from that time." if told["silent"] else ""
            add("email-breach", told["severity"], target, f"This address is listed in {_count(len(breaches), 'known breach', 'known breaches')}",
                " ".join([*told["why"], "A list describes a whole breach. It cannot show which of these details belonged to this address."]),
                " ".join(x for x in (change, "Turn on two-step sign-in, starting with email.", *told["advice"],
                                     "" if change else "Be wary of messages that quote these details.") if x), breaches, lines=told["lines"])
            logs = [b for b in breaches if breachlist.from_malware(b)]
            if logs:
                add("stealer-log", "high", target, "This address appears in logs from password-stealing malware",
                    f"Listed: {_join([b['value'] for b in logs])}. Such logs are copied from infected computers. An entry can be old, and it does not show which computer it came from.",
                    "Check the computers this address is used on for malware first. Then change its passwords from a clean one and sign out everywhere else.", logs)
        if have.get("breach.mailbox"):
            boxes = have["breach.mailbox"]
            add("mailbox-breach", "medium", target, f"{_count(len(boxes), 'mailbox', 'mailboxes')} on this domain appear in known breaches",
                f"For example {_join([b['value'] for b in boxes], 3)}.", "Reset those passwords and require two-step sign-in.", boxes)

        # Thousands of websites can sit behind one CDN address, so a flag there is often about somebody else.
        shared = any(t["value"] == "cdn" for t in have.get("host.tag", []))
        doubt = " Many websites share this address, so this may be about another one." if shared else ""

        def level(name, shared=shared):
            return SEVERITIES[SEVERITIES.index(name) + 1] if shared else name

        for f in have.get("reputation", []):
            bad, lone = f["detail"].get("malicious", 0), f["detail"].get("malicious") == 1 and "vendors" in f["detail"]
            if bad:
                add("reputation-" + f["sources"][0], level("high" if bad >= 5 else "low" if lone else "medium"), target,
                    "One security vendor flags this as harmful" if lone else "Security services flag this as harmful",
                    f"{f['value'][:1].upper()}{f['value'][1:]}. A few detections can be mistakes.{doubt}",
                    "If it is yours, look for a compromise. If it is a mistake, ask the vendors to review it.", [f], grows=(bad, 3))
        abuse = first("abuse")
        if abuse and abuse["detail"].get("score", 0) >= 25:
            add("abuse", level("high" if abuse["detail"]["score"] >= 75 else "medium"), target, "Other networks report abuse from this address",
                abuse["value"] + "." + doubt, "If it is yours, check the machine for malware or misuse.", [abuse], grows=(abuse["detail"]["score"], 10))
        if first("tor.exit"):
            add("tor", "info", target, "This address is a Tor exit", "Traffic from it can come from anyone using Tor.",
                "Do not link its activity to one person.", [first("tor.exit")])

        if kind == "host":
            services = {f["detail"].get("port"): f for f in have.get("service", [])}
            risky = {p: services[p] for p in sorted(set(services) & set(RISKY_PORTS))}
            if risky and not shared:
                worst = min((RISKY_PORTS[p][0] for p in risky), key=SEVERITIES.index)
                add("risky-ports", worst, target, (f"{RISKY_PORTS[min(risky)][1]} (port {min(risky)})" if len(risky) == 1 else f"{len(risky)} sensitive services")
                    + (" was" if len(risky) == 1 else " were") + " seen open to the internet",
                    f"Internet scanners have seen: {_join([f'{RISKY_PORTS[p][1]} (port {p})' for p in risky])}. Attackers look for services like this first.",
                    f"Close {'it' if len(risky) == 1 else 'them'} to the public. Allow access only through a VPN or from known addresses.", list(risky.values()))
            holes = have.get("vulnerability", [])
            used = [h for h in holes if priority.get(h["value"], {}).get("exploited")]
            ranks = [priority.get(h["value"]) for h in holes]
            unranked = any(r is None or r["exploited"] is None or not r.get("forecast", True) for r in ranks)
            likely = [h for h in holes if (priority.get(h["value"], {}).get("chance") or 0) >= 0.5 and h not in used]
            if holes and not shared:
                ranked = sorted(holes, key=lambda h: -((priority.get(h["value"], {}).get("chance") or 0) + bool(h in used)))
                add("vulnerabilities", "high" if used else "medium" if likely or unranked else "low", target,
                    f"{_count(len(holes), 'known vulnerability', 'known vulnerabilities')} may apply"
                    + (f"; attackers already use {len(used)} of them" if used else ""),
                    f"Most urgent first: {_join([h['value'] for h in ranked], 5)}. Shodan matched these from version numbers, "
                    "so some may already be fixed."
                    + (" The lists that show which ones attackers use did not all answer, so the order is incomplete." if unranked else ""), "Check the installed versions and patch in this order.", ranked,
                    ("Low", "matched from software versions, not tested"))

        accounts = have.get("account", [])
        if accounts and kind == "username":
            linked = [a for a in accounts if a.get("identity") == "linked"]
            conflict = [a for a in accounts if a.get("identity") == "conflict"]
            guessed = [a for a in accounts if a["sources"] == ["maigret"]]
            checked = len(accounts) - len(guessed)
            title = f"{_count(checked or len(accounts), 'account')} " + (("uses" if checked == 1 else "use") if checked else "might use") + " this name" \
                + (f", and {len(guessed)} more might" if checked and guessed else "")
            parts = [f"{len(linked)} are joined by links on the profiles themselves" if linked else "No profile links to another"]
            if conflict:
                parts.append(f"{len(conflict)} {'points' if len(conflict) == 1 else 'point'} to a different person: " + _join([a["detail"].get("site", "") for a in conflict]))
            add("accounts", "info", target, title,
                "; ".join(parts) + (". The rest share only the name." if linked or conflict else ". They share only the name.")
                + (f" Only Maigret reported {_join([a['detail'].get('site', '') for a in guessed])}. It guesses from the answer a website gives and is sometimes wrong, so open each one before relying on it." if guessed else ""),
                "Do not treat accounts as one person unless something besides the name connects them.", accounts,
                ("Medium", "profiles link to each other") if linked else ("Low", "only the name matches"))
    order = {t: i for i, t in enumerate(by)}
    return sorted(out, key=lambda f: (SEVERITIES.index(f["severity"]), order[f["target"]], f["rule"]))


def changes(entries: list[dict], run: int) -> dict | None:
    """What is new or gone since the run before, using only sources that answered both times."""
    if run < 2:
        return None

    def answered(r):
        return {(e["source"], e["target"]) for e in entries if e["type"] == "check" and e["run"] == r and e["status"] in ("found", "nothing")}

    both = answered(run) & answered(run - 1)
    stable = {"reputation", "abuse", "archive", "host.tag"}      # these move every day and would be noise

    def seen(r):
        return {(e["target"], e["fact"], e["value"]) for e in entries if e["type"] == "observation" and e["run"] == r
                and (e["source"], e["target"]) in both and e["fact"] not in stable}

    now, before = seen(run), seen(run - 1)
    return {"new": sorted(now - before), "gone": sorted(before - now), "compared": len(both)}


def _worse(now: str, before: str) -> bool:
    return SEVERITIES.index(now) < SEVERITIES.index(before)


def _extra(f: dict, before) -> list[str]:
    """Items that are in this finding and were not there before. Two spellings of one breach are the same item."""
    key = breachlist.same if f["rule"] in ("email-breach", "site-breach", "stealer-log") else str
    known = {key(i) for i in before}
    return [i for i in f["items"] if key(i) not in known]


def _climbed(f: dict, before: float | None) -> bool:
    """Whether a finding's number, such as an abuse score, has risen enough to be news."""
    return f["measure"] is not None and before is not None and f["measure"] >= before + f["step"]


def _mark_new(found: list[dict], entries: list[dict], run: int) -> None:
    """Mark what is new, looking back to the last run in which a finding's own sources all answered.

    A source that failed last time must not make old news look new.
    """
    earlier = []
    for r in range(run - 1, 0, -1):
        started = next((e["at"] for e in entries if e["type"] == "run" and e["run"] == r), None)
        if started:
            before = findings(merge(entries, r), [e for e in entries if e["type"] == "cve" and e["run"] == r], scope.parse_time(started).date())
            earlier.append(({f["id"]: f for f in before}, {(e["source"], e["target"]) for e in entries if e["type"] == "check" and e["run"] == r
                                                           and e["status"] in ("found", "nothing")}))
    for f in found:
        past = []
        for old, answered in earlier:
            if f["id"] in old:
                past.append(old[f["id"]])
            if all((s, f["target"]) in answered for s in f["sources"]):
                break
        f["added"] = _extra(f, [i for p in past for i in p["items"]]) if past else []
        highest = max((p["measure"] for p in past if p["measure"] is not None), default=None)
        if _climbed(f, highest):
            f["added"].append(f"now {f['measure']}, was {highest}")
        f["new"] = not past or bool(f["added"]) or all(_worse(f["severity"], p["severity"]) for p in past)


def _apply_judgements(found: list[dict], entries: list[dict]) -> None:
    """A decision covers what the person saw. If the finding has grown or got worse since, it is open again."""
    judged = {e["finding"]: e for e in entries if e["type"] == "judgement"}
    for f in found:
        verdict = judged.get(f["id"])
        f["judgement"] = f["reopened"] = None
        if verdict:
            grown = _extra(f, verdict.get("items", f["items"]))      # version 1.0 did not save the items
            rose = [verdict["measure"], f["measure"]] if _climbed(f, verdict.get("measure")) else []
            field = "reopened" if grown or rose or _worse(f["severity"], verdict.get("severity", f["severity"])) else "judgement"
            f[field] = {**{k: verdict[k] for k in ("verdict", "by", "reason", "at")}, **({"grown": grown, "rose": rose} if field == "reopened" else {})}


def analyse(case, run: int | None = None) -> dict:
    entries = case.entries
    runs = [e for e in entries if e["type"] == "run"]
    if not runs:
        raise scope.ScopeError("this case has not been run yet. Run: hoopoe run " + case.folder.name)
    run = run or runs[-1]["run"]
    started = next(e["at"] for e in runs if e["run"] == run)
    ended = next((e["at"] for e in entries if e["type"] == "run_end" and e["run"] == run), None)
    facts = merge(entries, run)
    cves = [e for e in entries if e["type"] == "cve" and e["run"] == run]
    found = findings(facts, cves, scope.parse_time(started).date())
    _mark_new(found, entries, run)
    _apply_judgements(found, entries)
    checks = [e for e in entries if e["type"] == "check" and e["run"] == run]
    counts: dict[str, int] = {}
    for c in checks:
        counts[c["status"]] = counts.get(c["status"], 0) + 1
    return {
        "case": case.data, "run": run, "started": started, "ended": ended,
        "updated": max([started, *(e["at"] for e in entries if e["type"] == "judgement")]), "facts": facts, "findings": found, "cves": cves,
        "checks": checks, "counts": counts, "changes": changes(entries, run),
        "followed": next((e for e in entries if e["type"] == "follow" and e["run"] == run), None),
        "evidence": [e for e in entries if e["type"] == "evidence" and e["run"] == run],
    }
