"""Write the report: one HTML file that works offline and prints to PDF, plus Markdown, JSON, CSV and STIX."""

from __future__ import annotations

import csv
import html
import io
import json
import re
from typing import Any

from . import __version__, scope, stix, store
from .analyse import datasets
from .sources import SOURCES

FACTS = {
    "ip": "IP address", "past.ip": "Earlier IP address", "hostname": "Name", "dns.ns": "DNS host", "dns.txt": "Text record",
    "dns.caa": "Certificate issuers allowed", "dns.dnssec": "Signed DNS", "dns.missing": "Missing from DNS",
    "mail.server": "Mail server", "mail.spf": "Allowed senders (SPF)", "mail.dmarc": "Forgery policy (DMARC)",
    "mail.mta-sts": "Mail encryption policy", "registrar": "Registrar", "registration.date": "Registration",
    "registration.status": "Registration status", "certificate.issuer": "Certificate issuer", "archive": "Web archive",
    "breach": "Known breach", "breach.mailbox": "Breached mailbox", "ransomware.post": "Ransomware leak-site post",
    "reputation": "Reputation", "code.mention": "Public code mention", "service": "Service seen", "vulnerability": "Possible vulnerability",
    "host.tag": "Tag", "network.owner": "Network owner", "network.block": "Address block", "network.route": "Route",
    "lookalike": "Similar registered name", "abuse": "Abuse reports", "abuse.contact": "Abuse contact", "tor.exit": "Tor", "account": "Account", "self.link": "Link on a profile",
    "pgp.key": "Encryption key", "phone.valid": "Number", "phone.type": "Line type", "phone.region": "Issued in",
    "phone.carrier": "First carrier",
}
STATUS = {"found": "Found something", "nothing": "Answered: nothing held", "partial": "Partly answered", "failed": "Failed",
          "skipped": "Not asked", "unreliable": "Discarded: failed the made-up name test", "refused": "Blocked: out of scope"}
UNFINISHED = "This run was stopped before it finished, so sources may be missing."
SEVERITY = {"high": ("▲", "High"), "medium": ("◆", "Medium"), "low": ("●", "Low"), "info": ("○", "For information")}
TLP = ("CLEAR", "GREEN", "AMBER", "AMBER+STRICT", "RED")
LIMITS = (
    "Hoopoe asks third parties what they already hold. It does not connect to, scan or log in to a target. The third parties do see the question.",
    "A source that found nothing, a source that failed and a source that was not asked are different things. The coverage table keeps them apart.",
    "Hashes show that a file has not changed since it was collected. They do not show that what the source said is true.",
    "Two sources that read the same dataset count once. More mentions do not mean more proof.",
    "The same name on two sites does not mean the same person.",
)


def e(value: object) -> str:
    return html.escape(str(value), quote=True)


def _derived(result: dict) -> str:
    """Names that were asked about although they are not targets."""
    if not any(c["source"] == "lookalikes" and c["status"] != "skipped" for c in result["checks"]):
        return ""
    return ("Beyond the exact targets, public DNS was asked whether similar names exist. Those names are not targets, and nothing else was looked up "
            "about them. Use --skip lookalikes to leave this out.")


def _names(result: dict) -> str:
    return ", ".join(t["value"] for t in result["case"]["targets"])


def _title(name: str) -> str:
    from .local import TOOLS
    known = SOURCES.get(name) or TOOLS.get(name)
    return known.title if known else {"phone-plan": "Phone numbering plan (offline)", "cve-priority": "Vulnerability ranking (CISA and FIRST)"}.get(name, name)


def bottom_line(result: dict) -> str:
    return ("" if result["ended"] else UNFINISHED + " ") + _headline(result)


def _headline(result: dict) -> str:
    live = [f for f in result["findings"] if not (f["judgement"] and f["judgement"]["verdict"] == "dismissed")]
    act = [f for f in live if f["severity"] in ("high", "medium")]
    if act:
        first = act[0]
        rest = f" {len(act) - 1} more also need{'s' if len(act) == 2 else ''} attention." if len(act) > 1 else ""
        return f"Most urgent: {first['title']} ({first['target']}).{rest}"
    asked, answered, gaps = coverage(result)
    if not answered:
        return "No source answered, so this shows nothing either way. Run it again." if asked else "No source was asked, so this shows nothing either way."
    missing = f" {gaps} of {asked} checks did not answer fully." if gaps else ""
    if live:
        return "Nothing urgent was found in the sources that answered." + missing
    return "The sources that answered held nothing to report." + missing


def coverage(result: dict) -> tuple[int, int, int]:
    """How many checks were asked, how many answered at least in part, and how many left a gap."""
    asked = [c["status"] for c in result["checks"] if c["status"] != "skipped"]
    return len(asked), sum(s in ("found", "nothing", "partial") for s in asked), sum(s not in ("found", "nothing") for s in asked)


# ---------------------------------------------------------------- pictures

def _map(result: dict) -> str:
    """Targets on the left, what they lead to on the right. Plain SVG; the tables below hold the same facts."""
    groups = [("ip", "IP addresses"), ("hostname", "Names"), ("mail.server", "Mail"), ("account", "Accounts"), ("network.owner", "Networks"),
              ("breach", "Breaches"), ("service", "Services"), ("lookalike", "Similar names")]
    out, y = [], 16
    for target in dict.fromkeys(f["target"] for f in result["facts"]):
        branches = []
        for fact, label in groups:
            items = [f for f in result["facts"] if f["target"] == target and f["fact"] == fact and f["value"] != target
                     and not f["value"].startswith("none")]
            if items:
                shown = [str(f["detail"].get("site") or f["value"]) for f in items]
                line = ", ".join(dict.fromkeys(shown))
                branches.append((label, len(items), line if len(line) <= 78 else line[:line.rfind(",", 0, 76)] + " …"))
        if not branches:
            continue
        top, height = y, max(len(branches) * 30, 34)
        middle = top + height / 2
        name = target if len(target) <= 30 else target[:29] + "…"
        out.append(f'<rect x="1" y="{middle - 15:.0f}" width="226" height="30" rx="4" class="node"/>'
                   f'<text x="114" y="{middle + 4.5:.0f}" text-anchor="middle" class="name">{e(name)}</text>')
        for i, (label, count, line) in enumerate(branches):
            at = top + i * 30 + 15
            out.append(f'<path d="M227 {middle:.0f} C 262 {middle:.0f}, 262 {at}, 296 {at}" class="edge"/><circle cx="300" cy="{at}" r="4" class="dot"/>'
                       f'<text x="314" y="{at + 4.5}" class="kind">{e(label)} <tspan class="num">{count}</tspan></text>'
                       f'<text x="438" y="{at + 4.5}" class="leaf">{e(line)}</text>')
        y += height + 20
    if not out:
        return ""
    return (f'<figure class="scroll"><svg viewBox="0 0 980 {y}" role="img" aria-label="Map of what each target leads to" '
            f'style="min-width:760px">{"".join(out)}</svg></figure>')


def timeline(result: dict) -> list[tuple[str, str, str]]:
    keep = {"registration.date", "archive", "account", "breach", "ransomware.post"}
    rows = []
    for f in result["facts"]:
        if f["fact"] in keep and f["dates"]:
            words = ("Domain " if f["fact"] == "registration.date" else "Website ") + f["value"] if f["fact"] in ("registration.date", "archive") else \
                f"{f['detail'].get('site', 'account')} account created" if f["fact"] == "account" else f"{FACTS[f['fact']]}: {f['value']}"
            rows.append((f["dates"][0], f["target"], re.sub(r" \d{4}-\d\d-\d\d$", "", words)))
    return sorted(set(rows))


# ---------------------------------------------------------------- HTML

CSS = """
:root{color-scheme:light;--page:#fbfaf8;--card:#fff;--ink:#1c1917;--soft:#625b54;--line:#e3ded7;--crest:#b3541e;--band:#1c1917;
--high:#b42b2c;--medium:#a35b00;--low:#3c6c9c;--info:#625b54;--ok:#0b6b1c}
@media (prefers-color-scheme:dark){:root{color-scheme:dark;--page:#171412;--card:#211d1a;--ink:#f3eee8;--soft:#b3aaa0;--line:#3a342f;
--crest:#ec8a4d;--band:#0c0a09;--high:#ff8b86;--medium:#f3b456;--low:#8fbdea;--info:#b3aaa0;--ok:#6fd483}}
*{box-sizing:border-box}body{margin:0;background:var(--page);color:var(--ink);font:16px/1.55 "Segoe UI",system-ui,-apple-system,Roboto,sans-serif}
main,.top>div{max-width:1040px;margin:auto;padding:0 24px}.top{background:var(--band);color:#fbfaf8;padding:34px 0 28px;border-bottom:6px solid var(--crest)}
.top p{margin:.2em 0;color:#d8d0c7}.top .mark{letter-spacing:.02em;color:#f0a26c;font-weight:600}h1{font:600 34px/1.2 Georgia,"Times New Roman",serif;margin:.25em 0;overflow-wrap:anywhere}
h2{font:600 24px/1.3 Georgia,"Times New Roman",serif;margin:44px 0 10px}h3{font-size:17px;margin:0 0 4px}a{color:var(--crest)}
.lead{font:400 21px/1.45 Georgia,"Times New Roman",serif;margin:28px 0 14px}.soft{color:var(--soft)}small{font-size:13.5px}
.badges{display:flex;flex-wrap:wrap;gap:8px;margin-top:14px}.badge{border:1px solid #6b625a;border-radius:3px;padding:2px 9px;font-size:13.5px;color:#fbfaf8}
.counts{display:flex;flex-wrap:wrap;gap:10px 28px;margin:0 0 8px;padding:0;list-style:none}.counts b{font-size:22px;font-variant-numeric:tabular-nums}
.find{background:var(--card);border:1px solid var(--line);border-left:5px solid var(--c);border-radius:4px;padding:15px 18px;margin:12px 0;break-inside:avoid}
.find p,.find ul{margin:.4em 0}.find ul{padding-left:20px}.sev{color:var(--c);font-weight:600;font-size:14px}.find .meta{font-size:14px;color:var(--soft)}
.high{--c:var(--high)}.medium{--c:var(--medium)}.low{--c:var(--low)}.info{--c:var(--info)}.gone h3{text-decoration:line-through}
.box{background:var(--card);border:1px solid var(--line);border-radius:4px;padding:14px 18px;margin:14px 0}.box ul{margin:.4em 0;padding-left:20px}.box li{margin:.35em 0}
.scroll{overflow-x:auto;margin:12px 0}table{border-collapse:collapse;width:100%;font-size:14.5px}th{text-align:left;font-weight:600;color:var(--soft);font-size:13.5px}
th,td{padding:7px 12px 7px 0;border-bottom:1px solid var(--line);vertical-align:top}td{overflow-wrap:anywhere}td.date,td.id{white-space:nowrap;font-variant-numeric:tabular-nums}
code{font:13.5px/1.5 Consolas,ui-monospace,Menlo,monospace;overflow-wrap:anywhere}details{border:1px solid var(--line);background:var(--card);border-radius:4px;margin:10px 0;padding:0 18px}
summary{cursor:pointer;padding:12px 0;font-weight:600;overflow-wrap:anywhere}figure{background:var(--card);border:1px solid var(--line);border-radius:4px;padding:10px 14px}
svg{width:100%;height:auto;display:block}.node{fill:var(--ink)}.name{fill:var(--page);font-size:14px;font-weight:600}.edge{fill:none;stroke:var(--line);stroke-width:2}
.dot{fill:var(--crest)}.kind{fill:var(--ink);font-size:14px;font-weight:600}.num{fill:var(--soft);font-weight:400}.leaf{fill:var(--soft);font-size:13.5px}
footer{margin:52px 0 40px;padding-top:16px;border-top:1px solid var(--line);color:var(--soft);font-size:14px}
@page{margin:14mm 12mm}@media print{body{background:#fff;font-size:12px}main,.top>div{padding:0}.top{padding:18px 20px}h1{font-size:24px}h2{margin:26px 0 8px;break-after:avoid}.scroll{overflow:visible}svg{min-width:0!important}figure,tr,.box{break-inside:avoid}summary{list-style:none;break-after:avoid}table{font-size:11px}small,th,.sev,.find .meta,footer{font-size:10.5px!important}th,td{padding:4px 8px 4px 0}code{font-size:9.5px}details:not([open])::details-content{content-visibility:visible;display:block;height:auto}details{border:0;padding:0}.top{print-color-adjust:exact;-webkit-print-color-adjust:exact}}
"""


def _credits(used: set[str]) -> str:
    """Names that a source's terms ask us to show."""
    return "".join(words for sources, words in (
        ({"ransomware-posts"}, "Ransomware post data: RansomLook, CC BY 4.0. "),
        ({"email-breaches"}, 'Breach data: <a href="https://xposedornot.com/" rel="noreferrer noopener">XposedOrNot</a>. '),
        ({"site-breaches", "hibp-email"}, 'Breach data: <a href="https://haveibeenpwned.com/" rel="noreferrer noopener">Have I Been Pwned</a>, CC BY 4.0. '),
    ) if sources & used)


def _evidence_links(numbers: list[str], limit: int = 12) -> str:
    links = ", ".join(f'<a href="#{e(n)}">{e(n)}</a>' for n in numbers[:limit])
    return links + (f" and {len(numbers) - limit} more" if len(numbers) > limit else "")


def _news(f: dict, run: int) -> str:
    if run < 2 or not f["new"]:
        return ""
    return " · new: " + ", ".join(f["added"][:4]) + (f" and {len(f['added']) - 4} more" if len(f["added"]) > 4 else "") if f["added"] else " · new since the last run"


def _reopened(f: dict) -> str:
    was = f["reopened"]
    if not was:
        return ""
    why = "it now also covers " + ", ".join(was["grown"][:5]) if was["grown"] else \
        "its score rose from {} to {}".format(*was["rose"]) if was["rose"] else "it is more serious now"
    return f"{was['verdict'].capitalize()} by {was['by']} on {was['at'][:10]} ({was['reason']}). Open again because {why}."


def _lines(f: dict) -> str:
    return f"<ul>{''.join(f'<li>{e(x)}</li>' for x in f['lines'])}</ul>" if f["lines"] else ""


def _finding(f: dict, run: int = 1) -> str:
    icon, word = SEVERITY[f["severity"]]
    verdict = f["judgement"]
    gone = bool(verdict and verdict["verdict"] == "dismissed")
    note = f'<p class="meta">{e(_reopened(f))}</p>' if f["reopened"] else ""
    if verdict:
        note = (f'<p class="meta">{"Dismissed" if gone else "Confirmed"} by {e(verdict["by"])} on {e(verdict["at"][:10])}: {e(verdict["reason"])}</p>')
    return (f'<article class="find {f["severity"]}{" gone" if gone else ""}" id="{e(f["id"])}"><div class="sev">{icon} {word}{e(_news(f, run))}</div><h3>{e(f["title"])}</h3>'
            f'<p class="soft">{e(f["target"])}</p><p>{e(f["why"])}</p>{_lines(f)}<p><b>What to do:</b> {e(f["action"])}</p>{note}'
            f'<p class="meta">Confidence: {f["confidence"].lower()} ({e(f["basis"])}). Evidence: {_evidence_links(f["evidence"])}. Finding {e(f["id"])}.</p></article>')


def _fact_rows(facts: list[dict]) -> str:
    out = []
    for f in facts:
        extra = "; ".join(f"{k.replace('_', ' ')}: {', '.join(map(str, v)) if isinstance(v, list) else v}" for k, v in f["detail"].items()
                          if k not in ("record", "event", "recognised", "port", "link", "malicious", "suspicious", "vendors", "score", "conflict") and v not in ("", None))
        if f["detail"].get("conflict"):
            extra = f"Probably someone else: {f['detail']['conflict']}. " + extra
        value = f'<a href="{e(f["value"])}" rel="noreferrer noopener">{e(f["value"])}</a>' if re.match(r"https?://[^\s]+$", f["value"]) else e(f["value"])
        out.append(f'<tr><td>{e(FACTS.get(f["fact"], f["fact"]))}</td><td>{value}<br><small class="soft">{e(extra[:400])}</small></td>'
                   f'<td>{f["confidence"]}<br><small class="soft">{e(f["basis"])}</small></td><td class="date">{e(f["dates"][-1] if f["dates"] else "")}</td>'
                   f'<td>{_evidence_links(f["evidence"], 4)}</td></tr>')
    return "".join(out)


def to_html(result: dict, *, seal: str, summary: dict | None, reviewer: str | None, tlp: str, demo: bool = False) -> str:
    case = result["case"]
    live = [f for f in result["findings"] if not (f["judgement"] and f["judgement"]["verdict"] == "dismissed")]
    gone = [f for f in result["findings"] if f not in live]
    asked = [c for c in result["checks"] if c["status"] != "skipped"]
    answered = [c for c in asked if c["status"] in ("found", "nothing", "partial")]
    parts = []
    status = f"Reviewed by {reviewer}" if reviewer else "Draft: no person has reviewed this yet"
    badge = "".join(f'<span class="badge">{e(b)}</span>' for b in (f"TLP:{tlp}", status, *(["Made-up sample data"] if demo else []), *([] if result["ended"] else ["Unfinished run"])))
    parts.append(f'<header class="top"><div><p class="mark">Hoopoe open-source intelligence report</p><h1>{e(_names(result))}</h1>'
                 f'<p>{e(result["started"][:10])} · case {e(case["case_id"])} · run {result["run"]}</p><div class="badges">{badge}</div></div></header><main>')
    counts = "".join(f'<li class="{s}"><b>{n}</b> <span class="sev">{SEVERITY[s][0]} {SEVERITY[s][1]}</span></li>'
                     for s in SEVERITY if (n := sum(f["severity"] == s for f in live)))
    parts.append(f'<p class="lead">{e(bottom_line(result))}</p><ul class="counts">{counts}</ul>'
                 f'<p class="soft">{len(answered)} of {len(asked)} checks answered. {sum(c["status"] == "skipped" for c in result["checks"])} more were not run. '
                 f'<a href="#coverage">See what was not checked</a>.</p>')
    if summary:
        points = "".join(f'<li>{e(p["text"])} <small>[{", ".join(f"""<a href="#{e(c)}">{e(c)}</a>""" for c in p["cites"])}]</small></li>' for p in summary["points"])
        cut = len(summary["cut"])
        parts.append(f'<section class="box"><h3>Summary written by AI</h3>{f"<ul>{points}</ul>" if points else "<p>Every sentence the model wrote was cut, because none could be matched to evidence.</p>"}'
                     f'<small class="soft">Written on this computer by {e(summary["model"])} ({e(summary["digest"])}). {cut} sentence{"" if cut == 1 else "s"} cut for lacking support. '
                     'This is a reading aid, not evidence.</small></section>')
    if result["changes"] is not None:
        c = result["changes"]
        def lines(items, word):
            shown = "".join(f"<li>{word}: {e(FACTS.get(k, k))} {e(v)} <span class='soft'>({e(t)})</span></li>" for t, k, v in items[:25])
            return shown + (f"<li>and {len(items) - 25} more</li>" if len(items) > 25 else "")
        body = f'<ul>{lines(c["new"], "New")}{lines(c["gone"], "No longer seen")}</ul>' if c["new"] or c["gone"] else "<p>Nothing changed.</p>"
        parts.append(f'<h2>Changes since the last run</h2><div class="box">{body}<small class="soft">Compares only the {c["compared"]} checks that answered both times.</small></div>')
    parts.append("<h2>Findings</h2>" + ("".join(_finding(f, result["run"]) for f in live) or "<p>No findings.</p>"))
    if gone:
        parts.append(f'<details><summary>Dismissed by a reviewer ({len(gone)})</summary>{"".join(map(_finding, gone))}</details>')
    picture = _map(result)
    if picture:
        parts.append(f"<h2>What each target leads to</h2>{picture}")
    dates = timeline(result)
    if dates:
        latest = dates if len(dates) <= 40 else dates[-40:]
        rows = "".join(f'<tr><td class="date">{e(d)}</td><td>{e(w)}</td><td class="soft">{e(t)}</td></tr>' for d, t, w in latest)
        parts.append(f'<h2>Timeline</h2><details{" open" if len(latest) <= 15 else ""}><summary>{len(latest)} dated events'
                     f'{f" (latest of {len(dates)})" if len(latest) < len(dates) else ""}</summary><div class="scroll"><table>'
                     f'<tr><th>Date</th><th>Event</th><th>Target</th></tr>{rows}</table></div></details>')
    parts.append("<h2>Everything found</h2>")
    for target in dict.fromkeys(f["target"] for f in result["facts"]):
        facts = [f for f in result["facts"] if f["target"] == target]
        followed = result["followed"] and target in result["followed"]["hosts"]
        shown = facts[:250]
        more = f'<p class="soft">Showing 250 of {len(facts)}. All of them are in observations.csv.</p>' if len(facts) > 250 else ""
        parts.append(f'<details><summary>{e(target)}: {len(facts)} facts{" (a target domain points here)" if followed else ""}</summary><div class="scroll"><table>'
                     f'<tr><th>What</th><th>Value</th><th>Confidence</th><th>Date</th><th>Evidence</th></tr>{_fact_rows(shown)}</table></div>{more}</details>')
    rank = {s: i for i, s in enumerate(("failed", "refused", "unreliable", "partial", "skipped", "nothing", "found"))}
    checks = sorted(result["checks"], key=lambda c: (rank[c["status"]], c["source"], c["target"]))
    rows = "".join(f'<tr><td>{e(_title(c["source"]))}</td><td>{e(c["target"])}</td><td>{STATUS[c["status"]]}</td><td class="soft">{e(c["note"])}</td></tr>' for c in checks)
    tally = ", ".join(f"{STATUS[s].split(':')[0].lower()}: {n}" for s, n in sorted(result["counts"].items(), key=lambda i: rank[i[0]]))
    parts.append(f'<h2 id="coverage">What was and was not checked</h2><p class="soft">{e(tally[:1].upper() + tally[1:])}.</p><details><summary>All {len(checks)} checks</summary>'
                 f'<div class="scroll"><table><tr><th>Source</th><th>Target</th><th>Result</th><th>Note</th></tr>{rows}</table></div></details>')
    basis = f'<li>Basis for looking at personal identifiers: {e(scope.PERSON_BASIS[case["person_basis"]])}</li>' if case["person_basis"] else ""
    parts.append(f'<h2>Purpose and limits</h2><div class="box"><ul><li>Purpose: {e(case["purpose"])}</li><li>Authority: {e(case["authority"])}</li>{basis}'
                 f'<li>Accountable: {e(case["accountable"])}</li><li>Case open until {e(case["expires_at"][:10])}. Delete after {e(case["delete_after"][:10])}.</li>'
                 f'<li>{"Commercial case: sources whose free terms do not cover paid work were left out." if case["commercial"] else "Not marked as commercial work. Some sources used here do not allow paid use on free terms."}</li>'
                 f'{f"<li>{e(_derived(result))}</li>" if _derived(result) else ""}</ul></div>'
                 f'<ul>{"".join(f"<li>{e(x)}</li>" for x in LIMITS)}</ul>')
    rows = "".join(f'<tr id="{e(x["evidence"])}"><td class="id"><a href="evidence/{e(x["file"])}">{e(x["evidence"])}</a></td><td>{e(_title(x["source"]))}, {e(x["label"])}'
                   f'{" (made-up name test)" if x["purpose"] == "control" else " (worked out by Hoopoe)" if x["purpose"] == "derived" else ""}</td>'
                   f'<td class="date">{e(x["at"])}</td><td><code>{e(x["sha256"])}</code></td><td class="id">{f"""<a href="{e(x["cite"])}" rel="noreferrer noopener">open</a>""" if x["cite"] else ""}</td></tr>'
                   for x in result["evidence"])
    parts.append(f'<h2>Evidence</h2><details><summary>{len(result["evidence"])} saved answers</summary><div class="scroll"><table><tr><th>Number</th><th>Source</th><th>Collected (UTC)</th>'
                 f'<th>SHA-256</th><th>Link</th></tr>{rows}</table></div></details>')
    parts.append(f'<h2>Check this report yourself</h2><div class="box"><p>Hoopoe printed a seal when it wrote this report. Ask for it from the person who gave you the report. With the case folder and no internet connection, run '
                 f'<code>hoopoe verify {e(case["case_id"])} --seal SEAL</code>. It recomputes every hash and shows anything that was changed, added, removed or replaced.</p>'
                 f'<p class="soft">That seal is not shown here, because a file cannot vouch for itself. The evidence behind this report has its own: <code>{e(seal)}</code></p></div>'
                 f'<footer>Made with Hoopoe {__version__}. {_credits({c["source"] for c in asked})}'
                 'Handle by the TLP label at the top.</footer></main>')
    return ('<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; img-src data:; base-uri \'none\'; form-action \'none\'">'
            f'<meta name="referrer" content="no-referrer"><title>OSINT report: {e(_names(result))}</title><style>{CSS}</style></head><body>{"".join(parts)}</body></html>\n')


# ---------------------------------------------------------------- other formats

def _md(value: object) -> str:
    return re.sub(r"([\\`*_\[\]<>|#])", r"\\\1", str(value))


def to_markdown(result: dict, *, seal: str, summary: dict | None, reviewer: str | None, tlp: str, demo: bool = False) -> str:
    case = result["case"]
    out = [f"# OSINT report: {_md(_names(result))}", "",
           f"TLP:{tlp} · {'Reviewed by ' + _md(reviewer) if reviewer else 'Draft: no person has reviewed this yet'}" + (" · Made-up sample data" if demo else ""), "",
           f"{result['started'][:10]} · case {case['case_id']} · run {result['run']}", "", bottom_line(result).replace("<", "&lt;"), ""]
    if summary and summary["points"]:
        out += [f"## Summary written by AI ({_md(summary['model'])}, on this computer)", ""]
        out += [f"- {_md(p['text'])} [{', '.join(p['cites'])}]" for p in summary["points"]] + [""]
    out += ["## Findings", ""]
    for f in result["findings"]:
        verdict = f["judgement"]
        state = f" ({verdict['verdict']} by {_md(verdict['by'])}: {_md(verdict['reason'])})" if verdict else ""
        news = _news(f, result["run"]).removeprefix(" · ")
        extra = " ".join(x for x in (news[:1].upper() + news[1:] + "." if news else "", _reopened(f)) if x)
        out += [f"### {SEVERITY[f['severity']][1]}: {_md(f['title'])}{state}", "", f"{_md(f['target'])}. {_md(f['why'])}", "", *([*(f"- {_md(x)}" for x in f["lines"]), ""] if f["lines"] else []),
                f"What to do: {_md(f['action'])}", "",
                *([_md(extra), ""] if extra else []),
                f"Confidence: {f['confidence'].lower()} ({_md(f['basis'])}). Evidence: {', '.join(f['evidence'][:12])}. Finding {f['id']}.", ""]
    missed = [c for c in result["checks"] if c["status"] in ("failed", "partial", "skipped", "unreliable", "refused")]
    out += ["## What was not fully checked", ""] + [f"- {_md(_title(c['source']))} for {_md(c['target']) or 'all'}: {_md(c['note']) or STATUS[c['status']]}" for c in missed] + [""]
    out += ["## Purpose and limits", "", f"- Purpose: {_md(case['purpose'])}", f"- Authority: {_md(case['authority'])}", f"- Accountable: {_md(case['accountable'])}",
            *([f"- {_derived(result)}"] if _derived(result) else [])]
    out += [f"- {x}" for x in LIMITS] + ["", f"Evidence seal: `{seal}`. It covers the evidence, not this file. To check the report, use the seal Hoopoe printed when it wrote it.", ""]
    return "\n".join(out)


def to_csv(result: dict) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(["target", "kind", "fact", "value", "state", "confidence", "basis", "sources", "separate_datasets", "date", "evidence"])
    for f in result["facts"]:
        row = [f["target"], f["kind"], f["fact"], f["value"], f["state"], f["confidence"], f["basis"], "; ".join(f["sources"]),
               datasets(f), f["dates"][-1] if f["dates"] else "", "; ".join(f["evidence"])]
        # A leading = + - @ would run as a formula in a spreadsheet.
        writer.writerow(["'" + v if isinstance(v, str) and v[:1] in "=+-@\t\r" and v else v for v in row])
    return buffer.getvalue()


def write(case: store.Case, result: dict, *, summary: dict | None = None, reviewer: str | None = None, tlp: str = "AMBER", demo: bool = False) -> dict:
    """Write every format, then record their hashes. The seal returned covers the report files too.

    That seal cannot be inside the files, because it is worked out from them. The one inside covers the evidence.
    """
    if tlp not in TLP:
        raise store.StoreError("the TLP label must be one of: " + ", ".join(TLP))
    if summary:
        case.log("ai", {"run": result["run"], **summary, "role": "reading aid, not evidence"})
    options: dict[str, Any] = {"seal": case.seal, "summary": summary, "reviewer": reviewer, "tlp": tlp, "demo": demo}
    public = {k: result[k] for k in ("case", "run", "started", "ended", "findings", "facts", "cves", "checks", "changes", "evidence")}
    files = {
        "report.html": to_html(result, **options), "report.md": to_markdown(result, **options), "observations.csv": to_csv(result),
        "report.json": json.dumps({"hoopoe": __version__, "evidence_seal": options["seal"], "tlp": tlp, "reviewed_by": reviewer, "ai_summary": summary, **public},
                                  indent=1, ensure_ascii=False) + "\n",
        "report.stix.json": json.dumps(stix.bundle(result, tlp=tlp), indent=1, ensure_ascii=False) + "\n"}
    entry = case.save_report({name: body.encode("utf-8") for name, body in files.items()}, {"run": result["run"], "tlp": tlp, "reviewed_by": reviewer})
    return {"folder": str(case.folder), "seal": entry["hash"], "files": entry["files"]}
