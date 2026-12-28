"""The hoopoe command."""

from __future__ import annotations

import argparse
import json
import sys
import webbrowser

from . import __version__, ai, analyse, demo, investigate, keys, local, mcp, net, report, scope, store
from .sources import SOURCES

EXPECTED = (scope.ScopeError, store.StoreError, keys.KeyStoreError, local.ToolError, net.NetError, ai.AiError)


def _need(value: str | None, question: str, flag: str) -> str:
    if value:
        return value
    if not sys.stdin.isatty():
        raise scope.ScopeError(f"{flag} is required")
    while True:
        answer = input(question + " ").strip()
        if len(answer) >= 3:
            return answer


def _basis(value: str | None, targets) -> str | None:
    if value or not any(kind in scope.PERSON_KINDS for kind, _ in targets):
        return value
    if not sys.stdin.isatty():
        raise scope.ScopeError("--basis is required for emails, usernames and phone numbers: " + ", ".join(scope.PERSON_BASIS))
    print("Emails, usernames and phone numbers belong to people. Why may you look?")
    choices = list(scope.PERSON_BASIS)
    for number, name in enumerate(choices, 1):
        print(f"  {number}. {scope.PERSON_BASIS[name]}")
    while True:
        answer = input("Number: ").strip()
        if answer.isdigit() and 1 <= int(answer) <= len(choices):
            return choices[int(answer) - 1]


def _targets(args) -> list[tuple[str, str]]:
    if getattr(args, "kind", None):
        return [(args.kind, scope.canonical(args.kind, value)) for value in args.target]
    return [scope.detect(value) for value in args.target]


def _open(args, targets) -> store.Case:
    if not targets:
        raise scope.ScopeError("no target found. Write a domain, IP address, email, @username or +phone number")
    data = scope.new_case(
        targets, purpose=_need(args.purpose, "Why are you looking (purpose)?", "--purpose"),
        authority=_need(args.authority, "What gives you permission (for example: I own it, or a contract number)?", "--authority"),
        accountable=_need(args.accountable, "Who is responsible for this work (name or role)?", "--accountable"),
        person_basis=_basis(args.basis, targets), days=args.days, commercial=args.commercial, licensed=args.licensed, follow_dns=not args.no_follow)
    return store.Case.create(data)


def _run(case: store.Case, args) -> int:
    only = set(args.only) if args.only else None
    known = {*SOURCES, *local.TOOLS, "phone-plan", "cve-priority"}
    skip = set(args.skip or [])
    if unknown := ((only or set()) | skip) - known:
        raise scope.ScopeError("unknown source: " + ", ".join(sorted(unknown)))
    investigate.Runner(case, tools=not args.no_tools, only=only, skip=skip, progress=(lambda text: None) if args.quiet else print).run()
    result = _report(case, args)
    if not args.alert:
        return 0
    asked, answered, gaps = report.coverage(result)
    if not answered:
        print(f"\nAlert check ({args.alert} or worse): no source answered, so nothing was checked")
        return 2
    levels = analyse.SEVERITIES[:analyse.SEVERITIES.index(args.alert) + 1]
    alerts = [f for f in result["findings"] if f["new"] and not f["judgement"] and f["severity"] in levels]
    print(f"\nAlert check ({args.alert} or worse): " + (f"{len(alerts)} new" if alerts else "nothing new")
          + (f" ({gaps} of {asked} checks did not answer fully)" if gaps else ""))
    for f in alerts:
        print(f"  {f['id']}  {f['title']} ({f['target']})" + (f": added {', '.join(f['added'][:5])}" if f["added"] else ""))
    return 3 if alerts else 0


def _report(case: store.Case, args) -> dict:
    result = analyse.analyse(case)
    summary = None
    if args.ai or args.model:
        print("Asking the local model for a summary. Nothing leaves this computer.")
        try:
            summary = ai.summarise(result, args.model)
            print(f"  kept {len(summary['points'])} cited sentences, cut {len(summary['cut'])}")
        except ai.AiError as exc:
            print(f"  No AI summary: {exc}")
    done = report.write(case, result, summary=summary, reviewer=getattr(args, "reviewed_by", None), tlp=args.tlp, demo=demo.is_demo(case))
    _tell(case, result, done, args)
    return result


def _tell(case, result, done, args) -> None:
    print("\n" + report.bottom_line(result))
    for f in result["findings"]:
        mark = f" [{f['judgement']['verdict']}]" if f["judgement"] else " [open again]" if f["reopened"] else ""
        print(f"  {report.SEVERITY[f['severity']][1]:<16} {f['id']}  {f['title']} ({f['target']}){mark}")
    page = case.folder / "report.html"
    print(f"\nReport: {page}\nSeal:   {done['seal']}\nKeep the seal somewhere else. It shows later that nothing in the case was replaced.")
    if getattr(args, "open", False):
        webbrowser.open(page.as_uri())


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="hoopoe", description="OSINT that shows its work: exact scope, sealed evidence, honest reports.")
    parser.add_argument("--version", action="version", version=f"hoopoe {__version__}")
    sub = parser.add_subparsers(dest="command", required=True, metavar="command")

    def output(p):
        p.add_argument("--ai", action="store_true", help="add a summary from a local Ollama model; every sentence must cite evidence")
        p.add_argument("--model", help="local model to use (implies --ai; default: HOOPOE_MODEL)")
        p.add_argument("--tlp", default="AMBER", choices=report.TLP, help="sharing label on the report (default AMBER)")
        p.add_argument("--open", action="store_true", help="open the report when it is ready")

    def running(p):
        p.add_argument("--only", action="append", metavar="SOURCE", help="use only this source (repeatable)")
        p.add_argument("--skip", action="append", metavar="SOURCE", help="leave this source out (repeatable)")
        p.add_argument("--no-tools", action="store_true", help="skip subfinder and Maigret")
        p.add_argument("--quiet", action="store_true", help="do not print each check")
        p.add_argument("--alert", choices=("high", "medium", "low"), help="exit with code 3 if there is a new finding this serious or worse")
        output(p)

    def opening(p):
        p.add_argument("--purpose", help="why you are looking")
        p.add_argument("--authority", help="what gives you permission")
        p.add_argument("--accountable", help="responsible person or role")
        p.add_argument("--basis", choices=list(scope.PERSON_BASIS), help="needed for emails, usernames and phone numbers")
        p.add_argument("--days", type=int, default=30, choices=range(1, 366), metavar="N", help="days the case stays open (default 30)")
        p.add_argument("--commercial", action="store_true", help="paid work: leave out sources whose free terms do not allow it")
        p.add_argument("--licensed", action="append", default=[], metavar="NAME", help="with --commercial: a provider you hold a commercial plan for")
        p.add_argument("--no-follow", action="store_true", help="do not look up the IP addresses a target domain points to")

    p = sub.add_parser("investigate", help="open a case, run every source, write the report")
    p.add_argument("target", nargs="+", help="domain, IP address, email, username or +phone number")
    p.add_argument("--kind", choices=scope.KINDS, help="say what the targets are instead of working it out")
    opening(p), running(p)
    p = sub.add_parser("ask", help='the same, from a sentence: hoopoe ask "check example.com and @name"')
    p.add_argument("words", nargs="+")
    opening(p), running(p)
    p = sub.add_parser("new", help="open a case without running it")
    p.add_argument("target", nargs="+")
    p.add_argument("--kind", choices=scope.KINDS)
    opening(p)
    p = sub.add_parser("run", help="run an open case again; the report shows what changed")
    p.add_argument("case", nargs="?", default="last")
    running(p)
    p = sub.add_parser("report", help="write the report again")
    p.add_argument("case", nargs="?", default="last")
    p.add_argument("--reviewed-by", metavar="NAME", help="the person who checked this report")
    output(p)
    p = sub.add_parser("judge", help="record a person's decision on a finding")
    p.add_argument("case")
    p.add_argument("finding", metavar="F-xxxxxx")
    p.add_argument("verdict", choices=("confirmed", "dismissed"))
    p.add_argument("--by", required=True)
    p.add_argument("--reason", required=True)
    p = sub.add_parser("verify", help="recompute every hash in a case; works offline")
    p.add_argument("case", nargs="?", default="last")
    p.add_argument("--seal", help="the seal Hoopoe printed when it wrote the report")
    sub.add_parser("cases", help="list cases and what is due for deletion")
    p = sub.add_parser("delete", help="delete a case and its evidence, or every case that is due")
    p.add_argument("case", nargs="?")
    p.add_argument("--due", action="store_true", help="delete every case that is past its deletion date")
    p.add_argument("--yes", action="store_true", help="do not ask first")
    sub.add_parser("sources", help="list every source, what it needs and its terms")
    p = sub.add_parser("keys", help="add, test or remove provider keys")
    p.add_argument("action", choices=("setup", "status", "check", "remove"))
    p.add_argument("name", nargs="*", metavar="KEY_NAME")
    p = sub.add_parser("demo", help="make a sample report from made-up data, offline")
    output(p)
    sub.add_parser("mcp", help="serve Claude, Codex or another MCP client on stdin/stdout")
    return parser


def _is_due(folder) -> bool:
    try:
        return scope.parse_time(scope.load_case(folder / "case.json", allow_expired=True)["delete_after"]) <= scope.now()
    except scope.ScopeError:
        return False        # never delete a case that cannot be read


def _sources() -> None:
    held = keys.load()
    for kind in scope.KINDS:
        print(f"\n{kind}")
        for s in [*(s for s in SOURCES.values() if s.kind == kind), *(t for t in local.TOOLS.values() if t.kind == kind)]:
            key = getattr(s, "key", None)
            if isinstance(s, local.LocalTool):
                state = "ready" if local.command(s, "x") else f"optional: install {s.program}"
            elif key and s.key_required:
                state = "ready" if key in held else f"needs a key: {keys.KEYS[key].label}"
            else:
                state = "ready"
            terms = {"non-commercial": "not for paid work", "paid": "paid work needs a paid plan", "ok": "paid work allowed"}.get(s.terms, "check terms for paid work")
            print(f"  {s.name:<20} {state:<32} {terms:<28} {s.title}")
        if kind == "phone":
            state = "ready" if local.phone_available() else "optional extra: phone"
            print(f"  {'phone-plan':<20} {state:<32} {'paid work allowed':<28} Phone numbering plan (offline)")


def _keys(args) -> int:
    if any(name not in keys.KEYS for name in args.name):
        raise keys.KeyStoreError("unknown key name; choose from " + ", ".join(keys.KEYS))
    if args.action == "setup":
        if not sys.stdin.isatty():
            raise keys.KeyStoreError("run setup yourself in a terminal; keys are not read from a pipe")
        keys.setup(args.name or None)
    elif args.action == "status":
        for name, present in keys.status().items():
            print(f"{keys.KEYS[name].label:<20} {'saved' if present else 'not set':<8} {keys.KEYS[name].cost}")
    elif args.action == "check":
        results = {name: keys.check(name, value) for name, value in keys.load().items() if not args.name or name in args.name}
        for name, (good, message) in results.items():
            print(f"{keys.KEYS[name].label:<20} {'OK' if good else 'FAILED':<7} {message}")
        return 0 if all(good for good, _ in results.values()) else 1
    else:
        held = keys.load()
        for name in args.name:
            print(f"{keys.KEYS[name].label}: " + ("removed here. Revoke it on the provider's site too." if held.pop(name, None) else "was not saved."))
        keys.save(held)
    return 0


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    args = _parser().parse_args(argv)
    try:
        if args.command == "investigate":
            return _run(_open(args, _targets(args)), args)
        elif args.command == "ask":
            targets = scope.extract(" ".join(args.words))
            if targets:
                print("Targets found: " + ", ".join(f"{value} ({kind})" for kind, value in targets))
            if targets and sys.stdin.isatty() and input("Investigate exactly these? [y/N] ").strip().lower() not in ("y", "yes"):
                print("Stopped. Nothing was looked up.")
                return 1
            return _run(_open(args, targets), args)
        elif args.command == "new":
            case = _open(args, _targets(args))
            print(f"Case opened: {case.folder.name}\nRun it with: hoopoe run {case.folder.name}")
        elif args.command == "run":
            return _run(store.Case(store.find(args.case)), args)
        elif args.command == "report":
            _report(store.Case(store.find(args.case), allow_expired=True), args)
        elif args.command == "judge":
            case = store.Case(store.find(args.case), allow_expired=True)
            finding = next((f for f in analyse.analyse(case)["findings"] if f["id"] == args.finding), None)
            if finding is None:
                raise store.StoreError("the latest run has no finding with that number")
            case.log("judgement", {"finding": args.finding, "verdict": args.verdict, "by": args.by[:120], "reason": args.reason[:500],
                                   "severity": finding["severity"], "items": finding["items"], "measure": finding["measure"]})
            print(f"Recorded. Write it into the report with: hoopoe report {case.folder.name}")
        elif args.command == "verify":
            result = store.verify(store.find(args.case), args.seal)
            print(json.dumps(result, indent=2))
            return 0 if result["ok"] else 1
        elif args.command == "cases":
            for folder in store.list_cases():
                try:
                    data = scope.load_case(folder / "case.json", allow_expired=True)
                except scope.ScopeError as exc:
                    print(f"{folder.name}: {exc}")
                    continue
                due = scope.parse_time(data["delete_after"]) <= scope.now()
                state = "DUE FOR DELETION" if due else "open" if scope.parse_time(data["expires_at"]) > scope.now() else "closed"
                print(f"{folder.name:<50} {state:<17} {len(data['targets'])} target(s), delete after {data['delete_after'][:10]}")
        elif args.command == "delete":
            if bool(args.case) == args.due:
                raise store.StoreError("name one case, or use --due for every case past its deletion date")
            folders = [f for f in store.list_cases() if _is_due(f)] if args.due else [store.find(args.case)]
            for folder in folders:
                print(folder)
            if not folders:
                print("No case is due for deletion.")
                return 0
            if not args.yes and (not sys.stdin.isatty() or input(f"Delete {len(folders)} case(s) and their evidence for good? [y/N] ").strip().lower() not in ("y", "yes")):
                print("Nothing was deleted.")
                return 1
            for folder in folders:
                store.delete(folder)
            print(f"Deleted {len(folders)}.")
        elif args.command == "sources":
            _sources()
        elif args.command == "keys":
            return _keys(args)
        elif args.command == "demo":
            case = demo.build()
            result = analyse.analyse(case)
            summary = ai.summarise(result, args.model) if args.ai or args.model else None
            _tell(case, result, demo.write(case, summary=summary), args)
        elif args.command == "mcp":
            mcp.serve()
    except EXPECTED as exc:
        print(f"hoopoe: {exc}", file=sys.stderr)
        return 2
    except (KeyboardInterrupt, EOFError):
        print("\nStopped.", file=sys.stderr)
        return 130
    return 0
