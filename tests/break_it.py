"""Break Hoopoe on purpose and check that the tests notice.

Each entry switches off one safety rule in a temporary copy, then runs the tests against the copy. If they
still pass, nothing is guarding that rule. Run it with: python tests/break_it.py
"""

import concurrent.futures as futures
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
BREAKS = [
    ("a lookup outside the case is allowed", "scope.py", '    raise ScopeError(f"{kind} {value} is not in this case")', "    return value"),
    ("an expired case still runs", "scope.py", '    if parse_time(case["expires_at"]) <= now():\n        raise ScopeError("this case has expired")\n    value', "    value"),
    ("a key a source repeats is saved", "investigate.py", "    if key:\n        for form", "    if False:\n        for form"),
    ("private addresses are sent out", "investigate.py", 'if kind == "host" and self.public_only and not', "if False and not"),
    ("private addresses are followed", "investigate.py", "        if self.public_only:\n            addresses", "        if False:\n            addresses"),
    ("no made-up name test", "investigate.py", "            if spec.control:\n                # Ask", "            if False:\n                # Ask"),
    ("commercial terms are ignored", "investigate.py", 'if data["commercial"] and', "if False and"),
    ("web text can run in the report", "report.py", "    return html.escape(str(value), quote=True)", "    return str(value)"),
    ("web text can run in a spreadsheet", "report.py", "\"'\" + v if isinstance(v, str) and v[:1] in", "v if isinstance(v, str) and v[:1] in"),
    ("mentions count as proof", "analyse.py", "origins = datasets(fact)", 'origins = len(fact["sources"])'),
    ("an unnamed dataset counts as proof", "analyse.py", "if o != UNSTATED]) or 1", "])"),
    ("subfinder counts as its own dataset", "local.py", "SUBFINDER_ORIGINS.get(s, UNSTATED)", "s"),
    ("profile links are ignored", "analyse.py", "    _identity(result)\n", ""),
    ("a DNS error means no record", "sources.py", "return None if status in (0, 3) else", "return None if True else"),
    ("an ending that accepts any name is trusted", "sources.py", ' or other.partition(".")[2] not in tested:', ":"),
    ("broken DNS counts as a registered name", "sources.py", 'if other not in got or got[other].get("Status") != 0 or', 'if other not in got or got[other].get("Status") == 3 or'),
    ("a lookalike check keeps asking a dead server", "investigate.py", "if spec.bundle and len(lost) >= MAX_LOST:", "if False:"),
    ("a flag on a shared address is urgent", "analyse.py", "SEVERITIES[SEVERITIES.index(name) + 1] if shared else name", "name"),
    ("a dismissal hides something added later", "analyse.py", "if grown or rose or _worse(", "if rose or _worse("),
    ("a dismissal hides a worse problem", "analyse.py", 'if grown or rose or _worse(f["severity"], verdict.get("severity", f["severity"]))', "if grown or rose"),
    ("an addition is not new", "analyse.py", 'not past or bool(f["added"]) or', "not past or"),
    ("a failed source makes old news new", "analyse.py", '            if all((s, f["target"]) in answered for s in f["sources"]):\n                break\n', "            break\n"),
    ("a broken breach answer means no breaches", "sources.py", 'got["analytics"]["ExposedBreaches"]', 'got["analytics"].get("ExposedBreaches")'),
    ("a breach without details is dropped", "sources.py", "if name and name not in named]", "if False]"),
    ("a breach that says nothing is called minor", "breaches.py", '"medium" if silent or _is(', '"medium" if _is('),
    ("two spellings count as two breaches", "analyse.py", 'breachlist.same(e["value"]) if e["fact"] == "breach" else e["value"])', 'e["value"])'),
    ("a new spelling reopens a decision", "analyse.py", 'key = breachlist.same if f["rule"] in ("email-breach", "site-breach", "stealer-log") else str', "key = str"),
    ("password-stealing malware is not reported", "analyse.py", "            if logs:\n", "            if False:\n"),
    ("a guess by Maigret counts as an account", "analyse.py", 'guessed = [a for a in accounts if a["sources"] == ["maigret"]]', "guessed = []"),
    ("the alert never fires", "cli.py", "return 3 if alerts else 0", "return 0"),
    ("the alert ignores its level", "cli.py", 'and f["severity"] in levels]', "]"),
    ("delete --due ignores the date", "cli.py", '["delete_after"]) <= scope.now()\n    except', '["delete_after"]) != scope.now()\n    except'),
    ("an unfinished run looks finished", "report.py", '("" if result["ended"] else UNFINISHED + " ")', '""'),
    ("the log chain is not checked", "store.py", "or sha256(canonical_json(entry)) != claimed:", "or False:"),
    ("a source can redirect anywhere", "net.py", 'if parts.scheme != "https" or literal', "if False and literal"),
    ("an assistant can open any folder", "mcp.py", 'or Path(name).name != name or name in ("", ".", ".."):', "or False:"),
    ("an assistant drops the made-up label", "mcp.py", ", demo=demo.is_demo(case))", ")"),
    ("AI sentences need no citation", "ai.py", "if not cites or any(c not in items for c in cites):", "if False:"),
    ("AI can state a guess as fact", "ai.py", 'if all(items[c].get("confidence") == "Low" for c in cites) and not', "if False and not"),
    ("AI can add names and numbers", "ai.py", 'if token.lower().rstrip(".,") not in known:', "if False:"),
    ("a name with two readings is accepted", "scope.py", "    if changed:\n", "    if False:\n"),
    ("an old seal vouches for a new report", "store.py", "    elif sealed < written and seal:", "    elif False:"),
    ("the report shows its own seal as proof", "report.py", '"seal": entry["hash"], "files"', '"seal": options["seal"], "files"'),
    ("two programs write at once", "store.py", "        while not _grab(handle.fileno()):", "        while False:"),
    ("entries from another program are ignored", "store.py", "            if size != self._size:\n", "            if False:\n"),
    ("two runs share a number", "investigate.py", "for e in entries if e[\"type\"] == \"run\"), default=0)", "for e in entries if False), default=0)"),
    ("no answer reads as good news", "report.py", "    if not answered:\n", "    if False:\n"),
    ("the alert is quiet when nothing answered", "cli.py", "    if not answered:\n", "    if False:\n"),
    ("missing answers are not mentioned", "report.py", 'did not answer fully." if gaps else ""', 'did not answer fully." if False else ""'),
    ("DNS that shows nothing is an answer", "sources.py", '        raise Unusable("DNS gave no usable answer for any similar name")', "        pass"),
    ("open questions are hidden", "investigate.py", '"partial" if failures or remark else', '"partial" if failures else'),
    ("a dismissal hides a higher score", "analyse.py", "if grown or rose or _worse(", "if grown or _worse("),
    ("a garbled answer is a result", "investigate.py", 'if req.form == "json" and not holds(answer, req.needs):', "if False:"),
    ("another person's account is a match", "sources.py", "        if who and not any(", "        if False and not any("),
    ("no exploit list means not exploited", "investigate.py", "cve in known if listed else None", "cve in known"),
    ("an unranked weakness is minor", "analyse.py", '"medium" if likely or unranked else', '"medium" if likely else'),
    ("similar names are asked about in silence", "report.py", '            *([f"- {_derived(result)}"] if _derived(result) else [])]', "            ]"),
    ("--skip does nothing", "investigate.py", "        if spec.name in self.skip:\n            return LEFT_OUT", "        if False:\n            return LEFT_OUT"),
    ("any answer proves a key", "keys.py", "        if not holds(answer, needs):", "        if False:"),
    ("a slow-down request is ignored", "investigate.py", "            if _code(code, body) == 429:", "            if False:"),
    ("a source can redirect inside your network", "net.py", ' or _leads_inside(host):', ":"),
    ("STIX includes dismissed findings", "stix.py", 'if subject is None or (f["judgement"] and f["judgement"]["verdict"] == "dismissed"):', "if subject is None:"),
    ("STIX identifiers are not standard", "stix.py", "uuid.uuid5(SCO_NAMESPACE, name)", "uuid.uuid5(OWN_NAMESPACE, name)"),
]


# The tests most likely to notice are run first, which only saves time: "NOT NOTICED" still needs every test to pass.
FIRST = {"scope.py": "test_scope", "store.py": "test_store", "analyse.py": "test_repeat", "breaches.py": "test_breaches", "ai.py": "test_outputs", "stix.py": "test_outputs",
         "keys.py": "test_outputs", "net.py": "test_sources", "sources.py": "test_answers", "investigate.py": "test_investigate", "report.py": "test_answers",
         "cli.py": "test_repeat", "mcp.py": "test_repeat", "local.py": "test_investigate"}


def attempt(entry) -> str:
    _, name, rule, broken = entry
    with tempfile.TemporaryDirectory() as folder:
        copy, skip = Path(folder), shutil.ignore_patterns("__pycache__", "*.egg-info")
        for part in ("src", "tests"):
            shutil.copytree(ROOT / part, copy / part, ignore=skip)
        path = copy / "src" / "hoopoe_osint" / name
        code = path.read_text(encoding="utf-8")
        if code.count(rule) != 1:
            return "OUT OF DATE"        # the code moved on, so this entry no longer breaks anything
        path.write_text(code.replace(rule, broken), encoding="utf-8")
        tests = sorted((p.stem for p in (copy / "tests").glob("test_*.py")), key=lambda t: (t != FIRST.get(name), t == "test_store", t))
        done = subprocess.run([sys.executable, "-B", "-m", "unittest", "-f", *tests], capture_output=True, cwd=copy / "tests", check=False)
        return "noticed" if done.returncode else "NOT NOTICED"


if __name__ == "__main__":
    with futures.ThreadPoolExecutor(min(8, max(2, (os.cpu_count() or 2) // 2))) as pool:
        results = list(pool.map(attempt, BREAKS))
    for (what, *_), result in zip(BREAKS, results, strict=True):
        print(f"{result:<12} {what}")
    good = results.count("noticed")
    print(f"\n{good} of {len(BREAKS)} noticed")
    sys.exit(good != len(BREAKS))
