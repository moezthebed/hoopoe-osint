"""Run every suitable source for a case, in parallel, and record what each one did."""

from __future__ import annotations

import concurrent.futures as futures
import json
import re
import secrets
import urllib.parse

from . import keys as keystore
from . import __version__, local, lookalike, net, scope, store
from .sources import SOURCES, UNSTATED, Obs, Req, Source, Unusable, decode, for_kind, holds, rows, text

WORKERS = 10
MAX_LOST = 5            # failed lookups in one bundle before the rest are left alone; one "slow down" is enough
LEFT_OUT = "left out with --skip"
_STATUS = {400: "the source rejected the request", 401: "the key was not accepted",
           402: "the account is out of credits or needs a paid plan",
           403: "refused: the plan or the source does not allow this lookup",
           429: "rate limit reached; try again later"}
_THROTTLED = re.compile(rb"throttle|rate.?limit|limit exceeded|too many requests", re.I)


def scrub(body: bytes, key: str | None) -> bytes:
    """Remove a key that a source echoed back, before anything is written."""
    if key:
        for form in {key, urllib.parse.quote(key, safe="")}:
            body = body.replace(form.encode(), b"[KEY REMOVED]")
    return body


def _code(code: int, body: bytes) -> int:
    """Some sites say "too many requests" with another number."""
    return 429 if code in (400, 403) and _THROTTLED.search(body[:2000]) else code


class Runner:
    def __init__(self, case: store.Case, *, held: dict[str, str] | None = None, fetch=net.get, tools: bool = True,
                 only: set[str] | None = None, skip: set[str] | None = None, progress=lambda text: None, public_only: bool = True):
        self.case = case
        self.held = keystore.load() if held is None else held
        self.fetch = fetch
        self.tools = tools
        self.only = only
        self.skip = skip or set()
        self.progress = progress
        self.public_only = public_only      # refuse private IPs; the offline demo turns this off
        self.followed: frozenset[str] = frozenset()
        self.run_id = 1 + max((e["run"] for e in case.entries if e["type"] == "run"), default=0)

    # ---- choosing

    def why_not(self, spec: Source, target: str) -> str | None:
        """Why a source will be skipped, or None when it can run."""
        if self.only is not None and spec.name not in self.only:
            return "not selected"
        if spec.name in self.skip:
            return LEFT_OUT
        data = self.case.data
        if data["commercial"] and spec.terms in ("non-commercial", "paid") and spec.licence_name not in data["licensed"]:
            return "free terms do not cover commercial work" if spec.terms == "non-commercial" else "needs a commercial plan"
        if spec.unsuitable and (reason := spec.unsuitable(target)):
            return reason
        if spec.key and spec.key_required and spec.key not in self.held:
            return f"no {keystore.KEYS[spec.key].label} key saved"
        return None

    # ---- collecting

    def _check(self, source: str, kind: str, target: str, status: str, note: str = "", evidence=(), found: int = 0) -> None:
        self.case.log("check", {"run": self.run_id, "source": source, "kind": kind, "target": target, "status": status,
                                "note": note, "evidence": list(evidence), "found": found})
        if status != "skipped":
            self.progress(f"  {status:<10} {source}" + (f"  ({note})" if note else ""))

    def _observe(self, spec, target: str, observations: list[Obs], evidence: dict[str, str]) -> None:
        for o in observations:
            self.case.log("observation", {
                "run": self.run_id, "kind": spec.kind, "target": target, "fact": o.type, "value": o.value,
                "detail": o.detail, "state": o.state, "when": o.when, "source": spec.name, "grade": spec.grade,
                "origins": list(o.origins) or [text(o.detail.get("site", UNSTATED), 60).lower() if spec.origin == "several" else spec.origin],
                "evidence": list(dict.fromkeys(evidence[label] for label in o.proof or evidence if label in evidence))})

    def _ask(self, spec: Source, subject: str, key: str | None, purpose: str) -> tuple[dict, dict[str, str], list[str]]:
        got: dict = {}
        evidence: dict[str, str] = {}
        failures: list[str] = []
        together: dict[str, str] = {}
        requests = spec.build(subject, key or "")
        for req, reply in zip(requests, self._replies(spec, requests), strict=True):
            if isinstance(reply, net.NetError):
                failures.append(f"{req.label}: {reply}")
                continue
            code, body = reply
            code = _code(code, body)
            if code in req.empty:
                got[req.label] = None
            elif code != 200:
                failures.append(f"HTTP {code}: {_STATUS.get(code, 'unexpected answer')}")
                continue
            clean = scrub(body, key)
            if spec.bundle:
                together[req.label] = clean.decode("utf-8", "replace")
            else:
                evidence[req.label] = self.case.save_evidence(spec.name, req.label, clean, run=self.run_id, target=subject,
                                                              http_status=code, cite=spec.cite(subject), purpose=purpose)
            if code == 200:
                try:
                    answer = decode(clean, req.form)
                except ValueError:
                    failures.append(f"{req.label}: the answer was not in the expected format")
                    continue
                refused = req.refused(answer) if req.refused else None
                if req.form == "json" and not holds(answer, req.needs):
                    failures.append(f"{req.label}: the answer did not hold what this source normally sends")
                elif refused:
                    failures.append(f"{req.label}: {refused}")
                else:
                    got[req.label] = answer
        if together:
            number = self.case.save_evidence(spec.name, "answers", store.canonical_json(together), run=self.run_id, target=subject,
                                             http_status=200, cite=spec.cite(subject), purpose=purpose)
            evidence = dict.fromkeys(together, number)
        if spec.bundle and failures:
            failures = [f"{len(failures)} of {len(requests)} lookups failed, for example {failures[0]}"]
        return got, evidence, failures

    def _replies(self, spec: Source, requests: list[Req]) -> list[tuple[int, bytes] | net.NetError]:
        """Send each request. A bundle goes out several at a time and gives up early when the source is down."""
        lost: list[str] = []

        def send(req: Req) -> tuple[int, bytes] | net.NetError:
            if spec.bundle and len(lost) >= MAX_LOST:
                return net.NetError("not asked, because earlier lookups failed")
            try:
                code, body = self.fetch(req.url, req.headers, redirects=req.redirects)
            except net.NetError as exc:
                lost.append(req.label)
                return exc
            if _code(code, body) == 429:
                lost.extend([req.label] * MAX_LOST)
            elif code >= 500:
                lost.append(req.label)
            return code, body

        if not spec.bundle:
            return [send(req) for req in requests]
        with futures.ThreadPoolExecutor(8) as pool:
            return list(pool.map(send, requests))

    @staticmethod
    def _read(spec: Source, subject: str, got: dict) -> list[Obs]:
        usable = {label: value for label, value in got.items() if value is not None}
        return spec.parse(subject, usable) if usable else []

    def _allowed(self, source: str, kind: str, target: str) -> bool:
        """The scope gate, checked at the moment of each lookup. A refusal is recorded, not hidden."""
        try:
            return scope.authorise(self.case.data, kind, target, followed=self.followed) == target
        except scope.ScopeError as exc:
            self._check(source, kind, target, "refused", str(exc))
            return False

    def source(self, spec: Source, target: str) -> None:
        if not self._allowed(spec.name, spec.kind, target):
            return
        reason = self.why_not(spec, target)
        if reason:
            if reason != "not selected":
                self._check(spec.name, spec.kind, target, "skipped", reason)
            return
        if spec.ipv4_only and ":" in target:
            self._check(spec.name, spec.kind, target, "skipped", "this source covers IPv4 only")
            return
        key = self.held.get(spec.key) if spec.key else None
        control: dict[str, str] = {}
        try:
            if spec.control:
                # Ask about a name nobody has. A site that "finds" it would find anyone.
                made_up = "zz" + secrets.token_hex(6)
                got, control, failures = self._ask(spec, made_up, key, "control")
                if failures:
                    self._check(spec.name, spec.kind, target, "failed", failures[0], control.values())
                    return
                if self._read(spec, made_up, got):
                    self._check(spec.name, spec.kind, target, "unreliable",
                                "it also reported an account for a made-up name, so its answer was not used", control.values())
                    return
            got, evidence, failures = self._ask(spec, target, key, "target")
            observations = self._read(spec, target, got)
        except Unusable as exc:
            self._check(spec.name, spec.kind, target, "failed", str(exc))
            return
        except (AttributeError, KeyError, TypeError, ValueError, IndexError) as exc:
            self._check(spec.name, spec.kind, target, "failed", f"the answer had an unexpected shape ({type(exc).__name__})")
            return
        if not got and failures:
            self._check(spec.name, spec.kind, target, "failed", failures[0], evidence.values())
            return
        self._observe(spec, target, observations, evidence)
        remark = spec.remark(target, got) if spec.remark else ""        # what the answers leave open
        status = "partial" if failures or remark else ("found" if observations else "nothing")
        note = "; ".join(x for x in (*failures[:1], remark) if x)
        self._check(spec.name, spec.kind, target, status, note, [*control.values(), *dict.fromkeys(evidence.values())], len(observations))

    def tool(self, spec: local.LocalTool, target: str) -> None:
        if (self.only is not None and spec.name not in self.only) or not self._allowed(spec.name, spec.kind, target):
            return
        if spec.name in self.skip:
            self._check(spec.name, spec.kind, target, "skipped", LEFT_OUT)
            return
        try:
            if not self.tools:
                raise local.ToolError("external tools are turned off for this run")
            if local.command(spec, target) is None:
                self._check(spec.name, spec.kind, target, "skipped", f"{spec.program} is not installed (optional)")
                return
            with futures.ThreadPoolExecutor(2) as pool:
                made_up = pool.submit(local.run, spec, "zz" + secrets.token_hex(6)) if spec.control else None
                output = local.run(spec, target)
                test = made_up.result() if made_up else ""
        except local.ToolError as exc:
            self._check(spec.name, spec.kind, target, "skipped" if not self.tools else "failed", str(exc))
            return
        evidence = {"output": self.case.save_evidence(spec.name, "output", output.encode("utf-8"), run=self.run_id,
                                                      target=target, cite="", purpose="target")}
        observations, note = spec.parse(target, output), ""
        if spec.control:
            evidence_test = self.case.save_evidence(spec.name, "control", test.encode("utf-8"), run=self.run_id, target="", cite="",
                                                    purpose="control")
            unreliable = {o.detail.get("site") for o in spec.parse(target, test)}
            before = len(observations)
            observations = [o for o in observations if o.detail.get("site") not in unreliable]
            if before != len(observations):
                note = f"{before - len(observations)} matches dropped: those sites also matched a made-up name ({evidence_test})"
        self._observe(spec, target, observations, evidence)
        self._check(spec.name, spec.kind, target, "found" if observations else "nothing", note, evidence.values(), len(observations))

    def phone(self, target: str) -> None:
        if (self.only is not None and "phone-plan" not in self.only) or not self._allowed("phone-plan", "phone", target):
            return
        if "phone-plan" in self.skip:
            self._check("phone-plan", "phone", target, "skipped", LEFT_OUT)
            return
        if not local.phone_available():
            self._check("phone-plan", "phone", target, "skipped", 'needs the optional extra: pip install "hoopoe-osint[phone]"')
            return
        try:
            facts, observations = local.phone(target)
        except Exception as exc:  # the library raises its own parse error type
            self._check("phone-plan", "phone", target, "failed", f"the number could not be read ({type(exc).__name__})")
            return
        evidence = {"facts": self.case.save_evidence("phone-plan", "facts", store.canonical_json(facts), run=self.run_id,
                                                     target=target, cite="", purpose="derived")}
        spec = local.LocalTool("phone-plan", "phone", "Numbering plan", "", (), 0, lambda name, output: [], "numbering-plan", "authoritative")
        self._observe(spec, target, observations, evidence)
        self._check("phone-plan", "phone", target, "found", "", evidence.values(), len(observations))

    # ---- one investigation

    def _batch(self, jobs, then=None) -> None:
        """Run jobs together. `then` adds more as soon as every DNS lookup has finished."""
        with futures.ThreadPoolExecutor(WORKERS) as pool:
            waiting = {pool.submit(*job): getattr(job[1], "name", "") for job in jobs}
            while waiting:
                done, _ = futures.wait(waiting, return_when=futures.FIRST_COMPLETED)
                for job in done:
                    waiting.pop(job)
                    job.result()
                if then and "dns" not in waiting.values():
                    waiting.update({pool.submit(*job): "" for job in then()})
                    then = None

    def _facts(self, fact: str) -> list[dict]:
        return [e for e in self.case.entries if e["type"] == "observation" and e["run"] == self.run_id and e["fact"] == fact]

    def _enrich_cves(self) -> None:
        """Rank possible vulnerabilities with CISA's exploited list and FIRST's exploit forecast."""
        cves = sorted({e["value"] for e in self._facts("vulnerability")})
        if not cves or "cve-priority" in self.skip or (self.only is not None and "cve-priority" not in self.only):
            return
        known, chance, evidence, failures = {}, {}, [], []
        listed, scored = False, set()       # what was really answered: no answer is not "not on the list"
        requests = [("kev", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")]
        requests += [(f"epss{i // 100}", "https://api.first.org/data/v1/epss?cve=" + ",".join(cves[i:i + 100]))
                     for i in range(0, min(len(cves), 500), 100)]
        for label, url in requests:
            try:
                code, body = self.fetch(url, {}, redirects=False)
                data = json.loads(body) if code == 200 else None
            except (net.NetError, ValueError):
                data = None
            if data is None or not holds(data, "vulnerabilities[]" if label == "kev" else "data[]"):
                failures.append(f"{label} did not answer")
                continue
            if label == "kev":      # keep only the entries that matter here, not the whole catalogue
                data = {"catalogVersion": data.get("catalogVersion"),
                        "vulnerabilities": [v for v in rows(data.get("vulnerabilities")) if v.get("cveID") in cves]}
                known, listed = {v["cveID"]: v for v in data["vulnerabilities"]}, True
            else:
                scored.update(url.partition("cve=")[2].split(","))
                chance.update({r.get("cve"): r.get("epss") for r in rows(data.get("data"))})
            evidence.append(self.case.save_evidence("cve-priority", label, store.canonical_json(data), run=self.run_id,
                                                    target="", cite="https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                                                    purpose="derived"))
        for cve in cves:
            entry = known.get(cve) or {}
            score = str(chance.get(cve) or "")
            self.case.log("cve", {"run": self.run_id, "cve": cve, "exploited": cve in known if listed else None, "forecast": cve in scored, "name": text(entry.get("vulnerabilityName", ""), 160),
                                  "chance": float(score) if re.fullmatch(r"[01](\.\d+)?", score) else None, "evidence": evidence})
        self._check("cve-priority", "host", "", "partial" if failures else "found", "; ".join(failures), evidence, len(cves))

    def run(self) -> int:
        """Collect everything for the case. Returns the run number."""
        data = self.case.data
        started = self.case.log("run", lambda entries: {      # numbered under the lock, so two programs never share a run
            "run": 1 + max((e["run"] for e in entries if e["type"] == "run"), default=0), "hoopoe": __version__, "tools": self.tools,
            "only": sorted(self.only) if self.only else None})
        self.run_id = started["run"]
        jobs: list[tuple] = []
        for item in data["targets"]:
            kind, value = item["kind"], item["value"]
            if kind == "host" and self.public_only and not scope.ipaddress.ip_address(value).is_global:
                self._check("all host sources", "host", value, "refused", "private and reserved addresses are never sent to a third party")
                continue
            jobs += [(self.source, spec, value) for spec in for_kind(kind)]
            jobs += [(self.tool, spec, value) for spec in local.TOOLS.values() if spec.kind == kind]
            if kind == "phone":
                jobs.append((self.phone, value))
        self.progress(f"Checking {len(data['targets'])} target{'' if len(data['targets']) == 1 else 's'}")
        self._batch(jobs, then=self._follow if data["follow_dns"] else None)
        self._enrich_cves()
        self.case.log("run_end", {"run": self.run_id})
        return self.run_id

    def _follow(self) -> list:
        """Once DNS has answered: look up the IP addresses that in-scope domains point to."""
        data = self.case.data
        named = {i["value"] for i in data["targets"] if i["kind"] == "host"}
        addresses = sorted({e["value"] for e in self._facts("ip")} - named,
                           key=lambda a: (":" in a, a))
        if self.public_only:
            addresses = [a for a in addresses if scope.ipaddress.ip_address(a).is_global]
        self.followed = frozenset(addresses[:scope.MAX_FOLLOWED_HOSTS])
        if self.followed:
            self.case.log("follow", {"run": self.run_id, "hosts": sorted(self.followed), "not_followed": addresses[scope.MAX_FOLLOWED_HOSTS:]})
            self.progress(f"Following {len(self.followed)} IP address(es) these domains point to")
        return [(self.source, spec, a) for a in sorted(self.followed) for spec in for_kind("host")]


def plan(case: dict, held: dict[str, str]) -> list[dict]:
    """What a run would do, without doing any of it."""
    result = []
    for item in case["targets"]:
        specs: list[Source | local.LocalTool] = [*for_kind(item["kind"]), *(t for t in local.TOOLS.values() if t.kind == item["kind"])]
        for spec in specs:
            blocked = None
            if not isinstance(spec, Source):
                pass
            elif case["commercial"] and spec.terms in ("non-commercial", "paid") and spec.licence_name not in case["licensed"]:
                blocked = "terms"
            elif spec.key and spec.key_required and spec.key not in held:
                blocked = "no key"
            elif spec.unsuitable and spec.unsuitable(item["value"]):
                blocked = "not suitable"
            result.append({"target": item["value"], "source": spec.name, "title": spec.title, "skipped": blocked,
                           **({"asks_dns_about": list(lookalike.variants(item["value"]))} if spec.name == "lookalikes" and not blocked else {})})
    return result


__all__ = ["SOURCES", "Req", "Runner", "plan", "scrub"]
