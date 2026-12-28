"""An answer that makes no sense must never read as "found" or as "nothing found"."""

import json
import unittest

from helpers import KEYS, SAMPLE, TempCase, answer, investigate
from hoopoe_osint import analyse, cli, report
from hoopoe_osint.sources import SOURCES, holds

GARBLED = (b"{}", b'{"error":"invalid"}', b'{"message":"maintenance","data":null}', b"null", b'"ok"', b"<html><title>Down for maintenance</title></html>", b"")


class Garbled(TempCase):
    def test_no_source_reads_a_garbled_answer_as_a_result(self):
        for i, body in enumerate(GARBLED):
            targets = [(kind, value) for kind, value in SAMPLE.items() if kind != "phone"]
            case = self.case(*targets, case_id=f"garbled-{i}", follow_dns=False)
            self.run_case(case, answer(body), set(SOURCES), held=KEYS)
            wrong = {c["source"]: (c["status"], c["note"]) for c in self.checks(case) if c["status"] in ("found", "nothing", "partial")}
            nobody = wrong.pop("user-hackernews")[0] if body == b"null" else None       # how Hacker News says "nobody"
            self.assertEqual((wrong, self.facts(case)), ({}, []), body)
            self.assertIn("No source answered" if nobody is None else "did not answer fully", report.bottom_line(analyse.analyse(case)))

    def test_an_account_must_be_the_one_we_asked_about(self):
        def fetch(url, headers=None, **k):
            return (200, body) if url.endswith("/sample_name") else (404, b"{}")
        for body, status in ((b"{}", "failed"), (b'{"login":"someone_else"}', "failed"), (b'{"login":"Sample_Name"}', "found")):
            case = self.run_case(self.case(("username", "sample_name"), case_id="who-" + status + str(len(body))), fetch, "user-github")
            self.assertEqual((self.checks(case)[0]["status"], len(self.facts(case))), (status, int(status == "found")), body)

    def test_what_a_real_answer_holds(self):
        for value, needs, wanted in (([], "[]", True), ({}, "[]", False), ({"a": {"b": []}}, "a.b[]", True), ({"a": None}, "a.b[]", False), ({"a": 0}, "a", True),
                                     (None, "", False), (None, "null", True), ({}, "", True)):
            self.assertEqual(holds(value, needs), wanted, (value, needs))


class Headline(TempCase):
    def line(self, *statuses):
        case = self.case(case_id=f"line-{'-'.join(statuses) or 'none'}")
        case.log("run", {"run": 1})
        for i, status in enumerate(statuses):
            case.log("check", {"run": 1, "source": f"s{i}", "kind": "domain", "target": "example.com", "status": status, "note": "", "evidence": [], "found": 0})
        case.log("run_end", {"run": 1})
        return report.bottom_line(analyse.analyse(case))

    def test_silence_is_not_good_news(self):
        self.assertIn("No source answered", self.line("failed", "unreliable"))
        self.assertIn("No source was asked", self.line("skipped"))
        self.assertEqual(self.line("nothing", "failed", "skipped"), "The sources that answered held nothing to report. 1 of 2 checks did not answer fully.")
        self.assertEqual(self.line("nothing", "found"), "The sources that answered held nothing to report.")

    def test_an_alert_does_not_stay_quiet_when_nothing_answered(self):
        import contextlib
        import io
        from unittest import mock
        case = self.case(case_id="watch")
        for code, body, wanted, words in ((500, "", 2, "no source answered"), (200, [], 0, "nothing new")):
            out = io.StringIO()
            with mock.patch.dict("os.environ", {"HOOPOE_HOME": str(self.root)}), mock.patch.object(investigate.net, "get", answer(body, code)), \
                    mock.patch.object(investigate.Runner.__init__, "__kwdefaults__", {**investigate.Runner.__init__.__kwdefaults__, "fetch": answer(body, code)}), \
                    mock.patch.object(investigate.keystore, "load", return_value={}), contextlib.redirect_stdout(out):
                self.assertEqual(cli.main(["run", case.folder.name, "--quiet", "--only", "certspotter", "--alert", "low"]), wanted)
            self.assertIn(words, out.getvalue())


class Ranking(TempCase):
    """A list that did not answer has not said that a vulnerability is harmless."""

    def rank(self, kev, epss, name):
        case = self.case(("host", "8.8.8.8"), case_id=name)
        case.log("run", {"run": 1})
        case.log("observation", {"run": 1, "kind": "host", "target": "8.8.8.8", "fact": "vulnerability", "value": "CVE-2026-99999", "detail": {}, "state": "possible", "when": None,
                                 "source": "internetdb", "grade": "aggregator", "origins": ["shodan"], "evidence": ["E0001"]})
        runner = investigate.Runner(case, held={}, tools=False, fetch=lambda url, headers=None, **k: kev if "cisa.gov" in url else epss)
        runner.run_id = 1
        runner._enrich_cves()
        entry = next(e for e in case.entries if e["type"] == "cve")
        f = analyse.analyse(case)["findings"][0]
        return entry["exploited"], entry["forecast"], f["severity"], "did not all answer" in f["why"]

    def test_unknown_is_not_low(self):
        def ok(value):
            return 200, json.dumps(value).encode()
        none, listed, down = ok({"vulnerabilities": []}), ok({"vulnerabilities": [{"cveID": "CVE-2026-99999"}]}), (503, b"")
        scored = ok({"data": [{"cve": "CVE-2026-99999", "epss": "0.01"}]})
        self.assertEqual(self.rank(none, scored, "both"), (False, True, "low", False))
        self.assertEqual(self.rank(listed, scored, "used"), (True, True, "high", False))
        self.assertEqual(self.rank(down, down, "neither"), (None, False, "medium", True))
        self.assertEqual(self.rank(down, scored, "no-kev"), (None, True, "medium", True))
        self.assertEqual(self.rank(none, down, "no-epss"), (False, False, "medium", True))
        self.assertEqual(self.rank(ok({"error": "x"}), scored, "garbled"), (None, True, "medium", True))


if __name__ == "__main__":
    unittest.main()
