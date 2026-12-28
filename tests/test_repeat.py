"""Running a case again: what counts as new, when an old decision still holds, and what other tools receive."""

import io
import json
import os
import subprocess
import unittest
from unittest import mock

from helpers import TempCase, answer, investigate, scope, store
from hoopoe_osint import analyse, cli, demo, keys, local, mcp, report, stix


class Repeat(TempCase):
    def setUp(self):
        super().setUp()
        self.host = self.case(("host", "8.8.8.8"), case_id="host-case")

    def ports(self, *ports, code=200):
        self.run_case(self.host, answer({"ports": list(ports)}, code), "internetdb")
        result = analyse.analyse(self.host)
        return result, {f["rule"]: f for f in result["findings"]}.get("risky-ports")

    def judge(self, finding, verdict="dismissed"):
        self.host.log("judgement", {"finding": finding["id"], "verdict": verdict, "by": "A", "reason": "Test box", "severity": finding["severity"], "items": finding["items"]})

    def test_only_real_news_is_new(self):
        self.assertTrue(self.ports(3306)[1]["new"])
        self.assertFalse(self.ports(3306)[1]["new"])
        found = self.ports(3306, 6379)[1]
        self.assertEqual((found["new"], found["added"]), (True, ["port 6379"]))
        self.assertFalse(self.ports(3306)[1]["new"])

    def test_a_failed_source_does_not_make_old_news_new(self):
        self.ports(3306)
        self.ports(code=500)
        self.assertFalse(self.ports(3306)[1]["new"])
        self.ports(80)      # answered, and the port was closed
        self.assertTrue(self.ports(3306)[1]["new"])

    def test_a_dismissal_does_not_hide_something_added_later(self):
        self.judge(self.ports(3306)[1])
        result, found = self.ports(3306)
        self.assertEqual((found["judgement"]["verdict"], found["reopened"]), ("dismissed", None))
        self.assertNotIn("sensitive", report.bottom_line(result))
        result, found = self.ports(3306, 6379)
        self.assertEqual((found["judgement"], found["reopened"]["grown"]), (None, ["port 6379"]))
        self.assertIn("2 sensitive services", report.bottom_line(result))
        report.write(self.host, result)
        for name in ("report.html", "report.md"):
            self.assertIn("Open again because it now also covers port 6379", (self.host.folder / name).read_text(encoding="utf-8"))

    def test_a_dismissal_does_not_cover_a_worse_problem(self):
        self.judge(self.ports(21)[1])           # FTP is low
        found = self.ports(21, 23)[1]
        self.assertIsNone(found["judgement"])
        self.judge(found)
        found["severity"] = "high"
        analyse._apply_judgements([found], self.host.entries)
        self.assertIsNone(found["judgement"])

    def score(self, run, value, fact="abuse"):
        self.host.log("run", {"run": run})
        detail = {"score": value} if fact == "abuse" else {"malicious": value, "vendors": 92}
        self.host.log("observation", {"run": run, "kind": "host", "target": "8.8.8.8", "fact": fact, "value": f"score {value}", "detail": detail, "state": "observed", "when": None,
                                      "source": "abuseipdb", "grade": "community", "origins": ["abuseipdb"], "evidence": ["E0001"]})
        self.host.log("check", {"run": run, "source": "abuseipdb", "kind": "host", "target": "8.8.8.8", "status": "found", "note": "", "evidence": [], "found": 1})
        return analyse.analyse(self.host)["findings"][0]

    def test_a_dismissal_does_not_hide_a_higher_score(self):
        for fact, first, close, high in (("abuse", 80, 85, 100), ("reputation", 6, 8, 30)):
            with self.subTest(fact=fact):
                self.host = self.case(("host", "8.8.8.8"), case_id=f"score-{fact}")
                f = self.score(1, first, fact)
                self.host.log("judgement", {"finding": f["id"], "verdict": "dismissed", "by": "A", "reason": "Known", "severity": f["severity"], "items": f["items"], "measure": f["measure"]})
                f = self.score(2, close, fact)
                self.assertEqual((f["judgement"]["verdict"], f["new"]), ("dismissed", False))
                f = self.score(3, high, fact)
                self.assertEqual((f["judgement"], f["new"], f["added"]), (None, True, [f"now {high}, was {close}"]))
                self.assertIn(f"its score rose from {first} to {high}", report._reopened(f))

    def test_decisions_from_version_1_0_still_count(self):
        found = self.ports(3306)[1]
        self.host.log("judgement", {"finding": found["id"], "verdict": "confirmed", "by": "A", "reason": "Seen"})
        self.assertEqual(analyse.analyse(self.host)["findings"][0]["judgement"]["verdict"], "confirmed")

    def test_an_unfinished_run_says_so(self):
        case = self.case(case_id="stopped")
        case.log("run", {"run": 1})
        report.write(case, analyse.analyse(case))
        for name in ("report.html", "report.md"):
            self.assertIn(report.UNFINISHED, (case.folder / name).read_text(encoding="utf-8"))
        self.assertNotIn(report.UNFINISHED, report.bottom_line(self.ports(3306)[0]))


class Dns(TempCase):
    def test_a_dns_server_error_is_not_a_missing_record(self):
        for status in (2, 5, None):
            case = self.run_case(self.case(case_id=f"dns-{status}"), answer({"Status": status}), "dns")
            self.assertEqual((self.facts(case), self.checks(case)[0]["status"]), ([], "failed"))
            self.assertEqual(analyse.analyse(case)["findings"], [])
        case = self.run_case(self.case(("host", "8.8.8.8"), case_id="ptr"), answer({"Status": 2}), "reverse-dns")
        self.assertEqual(self.checks(case)[0]["status"], "failed")

    def test_one_failed_lookup_leaves_the_others_standing(self):
        def fetch(url, headers=None, **k):
            return 200, b'{"Status":2}' if "_dmarc." in url else b'{"Status":0,"Answer":[{"type":15,"data":"10 mx.example.com."}]}'
        case = self.run_case(self.case(), fetch, "dns")
        self.assertEqual(self.checks(case)[0]["status"], "partial")
        self.assertTrue(self.facts(case, "mail.server"))
        self.assertFalse(self.facts(case, "mail.dmarc"))


class Origins(TempCase):
    def confidence(self, via):
        case = self.case(case_id="via-" + "-".join(via))
        line = json.dumps({"host": "a.example.com", "sources": via}).encode()
        with mock.patch.object(local.shutil, "which", return_value="/bin/subfinder"), \
                mock.patch.object(local.subprocess, "run", lambda argv, **k: subprocess.CompletedProcess(argv, 0, line, b"")):
            investigate.Runner(case, held={}, fetch=answer([{"name_value": "a.example.com"}]), only={"crtsh", "subfinder"}).run()
        return next(f for f in analyse.merge(case.entries, 1) if f["value"] == "a.example.com")["confidence"]

    def test_subfinder_repeating_a_dataset_is_not_a_second_opinion(self):
        self.assertEqual(self.confidence(["crtsh"]), "Medium")
        self.assertEqual(self.confidence(["crtsh", "digitorus"]), "Medium")
        self.assertEqual(self.confidence(["somethingnew"]), "Medium")       # does not say where its data comes from
        self.assertEqual(self.confidence(["commoncrawl"]), "High")


class Stix(TempCase):
    def bundle(self, case, tlp="AMBER"):
        return stix.bundle(analyse.analyse(case), tlp=tlp)

    def test_shape_and_references(self):
        case = demo.build(self.root)
        done = self.bundle(case, "GREEN")
        items = {o["id"]: o for o in done["objects"]}
        self.assertEqual(len(items), len(done["objects"]))
        for o in done["objects"]:
            self.assertRegex(o["id"], rf"^{o['type']}--[0-9a-f]{{8}}-[0-9a-f]{{4}}-5[0-9a-f]{{3}}-[89ab][0-9a-f]{{3}}-[0-9a-f]{{12}}$" if o["type"] != "marking-definition" else "^marking-definition--")
            for field in ("source_ref", "target_ref", "created_by_ref"):
                self.assertTrue(field not in o or o[field] in items)
            self.assertFalse(set(o.get("object_refs", []) + o.get("object_marking_refs", [])) - set(items))
            self.assertIn(o["type"], {"marking-definition", "identity"} if "object_marking_refs" not in o else {o["type"]})
        kinds = {o["type"] for o in done["objects"]}
        self.assertTrue({"domain-name", "ipv4-addr", "email-addr", "user-account", "vulnerability", "relationship", "note", "report"} <= kinds)

    def test_standard_identifier(self):
        # Taken from the official OASIS stix2 library. Every tool must work out the same identifier.
        self.assertEqual(stix._observable("host", "198.51.100.3")["id"], "ipv4-addr--28bb3599-77cd-5a82-a950-b5bc3caf07c4")

    def test_the_same_case_gives_the_same_bundle_and_a_dismissed_finding_is_left_out(self):
        case = demo.build(self.root)
        before = self.bundle(case)
        self.assertEqual(before, self.bundle(case))
        first = analyse.analyse(case)["findings"][0]
        case.log("judgement", {"finding": first["id"], "verdict": "dismissed", "by": "A", "reason": "Closed", "severity": first["severity"], "items": first["items"]},
                 at=scope.stamp(scope.now() + scope.dt.timedelta(minutes=5)))
        after = self.bundle(case)
        notes = lambda b: {o["abstract"] for o in b["objects"] if o["type"] == "note"}
        self.assertEqual(notes(before) - notes(after), {first["title"]})
        self.assertNotEqual(*({o["modified"] for o in b["objects"] if o["type"] == "report"}.pop() for b in (before, after)))

    def test_phone_numbers_stay_out(self):
        case = self.run_case(self.case(("phone", "+61255501234"), ("domain", "example.com")), answer({"Status": 0}), {"dns", "phone-plan"})
        self.assertNotIn("61255501234", json.dumps(self.bundle(case)))


class Commands(TempCase):
    def run_cli(self, *args, fetch=None):
        out = io.StringIO()
        runner = investigate.Runner
        with mock.patch.dict(os.environ, {"HOOPOE_HOME": str(self.root)}), mock.patch("sys.stdout", out), mock.patch("sys.stderr", out), \
                mock.patch("sys.stdin", io.StringIO("")), mock.patch.object(keys, "load", return_value={}), \
                mock.patch.object(investigate, "Runner", lambda case, **k: runner(case, fetch=fetch, **k)):
            return cli.main(list(args)), out.getvalue()

    def test_alert_exit_codes(self):
        self.case(("host", "8.8.8.8"), case_id="watch")
        ask = lambda level, *ports: self.run_cli("run", "watch", "--quiet", "--only", "internetdb", "--alert", level, fetch=answer({"ports": list(ports)}))
        self.assertEqual(ask("medium", 3306)[0], 3)
        self.assertEqual(ask("medium", 3306)[0], 0)
        code, words = ask("medium", 3306, 6379)
        self.assertEqual(code, 3)
        self.assertIn("added port 6379", words)
        self.assertEqual(ask("high", 3306, 6379, 21)[0], 3)
        self.assertEqual(self.run_cli("run", "watch", "--quiet", "--only", "internetdb", fetch=answer({"ports": [2375]}))[0], 0)

    def test_a_low_finding_does_not_trip_a_high_alert(self):
        self.case(("host", "8.8.8.8"), case_id="watch")
        self.assertEqual(self.run_cli("run", "watch", "--quiet", "--only", "internetdb", "--alert", "high", fetch=answer({"ports": [21]}))[0], 0)

    def test_judging_saves_what_the_person_saw(self):
        case = self.run_case(self.case(("host", "8.8.8.8"), case_id="watch"), answer({"ports": [3306]}), "internetdb")
        finding = analyse.analyse(case)["findings"][0]
        self.assertEqual(self.run_cli("judge", "watch", finding["id"], "dismissed", "--by", "A", "--reason", "Test box")[0], 0)
        saved = store.Case(case.folder).entries[-1]
        self.assertEqual((saved["items"], saved["severity"]), (["port 3306"], "high"))

    def test_delete_due_removes_only_what_is_due(self):
        old = scope.now() - scope.dt.timedelta(days=200)
        for name, created in (("old-case", old), ("new-case", scope.now()), ("closed-case", scope.now() - scope.dt.timedelta(days=60))):
            store.Case.create(scope.new_case([("domain", "example.com")], purpose="Old work", authority="Test", accountable="Tester", created=created, case_id=name), self.root)
        (self.root / "broken").mkdir()
        (self.root / "broken" / "case.json").write_text("{}")
        self.assertEqual(self.run_cli("delete", "--due")[0], 1)
        self.assertTrue((self.root / "old-case").exists())
        self.assertEqual(self.run_cli("delete", "--due", "--yes")[0], 0)
        self.assertEqual({p.name for p in self.root.iterdir()}, {"new-case", "closed-case", "broken"})
        self.assertIn("No case is due", self.run_cli("delete", "--due", "--yes")[1])
        self.assertEqual(self.run_cli("delete", "--yes")[0], 2)
        self.assertEqual(self.run_cli("delete", "new-case", "--due", "--yes")[0], 2)
        self.assertTrue((self.root / "new-case").exists())

    def test_the_assistant_keeps_the_made_up_label_and_survives_a_crash(self):
        case = demo.build(self.root)
        ask = lambda name: mcp.handle({"id": 1, "method": "tools/call", "params": {"name": name, "arguments": {"case": "last"}}})["result"]
        with mock.patch.dict(os.environ, {"HOOPOE_HOME": str(self.root)}):
            self.assertFalse(ask("hoopoe_report")["isError"])
            self.assertIn("Made-up sample data", (case.folder / "report.html").read_text(encoding="utf-8"))
            with mock.patch.object(analyse, "analyse", side_effect=KeyError("secret")):
                reply = ask("hoopoe_findings")
        self.assertTrue(reply["isError"])
        self.assertNotIn("secret", reply["content"][0]["text"])


if __name__ == "__main__":
    unittest.main()
