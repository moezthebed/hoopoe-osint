import json
from pathlib import Path
import subprocess
import sys
import threading
import unittest
from unittest import mock

from helpers import TempCase, answer, investigate, store
from hoopoe_osint import analyse, demo, report


class Verify(TempCase):
    def setUp(self):
        super().setUp()
        self.made = demo.build(self.root)
        self.done = demo.write(self.made)
        self.folder = self.made.folder

    def problems(self, seal=None):
        result = store.verify(self.folder, seal)
        self.assertEqual(result["ok"], not result["problems"])
        return " ".join(result["problems"])

    def test_untouched_case_passes_with_its_seal(self):
        self.assertEqual(self.problems(self.done["seal"]), "")
        self.assertGreater(store.verify(self.folder)["evidence_checked"], 40)

    def test_changed_evidence(self):
        path = next((self.folder / "evidence").iterdir())
        path.write_bytes(path.read_bytes() + b" ")
        self.assertIn("was changed", self.problems())

    def test_missing_and_added_evidence(self):
        path = next((self.folder / "evidence").iterdir())
        path.rename(path.with_name("E9999-planted.txt"))
        self.assertIn("is missing", self.problems())
        self.assertIn("not in the log", self.problems())

    def test_changed_report_and_case(self):
        page = self.folder / "report.html"
        page.write_bytes(page.read_bytes().replace(b"High", b"Low", 1))
        self.assertIn("report.html was changed", self.problems())
        case = self.folder / "case.json"
        case.write_bytes(case.read_bytes().replace(b"Demo analyst", b"Someone else"))
        self.assertIn("case.json does not match", self.problems())
        with self.assertRaises(store.StoreError):
            store.Case(self.folder)

    def test_edited_removed_or_reordered_entries(self):
        log = self.folder / "log.jsonl"
        lines = log.read_bytes().splitlines(keepends=True)
        for changed in (lines[:5] + [lines[5].replace(b'"n":6', b'"n":6,"x":1')] + lines[6:], lines[:5] + lines[6:], lines[:5] + [lines[6], lines[5]] + lines[7:]):
            log.write_bytes(b"".join(changed))
            self.assertIn("entry 6 was changed", self.problems())

    def test_cutting_the_end_is_caught_by_the_seal(self):
        log = self.folder / "log.jsonl"
        log.write_bytes(b"".join(log.read_bytes().splitlines(keepends=True)[:-3]))
        self.assertIn("seal you gave", self.problems(self.done["seal"]))

    def test_rewritten_history_does_not_match_the_seal(self):
        entries, _ = store.read_log(self.folder)
        previous, out = store.START, b""
        for e in entries:
            fields = {k: v for k, v in e.items() if k not in ("n", "type", "at", "prev", "hash")}
            line = store._entry_line(previous, e["n"], e["type"], {**fields, "note": "rewritten"}, e["at"])
            previous, out = json.loads(line)["hash"], out + line
        (self.folder / "log.jsonl").write_bytes(out)
        self.assertNotIn("entry", store.read_log(self.folder)[1])
        self.assertIn("seal you gave", self.problems(self.done["seal"]))

    def test_a_replaced_report_does_not_pass_with_the_old_seal(self):
        page = self.folder / "report.html"
        page.write_bytes(b"FORGED REPORT")
        last = [e for e in self.made.entries if e["type"] == "report"][-1]
        self.made.log("report", {"run": 1, "files": {**last["files"], "report.html": store.sha256(b"FORGED REPORT")}, "tlp": "CLEAR", "reviewed_by": "Someone"})
        self.assertEqual(self.problems(), "")       # the files do match their own log
        self.assertIn("cannot vouch for the report", self.problems(self.done["seal"]))
        self.assertFalse(store.verify(self.folder, self.done["seal"])["seal_covers_report"])

    def test_the_seal_inside_the_report_covers_only_the_evidence(self):
        inside = json.loads((self.folder / "report.json").read_bytes())["evidence_seal"]
        self.assertNotEqual(inside, self.done["seal"])
        self.assertIn("cannot vouch for the report", self.problems(inside))
        self.assertNotIn(self.done["seal"], (self.folder / "report.html").read_text(encoding="utf-8"))
        self.made.log("judgement", {"finding": "F-000000", "verdict": "confirmed", "by": "A", "reason": "Seen"})
        self.assertEqual(self.problems(self.done["seal"]), "")      # a later note does not touch the report

    def test_log_paths_cannot_leave_the_folder(self):
        self.made.log("evidence", {"evidence": "E9998", "file": "../../secret.txt", "sha256": "0" * 64})
        self.assertIn("E9998 is missing", self.problems())

    def test_delete_refuses_a_folder_with_other_files(self):
        (self.folder / "holiday.jpg").write_bytes(b"x")
        with self.assertRaises(store.StoreError):
            store.delete(self.folder)
        (self.folder / "holiday.jpg").unlink()
        store.delete(self.folder)
        self.assertFalse(self.folder.exists())

    def test_find_uses_names_and_last(self):
        self.assertEqual(store.find("last", self.root), self.folder)
        self.assertEqual(store.find(self.folder.name, self.root), self.folder)
        with self.assertRaises(store.StoreError):
            store.find("nope", self.root)
        with mock.patch.dict("os.environ", {"HOOPOE_HOME": str(self.root)}):
            self.assertEqual(store.home(), self.root.resolve())


class TwoPrograms(TempCase):
    """The command line and an assistant can have the same case open."""

    def test_two_copies_of_one_case_take_turns(self):
        a = self.case()
        b = store.Case(a.folder)
        for case in (a, b, b, a):
            case.log("check", {"status": "nothing"})
        a.save_evidence("one", "x", b"1"), b.save_evidence("two", "x", b"2")
        self.assertEqual([e["n"] for e in a.entries], list(range(1, len(a.entries) + 1)))
        self.assertEqual(store.read_log(a.folder)[1], [])
        self.assertEqual({p.name[:5] for p in (a.folder / "evidence").iterdir()}, {"E0001", "E0002"})
        self.assertTrue(store.verify(a.folder)["ok"])

    def test_two_programs_and_several_threads(self):
        folder, source = self.case().folder, str(Path(store.__file__).resolve().parents[1])
        code = ("import sys; sys.path.insert(0, sys.argv[1])\nfrom hoopoe_osint import store\nfrom pathlib import Path\ncase = store.Case(Path(sys.argv[2]))\n"
                "for i in range(15): case.save_evidence(sys.argv[3], 'x', b'x'); case.log('check', {'i': i})")
        jobs = [subprocess.Popen([sys.executable, "-c", code, source, str(folder), f"p{i}"], stderr=subprocess.PIPE) for i in range(3)]
        case = store.Case(folder)
        threads = [threading.Thread(target=lambda: [case.log("check", {"i": i}) for i in range(10)]) for _ in range(3)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        for job in jobs:
            self.assertEqual((job.wait(60), job.stderr.read()), (0, b""))
            job.stderr.close()
        result = store.verify(folder)
        self.assertEqual((result["problems"], result["entries"], result["evidence_checked"]), ([], 1 + 3 * 30 + 30, 45))

    def test_two_runs_never_share_a_number(self):
        a = self.case()
        b = store.Case(a.folder)
        fetch = answer({"ports": []})
        first, second = (investigate.Runner(c, held={}, fetch=fetch, tools=False, only={"dns"}) for c in (a, b))
        self.assertEqual((first.run(), second.run()), (1, 2))

    def test_a_busy_or_damaged_log_is_reported(self):
        a = self.case()
        b = store.Case(a.folder)
        with mock.patch.object(store, "LOCK_WAIT", 0.05), a._writing(), self.assertRaisesRegex(store.StoreError, "still writing"):
            b.log("check", {})
        a.log("check", {})
        log = a.folder / "log.jsonl"
        log.write_bytes(log.read_bytes().replace(b'"type":"check"', b'"type":"other"'))
        with self.assertRaisesRegex(store.StoreError, "damaged while it was open"):
            b.log("check", {})
        log.write_bytes(b"")
        with self.assertRaisesRegex(store.StoreError, "entries were removed"):
            a.log("check", {})

    def test_reports_written_together_stay_whole(self):
        case = demo.build(self.root)
        other = store.Case(case.folder)
        threads = [threading.Thread(target=lambda c=c: report.write(c, analyse.analyse(c))) for c in (case, other)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(store.verify(case.folder)["problems"], [])


if __name__ == "__main__":
    unittest.main()
