import json
import unittest
from unittest import mock

from helpers import TempCase, store
from hoopoe_osint import demo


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


if __name__ == "__main__":
    unittest.main()
