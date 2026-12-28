import datetime as dt
import json
import unittest

from helpers import TempCase, answer, case_data, scope, store


class Targets(unittest.TestCase):
    def test_standard_forms(self):
        for kind, given, wanted in (("domain", "Example.COM.", "example.com"), ("domain", "bücher.example", "xn--bcher-kva.example"), ("host", "2001:0db8::1", "2001:db8::1"),
                                    ("email", "A.b+c@Example.com", "A.b+c@example.com"), ("username", "@Some.Name", "Some.Name"), ("phone", "+61 (2) 5550-1234", "+61255501234")):
            self.assertEqual(scope.canonical(kind, given), wanted)

    def test_bad_values(self):
        for kind, value in (("domain", "*.example.com"), ("domain", "example"), ("domain", "a..com"), ("domain", "1.2.3.4"), ("domain", "x.com; rm -rf"), ("domain", "x.com/path"),
                            ("host", "10.0.0.0/8"), ("host", "fe80::1%eth0"), ("email", "a b@example.com"), ("email", "a@b"), ("username", "-rf"), ("username", "a/../b"), ("username", "a..b"),
                            ("phone", "0255501234"), ("other", "x"), ("domain", ""), ("domain", None)):
            with self.subTest(value=value), self.assertRaises(scope.ScopeError):
                scope.canonical(kind, value)

    def test_a_name_with_two_readings_is_refused(self):
        for value in ("faß.example", "βόλος.example", "FAẞ.example", "a\u200db.example", "\uff45xample.com", "xn--fa-hia.example"):
            with self.subTest(value=value):
                if value.startswith("xn--"):
                    self.assertEqual(scope.canonical("domain", value), value)
                    continue
                for kind, given in (("domain", value), ("email", "a@" + value)):
                    with self.assertRaises(scope.ScopeError) as caught:
                        scope.canonical(kind, given)
                    self.assertIn("xn--", str(caught.exception))
        for value, wanted in (("Bücher.example", "xn--bcher-kva.example"), ("bu\u0308cher.example", "xn--bcher-kva.example"), ("日本語.example", "xn--wgv71a119e.example")):
            self.assertEqual(scope.canonical("domain", value), wanted)

    def test_detect(self):
        for value, kind in (("example.com", "domain"), ("8.8.8.8", "host"), ("a@example.com", "email"), ("@name", "username"), ("name", "username"), ("+61255501234", "phone")):
            self.assertEqual(scope.detect(value)[0], kind)

    def test_plain_english(self):
        found = scope.extract("Please check https://shop.example.com/a?b=c, example.org and mail bob@example.net. Is username kestrel_1 or @other the same? IP 8.8.8.8, phone +61 2 5550 1234.")
        self.assertEqual(sorted(found), sorted([("domain", "shop.example.com"), ("domain", "example.org"), ("email", "bob@example.net"), ("username", "kestrel_1"),
                                                ("username", "other"), ("host", "8.8.8.8"), ("phone", "+61255501234")]))
        self.assertEqual(scope.extract("tell me about my neighbour"), [])


class Cases(TempCase):
    def test_people_need_a_basis(self):
        for kind, value in (("email", "a@example.com"), ("username", "name"), ("phone", "+61255501234")):
            with self.assertRaises(scope.ScopeError):
                case_data((kind, value), person_basis=None)
        case_data(("domain", "example.com"), person_basis=None)

    def test_required_words_and_unknown_fields(self):
        for field in ("purpose", "authority", "accountable"):
            with self.assertRaises(scope.ScopeError):
                case_data(**{field: " "})
        for change in ({"extra": 1}, {"schema_version": 2}, {"follow_dns": "yes"}, {"case_id": "../x"}, {"targets": []}, {"targets": [{"kind": "domain", "value": "EXAMPLE.com"}]}):
            with self.subTest(change=change), self.assertRaises(scope.ScopeError):
                scope.check_case({**case_data(), **change})

    def test_expired_case_cannot_be_opened_or_used(self):
        old = scope.now() - dt.timedelta(days=60)
        case = store.Case.create(case_data(days=30, created=old), self.root)
        with self.assertRaises(scope.ScopeError):
            store.Case(case.folder)
        self.run_case(case, answer({}), only="dns")
        self.assertEqual([c["status"] for c in self.checks(case, "dns")], ["refused"])

    def test_repeated_field_is_refused(self):
        path = self.root / "case.json"
        path.write_text(json.dumps(case_data())[:-1] + ', "commercial": true}', encoding="utf-8")
        with self.assertRaises(scope.ScopeError):
            scope.load_case(path)

    def test_only_exact_targets_and_followed_addresses(self):
        data = case_data(("domain", "example.com"))
        scope.authorise(data, "domain", "example.com")
        for kind, value in (("domain", "www.example.com"), ("domain", "notexample.com"), ("host", "8.8.8.8"), ("username", "example.com")):
            with self.assertRaises(scope.ScopeError):
                scope.authorise(data, kind, value)
        scope.authorise(data, "host", "8.8.8.8", followed=frozenset({"8.8.8.8"}))
        with self.assertRaises(scope.ScopeError):
            scope.authorise({**data, "follow_dns": False}, "host", "8.8.8.8", followed=frozenset({"8.8.8.8"}))

    def test_personal_identifiers_stay_out_of_folder_names(self):
        self.assertNotIn("someone", case_data(("email", "someone@example.com"))["case_id"])


if __name__ == "__main__":
    unittest.main()
