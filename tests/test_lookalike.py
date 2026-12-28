"""Similar names: which ones are asked about, and what the answers do and do not show."""

import json
import re
import unittest
import urllib.parse

from helpers import TempCase
from hoopoe_osint import analyse, investigate, lookalike, net, report, stix


def dns(names=(), *, broken=(), broken_endings=(), open_endings=(), dead=False):
    """A fake DNS service. `names` maps a name to its mail servers; everything else does not exist."""
    names, asked = dict(names), []

    def fetch(url, headers=None, *, redirects=False, timeout=0):
        name = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)["name"][0]
        asked.append(name)
        if dead:
            raise net.SlowError("the source did not answer in time")
        ending = name.partition(".")[2]
        made_up = re.match(r"zz[0-9a-f]{12}\.", name)
        status = 2 if name in broken or (made_up and ending in broken_endings) else 0 if name in names or (made_up and ending in open_endings) else 3
        return 200, json.dumps({"Status": status, "Answer": [{"type": 15, "data": f"10 {s}"} for s in names.get(name, [])]}).encode()
    fetch.asked = asked
    return fetch


class Names(unittest.TestCase):
    def test_only_registered_names_are_suitable(self):
        self.assertEqual(lookalike.split("example.com"), ("example", "com"))
        self.assertEqual(lookalike.split("example.com.au"), ("example", "com.au"))
        for name in ("shop.example.com", "www.example.com.au", "com.au", "abcd.com", "xn--bcher-kva.example"):
            self.assertTrue(lookalike.why_not(name), name)
            self.assertEqual(lookalike.variants(name), {}, name)

    def test_variants_are_valid_and_limited(self):
        made = lookalike.variants("example.com")
        for name in ("examp1e.com", "exarnple.com", "example-login.com", "example.net", "exmple.com", "exmaple.com", "exxample.com"):
            self.assertIn(name, made)
        for name in ("example.com", "kestrel-bakery.com.au", "a-b-c-d.org", "m" * 63 + ".com"):
            made = lookalike.variants(name)
            self.assertNotIn(name, made)
            self.assertLessEqual(len(made), lookalike.MOST)
            for other in made:
                self.assertRegex(other, r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z]+){1,2}$")


class Lookup(TempCase):
    def look(self, fetch, case=None):
        case = self.run_case(case or self.case(), fetch, "lookalikes")
        return case, self.checks(case, "lookalikes")[-1], {f["rule"]: f for f in analyse.analyse(case)["findings"]}

    def test_a_mail_server_is_what_matters(self):
        fetch = dns({"examp1e.com": ["mx.other.example."], "example.net": ["."], "exmple.com": []})
        case, check, found = self.look(fetch)
        self.assertEqual((check["status"], check["note"], check["found"]), ("found", "", 3))
        finding = found["lookalike-mail"]
        self.assertEqual((finding["severity"], finding["confidence"], finding["items"]), ("low", "High", ["examp1e.com"]))
        self.assertIn("2 more similar names exist without one", finding["why"])
        self.assertNotIn("lookalike", found)
        self.assertEqual(len([e for e in case.entries if e["type"] == "evidence"]), 1)
        self.assertEqual(len(finding["evidence"]), 1)

    def test_the_most_convincing_names_come_first(self):
        _, _, found = self.look(dns({n: ["mx.other.example."] for n in ("eexample.com", "example-login.com", "exarnple.com")}))
        self.assertIn("email: exarnple.com, example-login.com, eexample.com.", found["lookalike-mail"]["why"])

    def test_a_failed_lookup_does_not_hide_the_other_notes(self):
        _, check, _ = self.look(dns(broken=["examp1e.com"], broken_endings=["shop"]))
        self.assertEqual(check["status"], "partial")
        self.assertIn("test:shop", check["note"])
        self.assertIn("1 similar name has broken DNS", check["note"])

    def test_an_ending_that_accepts_any_name_is_not_used(self):
        _, check, found = self.look(dns({"example.net": ["mx.other.example."]}, open_endings=["net"]))
        self.assertEqual((check["status"], found), ("partial", {}))
        self.assertIn(".net were not used", check["note"])

    def test_broken_dns_shows_nothing(self):
        _, check, found = self.look(dns(broken=["examp1e.com", "exmple.com"]))
        self.assertEqual((check["status"], found), ("partial", {}))
        self.assertIn("2 similar names have broken DNS", check["note"])

    def test_dns_that_answers_nothing_useful_is_a_failure(self):
        case, check, found = self.look(dns(broken=set(lookalike.variants("example.com"))))
        self.assertEqual((check["status"], found), ("failed", {}))
        self.assertIn("No source answered", report.bottom_line(analyse.analyse(case)))

    def test_one_slow_down_is_enough(self):
        asked = []

        def fetch(url, headers=None, **k):
            asked.append(url)
            return 429, b"rate limit"
        _, check, _ = self.look(fetch)
        self.assertEqual(check["status"], "failed")
        self.assertLessEqual(len(asked), 8)

    def test_the_report_says_which_names_were_not_targets(self):
        case, _, _ = self.look(dns())
        words = report.to_markdown(analyse.analyse(case), seal="0", summary=None, reviewer=None, tlp="CLEAR")
        self.assertIn("Beyond the exact targets", words)
        plan = {p["source"]: p for p in investigate.plan(case.data, {})}
        self.assertIn("examp1e.com", plan["lookalikes"]["asks_dns_about"])
        case = self.run_case(self.case(case_id="left-out"), dns(), "lookalikes", skip={"lookalikes"})
        self.assertEqual([(c["status"], c["note"]) for c in self.checks(case)], [("skipped", "left out with --skip")])
        result = analyse.analyse(case)
        self.assertNotIn("Beyond the exact targets", report.to_markdown(result, seal="0", summary=None, reviewer=None, tlp="CLEAR"))
        self.assertIn("No source was asked", report.bottom_line(result))

    def test_a_name_that_uses_your_own_mail_servers_is_not_a_warning(self):
        _, _, found = self.look(dns({"example.net": ["mail.example.com."]}))
        self.assertEqual(found["lookalike"]["severity"], "info")
        self.assertNotIn("lookalike-mail", found)

    def test_a_dead_service_is_a_failure_and_is_left_alone(self):
        fetch = dns(dead=True)
        _, check, found = self.look(fetch)
        self.assertEqual((check["status"], found), ("failed", {}))
        self.assertLessEqual(len(fetch.asked), investigate.MAX_LOST + 8)

    def test_a_mail_server_that_appears_later_is_news(self):
        case, _, found = self.look(dns({"examp1e.com": []}))
        self.assertEqual(list(found), ["lookalike"])
        _, _, found = self.look(dns({"examp1e.com": []}), case)
        self.assertFalse(found["lookalike"]["new"])
        _, _, found = self.look(dns({"examp1e.com": ["mx.other.example."]}), case)
        self.assertTrue(found["lookalike-mail"]["new"])

    def test_similar_names_never_join_the_case(self):
        case = self.case()
        fetch = dns({"examp1e.com": ["mx.other.example."]})
        self.run_case(case, fetch, {"dns", "lookalikes"})
        self.assertEqual({e["target"] for e in self.checks(case)}, {"example.com"})
        self.assertEqual(fetch.asked.count("examp1e.com"), 1)

    def test_a_short_or_lower_name_is_not_asked_about(self):
        for name in ("abc.com", "shop.example.com"):
            fetch = dns()
            _, check, _ = self.look(fetch, self.case(("domain", name), case_id=name.replace(".", "-")))
            self.assertEqual((check["status"], fetch.asked), ("skipped", []))

    def test_reports_and_exports_do_not_accuse_anyone(self):
        case, _, _ = self.look(dns({"examp1e.com": ["mx.other.example."]}))
        result = analyse.analyse(case)
        self.assertIn("may be yours or belong to an unrelated business", report.to_markdown(result, seal="0", summary=None, reviewer=None, tlp="CLEAR"))
        things = stix.bundle(result, tlp="CLEAR")["objects"]
        other = next(o["id"] for o in things if o.get("value") == "examp1e.com")
        link = next(o for o in things if o["type"] == "relationship" and o["target_ref"] == other)
        self.assertEqual((link["relationship_type"], link["confidence"]), ("related-to", 15))
        self.assertIn("Not known to be harmful", link["description"])


if __name__ == "__main__":
    unittest.main()
