import unittest

from helpers import TempCase, answer
from hoopoe_osint import analyse, breaches, local, report
from hoopoe_osint.sources import SOURCES

ME = "someone@example.com"


def leak(name, exposed="Email addresses;Passwords", when="2019", risk="easytocrack", **more):
    return {"breach": name, "xposed_date": when, "xposed_data": exposed, "password_risk": risk, "verified": "Yes",
            "domain": name.lower() + ".example", "xposed_records": 1234567, **more}


def reply(*found, also=""):
    return {"BreachesSummary": {"site": ";".join([*(b["breach"] for b in found), *([also] if also else [])])},
            "ExposedBreaches": {"breaches_details": list(found)} if found else None}


def listed(name, *classes, **more):
    return {"Name": name, "Title": name, "Domain": name.lower() + ".example", "BreachDate": "2019-09-01", "DataClasses": list(classes), "PwnCount": 5, "IsVerified": True, **more}


class Reading(TempCase):
    def look(self, body, code=200, source="email-breaches", **options):
        case = self.run_case(self.case(("email", ME), **options), answer(body, code), source, held={"HIBP_API_KEY": "09" * 16})
        return case, {f["rule"]: f for f in analyse.analyse(case)["findings"]}

    def test_the_report_says_what_leaked(self):
        case, found = self.look(reply(leak("Forum", "Email addresses;Usernames;Passwords;"), leak("Recipes", "Email addresses;Names", "2023", "unknown")))
        f = found["email-breach"]
        self.assertEqual((f["title"], f["severity"]), ("This address is listed in 2 known breaches", "medium"))
        self.assertEqual(f["lines"], ["Forum (2019): passwords, usernames", "Recipes (2023): names"])
        self.assertIn("1 of them exposed passwords: Forum.", f["why"])
        self.assertIn("cannot show which of these details belonged to this address", f["why"])
        self.assertIn("Change the passwords used there", f["action"])
        report.write(case, analyse.analyse(case))
        for name in ("report.html", "report.md"):
            text = (case.folder / name).read_text(encoding="utf-8")
            self.assertIn("passwords, usernames", text)
        self.assertIn("https://xposedornot.com/", (case.folder / "report.html").read_text(encoding="utf-8"))
        self.assertIn("as XposedOrNot rates them", (case.folder / "report.html").read_text(encoding="utf-8"))

    def test_a_broken_answer_is_not_a_clean_one(self):
        for i, body in enumerate(({"Error": "Not found"}, {}, [], {"ExposedBreaches": {"other": 1}}, {"ExposedBreaches": [1]})):
            case, found = self.look(body, case_id=f"broken-{i}")
            self.assertEqual((self.checks(case)[0]["status"], found), ("failed", {}), body)
        case, _ = self.look(reply(), case_id="clean")
        self.assertEqual(self.checks(case)[0]["status"], "nothing")

    def test_a_breach_without_details_is_kept_and_stays_medium(self):
        _, found = self.look(reply(leak("Recipes", "Email addresses;Names"), also="Mystery"))
        f = found["email-breach"]
        self.assertEqual((f["title"][-16:], f["severity"]), ("2 known breaches", "medium"))
        self.assertIn("Mystery: the list does not say what leaked", f["lines"])
        self.assertIn("Change any password reused", f["action"])

    def test_severity_follows_what_leaked(self):
        for i, (exposed, severity, words) in enumerate((
                ("Email addresses;Names", "low", "Be wary of messages"), ("Email addresses", "low", "Be wary"),
                ("Email addresses;Passport numbers", "medium", "Ask whoever issued"), ("Names;Bank account numbers", "medium", "Tell the bank"),
                ("Names;Dates of birth", "medium", "Be wary"))):
            _, found = self.look(reply(leak("Shop", exposed)), case_id=f"level-{i}")
            self.assertEqual(found["email-breach"]["severity"], severity, exposed)
            self.assertIn(words, found["email-breach"]["action"])
            self.assertNotIn("Change", found["email-breach"]["action"])

    def test_a_collection_does_not_point_at_a_website(self):
        _, found = self.look(reply(leak("Collection-1", domain="")))
        self.assertIn("Collection-1 names no website", found["email-breach"]["why"])

    def test_paid_work_needs_a_licence(self):
        case, _ = self.look(reply(), commercial=True)
        self.assertEqual(self.checks(case)[0]["status"], "skipped")
        case, _ = self.look(reply(), commercial=True, licensed=["xposedornot"], case_id="licensed")
        self.assertEqual(self.checks(case)[0]["status"], "nothing")

    def test_malware_logs_are_urgent(self):
        _, found = self.look([listed("Stealer Logs, Jan 2025", "Email addresses", "Passwords", Domain="", IsStealerLog=True)], source="hibp-email")
        self.assertEqual(found["stealer-log"]["severity"], "high")
        self.assertNotIn("names no website", found["email-breach"]["why"])
        _, found = self.look(reply(leak("AlienStealerLogs", domain="")), case_id="other-list")
        self.assertIn("stealer-log", found)
        _, found = self.look([listed("Forum", "Email addresses", "Passwords", IsStealerLog=False)], source="hibp-email", case_id="none")
        self.assertNotIn("stealer-log", found)

    def test_doubtful_entries_say_so(self):
        _, found = self.look([listed("A", "Names", IsVerified=False), listed("B", "Names", IsFabricated=True), listed("C", "Names", IsSpamList=True)], source="hibp-email")
        self.assertEqual(found["email-breach"]["lines"], ["A (2019, not verified): names", "B (2019, thought to be made up): names", "C (2019, a mailing list, not a hacked website): names"])

    def test_a_website_breach_says_what_leaked(self):
        case = self.run_case(self.case(), answer([listed("Example", "Email addresses", "Names")]), "site-breaches")
        f = analyse.analyse(case)["findings"][0]
        self.assertEqual((f["rule"], f["lines"], f["action"]), ("site-breach", ["Example (2019): names"], "Confirm that users were told."))

    def test_a_long_list_is_cut_but_counted(self):
        _, found = self.look(reply(*(leak(f"Site{i}") for i in range(20))))
        self.assertEqual((len(found["email-breach"]["lines"]), found["email-breach"]["lines"][-1][:10]), (breaches.MOST_LINES + 1, "and 8 more"))


class TwoLists(TempCase):
    def add(self, case, run, source, *names, exposed=("Email addresses", "Passwords"), when="2019"):
        for name in names:
            case.log("observation", {"run": run, "kind": "email", "target": ME, "fact": "breach", "value": name, "detail": {"exposed": list(exposed), "website": "x.example"},
                                     "state": "observed", "when": when, "source": source, "grade": "aggregator", "origins": ["breach-catalogues"], "evidence": ["E0001"]})
        case.log("check", {"run": run, "source": source, "kind": "email", "target": ME, "status": "found", "note": "", "evidence": [], "found": len(names)})

    def test_two_spellings_are_one_breach(self):
        for order in (1, -1):
            case = self.case(("email", ME), case_id=f"order-{order + 1}")
            case.log("run", {"run": 1})
            for source, name, exposed, when in (("email-breaches", "BlueHat", ("Names",), "2022"), ("hibp-email", "Blue Hat", ("Phone numbers",), "2016-03-16"))[::order]:
                self.add(case, 1, source, name, exposed=exposed, when=when)
            fact, = analyse.merge(case.entries, 1)
            self.assertEqual((fact["value"], sorted(fact["detail"]["exposed"]), fact["dates"]), ("Blue Hat", ["Names", "Phone numbers"], ["2016-03-16"]))
            f = analyse.analyse(case)["findings"][0]
            self.assertIn("1 known breach", f["title"])
            self.assertNotIn("Two lists", f["why"])

    def test_names_that_do_not_match_are_flagged(self):
        case = self.case(("email", ME))
        case.log("run", {"run": 1})
        self.add(case, 1, "email-breaches", "Chirp-Scraped")
        self.add(case, 1, "hibp-email", "Chirp (200M)")
        self.assertIn("the real number may be lower", analyse.analyse(case)["findings"][0]["why"])

    def test_a_new_spelling_does_not_reopen_a_decision(self):
        case = self.case(("email", ME))
        case.log("run", {"run": 1})
        self.add(case, 1, "email-breaches", "Acme")
        f = analyse.analyse(case)["findings"][0]
        case.log("judgement", {"finding": f["id"], "verdict": "dismissed", "by": "Tester", "reason": "Password changed", "items": f["items"], "severity": f["severity"]})
        case.log("run", {"run": 2})
        self.add(case, 2, "hibp-email", "ACME")
        again = analyse.analyse(case)["findings"][0]
        self.assertEqual((again["items"], again["new"], bool(again["judgement"]), again["reopened"]), (["ACME"], False, True, None))
        self.add(case, 2, "hibp-email", "Widgets")
        self.assertEqual(analyse.analyse(case)["findings"][0]["reopened"]["grown"], ["Widgets"])

    def test_names_without_latin_letters_stay_apart(self):
        self.assertNotEqual(breaches.same("Спрашивай"), breaches.same("飾り"))
        self.assertNotEqual(breaches.same("!!"), breaches.same("??"))


class Guesses(TempCase):
    def title(self, *accounts):
        case = self.case(("username", "sample_name"), case_id=f"names-{len(list(self.root.iterdir()))}")
        case.log("run", {"run": 1})
        for source, site in accounts:
            case.log("observation", {"run": 1, "kind": "username", "target": "sample_name", "fact": "account", "value": f"https://{site.lower()}.example/sample_name", "detail": {"site": site},
                                     "state": "possible", "when": None, "source": source, "grade": "community", "origins": [site.lower()], "evidence": ["E0001"]})
        f = analyse.analyse(case)["findings"][0]
        return f["title"], f["why"]

    def test_maigret_alone_is_a_maybe(self):
        self.assertEqual(self.title(("user-github", "GitHub"), ("maigret", "GitHub"))[0], "1 account uses this name")
        title, why = self.title(("user-github", "GitHub"), ("maigret", "SiteOne"), ("maigret", "SiteTwo"))
        self.assertEqual(title, "1 account uses this name, and 2 more might")
        self.assertIn("Only Maigret reported SiteOne, SiteTwo", why)
        self.assertEqual(self.title(("maigret", "SiteOne"))[0], "1 account might use this name")

    def test_a_gist_page_is_the_github_account(self):
        found = local._maigret("sample_name", "[+] GitHubGist [GitHub]: https://gist.github.com/sample_name\n[+] GitHub: https://github.com/sample_name\n")
        self.assertEqual({(o.value, o.detail["site"]) for o in found}, {("https://github.com/sample_name", "GitHub")})


class Terms(unittest.TestCase):
    def test_the_address_goes_only_to_the_query(self):
        request, = SOURCES["email-breaches"].build("a+b&c@example.com", "")
        self.assertEqual(request.url, "https://api.xposedornot.com/v1/breach-analytics?email=a%2Bb%26c%40example.com")


if __name__ == "__main__":
    unittest.main()
