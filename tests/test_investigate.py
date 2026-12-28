import json
import subprocess
import unittest
from unittest import mock

from helpers import KEYS, TempCase, answer, investigate, store
from hoopoe_osint import analyse, demo, local


class Running(TempCase):
    def test_a_key_is_never_written_even_when_a_source_repeats_it(self):
        for name, target in (("shodan-host", ("host", "8.8.8.8")), ("github-code", ("domain", "example.com")), ("virustotal-domain", ("domain", "example.com")), ("hibp-email", ("email", "a@example.com"))):
            key = KEYS[investigate.SOURCES[name].key]
            body = {"echo": key, "org": key, "items": [{"path": key, "repository": {"full_name": key}}], "data": {"attributes": {"as_owner": key}}}
            case = self.run_case(self.case(target, case_id="c-" + name), answer(body), name, held=KEYS)
            saved = b"".join(p.read_bytes() for p in case.folder.rglob("*") if p.is_file())
            self.assertNotIn(key.encode(), saved)
            self.assertIn(b"KEY REMOVED", saved)

    def test_missing_key_and_commercial_terms_stop_the_request(self):
        def never(*a, **k):
            raise AssertionError("a request was sent")
        case = self.run_case(self.case(), never, "virustotal-domain")
        self.assertIn("no VirusTotal key", self.checks(case)[0]["note"])
        case = self.run_case(self.case(commercial=True, case_id="paid"), never, "virustotal-domain", held=KEYS)
        self.assertIn("commercial", self.checks(case)[0]["note"])
        case = self.run_case(self.case(commercial=True, licensed=["virustotal"], case_id="licensed"), answer({"data": {"attributes": {"last_analysis_stats": {}}}}), "virustotal-domain", held=KEYS)
        self.assertEqual(self.checks(case)[0]["status"], "nothing")

    def test_private_addresses_are_never_sent(self):
        def never(*a, **k):
            raise AssertionError("a request was sent")
        for number, address in enumerate(("10.0.0.1", "127.0.0.1", "169.254.169.254", "fd00::1")):
            case = self.run_case(self.case(("host", address), case_id=f"private{number}"), never)
            self.assertEqual({c["status"] for c in self.checks(case)}, {"refused"})

    def test_domains_that_point_inside_are_not_followed(self):
        def fetch(url, headers=None, **k):
            if "dns.google" not in url:
                raise AssertionError("a request was sent")
            return 200, b'{"Status":0,"Answer":[{"type":1,"data":"192.168.0.10"}]}'
        case = self.run_case(self.case(), fetch, "dns")
        self.assertFalse([e for e in case.entries if e["type"] == "follow"])

    def test_following_can_be_turned_off_and_is_limited(self):
        reply = answer({"Status": 0, "Answer": [{"type": 1, "data": f"8.8.4.{i}"} for i in range(9)]})
        case = self.run_case(self.case(), reply, {"dns", "reverse-dns"})
        follow = next(e for e in case.entries if e["type"] == "follow")
        self.assertEqual((len(follow["hosts"]), len(follow["not_followed"])), (5, 4))
        case = self.run_case(self.case(follow_dns=False, case_id="no-follow"), reply, {"dns", "reverse-dns"})
        self.assertEqual(self.checks(case, "reverse-dns"), [])

    def test_a_site_that_finds_everyone_is_discarded(self):
        def echo(url, headers=None, **k):
            return 200, json.dumps({"login": url.rpartition("/")[2], "name": "Anyone"}).encode()
        case = self.run_case(self.case(("username", "kestrel")), echo, "user-github")
        self.assertEqual((self.checks(case)[0]["status"], self.facts(case)), ("unreliable", []))

    def test_a_hidden_rate_limit_is_a_failure_not_an_absence(self):
        case = self.case(("username", "kestrel"))
        reply = answer({"status": "FAILED", "comment": "Call limit exceeded"}, 400)
        self.run_case(case, reply, {"user-codeforces", "user-stackoverflow"})
        self.assertEqual({(c["status"], c["note"]) for c in self.checks(case)}, {("failed", "HTTP 429: rate limit reached; try again later")})

    def test_one_broken_source_does_not_stop_the_rest(self):
        def fetch(url, headers=None, **k):
            if "crt.sh" in url:
                return 200, b'{"not":"a list"}'
            if "rdap.org" in url:
                return 200, b'["wrong shape"]'
            return 500, b""
        case = self.run_case(self.case(), fetch, {"crtsh", "registration", "dns"})
        self.assertEqual({c["source"]: c["status"] for c in self.checks(case)}, {"crtsh": "failed", "registration": "failed", "dns": "failed"})
        self.assertTrue(store.verify(case.folder)["ok"])

    def test_maigret_uses_a_fixed_command_and_drops_sites_that_match_a_made_up_name(self):
        seen = []

        def fake(argv, **options):
            seen.append(argv)
            real = "[+] GitHub: https://github.com/kestrel\n" if "kestrel" in argv else ""
            return subprocess.CompletedProcess(argv, 0, (real + "[+] YesSite: https://yes.example/kestrel\n").encode(), b"")
        case = self.case(("username", "kestrel"))
        with mock.patch.object(local.shutil, "which", return_value="/bin/maigret"), mock.patch.object(local.subprocess, "run", fake):
            investigate.Runner(case, held={}, fetch=answer({}), only={"maigret"}).run()
        self.assertEqual([f["detail"]["site"] for f in self.facts(case)], ["GitHub"])
        self.assertIn("1 matches dropped", self.checks(case, "maigret")[0]["note"])
        self.assertTrue(all(isinstance(a, list) and a[0] == "/bin/maigret" for a in seen))

    def test_ssh_host_cannot_carry_options(self):
        for bad in ("-oProxyCommand=calc", "a b", "host;id", "$(id)"):
            with mock.patch.dict("os.environ", {"HOOPOE_SSH_HOST": bad}), self.assertRaises(local.ToolError):
                local.ssh_host()

    @unittest.skipUnless(local.phone_available(), "optional phone extra")
    def test_phone_is_offline(self):
        def never(*a, **k):
            raise AssertionError("a request was sent")
        case = self.run_case(self.case(("phone", "+61255501234")), never)
        self.assertTrue(self.facts(case, "phone.valid"))


class Analysis(TempCase):
    def obs(self, case, fact, value, source, origin, grade="aggregator", state="observed", target="example.com", kind="domain", detail=None, when=None):
        case.log("observation", {"run": 1, "kind": kind, "target": target, "fact": fact, "value": value, "detail": detail or {}, "state": state, "when": when, "source": source,
                                 "grade": grade, "origin": origin, "evidence": ["E0001"]})

    def test_origins_are_counted_not_mentions(self):
        case = self.case()
        for source in ("crtsh", "certspotter"):
            self.obs(case, "hostname", "a.example.com", source, "certificate-logs")
            self.obs(case, "hostname", "b.example.com", source, "certificate-logs")
        self.obs(case, "hostname", "b.example.com", "urlscan", "urlscan")
        facts = {f["value"]: f for f in analyse.merge(case.entries, 1)}
        self.assertEqual(facts["a.example.com"]["confidence"], "Medium")
        self.assertIn("same dataset", facts["a.example.com"]["basis"])
        self.assertEqual((facts["b.example.com"]["confidence"], len(facts["b.example.com"]["origins"])), ("High", 2))

    def test_same_name_is_not_same_person(self):
        case = analyse.analyse(demo.build(self.root))
        accounts = {f["detail"]["site"]: f for f in case["facts"] if f["fact"] == "account"}
        self.assertEqual({s: a.get("identity") for s, a in accounts.items()}, {"GitHub": "linked", "Keybase": "linked", "DEV": "conflict", "Mastodon": None})
        self.assertEqual([accounts[s]["confidence"] for s in ("GitHub", "DEV", "Mastodon")], ["Medium", "Low", "Low"])

    def test_version_matches_never_exceed_low_confidence(self):
        case = self.case(("host", "8.8.8.8"))
        for origin in ("shodan", "censys", "other"):
            self.obs(case, "vulnerability", "CVE-2021-41773", origin, origin, target="8.8.8.8", kind="host")
        self.assertEqual(analyse.merge(case.entries, 1)[0]["confidence"], "Low")

    def test_shared_cdn_addresses_do_not_raise_port_findings(self):
        case = self.case(("host", "8.8.8.8"))
        case.log("run", {"run": 1})
        self.obs(case, "service", "port 3306", "internetdb", "shodan", target="8.8.8.8", kind="host", detail={"port": 3306})
        self.assertIn("risky-ports", [f["rule"] for f in analyse.analyse(case)["findings"]])
        self.obs(case, "host.tag", "cdn", "internetdb", "shodan", target="8.8.8.8", kind="host")
        self.assertNotIn("risky-ports", [f["rule"] for f in analyse.analyse(case)["findings"]])

    def test_a_flag_on_a_shared_address_or_from_one_vendor_is_not_urgent(self):
        for bad, shared, wanted in ((1, False, "low"), (1, True, "info"), (3, False, "medium"), (3, True, "low"), (9, False, "high"), (9, True, "medium")):
            with self.subTest(bad=bad, shared=shared):
                case = self.case(("host", "8.8.8.8"), case_id=f"flag-{bad}-{shared}")
                case.log("run", {"run": 1})
                self.obs(case, "reputation", f"{bad} of 92", "virustotal-ip", "virustotal", target="8.8.8.8", kind="host", detail={"malicious": bad, "vendors": 92})
                if shared:
                    self.obs(case, "host.tag", "cdn", "internetdb", "shodan", target="8.8.8.8", kind="host")
                found = analyse.analyse(case)["findings"][0]
                self.assertEqual((found["severity"], "share this address" in found["why"], found["title"].startswith("One")), (wanted, shared, bad == 1))

    def test_email_rules(self):
        for spf, dmarc, wanted in (("none", "none", {"spf-missing", "dmarc-missing"}), ("v=spf1 +all", "v=DMARC1; p=none", {"spf-open", "dmarc-monitor"}),
                                   ("v=spf1 all", "v=DMARC1;p=reject", {"spf-open"}), ("v=spf1 -all", "v=DMARC1; p=quarantine; sp=none", set())):
            case = self.case(case_id="mail-" + str(abs(hash((spf, dmarc)))))
            case.log("run", {"run": 1})
            for fact, value in (("mail.server", "mx.example.com"), ("mail.spf", spf), ("mail.dmarc", dmarc)):
                self.obs(case, fact, value, "dns", "dns", "authoritative")
            self.assertEqual({f["rule"] for f in analyse.analyse(case)["findings"]}, wanted)

    def test_changes_ignore_sources_that_failed(self):
        replies = iter([json.dumps([{"name_value": "a.example.com\nb.example.com"}]), json.dumps([{"name_value": "b.example.com\nc.example.com"}])])
        case = self.case(follow_dns=False)
        for _ in range(2):
            body = next(replies)
            self.run_case(case, answer(body), "crtsh")
        result = analyse.analyse(case)["changes"]
        self.assertEqual(([v for *_, v in result["new"]], [v for *_, v in result["gone"]]), (["c.example.com"], ["a.example.com"]))
        self.run_case(case, answer("", 500), "crtsh")
        self.assertEqual(analyse.analyse(case)["changes"], {"new": [], "gone": [], "compared": 0})


if __name__ == "__main__":
    unittest.main()
