import json
import unittest
from unittest import mock
import urllib.error
import urllib.parse

from helpers import KEYS, SAMPLE, TempCase, answer, investigate
from hoopoe_osint import keys, net
from hoopoe_osint.sources import SOURCES, Unusable, account_from_url, day, text

HOSTS = {
    "dns.google", "rdap.org", "crt.sh", "api.certspotter.com", "web.archive.org", "urlscan.io", "haveibeenpwned.com", "www.ransomlook.io", "www.virustotal.com",
    "api.shodan.io", "internetdb.shodan.io", "api.github.com", "stat.ripe.net", "api.greynoise.io", "check.torproject.org", "api.platform.censys.io", "api.abuseipdb.com",
    "api.ipinfo.io", "api.xposedornot.com", "api.gravatar.com", "keys.openpgp.org", "gitlab.com", "codeberg.org", "api.launchpad.net", "hub.docker.com", "registry.npmjs.org",
    "huggingface.co", "api.stackexchange.com", "dev.to", "hacker-news.firebaseio.com", "codeforces.com", "public.api.bsky.app", "mastodon.social", "t.me", "keybase.io",
    "en.wikipedia.org", "lichess.org", "api.chess.com", "steamcommunity.com", "soundcloud.com",
}


class Registry(unittest.TestCase):
    def test_ipv6_addresses_are_sent_as_registries_expect(self):
        self.assertEqual(SOURCES["ip-registration"].build("2001:db8::1", "")[0].url, "https://rdap.org/ip/2001:db8::1")

    def test_requests_are_https_to_known_hosts(self):
        for s in SOURCES.values():
            for req in s.build(SAMPLE[s.kind], KEYS.get(s.key, "")):
                parts = urllib.parse.urlsplit(req.url)
                self.assertEqual(parts.scheme, "https", s.name)
                self.assertIn(parts.hostname, HOSTS, s.name)

    def test_each_key_goes_only_to_its_own_provider(self):
        owner = {"GITHUB_TOKEN": "api.github.com", "VIRUSTOTAL_API_KEY": "www.virustotal.com", "CENSYS_PAT": "api.platform.censys.io", "ABUSEIPDB_API_KEY": "api.abuseipdb.com",
                 "URLSCAN_API_KEY": "urlscan.io", "IPINFO_TOKEN": "api.ipinfo.io", "SHODAN_API_KEY": "api.shodan.io", "HIBP_API_KEY": "haveibeenpwned.com"}
        self.assertEqual(set(owner), set(keys.KEYS))
        self.assertEqual(set(owner), set(keys._CHECKS))
        for s in SOURCES.values():
            for req in s.build(SAMPLE[s.kind], KEYS.get(s.key, "")):
                sent = req.url + json.dumps(req.headers)
                for name, value in KEYS.items():
                    if value in sent:
                        self.assertEqual((s.key, urllib.parse.urlsplit(req.url).hostname), (name, owner[name]))
            for value in KEYS.values():
                self.assertNotIn(value, s.cite(SAMPLE[s.kind]))

    def test_restricted_terms_name_a_licence(self):
        for s in SOURCES.values():
            self.assertIn(s.terms, ("ok", "check", "paid", "non-commercial"))
            self.assertEqual(bool(s.licence_name), s.terms in ("paid", "non-commercial"), s.name)

    def test_odd_answers_never_crash_a_run(self):
        for body in (b"", b"[]", b"{}", b"null", b"0", b'"x"', b"<html>", b"\xff\xfe", b'{"data":[1]}', b'{"results":[null]}', b'{"Status":0,"Answer":"x"}', b'[["a"],[1]]',
                     b'{"entities":[{"roles":"x","vcardArray":[1,[[1]]]}],"events":[{"eventAction":[]}]}'):
            case = type("Case", (), {"data": None})()
            runner = investigate.Runner.__new__(investigate.Runner)
            del case
            for s in SOURCES.values():
                got = {}
                for req in s.build(SAMPLE[s.kind], "k"):
                    try:
                        got[req.label] = investigate.decode(body, req.form)
                    except ValueError:
                        continue
                try:
                    for o in runner._read(s, SAMPLE[s.kind], got):
                        self.assertIsInstance(o.value, str)
                except (Unusable, AttributeError, KeyError, TypeError, ValueError, IndexError):
                    pass        # the runner records these as "failed"

    def test_helpers(self):
        self.assertEqual(text("<b>Hi</b>\n\x1b[31m there\u202e &amp; you"), "Hi [31m there & you")
        self.assertEqual((day("20260102"), day(1700000000), day("2026-13-40"), day(None)), ("2026-01-02", "2023-11-14", None, None))
        self.assertEqual(account_from_url("https://github.com/Kestrel/"), "GitHub:kestrel")
        self.assertIsNone(account_from_url("https://github.com/kestrel/repo"))
        self.assertIsNone(account_from_url("https://evil.example/github.com/kestrel"))


class Parsing(TempCase):
    def test_absence_is_only_claimed_when_every_level_answered(self):
        def fetch(url, headers=None, *, redirects=False, timeout=0):
            if "name=_dmarc.com" in url or "_dmarc.example.com" in url:
                raise net.NetError("down")
            return 200, b'{"Status":0,"Answer":[]}'
        case = self.run_case(self.case(), fetch, "dns")
        self.assertEqual(self.facts(case, "mail.dmarc"), [])
        self.assertEqual(self.checks(case, "dns")[0]["status"], "partial")

    def test_each_dns_fact_cites_only_its_own_answer(self):
        case = self.run_case(self.case(), answer({"Status": 0, "Answer": [{"type": 16, "data": "v=spf1 -all"}, {"type": 2, "data": "ns.example."}]}), "dns")
        by_number = {e["evidence"]: e["label"] for e in case.entries if e["type"] == "evidence"}
        for fact, label in (("mail.spf", "TXT"), ("dns.ns", "NS"), ("dns.caa", "CAA"), ("dns.dnssec", "DS")):
            self.assertEqual([by_number[n] for n in self.facts(case, fact)[0]["evidence"]], [label])

    def test_ransomware_match_needs_the_whole_domain(self):
        posts = [{"post_title": "example.com", "group_name": "g"}, {"post_title": "notexample.com"}, {"post_title": "example.com.au"}, {"post_title": "my-example.com"},
                 {"post_title": "Other Pty Ltd", "description": "partner of www.example.com, and more", "link": "http://abc.onion"}]
        case = self.run_case(self.case(), answer({"posts": posts}), "ransomware-posts")
        self.assertEqual([(f["value"], f["state"]) for f in self.facts(case)], [("example.com", "observed"), ("Other Pty Ltd", "possible")])
        self.assertNotIn(".onion", json.dumps(self.facts(case)))


class Network(unittest.TestCase):
    def test_only_https(self):
        for url in ("http://example.com", "file:///etc/passwd", "ftp://example.com"):
            with self.assertRaises(net.NetError):
                net.get(url)

    def test_redirects_stay_public_and_https(self):
        request = net.urllib.request.Request("https://rdap.org/domain/example.com")
        with self.assertRaises(net.NetError):
            net._NoRedirect().redirect_request(request, None, 302, "", {}, "https://other.example.com/")
        for target in ("http://example.com/", "https://127.0.0.1/", "https://[::1]/", "https://169.254.169.254/", "https://localhost/", "https://box.internal/"):
            with self.subTest(target=target), self.assertRaises(net.NetError):
                net._PublicHttpsRedirect().redirect_request(request, None, 302, "", {}, target)
        for address, allowed in (("192.0.43.7", True), ("10.0.0.5", False), ("127.0.0.1", False), ("fe80::1%3", False), ("169.254.169.254", False)):
            with self.subTest(address=address), mock.patch.object(net.socket, "getaddrinfo", return_value=[(0, 0, 0, "", (address, 443))]):
                redirect = lambda: net._PublicHttpsRedirect().redirect_request(request, None, 302, "", {}, "https://rdap.example.com/x")
                if allowed:
                    self.assertIsNotNone(redirect())
                else:
                    self.assertRaises(net.NetError, redirect)
        with mock.patch.object(net.socket, "getaddrinfo", side_effect=OSError), self.assertRaises(net.NetError):
            net._PublicHttpsRedirect().redirect_request(request, None, 302, "", {}, "https://nowhere.example.com/x")

    def test_errors_never_hold_the_address(self):
        with mock.patch.object(net.urllib.request.OpenerDirector, "open", side_effect=urllib.error.URLError(OSError("https://x/?key=SECRET"))), \
                mock.patch.object(net.time, "sleep"), self.assertRaises(net.NetError) as caught:
            net.get("https://api.shodan.io/?key=SECRET")
        self.assertNotIn("SECRET", str(caught.exception))
        self.assertIsNone(caught.exception.__cause__)

    def test_retry_once_on_a_gateway_error_but_not_on_a_timeout(self):
        with mock.patch.object(net, "_once", side_effect=[(502, b""), (200, b"ok")]) as once, mock.patch.object(net.time, "sleep"):
            self.assertEqual(net.get("https://crt.sh/"), (200, b"ok"))
            self.assertEqual(once.call_count, 2)
        with mock.patch.object(net, "_once", side_effect=net.SlowError("slow")) as once, self.assertRaises(net.NetError):
            net.get("https://crt.sh/")
        self.assertEqual(once.call_count, 1)


class Organisations(unittest.TestCase):
    def read(self, name, **got):
        return [o for o in SOURCES[name].parse("kestrel", got) if o.type == "account"]

    def test_an_organisation_is_found_as_well_as_a_person(self):
        self.assertEqual([r.label for r in SOURCES["user-huggingface"].build("kestrel", "")], ["profile", "organisation"])
        found = self.read("user-huggingface", organisation={"fullname": "Kestrel Labs", "name": "kestrel"})
        self.assertEqual((found[0].detail["fullname"], found[0].proof), ("Kestrel Labs", ("organisation",)))
        self.assertTrue(SOURCES["user-dockerhub"].build("kestrel", "")[0].redirects)

    def test_telegram_titles(self):
        page = '<meta property="og:title" content="{}"><div class="tgme_page_title">'
        self.assertEqual(len(self.read("user-telegram", profile=page.format("Telegram Tips"))), 1)
        self.assertEqual(self.read("user-telegram", profile=page.format("Telegram: Contact @kestrel")), [])


if __name__ == "__main__":
    unittest.main()
