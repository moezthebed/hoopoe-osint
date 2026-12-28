"""Shared test helpers. Every key, name and address here is made up or reserved for documentation."""

import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from hoopoe_osint import investigate, scope, store  # noqa: E402

KEYS = {
    "GITHUB_TOKEN": "ghp_" + "A1b2" * 9, "VIRUSTOTAL_API_KEY": "ab" * 32, "CENSYS_PAT": "censys_" + "Zx9" * 10, "ABUSEIPDB_API_KEY": "cd" * 40,
    "URLSCAN_API_KEY": "ef" * 16, "IPINFO_TOKEN": "a1b2c3d4e5f6a7", "SHODAN_API_KEY": "Qw3r" * 8, "HIBP_API_KEY": "09" * 16,
}
SAMPLE = {"domain": "example.com", "host": "8.8.8.8", "email": "someone@example.com", "username": "sample_name", "phone": "+61255501234"}


def case_data(*targets, **options):
    options = {"purpose": "Unit test", "authority": "Test data", "accountable": "Tester", "person_basis": "consent", **options}
    return scope.new_case(list(targets) or [("domain", "example.com")], **options)


def answer(value, code=200):
    """A fake fetch that always returns this value."""
    body = value if isinstance(value, bytes) else value.encode() if isinstance(value, str) else json.dumps(value).encode()
    return lambda url, headers=None, *, redirects=False, timeout=0: (code, body)


class TempCase(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def case(self, *targets, **options):
        return store.Case.create(case_data(*targets, **options), self.root)

    def run_case(self, case, fetch, only=None, held=None, **options):
        investigate.Runner(case, held=held or {}, fetch=fetch, tools=False, only={only} if isinstance(only, str) else only, **options).run()
        return case

    def checks(self, case, source=None):
        return [e for e in case.entries if e["type"] == "check" and source in (None, e["source"])]

    def facts(self, case, fact=None):
        return [e for e in case.entries if e["type"] == "observation" and fact in (None, e["fact"])]
