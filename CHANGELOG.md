# Changelog

## 1.2.0 (2026-12-28)

Added:

- **Similar names.** For a domain, Hoopoe now asks public DNS about up to 90 names that could be mistaken for it. Names with a mail server become a finding, and one that gains a mail server later counts as new, so `--alert low` can watch for it.
- Type and style checks (`mypy` and `ruff`) on every change. They found no wrong results, but 39 places where the types were unclear. Those are fixed.

Changed:

- Three more safety rules in `tests/break_it.py`, 35 in total.
- Hoopoe now tells websites its real version number. It still said 1.0.
- macOS is tested on the newest Python only, because the second Mac job kept waiting for a free machine.

## 1.1.0 (2026-12-28)

We read version 1.0.0 again from start to end, looking for ways it could mislead someone. These are fixed. If you used 1.0.0, run your cases again.

Fixed:

- **A dismissed finding could hide a new problem.** If you dismissed "MySQL is open" and Redis opened later, the new port arrived already dismissed. A decision now covers only what the person saw.
- **A DNS server error was read as "no record".** That could report missing email protection that was really there.
- **subfinder could raise confidence by repeating a dataset** Hoopoe had already read, such as crt.sh.
- **One security vendor's flag on an address shared by many websites** was reported as the most urgent finding.
- Organisation accounts on Docker Hub and Hugging Face, and some Telegram channels, were reported as not found.
- A run that was stopped halfway produced a report that looked complete.
- A sample report rewritten through the MCP server lost its "made-up" label.

Added:

- `report.stix.json`, a STIX 2.1 export for tools such as OpenCTI and MISP
- `--alert high|medium|low` for scheduled checks, and "new" marks on findings
- `hoopoe delete --due`
- `tests/break_it.py`, which switches off 32 safety rules one at a time and checks that the tests notice
- `tests/live_accuracy.py` and [its results](docs/ACCURACY.md)

## 1.0.0 (2026-12-28)

First public release.

- 49 web sources for domains, IP addresses, emails and usernames, plus offline phone checks and optional subfinder and Maigret
- HTML, Markdown, JSON and CSV reports; the HTML report prints to PDF
- Case files with purpose, authority, expiry and deletion date
- Made-up name test for every username source
- Hash-chained log, saved evidence and offline `hoopoe verify`
- Vulnerability ranking with CISA KEV and FIRST EPSS
- Optional summary from a local Ollama model, where every sentence must cite a finding
- MCP server for Claude, Codex and other clients
