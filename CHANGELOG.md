# Changelog

## 1.3.0 (unreleased)

This release says what each breach leaked. It also fixes eleven problems that a review by a second AI (OpenAI's Codex) found in 1.2.0. If you have checked email addresses, or names with letters such as ß, run those cases again.

**The seal changed.** Hoopoe now prints a seal that covers the report files too. A seal from 1.0 to 1.2 covers only the evidence, and `hoopoe verify` says so.

Added:

- **What each breach leaked.** An email finding now lists every breach with its year and the kinds of data in it, puts those with passwords first, and gives advice that fits. It says that a list describes a whole breach, not one address. Website breaches get the same list.
- **`--skip SOURCE`** leaves one source out of a run.
- **Password-stealing malware.** An address that appears in logs from such malware is now its own urgent finding. Have I Been Pwned already marked these, but Hoopoe did not say so.

Fixed:

- **`--commercial` still used XposedOrNot**, whose free terms do not cover paid work. It is now left out unless you list `xposedornot` as licensed.
- **One breach could be counted twice** when two lists spell its name differently, such as "ACME" and "Acme".
- **Maigret's guesses were counted as accounts found.** A name only Maigret reports is now a "might", and a GitHub Gist page no longer counts as a second GitHub account.
- **Some names became a different domain.** `faß.example` was read as `fass.example`, which someone else can own. Hoopoe now refuses such a name and asks for its `xn--` form.
- **A replaced report could still pass.** The seal was made before the report was written, so it could not show that someone had swapped the report afterwards.
- **Two programs in one case could damage its log**, for example the command line and an AI assistant. They now take turns.
- **A run where every source failed sounded like good news.** The report now opens by saying that nothing answered, and `--alert` ends with code 2, not 0.
- **A garbled answer could count as an account, or as "nothing found".** Every source now has to answer in its normal form, and a username site has to name the account Hoopoe asked about.
- **A dismissed abuse report stayed dismissed when its score rose.** A clear rise now opens it again.
- **If the list of exploited vulnerabilities did not answer, Hoopoe said "not exploited".** It now says the ranking is incomplete and does not call the finding low.
- **DNS answers that showed nothing about similar names** were listed as "nothing found".
- `hoopoe keys check` could accept a wrong key if the provider's answer was garbled.
- The similar-name check kept asking after DNS told it to slow down.
- A source could have redirected Hoopoe to a private address by using a public-looking name.

Changed:

- The report and `hoopoe_plan` now say that similar names go beyond the exact targets. Only public DNS is asked about them.
- A breach that leaked only details such as names or phone numbers is now low, not medium. If a list does not say what leaked, it stays medium.
- Reports credit XposedOrNot and Have I Been Pwned, as their terms ask.
- 28 more safety rules in `tests/break_it.py`, 63 in total.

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
