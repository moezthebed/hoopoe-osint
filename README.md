# Hoopoe

**OSINT that shows its work.** Hoopoe looks up domains, IP addresses, emails, usernames and phone numbers in public sources, then writes a report where every finding links to the saved evidence behind it.

[See a sample report](https://moezthebed.github.io/hoopoe-osint/sample/report.html) · [Website](https://moezthebed.github.io/hoopoe-osint/) · [Responsible use](docs/RESPONSIBLE-USE.md)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/report-dark.png">
  <img src="docs/img/report-light.png" alt="Sample report for a made-up bakery. It opens with the most urgent finding, a count by severity, an AI summary with citations, and the findings." width="840">
</picture>

*The sample case is made up. The bakery does not exist.*

## Try it

You need [Python 3.11 or newer](https://www.python.org/downloads/), [pipx](https://pipx.pypa.io/) and git. It runs on Windows, Linux and macOS.

```sh
pipx install "hoopoe-osint[phone] @ git+https://github.com/moezthebed/hoopoe-osint"
hoopoe demo --open
```

The demo makes the sample report on your computer without contacting anyone. For a real lookup:

```sh
hoopoe investigate example.com
hoopoe ask "check example.com and @my_username"
```

Hoopoe first asks why you are looking, what gives you permission, and who is responsible. Those answers go into the case and the report.

## What makes it different

- **It tests its own sources.** Before it trusts a site that says "this username exists", Hoopoe asks the same site about a random name nobody has. If the site finds that one too, its answer is thrown away. In [our small live test](docs/ACCURACY.md) the 21 built-in sites found all 21 real accounts and none of 105 made-up ones.
- **It counts datasets, not mentions.** Two websites that read the same certificate log are one piece of proof. The same goes for a tool such as subfinder when it repeats that log. Confidence goes up only when separate datasets agree.
- **It does not assume one name is one person.** Accounts are joined only when the profiles link to each other. If a profile links to someone else, the report says so.
- **It shows what it did not check.** Found, nothing held, failed, and not asked are four different results, and the report lists each one.
- **Anyone can check the report later.** Every answer is saved with its SHA-256 in a hash-chained log. `hoopoe verify` works offline and names anything that was changed, added or removed. Hoopoe prints a seal with each report. Keep it somewhere else, and it also shows if the whole case was replaced.
- **It looks for names that imitate yours.** Hoopoe asks public DNS about up to 90 similar names, such as `examp1e.com`, and puts the ones with a mail server first, because those can receive replies to fake email. It asks about a made-up name under each ending too, and ignores an ending that says yes to anything. These names are not targets, so nothing else is looked up about them. `--skip lookalikes` turns the check off.
- **It knows the terms.** With `--commercial`, sources whose free terms do not cover paid work are left out, unless you say you hold a licence.
- **AI has to cite its sources.** The optional summary comes from a model on your own computer. Code removes any sentence that has no valid citation, or that contains a number, name or address its citation does not.

## Check our sample yourself

The sample case is in this repository with all its evidence.

```sh
git clone https://github.com/moezthebed/hoopoe-osint && cd hoopoe-osint
hoopoe verify docs/sample --seal 3115b790e73fa94795935de73671e0aadb04916da1aac607d80ed39ecf9e240b
```

Change one character in any file under `docs/sample/evidence` and run it again.

## What it looks up

| You give it | It looks for |
|---|---|
| Domain | DNS and email protection, similar names someone else has registered, registration, certificates, subdomains, web archive, past scans, reputation, known breaches, ransomware posts, public code |
| IP address | Owner, routing, open services seen by others, possible vulnerabilities, reputation, abuse reports, Tor |
| Email | Known breaches and what kinds of data each one leaked (never the passwords themselves), public profile, published encryption key, mail servers |
| Username | 21 sites checked directly, and about 500 more if [Maigret](https://github.com/soxoj/maigret) is installed |
| Phone number | Country, line type and first carrier, worked out offline |

There are 50 web sources, and 40 of them need no key. `hoopoe sources` lists every one with its terms. Possible vulnerabilities are ranked with [CISA's list of exploited vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) and [EPSS](https://www.first.org/epss/).

Hoopoe never connects to, scans or logs in to the target. The sources do see what you ask them.

### Add keys for more sources

```sh
hoopoe keys setup
```

This opens each provider's page and reads the key from a hidden prompt. GitHub, VirusTotal, Censys, AbuseIPDB, urlscan.io and IPinfo have free plans. Shodan's free plan is limited, and Have I Been Pwned is paid. On Windows the key file is encrypted for your account. On Linux and macOS it is a file only you can read, and it is not encrypted.

### Add tools

If [subfinder](https://github.com/projectdiscovery/subfinder) or Maigret is installed, Hoopoe uses it. If they are on another machine, set `HOOPOE_SSH_HOST` to a host in your SSH config.

## The report

Each run writes `report.html` (one file that works offline and prints to PDF), `report.md`, `report.json`, `observations.csv` and `report.stix.json`. The last one is [STIX 2.1](https://oasis-open.github.io/cti-documentation/stix/intro), the format threat-intelligence tools such as OpenCTI and MISP import. The report stays marked as a draft until a person reviews it:

```sh
hoopoe judge last F-360f0b confirmed --by "Your name" --reason "Checked on the server"
hoopoe report last --reviewed-by "Your name"
```

A dismissal covers only what that person saw. If the same finding later grows, for example with a second open port or a clearly higher abuse score, Hoopoe opens it again.

Cases are saved in `hoopoe-cases` in your home folder. Set `HOOPOE_HOME` to move them. `hoopoe delete --due` removes every case that is past its deletion date.

## Watch for changes

Run a case again and the report shows what changed. Add `--alert` to use it from cron or Windows Task Scheduler:

```sh
hoopoe run my-case --quiet --alert medium
```

It ends with code 3 when there is a new finding of that level or worse, 0 when there is not, and 2 when it could not run or no source answered. The first run counts everything as new. A source that failed last time does not make old news look new. Checks stop when the case expires.

For the AI summary, install [Ollama](https://ollama.com/) and add `--model` with the name of a model you have.

## Use it from Claude, Codex or another assistant

```sh
claude mcp add hoopoe -- hoopoe mcp
codex mcp add hoopoe -- hoopoe mcp
```

The assistant can run a case, read findings and evidence, and verify a case. It has no tool to open or widen a case, read your keys or approve a finding. A person opens the case first with `hoopoe new`.

## How it compares

Other projects are ahead of Hoopoe in reach. Pick the one that fits the job. The figures come from each project's README on 28 December 2026.

| Project | Better than Hoopoe at |
|---|---|
| [Maigret](https://github.com/soxoj/maigret) | Usernames: 10,000+ sites, with profile details and graphs |
| [Sherlock](https://github.com/sherlock-project/sherlock) | A quick username check on 400+ sites |
| [SpiderFoot](https://github.com/smicallef/spiderfoot) | Breadth: 200+ modules that feed each other, with a web interface |
| [BBOT](https://github.com/blacklanternsecurity/bbot) | Finding every subdomain, including by brute force and active scanning |
| [theHarvester](https://github.com/laramies/theHarvester) | Early reconnaissance of an organisation and its people |
| [Flowsint](https://github.com/flowsint/flowsint) | Exploring links in a visual graph |

Choose Hoopoe when you have to hand the result to someone and defend it: an owner, a client, a manager or your future self.

## Limits

- It is new. A second AI has reviewed the code, but no independent person has.
- Free sources rate-limit, time out and change. A run often has a few failures, and the report shows them.
- A "possible vulnerability" is a guess from a version number. Nothing was tested.
- The similar-name check covers registered names of five letters or more, in plain letters. A name on the list may be harmless, and [dnstwist](https://github.com/elceef/dnstwist) checks many more.
- There is no web interface and no graph database.
- We checked the STIX file with the OASIS validator, but have not imported it into every tool that reads STIX.
- We checked Hoopoe against the OWASP OSINT Verification Standard, and [it does not fully meet it yet](docs/OOVS.md).

## Contributing and licence

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md). Hoopoe is under the [MIT licence](LICENSE). Each source has its own terms, and you are responsible for following them. Ransomware post data comes from [RansomLook](https://www.ransomlook.io/) under CC BY 4.0.
