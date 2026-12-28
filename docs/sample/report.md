# OSINT report: kestrel-bakery.example, orders@kestrel-bakery.example, kestrelbakes

TLP:CLEAR · Draft: no person has reviewed this yet · Made-up sample data

2026-12-28 · case demo-20261228-080239 · run 1

Most urgent: MySQL (port 3306) was seen open to the internet (203.0.113.10). 4 more also need attention.

## Summary written by AI (qwen3.5:9b, on this computer)

- MySQL on IP 203.0.113.10 was seen open to the internet, which allows attackers to target this database service first. [F-360f0b]
- Two known vulnerabilities may apply to the system at 203.0.113.10, and attackers are already using one of them. [F-2c2ffc]
- Forged email is reported but not blocked for kestrel-bakery.example because the DMARC policy only requests reports. [F-4d1deb]

## Findings

### High: MySQL (port 3306) was seen open to the internet

203.0.113.10. Internet scanners have seen: MySQL (port 3306). Attackers look for services like this first.

What to do: Close it to the public. Allow access only through a VPN or from known addresses.

Confidence: medium (one dataset). Evidence: E0070. Finding F-360f0b.

### High: 2 known vulnerabilities may apply; attackers already use 1 of them

203.0.113.10. Most urgent first: CVE-2021-41773, CVE-2019-0217. Shodan matched these from version numbers, so some may already be fixed.

What to do: Check the installed versions and patch in this order.

Confidence: low (matched from software versions, not tested). Evidence: E0070. Finding F-2c2ffc.

### Medium: Forged email is reported but not blocked

kestrel-bakery.example. The DMARC policy is p=none, which only asks for reports.

What to do: When the reports look clean, move to p=quarantine and then p=reject.

Confidence: high (stated by the authoritative record). Evidence: E0021. Finding F-4d1deb.

### Medium: The domain registration ends in 26 days

kestrel-bakery.example. If it lapses, the website and email stop and someone else could register it.

What to do: Renew it now and turn on automatic renewal.

Confidence: high (stated by the authoritative record). Evidence: E0002. Finding F-8c0521.

### Medium: This address is listed in 2 known breaches

orders@kestrel-bakery.example. 1 of them exposed passwords: ExampleForum. Also leaked: names, phone numbers, usernames. A list describes a whole breach. It cannot show which of these details belonged to this address.

- ExampleForum (2019): passwords, usernames
- ExampleRecipes (2023): names, phone numbers

What to do: Change the passwords used there, and anywhere they were reused. Turn on two-step sign-in, starting with email.

Confidence: medium (one dataset). Evidence: E0014. Finding F-f19edd.

### Low: 1 similar name is registered with a mail server

kestrel-bakery.example. It could be used to send or receive convincing email: kestre1-bakery.example. 1 more similar name exists without one. It may be yours or belong to an unrelated business.

What to do: Find out who holds it. If you do not trust it, add it to your mail filter's block list, and report it if it copies you.

Confidence: high (DNS shows that these names exist; it does not show who is behind them). Evidence: E0010. Finding F-2c460f.

### Low: 3 public names may lead to internal or test systems

kestrel-bakery.example. Anyone can read these names in public records: old-shop.kestrel-bakery.example, staging.kestrel-bakery.example, vpn.kestrel-bakery.example.

What to do: Check that each one is still needed, patched, and closed to the public if it is internal.

Confidence: medium (one dataset). Evidence: E0003, E0004, E0006. Finding F-76d8f3.

### Low: No transfer lock is shown on the registration

kestrel-bakery.example. A lock makes it harder to move the domain away without permission.

What to do: Ask your registrar to turn on the transfer lock.

Confidence: high (stated by the authoritative record). Evidence: E0002. Finding F-d17efc.

### For information: Any certificate company may issue certificates for this domain

kestrel-bakery.example. There is no CAA record naming the issuers you use.

What to do: Publish CAA records for the issuers you use.

Confidence: high (stated by the authoritative record). Evidence: E0019. Finding F-448de7.

### For information: DNS answers are not signed

kestrel-bakery.example. DNSSEC would let resolvers detect altered DNS answers.

What to do: Consider turning on DNSSEC at your DNS host and registrar.

Confidence: high (stated by the authoritative record). Evidence: E0020. Finding F-e00cd8.

### For information: 4 accounts use this name

kestrelbakes. 2 are joined by links on the profiles themselves; 1 points to a different person: DEV. The rest share only the name.

What to do: Do not treat accounts as one person unless something besides the name connects them.

Confidence: medium (profiles link to each other). Evidence: E0033, E0045, E0051, E0056. Finding F-8a5485.

## What was not fully checked

- VirusTotal reputation for kestrel-bakery.example: no VirusTotal key saved
- Subdomains Shodan has seen for kestrel-bakery.example: no Shodan key saved
- Public code that mentions this domain for kestrel-bakery.example: no GitHub key saved
- Breached mailboxes on a domain you verified for kestrel-bakery.example: no Have I Been Pwned key saved
- Subdomains from many passive sources (subfinder) for kestrel-bakery.example: external tools are turned off for this run
- Breaches listing this address (Have I Been Pwned) for orders@kestrel-bakery.example: no Have I Been Pwned key saved
- Docker Hub account for kestrelbakes: HTTP 429: rate limit reached; try again later
- Accounts on the 500 busiest sites (Maigret) for kestrelbakes: external tools are turned off for this run
- Steam account for kestrelbakes: it also reported an account for a made-up name, so its answer was not used
- Services Shodan has seen for 203.0.113.10: no Shodan key saved
- Services Censys has seen for 203.0.113.10: no Censys key saved
- Abuse reports for 203.0.113.10: no AbuseIPDB key saved
- Network owner and country for 203.0.113.10: no IPinfo Lite key saved
- VirusTotal reputation for 203.0.113.10: no VirusTotal key saved

## Purpose and limits

- Purpose: Yearly check of what outsiders can see about the bakery
- Authority: Requested by the owner (made-up example)
- Accountable: Demo analyst
- Beyond the exact targets, public DNS was asked whether similar names exist. Those names are not targets, and nothing else was looked up about them. Use --skip lookalikes to leave this out.
- Hoopoe asks third parties what they already hold. It does not connect to, scan or log in to a target. The third parties do see the question.
- A source that found nothing, a source that failed and a source that was not asked are different things. The coverage table keeps them apart.
- Hashes show that a file has not changed since it was collected. They do not show that what the source said is true.
- Two sources that read the same dataset count once. More mentions do not mean more proof.
- The same name on two sites does not mean the same person.

Evidence seal: `3dc2e54f13e547400fb55c46302f637958699e7067955a8df77574959b7aa590`. It covers the evidence, not this file. To check the report, use the seal Hoopoe printed when it wrote it.
