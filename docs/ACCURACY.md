# How accurate are the username sites?

A username tool can be wrong in two ways. It can report an account that does not exist, or miss one that does. We measured both for the 21 sites Hoopoe asks directly.

| Test on 28 December 2026, version 1.1.0 | Result |
|---|---|
| One real account on each of the 21 sites | 21 found |
| Five made-up names on all 21 sites (105 checks) | 0 found |

We ran it twice more for version 1.3.0, on the same day. No made-up name was found either time.

- First run: all 21 real accounts were found. Two of the 105 made-up checks got no answer, because a site asked us to slow down.
- Second run: Codeberg did not answer at all, so 20 of the 21 real accounts and 100 of the 105 made-up checks were tested. Hoopoe listed Codeberg as failed, not as "nothing found".

## What the first run showed

The first run found only 16 of the 21 real accounts. Three misses were bugs: Hoopoe did not look for organisation accounts on Docker Hub and Hugging Face, and it skipped Telegram channels whose title starts with "Telegram". Version 1.1.0 fixes them. In the other two cases Hoopoe was right and our test was wrong, because the accounts did not exist. We replaced those two names, and one more that belonged to a person.

## What this does not show

- The sample is small. Zero wrong answers in 105 checks still fits a true error rate of up to about 3%.
- The real accounts are well known. Private, suspended or renamed accounts may be missed.
- An account that exists is not proof of who runs it. Hoopoe never treats a shared name as a shared identity.
- Sites change without warning. A result from today can be wrong next month.
- It does not cover the 500 or so sites that Maigret adds. Hoopoe also asks Maigret about a made-up name, and drops every site that finds it. In one test that was four sites.

## Run it yourself

```sh
python tests/live_accuracy.py
```

It picks new made-up names each time.
