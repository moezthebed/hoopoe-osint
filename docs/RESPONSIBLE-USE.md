# Responsible use

Public does not mean fair game. Privacy, stalking, computer-misuse and data-protection laws can apply to information anyone can see, and they differ by country. Hoopoe cannot tell you whether a lookup is lawful. You have to know that before you start.

## Good uses

- Checking your own domain, accounts or email address
- Assessing an organisation that has agreed to it in writing
- Checking a supplier or a suspicious domain as part of security work
- Research on infrastructure rather than people

## Do not use it to

- find, follow, harass, expose or intimidate anyone
- look into an ex-partner, a neighbour, a colleague or a stranger out of curiosity
- decide on someone's job, housing, credit, insurance or immigration status
- research children
- get around a block, a login or a source's terms

## What Hoopoe does about it

- It asks for a purpose, an authority and an accountable person before the first lookup, and stores them with the case.
- Emails, usernames and phone numbers also need a stated basis: they are yours, the person agreed, the organisation that owns the accounts authorised it, or you have a legal basis.
- It looks up the exact targets in the case. It never moves on to a new person by itself.
- For a domain it goes one step further, in two ways. It looks up the IP addresses the domain points to (`--no-follow` turns that off), and it asks public DNS whether similar names exist (`--skip lookalikes` turns that off). It does not open those similar sites, look them up anywhere else, or call their owners criminals.
- Cases close after 30 days by default and carry a deletion date. `hoopoe cases` shows what is due and `hoopoe delete --due` removes it.
- It does not collect passwords from breaches, probe login or password-reset pages, or search for faces.
- Its report says that a shared username is not proof of a shared identity.

These are guard rails, not a lock. Hoopoe records the answer you give; it cannot check that it is true.

## If you find something about someone else

Keep it only as long as you need it, share as little as possible, and correct it if it turns out to be wrong. If you find signs that someone is in danger, contact the authorities instead of investigating further.
