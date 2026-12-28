# Self-assessment against the OWASP OSINT Verification Standard

The [OWASP OSINT Verification Standard](https://github.com/OWASP/OWASP-Open-Source-Intelligence-Standard) (OOVS) lists ten things trustworthy OSINT work should do. This page checks Hoopoe 1.3.0 against version 0.1.0 of it.

**Result: Hoopoe does not meet the standard yet.** It meets one requirement, partly meets eight and does not meet one. We wrote this ourselves and nobody independent has checked it.

| | Requirement | Met | What Hoopoe does | What is missing |
|---|---|---|---|---|
| 01 | Authorised purpose and proportionality | Partly | A case records purpose, authority, accountable person, targets, expiry and deletion date before the first lookup, and expired or out-of-scope lookups are refused. | Expected benefit, foreseeable harm, less intrusive alternatives and stop conditions are not recorded. |
| 02 | Collection boundary and data minimisation | Partly | Each lookup is checked against the case, sources are a fixed list, names that only resemble a target are checked in public DNS and nowhere else, private addresses are never sent out, and no login or access control is bypassed. | Whole answers are saved as evidence, so they can hold details nobody needed. There is no field-level minimisation. |
| 03 | Source provenance and integrity | Yes | Every fact links to a saved answer with its source, UTC time, HTTP status, Hoopoe version and SHA-256. Derived files are marked. Reports state that a hash does not prove truth. | Nothing known |
| 04 | Source and claim assessment | Partly | Sources have a grade that is separate from the confidence in a claim, and sources that read the same dataset count once, including a tool that repeats one. | Contradictions are only detected between account profiles, not for other kinds of fact. |
| 05 | Corroboration and confidence | Partly | Every finding states its confidence and the reason. Version-matched vulnerabilities and name-only matches can never rise above low confidence. | Hoopoe does not know how serious the reader's decision is, so it cannot ask for more proof when the stakes are high. |
| 06 | Analytic transparency and reproducibility | Partly | Reports separate observed facts from possible ones, list what was not checked and why, and can be rebuilt from the saved case. | Assumptions and alternative explanations are not recorded for each finding. |
| 07 | Rights, privacy, and safeguarding | Partly | Personal identifiers need a stated basis, cases carry a deletion date, and case files are readable only by their owner where the system supports it. | Someone has to run `hoopoe delete --due`; nothing is deleted automatically. Cases are not encrypted. There is no built-in route for a person to ask for a correction. |
| 08 | AI and automation assurance | Partly | AI text is optional, local, labelled as a reading aid, and cut when a sentence has no valid citation. The model, its digest and the number of cut sentences are recorded. | The citation check can miss a sentence that cites the right finding but misreads it. Human review is shown on the report but not enforced. |
| 09 | Dissemination and action controls | Partly | Reports carry a TLP label, confidence, limits and a draft notice that stays until a named person reviews them. | The audience, the intended decision and a review date are not recorded. A report that has already been sent cannot be recalled. |
| 10 | Governance, audit, and improvement | No | Roles, training, independent challenge and incident handling belong to the organisation using Hoopoe. The tool records who judged a finding, why, and what they saw, and opens the finding again if it grows. | Nothing stops one person from both running and approving a case. |

An OOVS assessment records a defined scope and result; it is not certification or a determination of legal compliance.

The same results in the standard's own format: [oovs-self-assessment.json](oovs-self-assessment.json). Requirement titles are from OOVS, © OWASP, [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/).
