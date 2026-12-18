---
title: "Pacific Watch Detection Engineering"
description: "The Detection Build Card: the operating standard every Pacific Watch detection follows, from research to release to maintenance."
---

![Pacific Watch Detection Engineering: the detection build card and operating standard, covering Microsoft Sentinel, Defender for Endpoint, KQL and MITRE ATT&CK mapping.](assets/banner-detection-engineering.svg)

**Jenna Frank**, Security Operations Manager · [Portfolio](https://www.JennaFrank.co) · [Repository](https://github.com/jennafrank/pacific-watch-detection-engineering)

---

## In short

**What I built.** The **Detection Build Card (v3.0)** — the operating standard every Pacific Watch detection follows, from research through release to maintenance — plus the working templates that go with it and one worked example. Pacific Watch is an advisory-only SOC on a training cyber range.

**Why it exists.** One unthresholded test rule flooded the case queue with 316 Jira cases in July 2026 and buried real signal until it was paused. The card is the set of controls written to stop that happening again.

**What I did with it.** I graded my own first production rule against the card and published the result, gaps and all: **66 requirements — 19 met, 24 partially met, 3 not met, 20 not recorded.** The retest is still to come.

> The card is an operating template, **not evidence that any detection has passed testing.** That distinction is kept throughout the repository, and on this page.

---

## The card

![Page one of the Pacific Watch Detection Build Card, section 01, Start and research: claiming the work in the detection register, researching the behavior before writing the rule, and preparing access and guidance.](assets/detection-build-card-p1.png){: width="560" }
*Page 1 of 9 of the build card, as designed. The full card is in the repository as both Markdown and PDF.*

---

## Why it exists

One unthresholded test rule, `SOCBUILD_Test_BruteForce`, scoped to a single host, produced **210 to 292 alerts per day from Jul 8 to 15, 2026**, 2,210 in total through Jul 16. Separately counted, the queue took **316 Jira cases**. That buried real signal until the rule was paused.

The card adds four controls intended to prevent a repeat:

| Control | What it requires |
|---|---|
| **A measured threshold** | Taken from a baseline and placed inside the query. No threshold is approved from intuition alone. |
| **One row per subject** | One result row per subject that needs review. Separately, all rows from one run are grouped into a single alert. These are different layers, so the card requires checking that the alert, entities and ticket preserve every affected subject. |
| **A routing boundary** | Test rules are named SOC-TEST and stay out of the Jira case-creation route. Only the named release authority changes them to SOC-BUILD. |
| **A queue-capacity check** | 3 to 5 alerts per rule per day; retune above 10. |

Rules built under the card run at 1 to 9 alerts per rule per day (17 alerts across 6 rules, 2026-09-25 to 09-26 UTC, 09-26 partial). **The two periods are not a controlled comparison.**

---

## The lifecycle

The card runs a detection through nine sections. A rule cannot skip the gate in the middle: if the data cannot distinguish the behavior, the release stops and an Infrastructure and Visibility Request is raised instead.

| Stage | What happens |
|---|---|
| 1. Research | Research the behavior, claim it in the detection register |
| 2. Lab test | Reproduce it, then inspect the logs it actually produced |
| 3. Log inspection | **Gate:** can the data distinguish the behavior? If no, stop the release and raise a visibility request |
| 4. Query | Turn the evidence into a rule |
| 5. Positive tests | Prove it fires on the behavior |
| 6. Normal-activity tests | Prove it stays quiet on the legitimate look-alike |
| 7. Context and guidance | Added context, then the analyst playbook |
| 8. Independent review | Someone other than the builder reviews it |
| 9. Observation | At least 48 hours as a SOC-TEST rule, outside the Jira case route |
| 10. Controlled release | The named release authority promotes it to SOC-BUILD, which is routed to Jira |
| 11. Maintenance | Any logic, threshold or settings change sends it back to the query stage |

---

## The worked example, graded against the card

[PASSWORDSPRAY-ALWAYSONLINUX-T1110.003](https://github.com/jennafrank/pacific-watch-detection-engineering/tree/main/examples/PASSWORDSPRAY-ALWAYSONLINUX-T1110.003) was the first production Pacific Watch detection, built in July 2026 under **v2** of the card. It is published as a **historical detection review with incomplete evidence**, not as a passing rule.

| Grade against v3 | Count |
|---|---|
| Requirements graded | **66** |
| Met | 19 |
| Partially met | 24 |
| Not met | 3 |
| Not recorded | 20 |

**What the record does show:** the rule was scoped to a named always-on asset, built on the table that actually carries the data, and set from a measured spike. The recovered query follows the local query rules and returns one row per host.

**What it cannot show:** whether the rule works as intended — because the baseline dates and test evidence are missing. The deployed query itself had to be recovered during the review.

The review also found defects in my own playbook and query: an IP entity mapped to an arbitrary source, an unrecorded 20-entry cap on evidence lists, no scanner exclusion, verification queries that do not isolate the case, an inaccurate statement of one query's limits, conflicting promotion instructions, and a spraying conclusion stated more firmly than the evidence allows.

The historical version stays as it was. A corrected draft and a record of what changed sit beside it. **The retest is still to come.**

---

## Principles

From the card:

- Build from the records that actually arrive.
- Name the legitimate look-alike.
- No threshold is approved from intuition alone.
- A quiet rule can be healthy or blind; establish which with evidence.
- A documented visibility gap is also a valid outcome.
- Do not write a playbook step that grants authority the analyst does not hold.

---

## How I used AI

I used Claude (Anthropic) to help draft, format and build parts of this project. I made the decisions and checked the results.

---

## Read more

- [The card, in Markdown](https://github.com/jennafrank/pacific-watch-detection-engineering/blob/main/card/detection-build-card.md) — all nine sections
- [The card, as designed (PDF)](https://github.com/jennafrank/pacific-watch-detection-engineering/blob/main/card/detection-build-card.pdf)
- [The v3 conformance review](https://github.com/jennafrank/pacific-watch-detection-engineering/blob/main/examples/PASSWORDSPRAY-ALWAYSONLINUX-T1110.003/v3-conformance-review.md) — the full grading, with its defects
- [Templates](https://github.com/jennafrank/pacific-watch-detection-engineering/tree/main/templates) — register entry, evidence record, rule settings checklist, analyst playbook, completion record
- [Why each rule exists](https://github.com/jennafrank/pacific-watch-detection-engineering/blob/main/docs/why-each-rule-exists.md)
- [Case study 01: the queue flood](https://github.com/jennafrank/cyber-range-soc/blob/main/docs/case-studies/01-queue-flood-316-cases.md), in cyber-range-soc
- [Repository](https://github.com/jennafrank/pacific-watch-detection-engineering)

[Back to my portfolio](https://www.JennaFrank.co)

<sub>Part of the Pacific Watch SOC, an advisory-only training environment on the Log(N) Pacific Cyber Range. See <a href="https://github.com/jennafrank/cyber-range-soc">cyber-range-soc</a>.</sub>
