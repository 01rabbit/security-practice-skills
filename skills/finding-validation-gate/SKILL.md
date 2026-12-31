---
name: finding-validation-gate
description: Use to validate findings from vulnerability assessments, penetration tests, SOC alert investigations, or AI agents before reporting or escalating them. Covers ruling out false positives, demonstrating impact, recomputing CVSS, downgrading, and recording retractions.
---

# Validating findings

This procedure checks for gaps between a claim and its evidence before the claim is reported. The finder's confidence does not count as evidence. Findings produced by AI are held to the same bar.

Any extra action taken to validate stays within the authorized targets and activities. If the scope is unknown, take no action and judge from the evidence in hand.

## 1. State the claim in one sentence

Write who can do what, to what, under which conditions. If you cannot, it is still an observation.

Choose one stage for the claim.

| Stage | Meaning | Wording |
|---|---|---|
| Observation | An unusual response or record exists | "The response was ..." |
| Primitive | A weakness exists but has not been connected to impact | "... is not verified. Impact is unconfirmed" |
| Demonstrated | Reproduced, within authorization, through to what the attacker gains | "An attacker can ... Reproduced twice" |

Rate severity for the stage that was demonstrated. Do not give a half-tested chain the severity of its end point.

## 2. Confirm who owns the target

A tool's "owned" label can rest on a name match alone. If the company name is a common word, assets of unrelated companies with the same name get mixed in. Tie the asset to the target with specific evidence: a domain in the contract or program rules, a certificate, the organization behind a repository, a publisher name.

Quarantine assets without such evidence and do not test them further. This step keeps you from touching third parties, so never skip it.

## 3. Use a control

Many false positives come from having nothing to compare with. Compare against a control that differs in one respect only.

| False positive | Control |
|---|---|
| Every path returns 200 | Compare body and content type with a nonsense path. Do not judge by status code alone |
| The marker string was already in the page | Search the response from before the request. Use a unique random string |
| Authentication seems bypassed | Input checks may run before authentication. Resend a minimal well-formed request without credentials |
| Authorization seems bypassed | Use two accounts you control and look for a value that only the other one holds |
| There is a time difference | Alternate the cases repeatedly and look at the distribution. One difference is not evidence |
| Blocking seems to reveal existence | Does a target that does not exist get the same response? Separate a fixed rule from actual state |
| The request was stopped at the edge | Did the CDN or WAF answer, or the application itself? |

For SOC alerts, use these as controls.

- Normal records for the same host, user, and time of day
- Other hosts or users in the same role
- Change records, maintenance work, and scheduled authorized tests
- Earlier alerts from the same rule and how they were closed

Do not close an alert as benign only because the tool is legitimate or signed. Cite a record that shows the business reason.

## 4. Demonstrate impact with the least data

Stop at the minimum needed to show impact. Prefer test data you created. With real users' data, if a count, the field names, and one redacted record are enough, read no further. Do not prove impact through destruction, outage, bulk collection, or persistence.

If a demonstration would exceed the authorization, report the finding as a primitive and state what would have to be checked to settle the impact.

## 5. Check whether it is known or intended

Check official documents, change logs, past reports, and the register of accepted risks. Behavior that follows the specification can still be a design finding if you can explain the risk.

Treatment depends on the type of work.

- Bug bounty: do not submit what the rules exclude
- Contracted assessment: keep items with little impact on their own, such as missing headers or version disclosure, as informational. Do not drop them silently
- SOC: record the conclusion of benign alerts too, as input for tuning

## 6. Compute the severity

Settle the vector first and compute the score. Do not copy scores from quick reference tables or memory.

```sh
python3 -I scripts/cvss31.py "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"
python3 -I scripts/cvss31.py --check report.md
```

Only the CVSS v3.1 base score is supported. For v4.0 or environmental scores, use the official calculator.

Give one reason per metric. Opinions often differ on User Interaction (UI) and Scope (S), so also record the value you rejected and why. CVSS expresses technical severity. Set the order of response separately, adding exposure, exploitation activity, and asset importance.

## 7. Decide

| Decision | Condition |
|---|---|
| Confirmed | Demonstrated, with nothing open on target, control, impact, or severity |
| Downgraded | The weakness is real but does not reach the claimed impact |
| On hold | Evidence is missing. Name the evidence needed and who will get it |
| Retracted | Refuted by a control, or out of scope |

If danger could grow during a hold (a suspected compromise, an exposed secret), do not wait for validation. Notify first and state the confidence.

For findings rated critical and for findings from AI, hand only the reproduction steps to a person or a separate agent who did not see the discovery, and check that they can reproduce it. Compare the requests and responses in AI output with actual traffic records.

## 8. Record retractions

Keep them. They prevent the same false positive from returning and make the remaining findings more credible.

- The original claim
- The evidence that refuted it
- Why it was misread
- Date and person

## 9. Prepare the evidence

- Redact your own cookies, tokens, and keys. Better still, keep them out of screenshots and logs in the first place
- Redact other people's names, contact details, and images, leaving field names and structure
- Keep request IDs, times, and test account names, which are needed for correlation
- Give times with their UTC offset. Record the hash of the original and edit only a copy

## Output

1. Facts: the one-sentence claim, its stage, evidence of ownership, reproduction steps, results of controls
2. Analysis: impact, the CVSS vector with a reason per metric, points open to judgment
3. Conclusion: confirmed, downgraded, on hold, or retracted
4. Recommended actions: fix, further evidence needed, handover to detection

In the report, state what was verified as fact and what was not as unconfirmed. Do not blur the two with "could potentially".

## Source

Written with reference to `triage-validation` and `recon-scope-triage` from elementalsouls/Claude-BugHunter, featured in The Hacking Skills Book (ecapridev, 2026), and `evidence-hygiene` from the same repository, reworked to cover assessments, SOC work, and AI output. The referenced text is by Sachin Sharma / Claude-BugHunter (https://github.com/elementalsouls/Claude-BugHunter) and is provided under CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/). It was changed by selection, restructuring, and rewriting. The originals are for bug bounties, whose reporting bar differs from a contracted assessment. The CVSS formula follows the FIRST CVSS v3.1 specification.
