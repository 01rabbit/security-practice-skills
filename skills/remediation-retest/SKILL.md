---
name: remediation-retest
description: Use to retest findings from a vulnerability assessment or penetration test after remediation, to check whether a patch or configuration change worked, or to decide whether a "fixed" report may be closed. Covers rerunning the original steps, other paths to the same cause, normal use, verdicts, and records. To check whether a finding is real in the first place, use finding-validation-gate.
---

# Checking a fix (retest)

This procedure turns "we fixed it" into a verdict backed by evidence. A finding is not fixed just because the original attack no longer works. Check that the fix is what stopped it, that the same cause does not remain elsewhere, and that normal use still works.

Test only the targets, dates, and activities authorized for the retest. Do not reuse the authorization for the original assessment. In production, use test data and leave out steps that destroy data, cause an outage, or collect data in bulk.

## 1. Gather the original finding

Collect the following for each finding. If something is missing, ask the client before testing.

- One sentence stating who can do what under which conditions
- The reproduction steps and the evidence from before the fix
- The build, configuration, and environment before the fix
- What was changed and how the cause is explained
- When, where, and on how many hosts the fix was deployed

Then write one sentence for the condition that must hold after the fix, such as "only the owner and the accounting team can read an invoice." Describe the state to be protected, not the rejection of an attack string. Every later test is made against this condition.

## 2. Confirm that the fix is deployed

An approved change, a closed ticket, or a distributed update is not evidence of deployment. Check what is running.

| What to look at | Common oversight |
|---|---|
| The version in a response or console, or the image hash | Some of several hosts are still old |
| The process start time | The file is new but nothing was restarted |
| Caches, CDNs, and old APIs on the path | Users still get the old response |
| Differences between production and staging | Only staging was fixed |

## 3. Run the original steps

Use the same steps, privileges, and data as before the fix. Record anything that changed.

If the attack fails, first find out **why it failed**. It fails in the same way on a system that is still vulnerable when one of these applies.

- Source blocking, rate limits, or a WAF
- An expired test account or changed privileges
- A disabled feature or a changed URL
- A mistake in the steps or the tool

Show that the test reached the vulnerable code: confirm that a permitted operation (such as viewing your own data) succeeds with the same steps, and identify which layer refused the attack.

If the old build can still be run, reproduce the finding there and compare. If not, use the evidence from the original assessment as the "before" result and say so.

## 4. Test other paths to the same cause

Work from the cause. Changing the look of the original attack string is not enough.

| Shape of the fix | What to try |
|---|---|
| Only one screen or API was fixed | Other screens, APIs, old versions, and bulk operations that call the same code |
| A specific string is rejected | Other encodings, letter case, types, and delimiters |
| Only an upper or a lower bound is checked | The opposite bound, empty values, negative values |
| A screen element was hidden | The direct request |
| Fixed for one role or tenant | Other roles and tenants |
| Stopped by a device in front | Internal paths and other entrances |
| A leaked key was removed from the code | Whether the key still works. Look at revocation and usage records |

Do not try paths outside the authorization. Record them as not run.

## 5. Check normal use

Confirm that operations that should work still work. Refusing everyone also stops the attack, but it is not a fix. Within the area the fix touched, look at error handling, logging, and related features as well.

## 6. Decide the verdict

| Verdict | Condition |
|---|---|
| Fixed | Deployment is confirmed, the original steps and other paths fail, normal use works, and the cause is removed |
| Mitigated | The attack is stopped but the cause remains (a WAF, a disabled feature, a source restriction) |
| Partially fixed | The original steps fail, but another path reproduced it |
| Not fixed | The original steps reproduced it |
| Inconclusive | Evidence is missing for deployment, reach, other paths, or normal use |

To keep the verdict from resting on impressions, put the record in JSON and check it.

```sh
python3 -I scripts/judge_retest.py --example > retest.json   # print the format
python3 -I scripts/judge_retest.py retest.json
```

The script looks only at whether the evidence fields are filled in and how the results combine. A person checks whether the evidence is right and whether enough other paths were chosen.

Risk acceptance is a business decision, not a test result. Record it in a separate field with the approver and an expiry date. Do not count "mitigated" as "fixed."

For partially fixed and mitigated findings, rate the severity again for the path that remains. Do not lower the original value mechanically.

## 7. Close or return

When returning a finding, hand over the reproduction steps, why the fix did not stop it, and what was covered. Offer ways to fix it as options. Record the next fix as a new test and do not overwrite earlier results.

For fixed findings, recommend a regression test, because a later change can undo the fix. Write one test that fails before the fix and passes after it.

If the fix is broad, or the environment has changed a lot since the original assessment, checking finding by finding is not enough. Propose a new assessment.

## Output

1. Facts: the finding, dates of the original test and the retest, builds before and after, evidence of deployment, test results
2. Analysis: why the attack stopped, other paths tested, paths not tested
3. Conclusion: the verdict, whether it may be closed, the new severity
4. Recommended actions: what to return, the regression test, whether a new assessment is needed

Write "it was not reproduced within the tested scope." Do not write that the vulnerability is proven to be gone.

## Why check this much

- A study of fixes for more than 3,000 open-source vulnerabilities estimated that about 7% were incomplete and about 5% introduced another defect. The estimate extrapolates from 50 suspect cases read by hand, and the authors say it is probably low (Li and Paxson, 2017)
- Of 18 zero-days known to be exploited in the first half of 2022, at least 9 were variants of vulnerabilities fixed earlier. In some, only the attack path had been closed and the cause remained (Google Project Zero)
- PCI DSS v4.0.1 Requirement 11.4.4 calls for penetration testing to be repeated to verify corrections of issues it found. In an environment under that standard, confirm the scope that the contract and the assessor require

## Sources

- Frank Li, Vern Paxson, "A Large-Scale Empirical Study of Security Patches" (ACM CCS 2017), Section 5.1.3 https://faculty.cc.gatech.edu/~frankli/papers/li-ccs2017.pdf
- Maddie Stone, "2022 0-day In-the-Wild Exploitation…so far" (Google Project Zero, June 2022) https://projectzero.google/2022/06/2022-0-day-in-wild-exploitationso-far.html
- PCI SSC, "Penetration Testing Guidance" v1.1 (2017), Sections 2.3.4, 4.3.2, and 5.2.2 https://listings.pcisecuritystandards.org/documents/Penetration-Testing-Guidance-v1_1.pdf

Two public skills with a similar aim were read to compare their coverage: `post-patch-validation` in trailofbits/skills (CC BY-SA 4.0) and `patching-regression-verifier` in AbliteratedAIHQ/awesome-abliterated-security (MIT). None of their text or code is used. To validate a patch in local source code, the former goes into more depth. This skill covers retesting a running system and reporting on it.
