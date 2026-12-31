---
name: attack-to-detection
description: Use to turn penetration test or red team findings, vulnerabilities, or techniques from threat reports into log requirements, detection rules such as Sigma, tests, and first-response steps. Covers purple teaming, detection engineering, forming threat hunting hypotheses, and reviewing existing rules.
---

# Turning attack findings into detection

This procedure hands attack-side findings over as detection the defenders can operate. Every finding ends with one of three results: a detection, a hunt, or a stated reason it cannot be detected.

Reproduce attacks only in authorized environments. This skill does not produce evasion steps or attack code. Describe a detection's weakness as the condition under which the rule stops firing.

## 1. Extract the behavior that is hard to change

Break the finding into steps and separate two things for each step.

- Behavior the attacker cannot avoid if the goal is to be reached (granting a privilege, reading credentials, sending data out)
- Features that are easy to change (hashes, IP addresses, file names, tool names, default strings)

Build detection on the first. Use the second only as a supplement with an expiry date. Attach ATT&CK technique IDs as an index, and do not treat an ID as proof of coverage.

## 2. Check the logs first

Before writing a rule, look at real events to confirm that the behavior is recorded.

| Check | Common gap |
|---|---|
| Is there a source? | The server or SaaS in question is the one not collected |
| Are the needed fields there? | Command line, source address, or acting identity is empty |
| Does it arrive? | Forwarding delay, sampling, read operations excluded |
| Is it kept? | Retention is shorter than an investigation needs |
| Can it be joined? | Clock drift, inconsistent IDs |

Without a record, no rule will fire. The deliverable then becomes a request to improve logging.

## 3. Choose the type of detection

| Nature of the behavior | Type |
|---|---|
| Almost always abnormal by itself | Single-event rule |
| Normal individually, abnormal in sequence | Correlation rule |
| Volume or timing differs from normal | Comparison with a baseline |
| Cannot be told apart from legitimate work | Regular hunting, or prevention |

Forcing the last type into a rule leads to an exclusion list that never stops growing.

## 4. Write the rule

Writing in Sigma keeps the logic when products change. Conversion does not guarantee the same meaning, so always read the converted query too.

### Do not write a sequence as a single condition

This condition passes the syntax check and can never match, because one event's `eventName` cannot hold two values at once.

```yaml
detection:
  create_user: {eventName: CreateUser}
  attach_policy: {eventName: AttachUserPolicy}
  condition: create_user and attach_policy
```

Write a sequence of events as a correlation rule.

```yaml
title: IAM user creation
name: iam_create_user
status: experimental
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: iam.amazonaws.com
    eventName: CreateUser
  condition: selection
level: low
---
title: Admin policy attachment
name: iam_attach_admin_policy
status: experimental
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: iam.amazonaws.com
    eventName: AttachUserPolicy
    requestParameters.policyArn|endswith: ':policy/AdministratorAccess'
  condition: selection
level: medium
---
title: IAM user creation followed by admin policy attachment
status: experimental
correlation:
  type: temporal_ordered
  rules:
    - iam_create_user
    - iam_attach_admin_policy
  group-by:
    - userIdentity.arn
  timespan: 10m
falsepositives:
  - Legitimate automation that provisions admin accounts
level: high
```

Give each rule you put into operation its own `id` (UUID).

When this example was converted on 2026-12-31 with sigma-cli 4.2.0 and the Splunk backend 3.3.0, the query cut time into fixed windows with `bin _time span=10m`. Events at 10:09 and 10:11 land in different windows and do not fire, although they are within 10 minutes. Include a test that crosses the boundary, or fix the converted query.

The example also has limits in its logic. It does not fire when different identities perform the two operations, when an admin-equivalent policy with another name is used, or when the gap exceeds 10 minutes. State such limits in the rule description and cover them with another rule or a hunt.

## 5. Test

Passing a syntax check and converting do not show that a rule detects anything. Record these five.

1. Positive: perform the behavior in an authorized environment or replay real past data, and confirm that it fires
2. Negative: run legitimate business data and count the hits and their reasons
3. Boundary: edges of the time window, missing fields, letter case, late logs
4. Variation: does it still fire when the easily changed features from step 1 change?
5. Silence: will anyone notice if the log stops?

Mark anything not tried as "untested". Tell the responsible SOC about test events in advance, or get approval from the person in charge for an unannounced test.

## 6. Connect it to first response

Ship the rule with what the person receiving the alert does in the first five minutes.

- One sentence on what may have happened
- The first records to look at, with the query
- Conditions for calling it benign, and whom to ask
- Conditions for escalation, and the contact
- Containment options and their business impact. A person decides whether to carry them out

Do not ship a rule whose volume the receivers cannot handle. Multiply expected alerts per day by minutes per alert and agree with them that it is acceptable.

## 7. Manage its state

- Hypothesis result: supported, rejected, or inconclusive. Reject only when the records existed and nothing was found. Without records, it is inconclusive
- Rule state: testing, in operation, or stopped, with an owner and a review date
- A rule that never fires: use a positive test to tell apart a broken log, a wrong condition, and an event that has not occurred
- Added exclusions: a reason, an expiry date, and an approver

## Output

Produce this for each finding.

1. Facts: the original finding, the behavior that is hard to change, logs checked and gaps
2. Analysis: the type chosen and why, conditions under which it does not fire, expected volume
3. Conclusion: which of detection, hunting, logging improvement, or prevention takes it
4. Recommended actions: rule, test results (including untested items), first response, owner, review date

For several findings, start with a summary table and list the ones that cannot be detected first.

## Source

Written with reference to `threat-hunting` from zhaoxuya520/reverse-skill (MIT), featured in The Hacking Skills Book (ecapridev, 2026), and `siem-detection` from briiirussell/cybersecurity-skills (MIT), one of the book's source repositories. The correlation example is original and its conversion was checked. It has not been confirmed to fire on logs from a real environment.
