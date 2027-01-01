# Hunting

Hunting answers one question by a deadline. It is different from browsing logs.

## Procedure

### 1. Write the hypothesis

Fill in the four parts of ABLE from PEAK.

| Part | What to write |
|---|---|
| Actor | The assumed adversary. If unknown, write something like "an intruder with ordinary user rights" |
| Behavior | One or two techniques to look for |
| Location | Which systems, accounts, or segments of your own |
| Evidence | Which log, which field, and how it would appear |

Put it in one sentence: "If the actor did [behavior] in [location], we should see [evidence]." Decide beforehand what would make you drop the hypothesis. Rewrite any hypothesis that cannot be disproved.

### 2. Check visibility first

Before searching, count what share of the targets sends logs, whether the needed fields are present, and whether the period is covered. Remove targets you cannot see from the scope, and say so. If an event that always occurs in normal operation shows zero results, suspect broken collection.

### 3. Search so that explanations compete

1. Start with a volume check and narrow down from broad conditions
2. Choose searches whose results differ between the malicious and benign explanations
3. Weigh each record against every hypothesis, not only the one it was collected for
4. Widen only to systems, accounts, and destinations that appear in a record
5. Record the query, period, count, change from the previous query, and reasons for exclusions

When comparing with normal activity, normalize values before counting. Rarity is not evidence of malice.

### 4. Escalate midway

If you find evidence that makes an intrusion likely, move to `response.md` without waiting for the hunt to finish. Hunting does not isolate or disable anything.

### 5. Close

| Result | Condition | Next |
|---|---|---|
| Confirmed | Two or more independent sources support it and the benign explanation is ruled out | Hand over to response |
| Not found in the checked scope | Planned searches finished within the visible scope and every lead was explained | Keep the scope and period |
| Undetermined | A large part was not visible, or unexplained leads remain | Keep the logs needed and the next question |

At the deadline, close with one of the three even if unfinished. Close early if no further search could change the result.

Example wording when nothing was found:

```text
From 2026-12-01 to 12-30 (UTC), we examined the 112 of 120 target servers that were sending logs.
Searches Q1 to Q4 produced three leads, all of them maintenance work with change records.
Within the checked scope we found no persistence through service registration. Not checked: 8 servers that were down, and the time before the retention period.
```

### 6. Leave something behind

Do not measure the result only by whether something was found. Leave a candidate detection rule, a baseline, a logging gap, or a configuration improvement. If the same search is repeated, redo step 2 each time and examine only the difference from the previous run.

## Done when

- The hunt is closed with one of the three results
- The visible scope is stated in numbers
- The next person can repeat the same searches

## Sources

- Hypothesis-Driven Hunting with the PEAK Framework (Bianco, Splunk) https://www.splunk.com/en_us/blog/security/peak-hypothesis-driven-threat-hunting.html
- TaHiTI Threat Hunting Methodology (FI-ISAC NL) https://www.betaalvereniging.nl/wp-content/uploads/2026/03/TaHiTI-Threat-Hunting-Methodology-whitepaper.pdf . It calls a hypothesis disproven when no malicious activity is found; here the result is "not found" and limited to the visible scope
- Rewritten with reference to `hunt-method` in Vigil-SOC/vigil and `hypothesis-hunt` in JoasASantos/Defensive-AI-Agents-Prompts (both Apache-2.0)
