# Handover and reporting

Write for the decision the reader makes next. In every document, never leave a field blank or at zero when its data could not be retrieved.

## Handover

Order items by what the next person must act on first.

1. Cases not yet contained, and cases whose updates have stalled
2. Actions waiting for approval, and how long they have waited
3. Items past their deadline, and items about to pass it
4. Logs that have stopped, and what cannot be seen as a result
5. Unassigned items, and items whose owner leaves with this shift
6. Things to keep watching, and until when

For each case, write one line each for what is known, what is still unknown, the next step, and the owner. Compare with the previous handover and check that nothing disappeared without explanation.

If case management or the SIEM could not be read, write "data unavailable" and do not report the overall state as normal. "Nothing abnormal" is allowed only when the necessary searches succeeded.

## Metrics

Show the share of missing data before the numbers. If many cases have no conclusion, neither the false positive rate nor the response times can be trusted.

| Metric | Include | Example of misreading |
|---|---|---|
| Time to detect, respond, recover | Definition of start and end, count, median and 90th percentile | Looking only at the mean and missing a few prolonged cases |
| False positives and legitimate activity per rule | Separate counts for the two, and the count without a conclusion | Adding them up and discarding a correct rule |
| Share closed automatically | Result of sample checks | Counting cases closed without investigation as improvement |
| ATT&CK techniques covered | Whether tested, whether logs exist | Reading the number of tags as detection ability |

Shorter times are not an improvement if cases without a conclusion are increasing. Use per-person numbers to balance load, not to rank people.

## Incident report

### 1. Build the timeline

Convert times to one time zone and keep the original offset. When sources disagree, keep both and write why one was chosen. Distinguish initial compromise, detection, declaration, confirmed containment, and recovery.

### 2. Write what is unknown

| Situation | Wording |
|---|---|
| The entry path cannot be identified | Write "unknown", with the scope examined and the candidates |
| No evidence of exfiltration | Write "not observed in [log] for [period]; [log] was not retained" |
| Attributing the attacker | Attach the source and confidence, and keep it out of external documents |
| Issued during the investigation | Mark "interim" with a cutoff time, and show what may change |

"There was no exfiltration" is allowed only when the necessary logs were complete.

### 3. Analyze conditions, not people

Explain decisions from the information visible at the time. Write conditions that can be fixed: not "failed to check", but "the notification did not show the target's importance, so priority could not be judged". Do not reduce the cause to a single one.

Share lessons with those concerned as soon as they are known, without waiting for recovery to finish.

### 4. Turn improvements into work

Give each improvement a responsible role, a deadline, and a way to confirm completion. "Strengthen monitoring" is not an item. Write "collect process creation logs from the target servers and confirm that a test event reaches the SIEM".

### 5. Separate by reader

Show management the business impact, current state, remaining risk, and decisions requested on one page. Give engineers the timeline, evidence, scope, and indicators. Check that counts and dates match in both.

For legal reporting duties, show that a duty may apply and the candidate deadlines, and ask legal to decide. Make no judgment on paying a ransom.

## Done when

- Every fact refers to evidence, and inferences are marked
- Data that could not be retrieved and open questions are listed
- Improvements have an owner, a deadline, and a way to confirm them
- Secrets and unnecessary personal data are removed

## Sources

- NIST SP 800-61 Rev. 3 (2025) https://doi.org/10.6028/NIST.SP.800-61r3 . Used for sharing lessons early
- Textbook for Security Response Organizations v3.1 (ISOG-J, 2023, in Japanese) https://isog-j.org/output/2023/Textbook_soc-csirt_v3.1.pdf . Used for marking unknowns and keeping records
- Rewritten with reference to `shift-handover-report`, `soc-metrics-report`, and `incident-report-writer` in JoasASantos/Defensive-AI-Agents-Prompts (Apache-2.0)
