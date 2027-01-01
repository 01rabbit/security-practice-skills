# Triage and containment

This document helps with planning and recording. Carry out containment only after approval from someone with authority.

## Procedure

### 1. Reach a verdict on the alert

Group alerts on the same host, user, or destination, then check five points.

1. What is the target? Importance, owner, sensor state
2. Whose action is it? Privileges, employment status, whether it is a service account
3. How rare is it? Spread and duration inside the organization
4. How did the same rule end before, and which fields differ this time?
5. What happened before and after? Authentication, process starts, connections, other alerts

| Verdict | Condition |
|---|---|
| Malicious | Evidence shows attacker activity |
| Attempted attack | A record shows it was blocked, and logs for the related scope show neither success nor follow-up |
| Legitimate business activity | The rule fired correctly, and a change record or the person in charge confirmed the work |
| False positive | The rule fired on something other than what it was meant to detect |
| Undetermined | One of the five points cannot be checked |

Do not close an alert only because it was a false positive before. Do not close it on the user's explanation alone.

### 2. Set the scope and approach

List affected hosts, accounts, keys, mailboxes, and cloud resources, and mark each as confirmed, suspected, or cleared. For each access path, write the action that stops it and the paths that remain.

| Situation | Approach |
|---|---|
| Encryption, destruction, exfiltration, or fraudulent payment in progress | Propose stopping it at once and request urgent approval. Accept that the attacker will notice |
| Attacker is hidden and the scope is still growing | Propose stopping all paths together once they are known. State the time limit for waiting and the risk meanwhile |
| Cannot decide | Show both options and their impact to the person leading the response |

Waiting carries risk. NIST SP 800-61 Rev. 3 warns that while containment is delayed to gather evidence, the attacker could escalate access or compromise other systems, and it asks that feasibility be discussed with legal first.

### 3. Check the impact

- Is it an identity system, backup, virtualization platform, control system, or single point of failure?
- Do services depend on the account?
- Is the address to be blocked shared by a CDN or cloud provider?
- Is the sensor healthy enough to receive the isolation command?
- Can evidence still be collected afterwards? Powering off loses memory

If any applies, consider a narrower action first and add the asset owner to the approval.

### 4. Cut the paths together

If only one is stopped, the attacker can return through the others.

| Target | Handle together | Verify |
|---|---|---|
| Cloud account | Session revocation, credential change, MFA methods and devices the attacker added, app consents, mail forwarding rules | No successful sign-in from the attacker's sources after revocation. Keep watching for the remaining life of issued tokens |
| Host | Isolation, persistence check, blocking of destinations | No traffic other than management, seen in network records separate from the host |
| Access key | Disabling, and a check for users and keys created with it | Calls fail after disabling |
| Domain administrator level | Privilege removal, check for created accounts, handling of krbtgt | Replication is healthy, and whether new suspicious authentications appear |

Because krbtgt keeps a history of two passwords, it must be changed twice. Microsoft's procedure sets a 10-hour wait between changes. If ticket lifetimes have been extended, wait longer than that value. The effect is domain-wide, so the person responsible for Active Directory decides when to do it.

Do not notify the user of a compromised host through mail or chat that may also be compromised. Do not submit samples to public analysis services. Either can tip off the attacker.

### 5. Request approval

Put the following together for each action. Present actions that only make sense together as one set.

```text
Action and target:
Basis (event IDs and times):
Business impact and scope:
Risk of not acting:
How to undo, and time needed:
How to verify afterwards:
Approver and approval deadline:
```

If only part is approved and an access path would remain, say so before acting.

### 6. Verify, and keep it reversible

Record the state before the action, who did it, the time, and the result. Do not take "success" in the console as proof of containment; confirm the effect in a separate record. If new signs of compromise appear, return to step 2 and review the scope.

Put an expiry date on temporary blocks. Releasing isolation also needs a basis and approval. Begin eradication once the known access paths are accounted for, containment is working, and the needed evidence has been collected.

## Done when

- Every path is marked confirmed stopped, remaining, or not checked
- Executed actions, failed actions, and proposals not executed are written separately
- There is a way to undo, an expiry date, and a next person in charge

## Sources

- NIST SP 800-61 Rev. 3 (2025) https://doi.org/10.6028/NIST.SP.800-61r3
- Federal Government Cybersecurity Incident and Vulnerability Response Playbooks (CISA) https://www.cisa.gov/sites/default/files/2024-08/Federal_Government_Cybersecurity_Incident_and_Vulnerability_Response_Playbooks_508C.pdf
- Changing krbtgt: Microsoft Learn https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/ad-forest-recovery-resetting-the-krbtgt-password and CISA CM0050 https://www.cisa.gov/eviction-strategies-tool/info-countermeasures/CM0050
- Rewritten with reference to `investigate-case` in Vigil-SOC/vigil, and `alert-triage` and `containment-orchestrator` in JoasASantos/Defensive-AI-Agents-Prompts (all Apache-2.0)
