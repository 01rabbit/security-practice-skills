# Detection

A rule that exists is not proof of detection. Treat logs arriving, the rule firing, and a person being able to act as one deliverable.

## Procedure

### 1. Start from behavior

Write the behavior to detect in one sentence, then list other ways to achieve it. Starting from a particular tool or indicator means missing the behavior as soon as the implementation changes.

### 2. Choose features that are hard to change

MITRE's Summiting the Pyramid sorts observable features into five levels by the effort an attacker needs to avoid them. The table below condenses that idea for decisions.

| Feature | Effort for the attacker | Use |
|---|---|---|
| Hashes, file names, IP addresses, domains | Change a value | Supplement with an expiry date |
| Arguments and settings of a specific tool | Reconfigure the tool | Supplement. Include other spellings in tests |
| System behavior the technique cannot do without | Change the technique itself | Anchor of the detection |

The level does not follow from the type of field alone. A named pipe the attacker names freely and one fixed by a specification differ in how easily they change.

Take particular care with command-line matching. A study of 292 Windows process creation rules as of February 2021 found 110 fully and 19 partially evadable. The evasions inserted quotes, used synonymous arguments, omitted characters, reordered arguments, or wrote values in another notation.

### 3. Check the logs

Look at real events to confirm that the target systems send them, the needed fields are filled, and delay and retention are acceptable. If not, the deliverable is a request to improve logging, not a rule.

### 4. Look for existing rules

Before writing a new rule, search public rules and your own. Check the log assumptions, exclusions, and license of any rule you find before using it.

### 5. Review exclusions

An exclusion is a change that deliberately creates a place where the rule does not fire.

| Check | Do not accept |
|---|---|
| Can the attacker produce the value? | File name only, user-writable path, command-line words only |
| Is the activity identified? | Groups of connections or processes nobody can explain |
| Is the scope minimal? | All business servers, all service accounts |
| Is there an expiry date and an owner? | Exclusions without an end date |
| Do past true positives still fire? | Untested exclusions |

A preprint on the change history of SigmaHQ found that 87.2% of the exclusions it could track were still in place at the time of the study. Of the exclusion values holding a path, 64.1% could be satisfied by an unprivileged process simply by choosing a file name. Review the exclusions in public rules yourself before adopting them.

### 6. Test three layers

Perform the behavior in an authorized environment and check in order:

1. Logs: an event with the needed fields arrived
2. Alert: the expected rule fired within the set time at the right severity
3. Response: it reached the person in charge, who could begin the first check

Also confirm that similar benign operations do not fire and that someone would notice if the logs stopped. If a protection product only blocked the action and no alert appeared, do not count it as a pass. If one variant fired, write that "that variant was detected".

### 7. Hand over to the recipients

With each rule, give its purpose, how it works, blind spots, known benign causes, how to test it, the first records to check, and when to escalate. Do not deploy a rule whose expected volume the recipients cannot handle. Get approval for deployment, as it is in the same tier as containment.

## Done when

- Results for the three layers, and items not tested, are written
- The conditions under which the rule stops firing are written
- There is an owner, a review date, and an expiry date for exclusions

## Sources

- Summiting the Pyramid (MITRE CTID, Apache-2.0) https://github.com/center-for-threat-informed-defense/summiting-the-pyramid . The table is our own condensation
- Alerting and Detection Strategies Framework (Palantir) https://github.com/palantir/alerting-detection-strategy-framework
- Uetz et al., You Cannot Escape Me, USENIX Security 2024 https://arxiv.org/abs/2311.10197
- Dhananjeyan and Kumaran U, The Exclusion Ratchet, arXiv:2608.31062 (preprint, 2026) https://arxiv.org/abs/2608.31062
- Rewritten with reference to `detection-validation` and `detection-tuning` in JoasASantos/Defensive-AI-Agents-Prompts (Apache-2.0)
