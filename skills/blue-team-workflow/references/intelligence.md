# Intelligence

Measure results by the decisions that became possible, not by the number of articles read.

## Procedure

### 1. Derive questions from decisions

"About ransomware" is a topic, not a question. Phrase it so that the answer changes what someone does, such as "Which techniques do attackers use for initial access against the VPN appliances we run?"

For each question, set who uses the answer, who owns it, a deadline, and a review date. Drop questions whose answer would change nobody's actions.

### 2. Record sources

Note the publisher, title, URL, publication date, retrieval date, and sharing limits (TLP). Do not lead with undated information. If a source could not be retrieved, mark the point "to be collected" instead of filling it in from memory.

Rate the reliability of the source separately from the credibility of the content. A reliable publisher can carry unconfirmed information, and an unknown one can carry verified information. Several articles that cite the same original are not independent corroboration.

### 3. Check relevance to the organization

| Check | Source | If unknown |
|---|---|---|
| Is the affected product and version in use? | Asset inventory, configuration data | Write "asset not confirmed" and name who to ask |
| Is it exposed externally? | External asset list, firewall settings | Prioritize as if it were exposed |
| Is exploitation confirmed? | Vendor notice, CISA KEV | Write "none published", not "not exploited" |
| Can the technique be detected? | Rule list and test records | Write "detection not confirmed" |

### 4. Write the judgment

Separate facts from judgments, and state the assumptions behind each judgment. Say how the conclusion would change if an assumption failed.

Do not mix likelihood (how probable) and confidence (how strong the basis is) in one sentence. Write them apart: "This is likely. Confidence is low. There is only one source." When using probability words, follow the organization's agreed scale.

### 5. Hand over

Give detection and hunting the technique, not only a list of indicators. Put an expiry date on IP addresses and domains. Apply the strictest sharing limit among the sources used.

## Done when

- The question is answered, or the reason it cannot be and where to collect next is written
- Every claim has a retrieved source and a date
- Impact on the organization is marked confirmed, not applicable, or not checked

## Sources

- ICD 203 Analytic Standards (US Office of the Director of National Intelligence) https://archive.dni.gov/files/documents/ICD/ICD-203.pdf . Used for separating likelihood from confidence and for stating assumptions
- Textbook for Security Response Organizations v3.1 (ISOG-J, 2023, in Japanese) https://isog-j.org/output/2023/Textbook_soc-csirt_v3.1.pdf . Used for assessing the reliability and relevance of external information
- Rewritten with reference to `intel-requirements-and-reporting` and `vulnerability-threat-watch` in JoasASantos/Defensive-AI-Agents-Prompts (Apache-2.0)
