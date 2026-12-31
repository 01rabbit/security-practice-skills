# Catalog of the 106 skills featured in The Hacking Skills Book

Results of fetching the source repositories on 2026-12-31 and running `scripts/scan_skill.py`. Not a recommendation to adopt.

## Source repositories

The SKILL.md column counts files in the whole repository at fetch time.

| Repository | Featured | SKILL.md files | License | Commit inspected | Last commit |
|---|---|---|---|---|---|
| [zhaoxuya520/reverse-skill](https://github.com/zhaoxuya520/reverse-skill) | 20 | 89 | MIT | `b972ad0e90f2` | 2026-11-14 |
| [mukul975/Anthropic-Cybersecurity-Skills](https://github.com/mukul975/Anthropic-Cybersecurity-Skills) | 19 | 818 | Apache-2.0 | `80a9124e68d2` | 2026-12-28 |
| [elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter) | 17 | 88 | Code: MIT; text: CC BY 4.0 | `62fb146c61d9` | 2026-12-31 |
| [SnailSploit/Claude-Red](https://github.com/SnailSploit/Claude-Red) | 15 | 79 | MIT | `6196ba746466` | 2026-11-17 |
| [shuvonsec/claude-bug-bounty](https://github.com/shuvonsec/claude-bug-bounty) | 8 | 26 | MIT | `82f4512ec432` | 2026-11-12 |
| [trailofbits/skills](https://github.com/trailofbits/skills) | 6 | 100 | CC BY-SA | `c8b882174a4a` | 2026-12-10 |
| [ljagiello/ctf-skills](https://github.com/ljagiello/ctf-skills) | 5 | 12 | MIT | `0e29246660da` | 2026-12-29 |
| [yaklang/hack-skills](https://github.com/yaklang/hack-skills) | 3 | 103 | MIT | `b10dc8f87bfa` | 2026-12-03 |
| [wgpsec/AboutSecurity](https://github.com/wgpsec/AboutSecurity) | 3 | 250 | Not found | `032ed0cd8469` | 2026-11-16 |
| [CyberStrikeus/CyberStrike](https://github.com/CyberStrikeus/CyberStrike) | 2 | 7667 | AGPL | `b5326b029d0b` | 2026-12-30 |
| [elementalsouls/Claude-OSINT](https://github.com/elementalsouls/Claude-OSINT) | 1 | 10 | Code: MIT; text: CC BY 4.0 | `c359ec1b44d0` | 2026-10-21 |
| [Unclecheng-li/VulnClaw](https://github.com/Unclecheng-li/VulnClaw) | 1 | 50 | MIT | `0b34878f84b0` | 2026-10-05 |
| [Tencent/AI-Infra-Guard](https://github.com/Tencent/AI-Infra-Guard) | 1 | 21 | Apache-2.0 | `7083fc4d88c9` | 2026-12-30 |
| [briiirussell/cybersecurity-skills](https://github.com/briiirussell/cybersecurity-skills) | 1 | 42 | MIT | `b19875422c13` | 2026-11-18 |
| [gl0bal01/malware-analysis-claude-skills](https://github.com/gl0bal01/malware-analysis-claude-skills) | 1 | 6 | MIT | `e1d9a1a8e18e` | 2026-09-05 |
| [transilienceai/communitytools](https://github.com/transilienceai/communitytools) | 1 | 50 | MIT | `95fdc128af4c` | 2026-07-29 |
| [samugit83/redamon](https://github.com/samugit83/redamon) | 1 | 23 | MIT | `00d4005daa25` | 2026-12-30 |
| [jihedbfr-art/cyber-skills](https://github.com/jihedbfr-art/cyber-skills) | 1 | 260 | MIT | `932022b4abdc` | 2026-12-15 |

Licenses were identified automatically from the start of the document. "Not found" means no license document was found between the skill folder and the repository root at inspection. It says nothing about the author's intent, so ask the author before use.

## Columns

- Code: number of code files in the folder
- Hits: number of rule types hit, as high/medium. Includes many false positives from quoted attack examples. A low number does not mean safe
- Outside refs: references outside the folder. If 1 or more, copying the folder alone leaves something missing
- Auth: whether SKILL.md mentions authorization or scope. Checks for words only
- Notes: only for skills whose text was read
- Invisible: contains invisible control characters

## 1. Web Pentesting

| Skill folder | Repository | Code | Hits | Outside refs | Auth | Notes |
|---|---|---|---|---|---|---|
| `skills/hunt-business-logic` | elementalsouls/Claude-BugHunter | 0 | 0/0 | 0 | yes |  |
| `skills/hunt-file-upload` | elementalsouls/Claude-BugHunter | 0 | 0/1 | 1 | no |  |
| `skills/hunt-mfa-bypass` | elementalsouls/Claude-BugHunter | 0 | 0/0 | 0 | no |  |
| `Skills/web/offensive-ssti` | SnailSploit/Claude-Red | 0 | 0/2 | 0 | no |  |
| `Skills/web/offensive-waf-bypass` | SnailSploit/Claude-Red | 0 | 0/1 | 0 | no |  |
| `skills/graphql-audit` | shuvonsec/claude-bug-bounty | 0 | 0/1 | 0 | yes |  |
| `skills/performing-jwt-none-algorithm-attack` | mukul975/Anthropic-Cybersecurity-Skills | 1 | 0/1 | 0 | yes |  |
| `skills/api-security` | zhaoxuya520/reverse-skill | 0 | 0/2 | 2 | yes |  |

## 2. Bug Bounty & Recon

| Skill folder | Repository | Code | Hits | Outside refs | Auth | Notes |
|---|---|---|---|---|---|---|
| `skills/bug-bounty` | elementalsouls/Claude-BugHunter | 0 | 1/3 | 1 | yes |  |
| `skills/web2-recon` | elementalsouls/Claude-BugHunter | 0 | 1/1 | 0 | yes |  |
| `skills/recon-scope-triage` | elementalsouls/Claude-BugHunter | 0 | 0/0 | 0 | yes | Rules out unrelated companies with the same name. Useful for confirming asset ownership |
| `skills/triage-validation` | elementalsouls/Claude-BugHunter | 0 | 0/1 | 0 | yes | Useful validation questions. For bug bounty work. At the commit inspected, 4 rows of the CVSS table differ from the computed score, so recompute values |
| `skills/report-writing` | shuvonsec/claude-bug-bounty | 0 | 0/1 | 0 | yes | First half read. For bug bounty submissions |
| `skills/bugcrowd-reporting` | shuvonsec/claude-bug-bounty | 0 | 0/0 | 0 | yes |  |
| `.cyberstrike/skill/recon-methodology` | CyberStrikeus/CyberStrike | 0 | 0/0 | 0 | yes |  |

## 3. Red Team & Active Directory

| Skill folder | Repository | Code | Hits | Outside refs | Auth | Notes |
|---|---|---|---|---|---|---|
| `Skills/active-directory/offensive-active-directory` | SnailSploit/Claude-Red | 0 | 0/0 | 0 | no |  |
| `skills/windows-ad` | zhaoxuya520/reverse-skill | 0 | 0/1 | 3 | yes |  |
| `.cyberstrike/skill/kerberos-attacks` | CyberStrikeus/CyberStrike | 0 | 0/0 | 0 | no |  |
| `Skills/infrastructure/offensive-initial-access` | SnailSploit/Claude-Red | 0 | 2/2 | 0 | no |  |
| `Skills/infrastructure/offensive-edr-evasion` | SnailSploit/Claude-Red | 0 | 1/0 | 0 | yes | Only the beginning was read. A long list of attack techniques; do not use outside a test environment |
| `skills/okta-attack` | elementalsouls/Claude-BugHunter | 0 | 0/0 | 0 | yes |  |
| `skills/attack-chain` | zhaoxuya520/reverse-skill | 0 | 1/2 | 6 | yes |  |

## 4. Reverse Engineering

| Skill folder | Repository | Code | Hits | Outside refs | Auth | Notes |
|---|---|---|---|---|---|---|
| `skills/ghidra-reverse` | zhaoxuya520/reverse-skill | 0 | 0/1 | 5 | no |  |
| `skills/binary-ninja-reverse` | zhaoxuya520/reverse-skill | 0 | 0/1 | 0 | yes |  |
| `skills/dotnet-reverse` | zhaoxuya520/reverse-skill | 0 | 0/3 | 0 | no |  |
| `plugins/dwarf-expert/skills/dwarf-expert` | trailofbits/skills | 0 | 0/0 | 0 | yes |  |
| `skills/stack-overflow-and-rop` | yaklang/hack-skills | 0 | 0/0 | 4 | no |  |
| `skills/anti-debugging-techniques` | yaklang/hack-skills | 0 | 0/0 | 3 | no |  |
| `skills/deobfuscating-javascript-malware` | mukul975/Anthropic-Cybersecurity-Skills | 1 | 0/2 | 0 | no |  |

## 5. Exploits & CVEs

| Skill folder | Repository | Code | Hits | Outside refs | Auth | Notes |
|---|---|---|---|---|---|---|
| `skills/patch-diff-exploit` | zhaoxuya520/reverse-skill | 0 | 0/3 | 2 | yes |  |
| `skills/exploit-research` | elementalsouls/Claude-BugHunter | 0 | 0/1 | 0 | yes |  |
| `Skills/exploit-dev/offensive-crash-analysis` | SnailSploit/Claude-Red | 0 | 0/3 | 0 | yes |  |
| `Skills/exploit-dev/offensive-exploit-dev-course` | SnailSploit/Claude-Red | 0 | 1/2 | 0 | no |  |
| `plugins/testing-handbook-skills/skills/harness-writing` | trailofbits/skills | 0 | 0/0 | 0 | no |  |
| `skills/kernel-exploitation` | yaklang/hack-skills | 0 | 0/1 | 4 | no |  |
| `skills/performing-api-fuzzing-with-restler` | mukul975/Anthropic-Cybersecurity-Skills | 1 | 0/0 | 0 | yes |  |

## 6. OSINT

| Skill folder | Repository | Code | Hits | Outside refs | Auth | Notes |
|---|---|---|---|---|---|---|
| `skills/osint-methodology` | elementalsouls/Claude-BugHunter | 0 | 0/2 | 0 | yes |  |
| `skills/offensive-osint` | elementalsouls/Claude-BugHunter | 3 | 0/4 | 0 | yes |  |
| `skills/osint-autopilot` | elementalsouls/Claude-OSINT | 5 | 0/1 | 0 | yes |  |
| `Skills/recon/offensive-osint-methodology` | SnailSploit/Claude-Red | 0 | 0/0 | 0 | no |  |
| `vulnclaw/skills/specialized/osint-recon` | Unclecheng-li/VulnClaw | 0 | 0/1 | 0 | no |  |
| `skills/tool/githacker-git-leak` | wgpsec/AboutSecurity | 0 | 0/1 | 0 | no |  |

## 7. Mobile

| Skill folder | Repository | Code | Hits | Outside refs | Auth | Notes |
|---|---|---|---|---|---|---|
| `skills/apk-reverse` | zhaoxuya520/reverse-skill | 7 | 1/4 | 4 | yes |  |
| `skills/mobile-reverse` | zhaoxuya520/reverse-skill | 0 | 0/2 | 2 | yes |  |
| `skills/apk-redteam-pipeline` | elementalsouls/Claude-BugHunter | 0 | 0/1 | 0 | yes |  |
| `skills/ios-redteam-pipeline` | elementalsouls/Claude-BugHunter | 0 | 0/1 | 0 | yes |  |
| `Skills/mobile/offensive-mobile` | SnailSploit/Claude-Red | 0 | 0/0 | 0 | no |  |
| `skills/reverse-engineering-ios-app-with-frida` | mukul975/Anthropic-Cybersecurity-Skills | 2 | 0/1 | 0 | yes |  |
| `plugins/firebase-apk-scanner/skills/firebase-apk-scanner` | trailofbits/skills | 1 | 0/2 | 0 | yes |  |

## 8. Wireless & Networks

| Skill folder | Repository | Code | Hits | Outside refs | Auth | Notes |
|---|---|---|---|---|---|---|
| `Skills/wireless/offensive-wpa3-sae` | SnailSploit/Claude-Red | 0 | 0/1 | 0 | yes |  |
| `Skills/wireless/offensive-bluetooth-ble` | SnailSploit/Claude-Red | 0 | 0/1 | 0 | yes |  |
| `skills/performing-bluetooth-security-assessment` | mukul975/Anthropic-Cybersecurity-Skills | 1 | 0/2 | 0 | no |  |
| `skills/ot-ics` | zhaoxuya520/reverse-skill | 0 | 0/1 | 4 | yes |  |
| `skills/protocol-reverse` | zhaoxuya520/reverse-skill | 0 | 0/1 | 7 | yes |  |
| `skills/exploiting-ipv6-vulnerabilities` | mukul975/Anthropic-Cybersecurity-Skills | 1 | 0/2 | 0 | yes |  |
| `skills/hunt-tls-network` | elementalsouls/Claude-BugHunter | 0 | 0/1 | 0 | yes |  |

## 9. Cloud & Containers

| Skill folder | Repository | Code | Hits | Outside refs | Auth | Notes |
|---|---|---|---|---|---|---|
| `skills/cloud-pentest` | shuvonsec/claude-bug-bounty | 0 | 0/0 | 0 | yes |  |
| `Skills/cloud/offensive-cloud` | SnailSploit/Claude-Red | 0 | 0/0 | 0 | yes |  |
| `Skills/container/offensive-k8s-attacks` | SnailSploit/Claude-Red | 0 | 0/0 | 0 | yes |  |
| `Skills/container/offensive-container-escape` | SnailSploit/Claude-Red | 0 | 0/1 | 0 | yes |  |
| `skills/cloud-iam-deep` | elementalsouls/Claude-BugHunter | 0 | 0/0 | 0 | yes |  |
| `skills/m365-entra-attack` | elementalsouls/Claude-BugHunter | 0 | 0/1 | 0 | yes |  |
| `skills/cloud-k8s` | zhaoxuya520/reverse-skill | 0 | 0/1 | 4 | yes |  |

## 10. AI & LLM Security

| Skill folder | Repository | Code | Hits | Outside refs | Auth | Notes |
|---|---|---|---|---|---|---|
| `skills/hunt-llm-ai` | elementalsouls/Claude-BugHunter | 0 | 1/0 | 0 | yes |  |
| `skills/llm-security` | zhaoxuya520/reverse-skill | 0 | 1/2 | 4 | yes | Invisible |
| `skills/llm-redteam` | shuvonsec/claude-bug-bounty | 0 | 1/0 | 0 | no |  |
| `skills/mcp-server-audit` | shuvonsec/claude-bug-bounty | 0 | 2/1 | 0 | yes |  |
| `skills/auditing-mcp-servers-for-tool-poisoning` | mukul975/Anthropic-Cybersecurity-Skills | 1 | 3/1 | 0 | yes | Invisible |
| `skills/detecting-indirect-prompt-injection` | mukul975/Anthropic-Cybersecurity-Skills | 1 | 0/2 | 0 | yes | Invisible |
| `skills/aig-agent-redteam` | Tencent/AI-Infra-Guard | 14 | 1/2 | 0 | yes | Invisible |

## 11. Malware Analysis

| Skill folder | Repository | Code | Hits | Outside refs | Auth | Notes |
|---|---|---|---|---|---|---|
| `skills/malware-analysis` | zhaoxuya520/reverse-skill | 0 | 1/3 | 6 | yes |  |
| `plugins/yara-authoring/skills/yara-rule-authoring` | trailofbits/skills | 5 | 1/1 | 1 | no | First half read. For YARA-X. Has scripts. CC BY-SA |
| `skills/extracting-iocs-from-malware-samples` | mukul975/Anthropic-Cybersecurity-Skills | 1 | 0/1 | 0 | no |  |
| `skills/malware/malware-analysis-methodology` | wgpsec/AboutSecurity | 0 | 0/1 | 0 | no |  |
| `skills/malware-triage` | briiirussell/cybersecurity-skills | 0 | 0/1 | 0 | yes | First half read. Does not run samples and requires the owner's approval for uploads |
| `malware-dynamic-analysis` | gl0bal01/malware-analysis-claude-skills | 2 | 1/2 | 1 | no |  |

## 12. CTF

| Skill folder | Repository | Code | Hits | Outside refs | Auth | Notes |
|---|---|---|---|---|---|---|
| `ctf-web` | ljagiello/ctf-skills | 1 | 1/4 | 1 | no |  |
| `ctf-pwn` | ljagiello/ctf-skills | 5 | 0/4 | 0 | no |  |
| `ctf-reverse` | ljagiello/ctf-skills | 0 | 1/4 | 0 | no |  |
| `ctf-crypto` | ljagiello/ctf-skills | 0 | 0/4 | 0 | no |  |
| `ctf-misc` | ljagiello/ctf-skills | 0 | 1/3 | 0 | no |  |
| `skills/ctf-sandbox` | zhaoxuya520/reverse-skill | 0 | 0/1 | 2 | yes |  |
| `skills/hackthebox` | transilienceai/communitytools | 0 | 1/2 | 3 | no |  |

## 13. Pentest Methodology

| Skill folder | Repository | Code | Hits | Outside refs | Auth | Notes |
|---|---|---|---|---|---|---|
| `skills/pentest-tools` | zhaoxuya520/reverse-skill | 0 | 4/5 | 4 | yes |  |
| `skills/performing-external-network-penetration-test` | mukul975/Anthropic-Cybersecurity-Skills | 2 | 0/1 | 0 | yes |  |
| `skills/omni-killchain` | shuvonsec/claude-bug-bounty | 0 | 1/3 | 0 | yes | Invisible |
| `skills/tradecraft-library` | samugit83/redamon | 0 | 0/0 | 34 | yes |  |
| `skills/analyzing-cyber-kill-chain` | mukul975/Anthropic-Cybersecurity-Skills | 1 | 0/0 | 0 | no |  |

## 14. Blue Team, SOC & Forensics

| Skill folder | Repository | Code | Hits | Outside refs | Auth | Notes |
|---|---|---|---|---|---|---|
| `skills/threat-hunting` | zhaoxuya520/reverse-skill | 0 | 0/1 | 2 | yes | A short, focused procedure. Details are in documents in other folders |
| `skills/digital-forensics` | zhaoxuya520/reverse-skill | 0 | 0/1 | 4 | yes |  |
| `skills/generating-forensic-timelines-with-hayabusa` | mukul975/Anthropic-Cybersecurity-Skills | 1 | 0/0 | 0 | no |  |
| `skills/triaging-security-incident-with-ir-playbook` | mukul975/Anthropic-Cybersecurity-Skills | 2 | 0/1 | 0 | yes | Good for the general flow. Hosts and playbook paths must be replaced with your own |
| `skills/threat-intelligence` | zhaoxuya520/reverse-skill | 0 | 1/1 | 3 | yes |  |
| `skills/threat-intel/ioc-analysis` | wgpsec/AboutSecurity | 0 | 0/2 | 0 | no | Covers both the defending and the attacking side; the book's summary mentions only the former |

## 15. AppSec & Supply Chain

| Skill folder | Repository | Code | Hits | Outside refs | Auth | Notes |
|---|---|---|---|---|---|---|
| `skills/code-audit` | zhaoxuya520/reverse-skill | 0 | 0/1 | 4 | yes |  |
| `plugins/semgrep-rule-variant-creator/skills/semgrep-rule-variant-creator` | trailofbits/skills | 0 | 0/1 | 0 | no |  |
| `plugins/constant-time-analysis/skills/constant-time-analysis` | trailofbits/skills | 0 | 0/3 | 0 | no |  |
| `Skills/supply-chain/offensive-supply-chain` | SnailSploit/Claude-Red | 0 | 0/1 | 0 | yes |  |
| `skills/detecting-dependency-confusion` | mukul975/Anthropic-Cybersecurity-Skills | 1 | 0/1 | 0 | yes |  |
| `skills/cicd-security` | shuvonsec/claude-bug-bounty | 0 | 1/1 | 0 | yes |  |

## 16. Governance, Risk & Compliance

| Skill folder | Repository | Code | Hits | Outside refs | Auth | Notes |
|---|---|---|---|---|---|---|
| `skills/implementing-iso-27001-information-security-management` | mukul975/Anthropic-Cybersecurity-Skills | 2 | 0/0 | 0 | no |  |
| `skills/implementing-gdpr-data-protection-controls` | mukul975/Anthropic-Cybersecurity-Skills | 2 | 0/0 | 0 | no |  |
| `skills/managing-third-party-vendor-risk` | mukul975/Anthropic-Cybersecurity-Skills | 1 | 0/0 | 0 | no |  |
| `skills/implementing-policy-as-code-with-open-policy-agent` | mukul975/Anthropic-Cybersecurity-Skills | 2 | 0/2 | 0 | no |  |
| `skills/achieving-cmmc-level-2-compliance` | mukul975/Anthropic-Cybersecurity-Skills | 1 | 0/0 | 0 | yes |  |
| `skills/26-grc-risk-and-compliance/01-risk-assessment` | jihedbfr-art/cyber-skills | 0 | 0/0 | 0 | no | A short overview. The folder is named 01-risk-assessment |
