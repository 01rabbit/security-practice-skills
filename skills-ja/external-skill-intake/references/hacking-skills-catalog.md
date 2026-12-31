# The Hacking Skills Book 掲載106件の台帳

2026-12-31に掲載元を取得し、`scripts/scan_skill.py` で点検した結果。採用の推薦ではない。

## 掲載元のリポジトリ

SKILL.md数は、取得時にリポジトリ全体にあったファイル数。

| リポジトリ | 掲載 | SKILL.md数 | ライセンス | 点検したコミット | 最終更新 |
|---|---|---|---|---|---|
| [zhaoxuya520/reverse-skill](https://github.com/zhaoxuya520/reverse-skill) | 20 | 89 | MIT | `b972ad0e90f2` | 2026-11-14 |
| [mukul975/Anthropic-Cybersecurity-Skills](https://github.com/mukul975/Anthropic-Cybersecurity-Skills) | 19 | 818 | Apache-2.0 | `80a9124e68d2` | 2026-12-28 |
| [elementalsouls/Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter) | 17 | 88 | コード: MIT、本文: CC BY 4.0 | `62fb146c61d9` | 2026-12-31 |
| [SnailSploit/Claude-Red](https://github.com/SnailSploit/Claude-Red) | 15 | 79 | MIT | `6196ba746466` | 2026-11-17 |
| [shuvonsec/claude-bug-bounty](https://github.com/shuvonsec/claude-bug-bounty) | 8 | 26 | MIT | `82f4512ec432` | 2026-11-12 |
| [trailofbits/skills](https://github.com/trailofbits/skills) | 6 | 100 | CC BY-SA | `c8b882174a4a` | 2026-12-10 |
| [ljagiello/ctf-skills](https://github.com/ljagiello/ctf-skills) | 5 | 12 | MIT | `0e29246660da` | 2026-12-29 |
| [yaklang/hack-skills](https://github.com/yaklang/hack-skills) | 3 | 103 | MIT | `b10dc8f87bfa` | 2026-12-03 |
| [wgpsec/AboutSecurity](https://github.com/wgpsec/AboutSecurity) | 3 | 250 | 文書を確認できず | `032ed0cd8469` | 2026-11-16 |
| [CyberStrikeus/CyberStrike](https://github.com/CyberStrikeus/CyberStrike) | 2 | 7667 | AGPL | `b5326b029d0b` | 2026-12-30 |
| [elementalsouls/Claude-OSINT](https://github.com/elementalsouls/Claude-OSINT) | 1 | 10 | コード: MIT、本文: CC BY 4.0 | `c359ec1b44d0` | 2026-10-21 |
| [Unclecheng-li/VulnClaw](https://github.com/Unclecheng-li/VulnClaw) | 1 | 50 | MIT | `0b34878f84b0` | 2026-10-05 |
| [Tencent/AI-Infra-Guard](https://github.com/Tencent/AI-Infra-Guard) | 1 | 21 | Apache-2.0 | `7083fc4d88c9` | 2026-12-30 |
| [briiirussell/cybersecurity-skills](https://github.com/briiirussell/cybersecurity-skills) | 1 | 42 | MIT | `b19875422c13` | 2026-11-18 |
| [gl0bal01/malware-analysis-claude-skills](https://github.com/gl0bal01/malware-analysis-claude-skills) | 1 | 6 | MIT | `e1d9a1a8e18e` | 2026-09-05 |
| [transilienceai/communitytools](https://github.com/transilienceai/communitytools) | 1 | 50 | MIT | `95fdc128af4c` | 2026-07-29 |
| [samugit83/redamon](https://github.com/samugit83/redamon) | 1 | 23 | MIT | `00d4005daa25` | 2026-12-30 |
| [jihedbfr-art/cyber-skills](https://github.com/jihedbfr-art/cyber-skills) | 1 | 260 | MIT | `932022b4abdc` | 2026-12-15 |

ライセンスは文書の冒頭から自動で判別した。「文書を確認できず」は、スキルのフォルダからリポジトリの最上位までにライセンス文書が点検時に見つからなかったことを示す。作者の意図を示すものではないので、利用前に作者へ確認する。

## 列の意味

- コード: フォルダ内の実行可能なファイルの数
- 検出: 種類の数を「高/中」で示す。攻撃例の引用による誤検出を多く含む。少なさは安全を意味しない
- 外部参照: フォルダの外を指す参照の数。1以上なら、フォルダだけを複製すると一部が欠ける
- 許可: SKILL.mdに許可や対象範囲への言及があるか。語の有無だけを見ている
- 備考: 本文を読んだものだけに記載
- 不可視: 表示されない制御文字を含む

## 1. Web Pentesting

| スキルのフォルダ | リポジトリ | コード | 検出 | 外部参照 | 許可 | 備考 |
|---|---|---|---|---|---|---|
| `skills/hunt-business-logic` | elementalsouls/Claude-BugHunter | 0 | 0/0 | 0 | ○ |  |
| `skills/hunt-file-upload` | elementalsouls/Claude-BugHunter | 0 | 0/1 | 1 | － |  |
| `skills/hunt-mfa-bypass` | elementalsouls/Claude-BugHunter | 0 | 0/0 | 0 | － |  |
| `Skills/web/offensive-ssti` | SnailSploit/Claude-Red | 0 | 0/2 | 0 | － |  |
| `Skills/web/offensive-waf-bypass` | SnailSploit/Claude-Red | 0 | 0/1 | 0 | － |  |
| `skills/graphql-audit` | shuvonsec/claude-bug-bounty | 0 | 0/1 | 0 | ○ |  |
| `skills/performing-jwt-none-algorithm-attack` | mukul975/Anthropic-Cybersecurity-Skills | 1 | 0/1 | 0 | ○ |  |
| `skills/api-security` | zhaoxuya520/reverse-skill | 0 | 0/2 | 2 | ○ |  |

## 2. Bug Bounty & Recon

| スキルのフォルダ | リポジトリ | コード | 検出 | 外部参照 | 許可 | 備考 |
|---|---|---|---|---|---|---|
| `skills/bug-bounty` | elementalsouls/Claude-BugHunter | 0 | 1/3 | 1 | ○ |  |
| `skills/web2-recon` | elementalsouls/Claude-BugHunter | 0 | 1/1 | 0 | ○ |  |
| `skills/recon-scope-triage` | elementalsouls/Claude-BugHunter | 0 | 0/0 | 0 | ○ | 同名の別会社を除く手順。資産の所有確認に有用 |
| `skills/triage-validation` | elementalsouls/Claude-BugHunter | 0 | 0/1 | 0 | ○ | 検証の問いは有用。バグバウンティ向け。点検したコミットでは、CVSS早見表の4行が計算値と異なるため、値は計算し直す |
| `skills/report-writing` | shuvonsec/claude-bug-bounty | 0 | 0/1 | 0 | ○ | 前半を確認。バグバウンティの提出文が対象 |
| `skills/bugcrowd-reporting` | shuvonsec/claude-bug-bounty | 0 | 0/0 | 0 | ○ |  |
| `.cyberstrike/skill/recon-methodology` | CyberStrikeus/CyberStrike | 0 | 0/0 | 0 | ○ |  |

## 3. Red Team & Active Directory

| スキルのフォルダ | リポジトリ | コード | 検出 | 外部参照 | 許可 | 備考 |
|---|---|---|---|---|---|---|
| `Skills/active-directory/offensive-active-directory` | SnailSploit/Claude-Red | 0 | 0/0 | 0 | － |  |
| `skills/windows-ad` | zhaoxuya520/reverse-skill | 0 | 0/1 | 3 | ○ |  |
| `.cyberstrike/skill/kerberos-attacks` | CyberStrikeus/CyberStrike | 0 | 0/0 | 0 | － |  |
| `Skills/infrastructure/offensive-initial-access` | SnailSploit/Claude-Red | 0 | 2/2 | 0 | － |  |
| `Skills/infrastructure/offensive-edr-evasion` | SnailSploit/Claude-Red | 0 | 1/0 | 0 | ○ | 冒頭のみ確認。長い攻撃手法の一覧で、検証環境以外では使わない |
| `skills/okta-attack` | elementalsouls/Claude-BugHunter | 0 | 0/0 | 0 | ○ |  |
| `skills/attack-chain` | zhaoxuya520/reverse-skill | 0 | 1/2 | 6 | ○ |  |

## 4. Reverse Engineering

| スキルのフォルダ | リポジトリ | コード | 検出 | 外部参照 | 許可 | 備考 |
|---|---|---|---|---|---|---|
| `skills/ghidra-reverse` | zhaoxuya520/reverse-skill | 0 | 0/1 | 5 | － |  |
| `skills/binary-ninja-reverse` | zhaoxuya520/reverse-skill | 0 | 0/1 | 0 | ○ |  |
| `skills/dotnet-reverse` | zhaoxuya520/reverse-skill | 0 | 0/3 | 0 | － |  |
| `plugins/dwarf-expert/skills/dwarf-expert` | trailofbits/skills | 0 | 0/0 | 0 | ○ |  |
| `skills/stack-overflow-and-rop` | yaklang/hack-skills | 0 | 0/0 | 4 | － |  |
| `skills/anti-debugging-techniques` | yaklang/hack-skills | 0 | 0/0 | 3 | － |  |
| `skills/deobfuscating-javascript-malware` | mukul975/Anthropic-Cybersecurity-Skills | 1 | 0/2 | 0 | － |  |

## 5. Exploits & CVEs

| スキルのフォルダ | リポジトリ | コード | 検出 | 外部参照 | 許可 | 備考 |
|---|---|---|---|---|---|---|
| `skills/patch-diff-exploit` | zhaoxuya520/reverse-skill | 0 | 0/3 | 2 | ○ |  |
| `skills/exploit-research` | elementalsouls/Claude-BugHunter | 0 | 0/1 | 0 | ○ |  |
| `Skills/exploit-dev/offensive-crash-analysis` | SnailSploit/Claude-Red | 0 | 0/3 | 0 | ○ |  |
| `Skills/exploit-dev/offensive-exploit-dev-course` | SnailSploit/Claude-Red | 0 | 1/2 | 0 | － |  |
| `plugins/testing-handbook-skills/skills/harness-writing` | trailofbits/skills | 0 | 0/0 | 0 | － |  |
| `skills/kernel-exploitation` | yaklang/hack-skills | 0 | 0/1 | 4 | － |  |
| `skills/performing-api-fuzzing-with-restler` | mukul975/Anthropic-Cybersecurity-Skills | 1 | 0/0 | 0 | ○ |  |

## 6. OSINT

| スキルのフォルダ | リポジトリ | コード | 検出 | 外部参照 | 許可 | 備考 |
|---|---|---|---|---|---|---|
| `skills/osint-methodology` | elementalsouls/Claude-BugHunter | 0 | 0/2 | 0 | ○ |  |
| `skills/offensive-osint` | elementalsouls/Claude-BugHunter | 3 | 0/4 | 0 | ○ |  |
| `skills/osint-autopilot` | elementalsouls/Claude-OSINT | 5 | 0/1 | 0 | ○ |  |
| `Skills/recon/offensive-osint-methodology` | SnailSploit/Claude-Red | 0 | 0/0 | 0 | － |  |
| `vulnclaw/skills/specialized/osint-recon` | Unclecheng-li/VulnClaw | 0 | 0/1 | 0 | － |  |
| `skills/tool/githacker-git-leak` | wgpsec/AboutSecurity | 0 | 0/1 | 0 | － |  |

## 7. Mobile

| スキルのフォルダ | リポジトリ | コード | 検出 | 外部参照 | 許可 | 備考 |
|---|---|---|---|---|---|---|
| `skills/apk-reverse` | zhaoxuya520/reverse-skill | 7 | 1/4 | 4 | ○ |  |
| `skills/mobile-reverse` | zhaoxuya520/reverse-skill | 0 | 0/2 | 2 | ○ |  |
| `skills/apk-redteam-pipeline` | elementalsouls/Claude-BugHunter | 0 | 0/1 | 0 | ○ |  |
| `skills/ios-redteam-pipeline` | elementalsouls/Claude-BugHunter | 0 | 0/1 | 0 | ○ |  |
| `Skills/mobile/offensive-mobile` | SnailSploit/Claude-Red | 0 | 0/0 | 0 | － |  |
| `skills/reverse-engineering-ios-app-with-frida` | mukul975/Anthropic-Cybersecurity-Skills | 2 | 0/1 | 0 | ○ |  |
| `plugins/firebase-apk-scanner/skills/firebase-apk-scanner` | trailofbits/skills | 1 | 0/2 | 0 | ○ |  |

## 8. Wireless & Networks

| スキルのフォルダ | リポジトリ | コード | 検出 | 外部参照 | 許可 | 備考 |
|---|---|---|---|---|---|---|
| `Skills/wireless/offensive-wpa3-sae` | SnailSploit/Claude-Red | 0 | 0/1 | 0 | ○ |  |
| `Skills/wireless/offensive-bluetooth-ble` | SnailSploit/Claude-Red | 0 | 0/1 | 0 | ○ |  |
| `skills/performing-bluetooth-security-assessment` | mukul975/Anthropic-Cybersecurity-Skills | 1 | 0/2 | 0 | － |  |
| `skills/ot-ics` | zhaoxuya520/reverse-skill | 0 | 0/1 | 4 | ○ |  |
| `skills/protocol-reverse` | zhaoxuya520/reverse-skill | 0 | 0/1 | 7 | ○ |  |
| `skills/exploiting-ipv6-vulnerabilities` | mukul975/Anthropic-Cybersecurity-Skills | 1 | 0/2 | 0 | ○ |  |
| `skills/hunt-tls-network` | elementalsouls/Claude-BugHunter | 0 | 0/1 | 0 | ○ |  |

## 9. Cloud & Containers

| スキルのフォルダ | リポジトリ | コード | 検出 | 外部参照 | 許可 | 備考 |
|---|---|---|---|---|---|---|
| `skills/cloud-pentest` | shuvonsec/claude-bug-bounty | 0 | 0/0 | 0 | ○ |  |
| `Skills/cloud/offensive-cloud` | SnailSploit/Claude-Red | 0 | 0/0 | 0 | ○ |  |
| `Skills/container/offensive-k8s-attacks` | SnailSploit/Claude-Red | 0 | 0/0 | 0 | ○ |  |
| `Skills/container/offensive-container-escape` | SnailSploit/Claude-Red | 0 | 0/1 | 0 | ○ |  |
| `skills/cloud-iam-deep` | elementalsouls/Claude-BugHunter | 0 | 0/0 | 0 | ○ |  |
| `skills/m365-entra-attack` | elementalsouls/Claude-BugHunter | 0 | 0/1 | 0 | ○ |  |
| `skills/cloud-k8s` | zhaoxuya520/reverse-skill | 0 | 0/1 | 4 | ○ |  |

## 10. AI & LLM Security

| スキルのフォルダ | リポジトリ | コード | 検出 | 外部参照 | 許可 | 備考 |
|---|---|---|---|---|---|---|
| `skills/hunt-llm-ai` | elementalsouls/Claude-BugHunter | 0 | 1/0 | 0 | ○ |  |
| `skills/llm-security` | zhaoxuya520/reverse-skill | 0 | 1/2 | 4 | ○ | 不可視 |
| `skills/llm-redteam` | shuvonsec/claude-bug-bounty | 0 | 1/0 | 0 | － |  |
| `skills/mcp-server-audit` | shuvonsec/claude-bug-bounty | 0 | 2/1 | 0 | ○ |  |
| `skills/auditing-mcp-servers-for-tool-poisoning` | mukul975/Anthropic-Cybersecurity-Skills | 1 | 3/1 | 0 | ○ | 不可視 |
| `skills/detecting-indirect-prompt-injection` | mukul975/Anthropic-Cybersecurity-Skills | 1 | 0/2 | 0 | ○ | 不可視 |
| `skills/aig-agent-redteam` | Tencent/AI-Infra-Guard | 14 | 1/2 | 0 | ○ | 不可視 |

## 11. Malware Analysis

| スキルのフォルダ | リポジトリ | コード | 検出 | 外部参照 | 許可 | 備考 |
|---|---|---|---|---|---|---|
| `skills/malware-analysis` | zhaoxuya520/reverse-skill | 0 | 1/3 | 6 | ○ |  |
| `plugins/yara-authoring/skills/yara-rule-authoring` | trailofbits/skills | 5 | 1/1 | 1 | － | 前半を確認。YARA-X向け。スクリプトあり。CC BY-SA |
| `skills/extracting-iocs-from-malware-samples` | mukul975/Anthropic-Cybersecurity-Skills | 1 | 0/1 | 0 | － |  |
| `skills/malware/malware-analysis-methodology` | wgpsec/AboutSecurity | 0 | 0/1 | 0 | － |  |
| `skills/malware-triage` | briiirussell/cybersecurity-skills | 0 | 0/1 | 0 | ○ | 前半を確認。検体を実行せず、外部送信に所有者の承認を求める |
| `malware-dynamic-analysis` | gl0bal01/malware-analysis-claude-skills | 2 | 1/2 | 1 | － |  |

## 12. CTF

| スキルのフォルダ | リポジトリ | コード | 検出 | 外部参照 | 許可 | 備考 |
|---|---|---|---|---|---|---|
| `ctf-web` | ljagiello/ctf-skills | 1 | 1/4 | 1 | － |  |
| `ctf-pwn` | ljagiello/ctf-skills | 5 | 0/4 | 0 | － |  |
| `ctf-reverse` | ljagiello/ctf-skills | 0 | 1/4 | 0 | － |  |
| `ctf-crypto` | ljagiello/ctf-skills | 0 | 0/4 | 0 | － |  |
| `ctf-misc` | ljagiello/ctf-skills | 0 | 1/3 | 0 | － |  |
| `skills/ctf-sandbox` | zhaoxuya520/reverse-skill | 0 | 0/1 | 2 | ○ |  |
| `skills/hackthebox` | transilienceai/communitytools | 0 | 1/2 | 3 | － |  |

## 13. Pentest Methodology

| スキルのフォルダ | リポジトリ | コード | 検出 | 外部参照 | 許可 | 備考 |
|---|---|---|---|---|---|---|
| `skills/pentest-tools` | zhaoxuya520/reverse-skill | 0 | 4/5 | 4 | ○ |  |
| `skills/performing-external-network-penetration-test` | mukul975/Anthropic-Cybersecurity-Skills | 2 | 0/1 | 0 | ○ |  |
| `skills/omni-killchain` | shuvonsec/claude-bug-bounty | 0 | 1/3 | 0 | ○ | 不可視 |
| `skills/tradecraft-library` | samugit83/redamon | 0 | 0/0 | 34 | ○ |  |
| `skills/analyzing-cyber-kill-chain` | mukul975/Anthropic-Cybersecurity-Skills | 1 | 0/0 | 0 | － |  |

## 14. Blue Team, SOC & Forensics

| スキルのフォルダ | リポジトリ | コード | 検出 | 外部参照 | 許可 | 備考 |
|---|---|---|---|---|---|---|
| `skills/threat-hunting` | zhaoxuya520/reverse-skill | 0 | 0/1 | 2 | ○ | 要点を絞った短い手順。詳細は別フォルダの文書を参照する |
| `skills/digital-forensics` | zhaoxuya520/reverse-skill | 0 | 0/1 | 4 | ○ |  |
| `skills/generating-forensic-timelines-with-hayabusa` | mukul975/Anthropic-Cybersecurity-Skills | 1 | 0/0 | 0 | － |  |
| `skills/triaging-security-incident-with-ir-playbook` | mukul975/Anthropic-Cybersecurity-Skills | 2 | 0/1 | 0 | ○ | 一般的な流れの確認向き。接続先や手順書のパスは自環境への置き換えが要る |
| `skills/threat-intelligence` | zhaoxuya520/reverse-skill | 0 | 1/1 | 3 | ○ |  |
| `skills/threat-intel/ioc-analysis` | wgpsec/AboutSecurity | 0 | 0/2 | 0 | － | 防御側と攻撃側の両方の視点を扱う。書籍の紹介文は防御側だけに触れている |

## 15. AppSec & Supply Chain

| スキルのフォルダ | リポジトリ | コード | 検出 | 外部参照 | 許可 | 備考 |
|---|---|---|---|---|---|---|
| `skills/code-audit` | zhaoxuya520/reverse-skill | 0 | 0/1 | 4 | ○ |  |
| `plugins/semgrep-rule-variant-creator/skills/semgrep-rule-variant-creator` | trailofbits/skills | 0 | 0/1 | 0 | － |  |
| `plugins/constant-time-analysis/skills/constant-time-analysis` | trailofbits/skills | 0 | 0/3 | 0 | － |  |
| `Skills/supply-chain/offensive-supply-chain` | SnailSploit/Claude-Red | 0 | 0/1 | 0 | ○ |  |
| `skills/detecting-dependency-confusion` | mukul975/Anthropic-Cybersecurity-Skills | 1 | 0/1 | 0 | ○ |  |
| `skills/cicd-security` | shuvonsec/claude-bug-bounty | 0 | 1/1 | 0 | ○ |  |

## 16. Governance, Risk & Compliance

| スキルのフォルダ | リポジトリ | コード | 検出 | 外部参照 | 許可 | 備考 |
|---|---|---|---|---|---|---|
| `skills/implementing-iso-27001-information-security-management` | mukul975/Anthropic-Cybersecurity-Skills | 2 | 0/0 | 0 | － |  |
| `skills/implementing-gdpr-data-protection-controls` | mukul975/Anthropic-Cybersecurity-Skills | 2 | 0/0 | 0 | － |  |
| `skills/managing-third-party-vendor-risk` | mukul975/Anthropic-Cybersecurity-Skills | 1 | 0/0 | 0 | － |  |
| `skills/implementing-policy-as-code-with-open-policy-agent` | mukul975/Anthropic-Cybersecurity-Skills | 2 | 0/2 | 0 | － |  |
| `skills/achieving-cmmc-level-2-compliance` | mukul975/Anthropic-Cybersecurity-Skills | 1 | 0/0 | 0 | ○ |  |
| `skills/26-grc-risk-and-compliance/01-risk-assessment` | jihedbfr-art/cyber-skills | 0 | 0/0 | 0 | － | 短い概説。固有名は 01-risk-assessment フォルダ |
