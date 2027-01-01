# security-practice-skills

English | [日本語](README.ja.md)

Seven Claude skills for everyday security work. Some handle findings from assessments and attacks, some carry defenders' work, one maps staff roles, and one vets skills made by other people.

## Skills

### Check findings, turn them into detection, and check the fixes

| Skill | Use it when you need to | Includes |
|---|---|---|
| [finding-validation-gate](skills/finding-validation-gate/SKILL.md) | Check a finding from an assessment, a SOC alert, or an AI agent before reporting it | CVSS v3.1 base score calculator and checker |
| [attack-to-detection](skills/attack-to-detection/SKILL.md) | Turn a finding or technique into log requirements, a rule, tests, and first-response steps | Sigma correlation example |
| [remediation-retest](skills/remediation-retest/SKILL.md) | Check whether a fix really worked and decide whether the finding may be closed | Script that decides the verdict from a retest record |

### Carry out defenders' work

| Skill | Use it when you need to | Includes |
|---|---|---|
| [blue-team-workflow](skills/blue-team-workflow/SKILL.md) | Carry intelligence, detection, hunting, triage, containment planning, and reporting under shared evidence and approval rules | One reference per stage |
| [sigma-rule-finder](skills/sigma-rule-finder/SKILL.md) | Find existing SigmaHQ rules and check whether they can be used | Search script that also flags weak exclusions |

### Map people and roles

| Skill | Use it when you need to | Includes |
|---|---|---|
| [security-role-mapper](skills/security-role-mapper/SKILL.md) | Map staff to roles, combined-role load, and gaps with Japan's national workforce framework | Script that extracts items and counts gaps |

### Vet skills made by other people

| Skill | Use it when you need to | Includes |
|---|---|---|
| [external-skill-intake](skills/external-skill-intake/SKILL.md) | Choose a public skill and decide whether it is acceptable to install | Static scanner, catalog of the 106 skills |

## Using them together

- From an assessment finding to detection: confirm it with `finding-validation-gate`, then turn it into a rule and tests with `attack-to-detection`
- When told that something is fixed: check it with `remediation-retest`. If the finding itself is in doubt, go back to `finding-validation-gate`
- Starting from an alert or a hunt: work through it with `blue-team-workflow`, and pass anything that needs the same rigor as an assessment finding to `finding-validation-gate`
- Before writing a rule: look for an existing one with `sigma-rule-finder`

Use `attack-to-detection` when starting from an individual attack finding, and `blue-team-workflow` when carrying work through from intelligence to reporting. Each skill also works on its own.

## Installation

For Claude Code, copy the folders you want:

```sh
cp -r skills/* ~/.claude/skills/
```

For claude.ai, build the zips and upload one from the skills section of Claude's settings. Both languages install under the same name, so pick one per skill.

```sh
python3 scripts/package.py   # writes dist/<skill-name>.zip and dist/<skill-name>-ja.zip
```

The scripts need only the Python 3 standard library. To search with `sigma-rule-finder`, fetch the SigmaHQ rules first.

```sh
git clone --depth 1 https://github.com/SigmaHQ/sigma
python3 -I skills/sigma-rule-finder/scripts/find_sigma.py sigma -t T1003.001 --product windows
```

To use `security-role-mapper`, download the Cybersecurity Workforce Framework 2026 workbook (xlsx, in Japanese) from the [National Cybersecurity Office page](https://www.cyber.go.jp/council/csjinzai/index.html).

## Development

```sh
python3 scripts/check.py     # checks format, English/Japanese structure, and script behavior
```

GitHub Actions runs the same check. Pushing a tag that starts with `v` publishes a release with the zips.

## Limits

- The scanner lists places to read. It cannot prove that a skill is safe
- Catalog results apply to the listed commits. Most of the 106 skills were scanned by script only; those whose text was read have a note
- The Sigma example was converted for Splunk but not run against real logs
- Exclusions flagged by `sigma-rule-finder` are candidates for review, not verdicts of a defect. The SigmaHQ rules themselves are not included here
- `blue-team-workflow` has not been tried in a live SOC. Some of the studies it cites are preprints
- The matching of tasks to knowledge and skills in `security-role-mapper` is proposed by AI. It is not an official mapping and is not meant for personnel decisions. The framework items are not included here
- `remediation-retest` and `security-role-mapper` have not yet been used on real engagements or in a workplace
- The skills contain no attack code. Test only systems you are authorized to test

## Background

`external-skill-intake`, `finding-validation-gate`, and `attack-to-detection` grew out of [The Hacking Skills Book](https://hacking-skills-book.apps.grok.bot/) (ecapridev, 2026), an index of public Claude skills for security. They build on an inspection of its 106 featured skills, fetched from their 18 source repositories on 2026-12-31.

`blue-team-workflow` and `sigma-rule-finder` grew out of [The AI Blue Team Agents Book](https://ai-blue-team-agents-book.apps.grok.bot/) (2027) by the same author. The procedures were written after reading part of the listed skills along with standards and papers on detection, hunting, and incident response. Each skill lists what it used under "Sources".

`security-role-mapper` is based on the Cybersecurity Workforce Framework 2026 and its guides from Japan's National Cybersecurity Office. `remediation-retest` draws on research into failed fixes and penetration testing guidance. It adds retesting, which this repository had not covered.

## License

[MIT](LICENSE). See [NOTICE.md](NOTICE.md) for the skills referred to. This project has no affiliation with the book's author or the listed repositories.
