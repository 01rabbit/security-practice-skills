# security-practice-skills

English | [日本語](README.ja.md)

Five Claude skills for everyday security work: vetting other people's skills, validating findings before they are reported, turning attack findings into detection, running blue team work, and finding existing Sigma rules.

The first three grew out of [The Hacking Skills Book](https://hacking-skills-book.apps.grok.bot/) (ecapridev, 2026), an index of public Claude skills for security. Its 106 featured skills were fetched from their 18 source repositories and inspected on 2026-12-31. The problems found there, along with the procedures worth keeping, shaped these skills.

The two blue team skills grew out of [The AI Blue Team Agents Book](https://ai-blue-team-agents-book.apps.grok.bot/) (ecapridev, 2027), an index of 5,783 agents, MCP servers, skills, and Sigma rules. Part of the listed skills were read, along with standards and papers on detection, hunting, and incident response, and the procedures were written anew from them.

## Skills

| Skill | Use it when you need to | Includes |
|---|---|---|
| [external-skill-intake](skills/external-skill-intake/SKILL.md) | Choose a public skill and decide whether it is acceptable to install | Static scanner, catalog of the 106 skills |
| [finding-validation-gate](skills/finding-validation-gate/SKILL.md) | Check a finding from an assessment, a SOC alert, or an AI agent before reporting it | CVSS v3.1 base score calculator and checker |
| [attack-to-detection](skills/attack-to-detection/SKILL.md) | Turn a finding or technique into log requirements, a rule, tests, and first-response steps | Sigma correlation example |
| [blue-team-workflow](skills/blue-team-workflow/SKILL.md) | Carry intelligence, detection, hunting, triage, containment planning, and reporting under shared evidence and approval rules | One reference per stage |
| [sigma-rule-finder](skills/sigma-rule-finder/SKILL.md) | Find existing SigmaHQ rules and check whether they can be used | Search script that also flags weak exclusions |

`skills/` holds the English versions and `skills-ja/` the Japanese ones. Use them together by validating a penetration test finding first, then handing the confirmed ones to detection. `attack-to-detection` starts from an attack finding, while `blue-team-workflow` covers the defenders' ongoing work; search with `sigma-rule-finder` before writing a rule in either.

## Installation

For Claude Code, copy the folders you want:

```sh
cp -r skills/* ~/.claude/skills/
```

For claude.ai, build the zips and upload one from the skills section of Claude's settings. Both languages install under the same name, so pick one per skill.

```sh
python3 scripts/package.py   # writes dist/<skill-name>.zip and dist/<skill-name>-ja.zip
```

The scripts need only the Python 3 standard library.

## Development

```sh
python3 scripts/check.py     # checks format, English/Japanese structure, and script behavior
```

GitHub Actions runs the same check. Pushing a tag that starts with `v` publishes a release with the zips.

## Limits

- The scanner lists places to read. It cannot prove that a skill is safe
- Catalog results apply to the listed commits. Most of the 106 skills were scanned by script only; those whose text was read have a note
- The Sigma example was converted for Splunk but not run against real logs
- `sigma-rule-finder` needs a local clone of SigmaHQ/sigma. The rules themselves are not included here
- `blue-team-workflow` has not been tried in a live SOC. Some of the studies it cites are preprints
- The skills contain no attack code. Test only systems you are authorized to test

## License

[MIT](LICENSE). See [NOTICE.md](NOTICE.md) for the skills referred to. This project has no affiliation with the book's author or the listed repositories.
