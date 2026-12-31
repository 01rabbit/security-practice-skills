# security-practice-skills

English | [日本語](README.ja.md)

Three Claude skills for everyday security work: vetting other people's skills, validating findings before they are reported, and turning attack findings into detection.

They grew out of [The Hacking Skills Book](https://hacking-skills-book.apps.grok.bot/) (ecapridev, 2026), an index of public Claude skills for security. Its 106 featured skills were fetched from their 18 source repositories and inspected on 2026-12-31. The problems found there, along with the procedures worth keeping, shaped these skills.

## Skills

| Skill | Use it when you need to | Includes |
|---|---|---|
| [external-skill-intake](skills/external-skill-intake/SKILL.md) | Choose a public skill and decide whether it is acceptable to install | Static scanner, catalog of the 106 skills |
| [finding-validation-gate](skills/finding-validation-gate/SKILL.md) | Check a finding from an assessment, a SOC alert, or an AI agent before reporting it | CVSS v3.1 base score calculator and checker |
| [attack-to-detection](skills/attack-to-detection/SKILL.md) | Turn a finding or technique into log requirements, a rule, tests, and first-response steps | Sigma correlation example |

`skills/` holds the English versions and `skills-ja/` the Japanese ones. Use them together by validating a penetration test finding first, then handing the confirmed ones to detection.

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
- The skills contain no attack code. Test only systems you are authorized to test

## License

[MIT](LICENSE). See [NOTICE.md](NOTICE.md) for the skills referred to. This project has no affiliation with the book's author or the listed repositories.
