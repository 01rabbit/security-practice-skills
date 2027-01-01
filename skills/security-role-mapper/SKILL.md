---
name: security-role-mapper
description: Use with Japan's Cybersecurity Workforce Framework 2026 (National Cybersecurity Office) to map work or a career history to its 13 roles, count the load of combined roles, list gaps in knowledge and skills, and draft training plans or job descriptions. Covers hiring, assigning, and training security staff, deciding what to outsource, and planning your own career.
---

# Mapping security roles and gaps

This procedure decides roles and tasks from the work actually done, extracts the knowledge and skills they need, and produces a list of gaps backed by evidence. Use the result as a draft for discussion. Do not decide hiring, promotion, or pay on this result alone.

Career histories and ratings are personal data. Take only the fields you need and leave out names and contact details. Do not ask for project names, client names, or architectures covered by confidentiality; ask for the knowledge and skills that were used instead.

## 1. Get the framework workbook

The items are not included here. Download the workbook (xlsx, labeled ＜本体＞) from the official page. It is published in Japanese.

https://www.cyber.go.jp/council/csjinzai/index.html

```sh
python3 -I scripts/map_roles.py framework.xlsx roles      # the 13 roles and their main work
python3 -I scripts/map_roles.py framework.xlsx show 3 9   # the items, and the overlap between roles
```

Use item IDs and wording only from the script's output. Do not fill them in from memory.

## 2. Ask about the work and list candidate roles

Do not decide from a job title. Behind the title "security staff," the work may be monitoring, operations, or managing contractors. Ask about the following.

- Work actually done in recent months, and how often
- What the person decides alone and what needs approval
- What is left to contractors, and how it is checked
- Work the person is expected to take on

Compare it with each role's main work. List more than one candidate, each with the work it is based on. Keep work that the framework does not cover as "no match."

## 3. Narrow the tasks

Do not ask for every item in a role. Keep only tasks that are or will be carried out, and write a reason for those removed.

- **Keep in-house:** responsibility for decisions and for managing contractors stays with the organization even when work is outsourced. The guide for small organizations places "decision-making and strategy" and "strategy promotion and project management" in-house regardless of size
- **Can be outsourced:** monitoring, forensics, and similar work can be shared with contractors. Even then, keep the tasks of choosing the contractor, receiving reports, and deciding

## 4. Match knowledge and skills

The workbook only lists items by role. It does not say which task needs which knowledge. The guide for large organizations (page 52) gives one example covering two tasks in vulnerability assessment.

So for each task you kept, choose what it needs from the items of the same role. This matching is a proposal, not an official mapping. Say so, and have someone experienced in the work check it. Keep the items you did not choose in the list.

Only three items appear in every role, all about AI (`k_0001`, `k_0054`, `k_0101`). Check them whatever the role.

## 5. Look at the load of combined roles

Give `show` several roles to see the total and the number of shared items.

| Combination | Added up | Shared | Merged |
|---|---|---|---|
| Monitoring and response | 83 | 7 | 76 |
| Monitoring and training | 92 | 7 | 85 |

Of the 426 knowledge and skill items, 25 appear in two or more roles. Items with different wording can still be close in content, so this number alone does not settle the real load. Even so, check the items before assuming that one person can cover both roles because they look alike.

The number of items is not the amount of work. Check separately for conflicts over time (such as teaching a course during an incident) and for people auditing their own work.

## 6. Rate with evidence

```sh
python3 -I scripts/map_roles.py framework.xlsx template 3 9 > sheet.csv
python3 -I scripts/map_roles.py framework.xlsx gap sheet.csv
```

Delete the rows removed in steps 3 and 4 before filling in the sheet.

| Rating | Guide |
|---|---|
| yes | Can do it alone, including situations not in a set procedure |
| partial | Can do it with a written procedure or a senior's support |
| no | Not acquired. This is not a judgment of ability |

Write evidence for "yes" and "partial": work done, things made, number of cases. A certificate or a course is evidence of knowledge, but is not enough by itself to rate a skill "yes." The script only lists empty evidence fields, so a person has to read the content. When AI drafts ratings from a career history, show the passage each one is based on, and leave what is not written unrated.

Levels are set for a role, not for an item. The role's sheet gives three conditions, and the level is met when two or more hold. Levels 3 and 4 have different conditions for management (M) and expert (E), so choose the track first. Do not decide by years alone; check autonomy, the complexity of work handled, and influence on others.

## 7. Put the gaps in order

Do not try to fill everything. Look in this order.

1. Tasks carried out now that are rated "no," with the knowledge and skills they need. If they could lead to an incident, cover them by outsourcing or reassigning instead of waiting for training
2. What the organization's direction or upcoming work requires
3. What the person wants to develop

For each, write how to fill it (on the job, courses, certificates, community work), what the organization provides (cost, working hours), and what will show that it is done.

## 8. Use it for a job description

- Describe the work with the tasks you kept. Do not write "security work in general"
- Separate what is needed on joining from what can be learned afterward
- Do not hide combined roles, out-of-hours response, or the share of work outside security
- Some applicants cannot talk about past work because of confidentiality. Write requirements as knowledge and skills, not as names of past work

## 9. Cautions for performance reviews

The guide for large organizations (pages 59 to 63) asks for care on these points when reviewing security staff.

- Do not treat the absence of incidents as a lack of achievement, or give a low rating only because one occurred
- Past achievements may no longer hold today
- Count clear explanation and coordination as results
- Do not put people at a disadvantage because confidentiality keeps them from describing their work

Do not rate every item. Narrow them to fit the organization and give them weights.

## Output

1. Facts: the work described, matching roles and tasks, ratings and evidence
2. Analysis: the proposed knowledge and skills, overlap between roles, work with no match
3. Conclusion: gaps to address first, what to cover by outsourcing
4. Recommended actions: a training plan, a draft job description, points for the person and their manager to confirm

In anything you share, name the source and state that it was processed. Do not present it as made by the government or as an official rating.

Example: National Cybersecurity Office (Japan), "Cybersecurity Workforce Framework 2026" (accessed on [date]), processed

## Sources

- National Cybersecurity Office, "Cybersecurity Workforce Framework 2026," workbook (published April 3, 2026)
- National Cybersecurity Office, guides to using the framework, 2026: for small organizations, for large organizations, and for individual specialists
- Study group on the framework, "Future issues for using and improving the Cybersecurity Workforce Framework." It lists a way to derive knowledge and skills from tasks, and tools for combined roles, as future work

All are on the official page above and are in Japanese. The counts come from the workbook as published on January 1, 2027. This skill has no affiliation with the National Cybersecurity Office.
