#!/usr/bin/env python3
"""Extract tasks, knowledge, and skills by role from Japan's Cybersecurity Workforce Framework 2026 workbook.

Usage:
  python3 -I map_roles.py <xlsx> roles                       list the 13 roles
  python3 -I map_roles.py <xlsx> show 3 9 [--json]           show the items and the overlap between roles
  python3 -I map_roles.py <xlsx> template 3 9 > sheet.csv    make a self-assessment sheet
  python3 -I map_roles.py <xlsx> gap sheet.csv [--json]      list gaps and missing evidence
Exit codes: 0 = ok, 1 = gap found unrated items or missing evidence, 2 = invalid input
Item text stays in Japanese, as published.
"""
import argparse
import csv
import io
import json
import re
import sys
import xml.etree.ElementTree as ET
import zipfile

SHEETS = "①②③④⑤⑥⑦⑧⑨⑩⑪⑫⑬"
KINDS = {"t": "task", "k": "knowledge", "s": "skill"}
MAIN = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
RELATION = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}id"
ITEM_ID = re.compile(r"[tks]_\d{4}")
MARKS = {"yes": "can do", "partial": "can do with support", "no": "not acquired"}
COLUMNS = ["id", "kind", "roles", "text", "rating", "evidence"]
CREDIT = "Source: National Cybersecurity Office (Japan), Cybersecurity Workforce Framework 2026 (processed)"


def text_of(node):
    """Return the text without phonetic guides (rPh)."""
    return "".join(t.text or "" for child in node if child.tag != MAIN + "rPh" for t in child.iter(MAIN + "t"))


def read_sheets(path):
    """Return the role sheets as {sheet: {cell: value}}."""
    with zipfile.ZipFile(path) as book:
        strings = [text_of(item) for item in ET.fromstring(book.read("xl/sharedStrings.xml"))]
        targets = {r.get("Id"): r.get("Target") for r in ET.fromstring(book.read("xl/_rels/workbook.xml.rels"))}
        sheets = {}
        for sheet in ET.fromstring(book.read("xl/workbook.xml")).iter(MAIN + "sheet"):
            if sheet.get("name") not in SHEETS:
                continue
            target = targets[sheet.get(RELATION)]
            name = target.lstrip("/") if target.startswith("/") else "xl/" + target
            cells = {}
            for cell in ET.fromstring(book.read(name)).iter(MAIN + "c"):
                value = cell.find(MAIN + "v")
                if value is not None:
                    cells[cell.get("r")] = (strings[int(value.text)] if cell.get("t") == "s" else value.text).strip()
            sheets[sheet.get("name")] = cells
    return sheets


def labelled_lines(cells, label):
    """Collect column D from a column B label down to the next label."""
    starts = sorted(int(ref[1:]) for ref in cells if ref[0] == "B")
    row = next((r for r in starts if cells[f"B{r}"].startswith(label)), None)
    if row is None:
        return []
    end = next((r for r in starts if r > row), row + 1)
    return [cells[f"D{r}"] for r in range(row, end) if f"D{r}" in cells]


def load_roles(path):
    roles = {}
    for sheet, cells in read_sheets(path).items():
        items = {value: cells.get("D" + ref[1:], "") for ref, value in cells.items() if ref[0] == "C" and ITEM_ID.fullmatch(value)}
        name = labelled_lines(cells, "名称")
        if items and name:
            roles[SHEETS.index(sheet) + 1] = {"name": name[0], "work": labelled_lines(cells, "主な業務"), "nice": labelled_lines(cells, "NICE"), "items": items}
    if len(roles) != len(SHEETS):
        raise ValueError(f"Read only {len(roles)} of the 13 roles. Check that this is the framework workbook and that its layout has not changed")
    return roles


def combine(roles, numbers):
    """Merge the items of the chosen roles and record which roles each belongs to."""
    merged = {}
    for number in numbers:
        for item, text in roles[number]["items"].items():
            merged.setdefault(item, {"kind": KINDS[item[0]], "text": text, "roles": []})["roles"].append(number)
    return merged


def summarize(roles, numbers):
    merged = combine(roles, numbers)
    counts = {kind: sum(item["kind"] == kind for item in merged.values()) for kind in KINDS.values()}
    shared = {key: item for key, item in merged.items() if len(item["roles"]) > 1}
    return {"roles": {n: roles[n]["name"] for n in numbers}, "counts": counts, "total": len(merged),
            "sum_of_roles": sum(len(roles[n]["items"]) for n in numbers), "shared": shared, "items": merged}


def print_summary(report):
    print("Roles: " + ", ".join(f"{n} {name}" for n, name in report["roles"].items()))
    print(f"Items: {report['total']} (" + ", ".join(f"{k} {v}" for k, v in report["counts"].items()) + ")")
    if len(report["roles"]) > 1:
        print(f"Combined: {report['sum_of_roles']} if the roles are added up; {len(report['shared'])} shared between roles")
    for kind in KINDS.values():
        print(f"\n{kind}")
        for key, item in report["items"].items():
            if item["kind"] == kind:
                print(f"  {key} [{','.join(map(str, item['roles']))}] {item['text']}")
    print("\n" + CREDIT)


def write_template(report):
    """Write a BOM so that spreadsheet software reads the Japanese text correctly."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(COLUMNS)
    for key, item in report["items"].items():
        writer.writerow([key, item["kind"], " ".join(map(str, item["roles"])), item["text"], "", ""])
    sys.stdout.write("\ufeff" + buffer.getvalue())


def find_gaps(roles, path):
    known = {key: text for role in roles.values() for key, text in role["items"].items()}
    with open(path, encoding="utf-8-sig", newline="") as source:
        rows = list(csv.DictReader(source))
    if not rows or not {"id", "rating", "evidence"} <= set(rows[0]):
        raise ValueError("The sheet needs the columns id, rating, and evidence")
    result = {"can do": [], "can do with support": [], "not acquired": [], "unrated": [], "no evidence": []}
    seen = set()
    for row in rows:
        key, mark, evidence = (row[name] or "" for name in ("id", "rating", "evidence"))
        key, mark, evidence = key.strip(), mark.strip(), evidence.strip()
        if key not in known:
            raise ValueError(f"This ID is not in the framework: {key}")
        if key in seen:
            raise ValueError(f"This ID appears twice: {key}")
        if mark and mark not in MARKS:
            raise ValueError(f"The rating must be yes, partial, or no: {key} {mark}")
        seen.add(key)
        entry = {"id": key, "kind": KINDS[key[0]], "text": known[key], "evidence": evidence}
        result[MARKS.get(mark, "unrated")].append(entry)
        if mark in ("yes", "partial") and not evidence:
            result["no evidence"].append(entry)
    return result


def print_gaps(result):
    print(", ".join(f"{name} {len(entries)}" for name, entries in result.items()))
    for name in ("not acquired", "can do with support", "unrated", "no evidence"):
        if result[name]:
            print(f"\n{name}")
            for entry in result[name]:
                print(f"  {entry['id']} {entry['kind']}: {entry['text']}")
    print("\n" + CREDIT)


def main():
    parser = argparse.ArgumentParser(description="Extract roles and items from the workforce framework and list gaps.")
    parser.add_argument("workbook")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("roles")
    for name in ("show", "template"):
        command = commands.add_parser(name)
        command.add_argument("numbers", nargs="+", type=int, choices=range(1, 14), metavar="1-13")
        command.add_argument("--json", action="store_true")
    gap = commands.add_parser("gap")
    gap.add_argument("sheet")
    gap.add_argument("--json", action="store_true")
    options = parser.parse_args()
    try:
        roles = load_roles(options.workbook)
        if options.command == "roles":
            for number, role in roles.items():
                print(f"{number:>2} {role['name']} ({len(role['items'])} items)\n     " + "\n     ".join(role["work"]))
            return 0
        if options.command == "gap":
            result = find_gaps(roles, options.sheet)
            print(json.dumps(result, ensure_ascii=False, indent=2)) if options.json else print_gaps(result)
            return 1 if result["unrated"] or result["no evidence"] else 0
        report = summarize(roles, list(dict.fromkeys(options.numbers)))
        if options.command == "template":
            write_template(report)
        elif options.json:
            print(json.dumps(report, ensure_ascii=False, indent=2))
        else:
            print_summary(report)
        return 0
    except (OSError, KeyError, ValueError, zipfile.BadZipFile, ET.ParseError) as error:
        print(f"Cannot read: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
