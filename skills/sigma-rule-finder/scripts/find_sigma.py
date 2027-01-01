#!/usr/bin/env python3
"""Search a local clone of SigmaHQ/sigma and list what must be checked before a rule is adopted.

Usage: python3 -I find_sigma.py <sigma clone> [-t T1003.001] [-k word] [--product windows] [--json]
Rule files are read as text only. Nothing in them is executed.
"""
import argparse
import json
import re
import sys
from fnmatch import fnmatchcase
from pathlib import Path

FOLDERS = ("rules", "rules-emerging-threats", "rules-threat-hunting")
LEVELS = ("informational", "low", "medium", "high", "critical")
STATUSES = ("unsupported", "deprecated", "experimental", "test", "stable")
UNINFORMATIVE = {"", "unknown", "unlikely", "very unlikely", "none"}
IMAGE_FIELDS = {"image", "parentimage", "sourceimage", "callingprocess", "processname", "newprocessname", "parentprocessname"}
TEXT_FIELDS = {"commandline", "parentcommandline", "originalfilename", "description", "product", "company"}
USER_WRITABLE = ("\\users\\", "\\appdata\\", "\\temp\\", "\\programdata\\", "\\downloads\\", "/tmp/", "/var/tmp/", "/home/", "/dev/shm/")
# Folders that ordinary users normally cannot write to, although part of the path looks user-writable.
PROTECTED_PREFIXES = ("c:\\program files\\", "c:\\program files (x86)\\", "c:\\programdata\\microsoft\\windows defender\\")
LICENSE_NOTE = "Rules: SigmaHQ, Detection Rule License 1.1. Keep the author and the rule link when sharing, and the author in alerts."


def unquote(text):
    text = text.strip()
    if single := re.match(r"'((?:[^']|'')*)'", text):
        return single[1].replace("''", "'")
    if double := re.match(r'"((?:[^"\\]|\\.)*)"', text):
        return re.sub(r"\\(.)", r"\1", double[1])
    return re.split(r"\s+#", text)[0].strip()


def top_level_blocks(text):
    """Split a rule into its column-zero keys. SigmaHQ files hold one document with a fixed layout."""
    blocks, current = {}, None
    for line in text.splitlines():
        match = re.match(r"([\w-]+):(.*)$", line)
        if match:
            current = match[1]
            blocks[current] = [match[2]]
        elif current and not line.lstrip().startswith("#"):
            blocks[current].append(line)
    return blocks


def scalar(block):
    if not block:
        return ""
    first = block[0].strip()
    if first[:1] in ("|", ">") or not first:
        return " ".join(line.strip() for line in block[1:] if line.strip())
    return unquote(" ".join([first] + [line.strip() for line in block[1:] if line.strip()]))


def items(block):
    found = []
    for line in block or []:
        if match := re.match(r"\s*-\s+(.*)$", line):
            found.append(match[1])
        elif found and line.strip():
            found[-1] += " " + line.strip()
    return [unquote(text) for text in found]


def mapping(block):
    pairs = (re.match(r"\s+([\w-]+):\s*(.*)$", line) for line in block or [])
    return {match[1]: unquote(match[2]) for match in pairs if match}


def split_detection(block):
    """Return the condition text and the lines of each named selection."""
    selections, current, base = {}, None, None
    for line in block[1:]:
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip())
        base = indent if base is None else base
        match = re.match(r"\s*([\w.-]+):(.*)$", line) if indent == base else None
        if match:
            current = match[1]
            selections[current] = [match[2]]
        elif current:
            selections[current].append(line)
    return scalar(selections.pop("condition", [])), selections


def negated_names(condition, names):
    found = set()
    for match in re.finditer(r"\bnot\s+(\((?:[^()]|\([^()]*\))*\)|(?:\d+|all|any)\s+of\s+[\w*]+|[\w*]+)", condition, re.I):
        for token in re.findall(r"[\w*]+", match[1]):
            found.update(name for name in names if fnmatchcase(name, token))
    return sorted(found)


def alternatives(lines):
    """Yield the field conditions of each alternative. Fields in one map are combined with AND, listed maps with OR."""
    group, field, list_indent = [], None, None
    for line in lines[1:]:
        indent, body = len(line) - len(line.lstrip()), line.strip()
        starts_map = re.match(r"-\s+([\w.\-]+(?:\|[\w|]+)?):(?:\s+(.*))?$", body)
        plain = re.match(r"([\w.\-]+(?:\|[\w|]+)?):(?:\s+(.*))?$", body)
        if starts_map and (field is None or list_indent is None or indent <= list_indent):
            if group:
                yield group
            list_indent, plain = indent, starts_map
            group = []
        if plain:
            name, _, modifiers = plain[1].partition("|")
            field = (name, modifiers.split("|") if modifiers else [], [])
            group.append(field)
            if plain[2] and not plain[2].startswith("#"):
                field[2].append(unquote(plain[2]))
        elif field and body.startswith("- "):
            field[2].append(unquote(body[2:]))
    if group:
        yield group


def weakness(name, modifiers, value):
    """Name the reason why an unprivileged process could satisfy this exclusion value, or return None."""
    lowered, field = value.lower(), name.lower()
    partial = {"endswith", "contains"} & set(modifiers) or value.startswith("*")
    protected = lowered.startswith(PROTECTED_PREFIXES) and not partial
    if not protected and any(marker in lowered for marker in USER_WRITABLE):
        return "user-writable path"
    if field in IMAGE_FIELDS and partial and not re.search(r"[\\/]", lowered.strip("*\\/")):
        return "file name only"
    if field in TEXT_FIELDS:
        return "text the process chooses"
    return None


def review_exclusions(condition, selections):
    """Flag an exclusion only when every field of one alternative is weak, because AND needs all of them."""
    flagged = []
    for name in negated_names(condition, selections):
        for group in alternatives(selections[name]):
            reasons = [next(filter(None, (weakness(field, modifiers, value) for value in values)), None) for field, modifiers, values in group]
            if reasons and all(reasons):
                flagged.append({"exclusion": name, "fields": list(dict.fromkeys(field for field, _, _ in group)), "reason": ", ".join(sorted(set(reasons)))})
    return flagged


def head_commit(root):
    git = root / ".git"
    try:
        head = (git / "HEAD").read_text().strip()
        if not head.startswith("ref: "):
            return head
        reference = head[5:]
        if (git / reference).is_file():
            return (git / reference).read_text().strip()
        return next(line.split()[0] for line in (git / "packed-refs").read_text().splitlines() if line.endswith(" " + reference))
    except (OSError, StopIteration):
        return None


def load_rule(path, root, commit):
    text = path.read_text(encoding="utf-8")
    blocks = top_level_blocks(text)
    if not {"title", "logsource", "detection"} <= blocks.keys():
        return None
    condition, selections = split_detection(blocks["detection"])
    relative = path.relative_to(root).as_posix()
    false_positives = items(blocks.get("falsepositives"))
    return {
        "title": scalar(blocks["title"]),
        "path": relative,
        "url": f"https://github.com/SigmaHQ/sigma/blob/{commit or 'master'}/{relative}",
        "level": scalar(blocks.get("level")) or "unspecified",
        "status": scalar(blocks.get("status")) or "unspecified",
        "author": scalar(blocks.get("author")),
        "techniques": sorted({tag[7:].upper() for tag in items(blocks.get("tags")) if re.match(r"attack\.t\d", tag)}),
        "logsource": mapping(blocks["logsource"]),
        "falsepositives": false_positives,
        "falsepositives_informative": any(item.lower().rstrip(".") not in UNINFORMATIVE for item in false_positives),
        "exclusions": negated_names(condition, selections),
        "exclusions_to_review": review_exclusions(condition, selections),
        "search_text": text.lower(),
    }


def load_rules(root):
    commit = head_commit(root)
    paths = sorted(path for folder in FOLDERS for path in (root / folder).rglob("*.yml"))
    return commit, [rule for path in paths if (rule := load_rule(path, root, commit))]


def matches(rule, options):
    if options.technique and not any(tag == wanted or tag.startswith(wanted + ".") for wanted in options.technique for tag in rule["techniques"]):
        return False
    if any(word.lower() not in rule["search_text"] for word in options.keyword):
        return False
    if any(getattr(options, key) and rule["logsource"].get(key) != getattr(options, key) for key in ("product", "category", "service")):
        return False
    return not options.min_level or (rule["level"] in LEVELS and LEVELS.index(rule["level"]) >= LEVELS.index(options.min_level))


def rank(rule):
    level = LEVELS.index(rule["level"]) if rule["level"] in LEVELS else -1
    status = STATUSES.index(rule["status"]) if rule["status"] in STATUSES else -1
    return -level, -status, rule["title"]


def print_rule(rule):
    source = ", ".join(f"{key}={value}" for key, value in rule["logsource"].items() if key != "definition")
    print(f"\n{rule['title']}\n  level={rule['level']} status={rule['status']} techniques={','.join(rule['techniques']) or 'none'}")
    print(f"  log source: {source}")
    if rule["logsource"].get("definition"):
        print(f"  log requirement: {rule['logsource']['definition']}")
    print(f"  false positives: {'; '.join(rule['falsepositives']) if rule['falsepositives_informative'] else 'not described (measure them yourself)'}")
    for item in rule["exclusions_to_review"]:
        print(f"  review exclusion {item['exclusion']} ({', '.join(item['fields'])}): {item['reason']}")
    print(f"  author: {rule['author']}\n  {rule['url']}")


def parse_arguments():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("repository", type=Path)
    parser.add_argument("-t", "--technique", action="append", default=[], type=str.upper, help="ATT&CK ID; a parent ID includes its sub-techniques")
    parser.add_argument("-k", "--keyword", action="append", default=[], help="text in the rule file; repeat to require all")
    parser.add_argument("--product")
    parser.add_argument("--category")
    parser.add_argument("--service")
    parser.add_argument("--min-level", choices=LEVELS)
    parser.add_argument("--limit", type=int, default=20, help="0 shows all")
    parser.add_argument("--json", action="store_true")
    options = parser.parse_args()
    if not (options.technique or options.keyword or options.product or options.category or options.service):
        parser.error("give at least one search condition")
    return options


def main():
    options = parse_arguments()
    commit, rules = load_rules(options.repository)
    if not rules:
        print(f"No Sigma rules under {options.repository}. Clone https://github.com/SigmaHQ/sigma first.", file=sys.stderr)
        return 2
    found = sorted((rule for rule in rules if matches(rule, options)), key=rank)
    shown = [{key: value for key, value in rule.items() if key != "search_text"} for rule in (found[:options.limit] if options.limit else found)]
    untagged = sum(not rule["techniques"] for rule in rules)
    if options.json:
        print(json.dumps({"commit": commit, "searched": len(rules), "found": len(found), "untagged_rules": untagged, "license": LICENSE_NOTE, "rules": shown}, ensure_ascii=False, indent=2))
        return 0 if found else 1
    print(f"commit={commit or 'unknown'} searched={len(rules)} found={len(found)} shown={len(shown)}")
    for rule in shown:
        print_rule(rule)
    if options.technique:
        print(f"\n{untagged} rules carry no technique ID and cannot match -t. Search again with -k.")
    print(LICENSE_NOTE)
    return 0 if found else 1


if __name__ == "__main__":
    sys.exit(main())
