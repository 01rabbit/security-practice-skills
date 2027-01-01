#!/usr/bin/env python3
"""手元に取得したSigmaHQ/sigmaを検索し、採用前に確かめる点を一覧にする。

使い方: python3 -I find_sigma.py <sigmaのフォルダ> [-t T1003.001] [-k 語] [--product windows] [--json]
ルールは文字として読むだけで、中身を実行しない。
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
# パスの一部は書き込めるように見えるが、通常は一般権限で書き込めない場所。
PROTECTED_PREFIXES = ("c:\\program files\\", "c:\\program files (x86)\\", "c:\\programdata\\microsoft\\windows defender\\")
LICENSE_NOTE = "ルール: SigmaHQ、Detection Rule License 1.1。共有時は作者名とリンクを、警報では作者名を残す。"


def unquote(text):
    text = text.strip()
    if single := re.match(r"'((?:[^']|'')*)'", text):
        return single[1].replace("''", "'")
    if double := re.match(r'"((?:[^"\\]|\\.)*)"', text):
        return re.sub(r"\\(.)", r"\1", double[1])
    return re.split(r"\s+#", text)[0].strip()


def top_level_blocks(text):
    """行頭のキーで分ける。SigmaHQのファイルは1文書で、書き方がそろっている。"""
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
    """条件式と、名前付きの選択ごとの行を返す。"""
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
    """選択肢ごとの項目条件を返す。一つの対応表の中はAND、並んだ対応表どうしはORになる。"""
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
    """一般権限のプロセスがこの除外値を満たせそうな理由を返す。なければNoneを返す。"""
    lowered, field = value.lower(), name.lower()
    partial = {"endswith", "contains"} & set(modifiers) or value.startswith("*")
    protected = lowered.startswith(PROTECTED_PREFIXES) and not partial
    if not protected and any(marker in lowered for marker in USER_WRITABLE):
        return "利用者が書き込めるパス"
    if field in IMAGE_FIELDS and partial and not re.search(r"[\\/]", lowered.strip("*\\/")):
        return "ファイル名だけ"
    if field in TEXT_FIELDS:
        return "プロセスが選べる文字列"
    return None


def review_exclusions(condition, selections):
    """ANDはすべての項目を要するため、全項目が弱い選択肢だけを示す。"""
    flagged = []
    for name in negated_names(condition, selections):
        for group in alternatives(selections[name]):
            reasons = [next(filter(None, (weakness(field, modifiers, value) for value in values)), None) for field, modifiers, values in group]
            if reasons and all(reasons):
                flagged.append({"exclusion": name, "fields": list(dict.fromkeys(field for field, _, _ in group)), "reason": "、".join(sorted(set(reasons)))})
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
    print(f"\n{rule['title']}\n  重大度={rule['level']} 状態={rule['status']} 技術ID={','.join(rule['techniques']) or 'なし'}")
    print(f"  ログ: {source}")
    if rule["logsource"].get("definition"):
        print(f"  ログの前提: {rule['logsource']['definition']}")
    print(f"  誤検知: {'; '.join(rule['falsepositives']) if rule['falsepositives_informative'] else '記載なし（自社で測る）'}")
    for item in rule["exclusions_to_review"]:
        print(f"  除外の確認 {item['exclusion']}（{', '.join(item['fields'])}）: {item['reason']}")
    print(f"  作者: {rule['author']}\n  {rule['url']}")


def parse_arguments():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("repository", type=Path)
    parser.add_argument("-t", "--technique", action="append", default=[], type=str.upper, help="ATT&CKの技術ID。親のIDは下位の技術も含む")
    parser.add_argument("-k", "--keyword", action="append", default=[], help="ルール内の語。繰り返すとすべてを含むものに絞る")
    parser.add_argument("--product")
    parser.add_argument("--category")
    parser.add_argument("--service")
    parser.add_argument("--min-level", choices=LEVELS)
    parser.add_argument("--limit", type=int, default=20, help="0で全件")
    parser.add_argument("--json", action="store_true")
    options = parser.parse_args()
    if not (options.technique or options.keyword or options.product or options.category or options.service):
        parser.error("検索条件を一つ以上指定してください")
    return options


def main():
    options = parse_arguments()
    commit, rules = load_rules(options.repository)
    if not rules:
        print(f"{options.repository} にSigmaルールがありません。先に https://github.com/SigmaHQ/sigma を取得してください。", file=sys.stderr)
        return 2
    found = sorted((rule for rule in rules if matches(rule, options)), key=rank)
    shown = [{key: value for key, value in rule.items() if key != "search_text"} for rule in (found[:options.limit] if options.limit else found)]
    untagged = sum(not rule["techniques"] for rule in rules)
    if options.json:
        print(json.dumps({"commit": commit, "searched": len(rules), "found": len(found), "untagged_rules": untagged, "license": LICENSE_NOTE, "rules": shown}, ensure_ascii=False, indent=2))
        return 0 if found else 1
    print(f"コミット={commit or '不明'} 対象={len(rules)} 該当={len(found)} 表示={len(shown)}")
    for rule in shown:
        print_rule(rule)
    if options.technique:
        print(f"\n技術IDのないルールが{untagged}件あり、-t では見つかりません。-k でも探してください。")
    print(LICENSE_NOTE)
    return 0 if found else 1


if __name__ == "__main__":
    sys.exit(main())
