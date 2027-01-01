#!/usr/bin/env python3
"""サイバーセキュリティ人材フレームワーク2026の本体（xlsx）から、役割ごとのタスク・知識・スキルを取り出す。

使い方:
  python3 -I map_roles.py <xlsx> roles                       13の役割を一覧にする
  python3 -I map_roles.py <xlsx> show 3 9 [--json]           役割の項目と、兼務したときの重なりを出す
  python3 -I map_roles.py <xlsx> template 3 9 > sheet.csv    自己評価の記入表を作る
  python3 -I map_roles.py <xlsx> gap sheet.csv [--json]      記入表から不足と根拠の抜けを出す
終了コード: 0=正常、1=gapで未評価か根拠の抜けがある、2=入力の誤り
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
KINDS = {"t": "タスク", "k": "知識", "s": "スキル"}
MAIN = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
RELATION = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}id"
ITEM_ID = re.compile(r"[tks]_\d{4}")
MARKS = {"○": "できる", "△": "支援があればできる", "×": "未習得"}
COLUMNS = ["id", "種類", "役割", "内容", "評価", "根拠"]
CREDIT = "出典: 国家サイバー統括室「サイバーセキュリティ人材フレームワーク2026」を加工して作成"


def text_of(node):
    """ふりがな（rPh）を除いた文字列を返す。"""
    return "".join(t.text or "" for child in node if child.tag != MAIN + "rPh" for t in child.iter(MAIN + "t"))


def read_sheets(path):
    """役割のシートを {シート名: {セル番地: 値}} で返す。"""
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
    """B列の見出しから、次の見出しの手前までのD列を集める。"""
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
        raise ValueError(f"13の役割のうち{len(roles)}だけを読み取りました。フレームワーク本体のxlsxか、様式が変わっていないかを確かめてください")
    return roles


def combine(roles, numbers):
    """選んだ役割の項目を統合し、項目ごとに属する役割の番号を付ける。"""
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
    print("役割: " + "、".join(f"{n} {name}" for n, name in report["roles"].items()))
    print(f"項目: {report['total']}件（" + "、".join(f"{k} {v}" for k, v in report["counts"].items()) + "）")
    if len(report["roles"]) > 1:
        print(f"兼務: 役割ごとの合計は{report['sum_of_roles']}件。複数の役割に共通するのは{len(report['shared'])}件")
    for kind in KINDS.values():
        print(f"\n{kind}")
        for key, item in report["items"].items():
            if item["kind"] == kind:
                print(f"  {key} [{','.join(map(str, item['roles']))}] {item['text']}")
    print("\n" + CREDIT)


def write_template(report):
    """表計算ソフトで文字化けしないよう、BOMを付けて出す。"""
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
    if not rows or not {"id", "評価", "根拠"} <= set(rows[0]):
        raise ValueError("記入表に id、評価、根拠 の列が必要です")
    result = {"できる": [], "支援があればできる": [], "未習得": [], "未評価": [], "根拠なし": []}
    seen = set()
    for row in rows:
        key, mark, evidence = (row[name] or "" for name in ("id", "評価", "根拠"))
        key, mark, evidence = key.strip(), mark.strip(), evidence.strip()
        if key not in known:
            raise ValueError(f"フレームワークにないIDです: {key}")
        if key in seen:
            raise ValueError(f"同じIDが2回あります: {key}")
        if mark and mark not in MARKS:
            raise ValueError(f"評価は ○、△、× のどれかにしてください: {key} {mark}")
        seen.add(key)
        entry = {"id": key, "kind": KINDS[key[0]], "text": known[key], "evidence": evidence}
        result[MARKS.get(mark, "未評価")].append(entry)
        if mark in ("○", "△") and not evidence:
            result["根拠なし"].append(entry)
    return result


def print_gaps(result):
    print("、".join(f"{name} {len(entries)}件" for name, entries in result.items()))
    for name in ("未習得", "支援があればできる", "未評価", "根拠なし"):
        if result[name]:
            print(f"\n{name}")
            for entry in result[name]:
                print(f"  {entry['id']} {entry['kind']}: {entry['text']}")
    print("\n" + CREDIT)


def main():
    parser = argparse.ArgumentParser(description="人材フレームワーク2026の役割と項目を取り出し、不足を整理する。")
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
                print(f"{number:>2} {role['name']}（{len(role['items'])}件）\n     " + "\n     ".join(role["work"]))
            return 0
        if options.command == "gap":
            result = find_gaps(roles, options.sheet)
            print(json.dumps(result, ensure_ascii=False, indent=2)) if options.json else print_gaps(result)
            return 1 if result["未評価"] or result["根拠なし"] else 0
        report = summarize(roles, list(dict.fromkeys(options.numbers)))
        if options.command == "template":
            write_template(report)
        elif options.json:
            print(json.dumps(report, ensure_ascii=False, indent=2))
        else:
            print_summary(report)
        return 0
    except (OSError, KeyError, ValueError, zipfile.BadZipFile, ET.ParseError) as error:
        print(f"読み取れません: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
