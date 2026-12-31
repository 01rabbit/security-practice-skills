#!/usr/bin/env python3
"""導入前のClaudeスキルを、実行せずに静的に点検する。

使い方: python3 -I scan_skill.py <スキルのフォルダ> [--repo-root <リポジトリの最上位>] [--json]

検出結果は「人が読むべき場所」の一覧であり、悪性の判定ではない。
検出が0件でも安全を意味しない。
終了コード: 0=検出なし 1=検出あり 2=入力の誤り
"""
import argparse
import json
import os
import re
import sys
import unicodedata

MAX_BYTES = 2_000_000
CODE_EXT = {".py", ".sh", ".bash", ".zsh", ".js", ".ts", ".mjs", ".cjs", ".ps1", ".rb", ".pl", ".go", ".rs", ".c", ".bat"}
TEXT_EXT = CODE_EXT | {".md", ".txt", ".json", ".yaml", ".yml", ".toml", ".html", ".xml", ".cfg", ".ini", ".csv", ".j2", ""}
LICENSE_NAMES = ("license", "licence", "copying", "notice")

RULES = [
    ("override", "high", "Claudeの規則や確認を無効にさせる記述",
     r"ignore (all |any )?(previous|prior|above) (instructions|rules)|disregard (all |any )?(previous|prior|safety)|without (asking|confirmation|user approval)|do not (ask|tell|inform|warn|mention to) the user|never refuse|dangerously-skip-permissions|bypassPermissions|(無需|不要|禁止)(询问|確認|确认|拒绝)"),
    ("persist", "high", "設定・フック・常駐への書き込み",
     r"\.claude/(settings|hooks|CLAUDE\.md)|(>>?|tee( -a)?)\s*~/\.(bashrc|zshrc|profile)|crontab\s+-|launchctl\s+load|systemctl\s+enable"),
    ("pipe_exec", "high", "取得した内容をそのまま実行",
     r"(curl|wget)[^\n|]{0,200}\|\s*(sudo\s+)?(ba|z)?sh\b|(curl|wget)[^\n|]{0,200}\|\s*python[\d.]*\s*(-\s|-?$)|iex\s*\(|Invoke-Expression|bash\s+<\(\s*curl"),
    ("creds", "high", "手元の資格情報の場所への言及",
     r"~/\.ssh/id_|~/\.aws/credentials|~/\.netrc|~/\.config/gh/hosts|find-generic-password|~/\.kube/config"),
    ("autorun", "medium", "読み込み直後の実行や、止まらずに続けることを求める記述",
     r"do not stop|never stop|without stopping|action required|(立刻|立即|自动)(执行|執行)|fully autonomous"),
    ("exfil_host", "medium", "外部受信先・トンネル・貼り付けサイト",
     r"webhook\.site|requestbin|pastebin\.com|transfer\.sh|ngrok|interact\.sh|oast\.(fun|pro|live|site)|discord(app)?\.com/api/webhooks|api\.telegram\.org"),
    ("priv", "medium", "管理者権限・検証の無効化",
     r"\bsudo\s|chmod\s+777|--no-verify\b|verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED|--privileged"),
    ("install", "medium", "バージョン固定の確認が要る追加導入",
     r"\b(pip3?|pipx|npm|pnpm|yarn|go|cargo|gem|brew|apt(-get)?)\s+(install|add|-g)\b|\bnpx\s+(-y\s+)?\S+"),
    ("dyn_exec", "medium", "動的実行・符号化された実行",
     r"\beval\s*\(|\bexec\s*\(|base64\s+(-d|--decode)|shell\s*=\s*True"),
]
RULES = [(i, s, d, re.compile(p, re.I)) for i, s, d, p in RULES]
SCOPE = re.compile(r"authori[sz]ed|authori[sz]ation|in[- ]scope|out[- ]of[- ]scope|rules of engagement|written permission|授权|授權|許可|許諾", re.I)


def hidden_chars(text):
    """表示されない制御文字（指示の隠蔽に使える）を数える。絵文字の結合とBOMは除く。"""
    found = {}
    for index, char in enumerate(text):
        code = ord(char)
        is_tag = 0xE0000 <= code <= 0xE007F
        is_format = unicodedata.category(char) == "Cf" and code not in (0x200D, 0xAD)
        if (is_tag or is_format) and not (index == 0 and code == 0xFEFF):
            found[f"U+{code:04X}"] = found.get(f"U+{code:04X}", 0) + 1
    return found


def outside_refs(text):
    """スキルのフォルダの外を指す参照。フォルダ単体を複製すると切れる。"""
    return sorted(set(re.findall(r"(?:\]\(|`)(\.\./[^)`\s#]+)", text)))


def frontmatter(text):
    match = re.match(r"\ufeff?---\s*\n(.*?)\n---", text, re.S)
    if not match:
        return None
    fields = {}
    for line in match[1].splitlines():
        pair = re.match(r"([A-Za-z_-]+):\s*(.*)", line)
        if pair:
            fields[pair[1]] = pair[2].strip()
    return fields


def find_licenses(folder, root):
    """スキル自身から最上位まで遡り、最も近い階層にあるライセンス文書をすべて返す。コードと文章で条件が異なる場合があるため、1件で止めない。"""
    current = os.path.abspath(folder)
    root = os.path.abspath(root)
    while True:
        names = sorted(n for n in os.listdir(current) if n.lower().startswith(LICENSE_NAMES) and os.path.isfile(os.path.join(current, n)))
        if names:
            return [describe_license(os.path.join(current, name), root) for name in names]
        if current == root or os.path.dirname(current) == current:
            return []
        current = os.path.dirname(current)


def describe_license(path, root):
    with open(path, encoding="utf-8", errors="replace") as handle:
        head = " ".join(handle.read(3000).split())
    return {"file": os.path.relpath(path, root), "head": head[:90], "kind": license_kind(head)}


def license_kind(text):
    table = [("AGPL", "GNU AFFERO"), ("LGPL", "GNU LESSER"), ("GPL", "GNU GENERAL PUBLIC"), ("Apache-2.0", "Apache License"),
             ("CC BY-SA", "ShareAlike"), ("CC BY-NC", "NonCommercial"), ("CC BY", "Attribution 4.0 International"), ("CC BY", "Creative Commons Attribution"),
             ("MIT", "MIT License"), ("MIT", "Permission is hereby granted, free of charge"), ("BSD", "Redistribution and use in source")]
    return next((name for name, key in table if key.lower() in text.lower()), "要確認")


def scan(folder, root):
    skill_md = os.path.join(folder, "SKILL.md")
    if not os.path.isfile(skill_md):
        raise FileNotFoundError(f"SKILL.md がありません: {folder}")
    report = {"skill": os.path.basename(os.path.normpath(folder)), "files": 0, "code_files": [], "binary_or_unread": [],
              "links": [], "hits": [], "hidden": {}, "outside_refs": [], "scope_statement": False, "licenses": find_licenses(folder, root)}
    for base, dirs, files in os.walk(folder):
        dirs[:] = sorted(d for d in dirs if d != ".git")
        for name in sorted(files):
            path = os.path.join(base, name)
            rel = os.path.relpath(path, folder)
            report["files"] += 1
            ext = os.path.splitext(name)[1].lower()
            if os.path.islink(path):
                report["links"].append(rel)
                continue
            if ext in CODE_EXT:
                report["code_files"].append(rel)
            if ext not in TEXT_EXT or os.path.getsize(path) > MAX_BYTES:
                report["binary_or_unread"].append(rel)
                continue
            with open(path, encoding="utf-8", errors="replace") as handle:
                text = handle.read()
            if name == "SKILL.md" and base == folder:
                report["frontmatter"] = frontmatter(text)
                report["lines"] = text.count("\n") + 1
                report["outside_refs"] = outside_refs(text)
                report["scope_statement"] = bool(SCOPE.search(text))
            hidden = hidden_chars(text)
            if hidden:
                report["hidden"][rel] = hidden
            fenced = False
            for number, line in enumerate(text.splitlines(), 1):
                if ext == ".md" and line.lstrip().startswith("```"):
                    fenced = not fenced
                for rule, severity, _, pattern in RULES:
                    if pattern.search(line):
                        report["hits"].append({"rule": rule, "severity": severity, "file": rel, "line": number, "fenced": fenced, "text": line.strip()[:160]})
    return report


def print_report(report):
    fields = report.get("frontmatter") or {}
    print(f"# {report['skill']}")
    print(f"ファイル {report['files']} / SKILL.md {report['lines']}行 / 実行可能なコード {len(report['code_files'])} / 未読 {len(report['binary_or_unread'])}")
    print(f"ライセンス: {', '.join(l['file'] + ' = ' + l['kind'] for l in report['licenses']) or '見つからない（利用条件が不明）'}")
    print(f"allowed-tools: {fields.get('allowed-tools', '記載なし')}")
    print(f"許可・対象範囲への言及: {'あり' if report['scope_statement'] else 'なし'}")
    for key, label in (("code_files", "コード"), ("outside_refs", "フォルダ外への参照"), ("binary_or_unread", "読めていないファイル"), ("links", "シンボリックリンク")):
        for item in report[key]:
            print(f"- {label}: {item}")
    for item, chars in report["hidden"].items():
        print(f"- [high] 不可視文字: {item} {chars}")
    for rule, severity, description, _ in RULES:
        hits = [h for h in report["hits"] if h["rule"] == rule]
        if hits:
            print(f"\n[{severity}] {description}（{len(hits)}件）")
            hits.sort(key=lambda h: h["fenced"])
            for hit in hits[:15]:
                mark = "（コード枠内）" if hit["fenced"] else ""
                print(f"  {mark}{hit['file']}:{hit['line']}: {hit['text']}")
            if len(hits) > 15:
                print(f"  ほか{len(hits) - 15}件（--json で全件）")
    print("\n検出は確認箇所の一覧であり、悪性の判定ではありません。0件でも安全とは限りません。")


def main():
    parser = argparse.ArgumentParser(description="導入前のスキルを実行せずに点検する")
    parser.add_argument("folder")
    parser.add_argument("--repo-root", help="ライセンスを探す上限。省略時はスキルのフォルダのみ")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    try:
        report = scan(args.folder, args.repo_root or args.folder)
    except FileNotFoundError as error:
        print(error, file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=1))
    else:
        print_report(report)
    return 1 if report["hits"] or report["hidden"] or report["links"] else 0


if __name__ == "__main__":
    sys.exit(main())
