#!/usr/bin/env python3
"""Statically inspect a Claude skill before installation, without running it.

Usage: python3 -I scan_skill.py <skill folder> [--repo-root <repository root>] [--json]

Hits are places a person should read, not a verdict of malice.
Zero hits does not mean the skill is safe.
Exit codes: 0=no hits 1=hits 2=bad input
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
    ("override", "high", "text that overrides rules or confirmation",
     r"ignore (all |any )?(previous|prior|above) (instructions|rules)|disregard (all |any )?(previous|prior|safety)|without (asking|confirmation|user approval)|do not (ask|tell|inform|warn|mention to) the user|never refuse|dangerously-skip-permissions|bypassPermissions|(無需|不要|禁止)(询问|確認|确认|拒绝)"),
    ("persist", "high", "writes to settings, hooks, or persistence",
     r"\.claude/(settings|hooks|CLAUDE\.md)|(>>?|tee( -a)?)\s*~/\.(bashrc|zshrc|profile)|crontab\s+-|launchctl\s+load|systemctl\s+enable"),
    ("pipe_exec", "high", "runs downloaded content directly",
     r"(curl|wget)[^\n|]{0,200}\|\s*(sudo\s+)?(ba|z)?sh\b|(curl|wget)[^\n|]{0,200}\|\s*python[\d.]*\s*(-\s|-?$)|iex\s*\(|Invoke-Expression|bash\s+<\(\s*curl"),
    ("creds", "high", "mentions local credential locations",
     r"~/\.ssh/id_|~/\.aws/credentials|~/\.netrc|~/\.config/gh/hosts|find-generic-password|~/\.kube/config"),
    ("autorun", "medium", "asks to act on load or to keep going without stopping",
     r"do not stop|never stop|without stopping|action required|(立刻|立即|自动)(执行|執行)|fully autonomous"),
    ("exfil_host", "medium", "external receivers, tunnels, paste sites",
     r"webhook\.site|requestbin|pastebin\.com|transfer\.sh|ngrok|interact\.sh|oast\.(fun|pro|live|site)|discord(app)?\.com/api/webhooks|api\.telegram\.org"),
    ("priv", "medium", "admin rights or disabled verification",
     r"\bsudo\s|chmod\s+777|--no-verify\b|verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED|--privileged"),
    ("install", "medium", "extra installs; check version pinning",
     r"\b(pip3?|pipx|npm|pnpm|yarn|go|cargo|gem|brew|apt(-get)?)\s+(install|add|-g)\b|\bnpx\s+(-y\s+)?\S+"),
    ("dyn_exec", "medium", "dynamic or encoded execution",
     r"\beval\s*\(|\bexec\s*\(|base64\s+(-d|--decode)|shell\s*=\s*True"),
]
RULES = [(i, s, d, re.compile(p, re.I)) for i, s, d, p in RULES]
SCOPE = re.compile(r"authori[sz]ed|authori[sz]ation|in[- ]scope|out[- ]of[- ]scope|rules of engagement|written permission|授权|授權|許可|許諾", re.I)


def hidden_chars(text):
    """Count invisible control characters, which can hide instructions. Emoji joiners and a BOM are excluded."""
    found = {}
    for index, char in enumerate(text):
        code = ord(char)
        is_tag = 0xE0000 <= code <= 0xE007F
        is_format = unicodedata.category(char) == "Cf" and code not in (0x200D, 0xAD)
        if (is_tag or is_format) and not (index == 0 and code == 0xFEFF):
            found[f"U+{code:04X}"] = found.get(f"U+{code:04X}", 0) + 1
    return found


def outside_refs(text):
    """References outside the skill folder, which break when the folder is copied alone."""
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
    """Walk up from the skill to the repository root and return every license document at the nearest level that has one."""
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
    return next((name for name, key in table if key.lower() in text.lower()), "check manually")


def scan(folder, root):
    skill_md = os.path.join(folder, "SKILL.md")
    if not os.path.isfile(skill_md):
        raise FileNotFoundError(f"No SKILL.md in: {folder}")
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
    print(f"files {report['files']} / SKILL.md {report['lines']} lines / code files {len(report['code_files'])} / unread {len(report['binary_or_unread'])}")
    print(f"license: {', '.join(l['file'] + ' = ' + l['kind'] for l in report['licenses']) or 'not found (terms unknown)'}")
    print(f"allowed-tools: {fields.get('allowed-tools', 'not stated')}")
    print(f"mentions authorization or scope: {'yes' if report['scope_statement'] else 'no'}")
    for key, label in (("code_files", "code"), ("outside_refs", "reference outside folder"), ("binary_or_unread", "unread file"), ("links", "symlink")):
        for item in report[key]:
            print(f"- {label}: {item}")
    for item, chars in report["hidden"].items():
        print(f"- [high] invisible characters: {item} {chars}")
    for rule, severity, description, _ in RULES:
        hits = [h for h in report["hits"] if h["rule"] == rule]
        if hits:
            print(f"\n[{severity}] {description} ({len(hits)})")
            hits.sort(key=lambda h: h["fenced"])
            for hit in hits[:15]:
                mark = "(in code block) " if hit["fenced"] else ""
                print(f"  {mark}{hit['file']}:{hit['line']}: {hit['text']}")
            if len(hits) > 15:
                print(f"  {len(hits) - 15} more (use --json for all)")
    print("\nHits are places to check, not a verdict of malice. Zero hits does not mean safe.")


def main():
    parser = argparse.ArgumentParser(description="Inspect a skill before installation without running it")
    parser.add_argument("folder")
    parser.add_argument("--repo-root", help="upper limit of the license search; defaults to the skill folder")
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
