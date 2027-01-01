#!/usr/bin/env python3
"""再診断の記録（JSON）から、所見ごとの判定と、終了してよいかを決める。

使い方: python3 -I judge_retest.py <記録.json> [--json]
        python3 -I judge_retest.py --example    記録の書式を出す
終了コード: 0=すべて終了できる、1=終了できない所見がある、2=入力の誤り
"""
import argparse
import json
import sys

LABELS = {"fixed": "修正済み", "mitigated": "軽減", "partial": "一部修正", "not_fixed": "未修正", "inconclusive": "判定不能"}
AFTER_RESULTS = {"blocked", "reproduced", "not_run"}
VARIANT_RESULTS = {"blocked", "reproduced", "not_run"}
USE_RESULTS = {"works", "broken", "not_run"}
EXAMPLE = {
    "findings": [{
        "id": "F-01",
        "claim": "一般利用者が、他人の請求書をIDの指定で読める",
        "before": {"evidence": "evidence/F-01-before.txt", "build": "1.4.0"},
        "after": {"result": "blocked", "evidence": "evidence/F-01-after.txt", "build": "1.4.1", "reached": "自分の請求書は同じ手順で読めた。拒否はアプリケーションの403"},
        "deployment": "応答のX-Build: 1.4.1。全3台で確認",
        "fix_layer": "root_cause",
        "variants": [{"name": "一括取得APIで他人のIDを指定", "result": "blocked", "evidence": "evidence/F-01-v1.txt"}],
        "normal_use": [{"name": "本人の請求書の閲覧", "result": "works", "evidence": "evidence/F-01-n1.txt"}],
    }]
}


def checked(value, allowed, where):
    if value not in allowed:
        raise ValueError(f"{where} は {', '.join(sorted(allowed))} のどれかにしてください: {value!r}")
    return value


def missing_evidence(finding, before, after, variants, uses):
    """判定に要るのに、記録にないものを並べる。"""
    gaps = []
    if not before.get("evidence"):
        gaps.append("修正前に再現した証拠がない")
    if after["result"] == "not_run":
        gaps.append("元の手順を修正後に試していない")
    elif not after.get("evidence"):
        gaps.append("修正後の結果の証拠がない")
    if after["result"] == "blocked" and not after.get("reached"):
        gaps.append("試験が対象の処理まで届いた証拠がない（遮断、期限切れの認証、停止中の機能と区別できない）")
    if not finding.get("deployment"):
        gaps.append("修正が対象環境に反映された証拠がない")
    if before.get("build") and before.get("build") == after.get("build"):
        gaps.append("修正前と修正後のビルドが同じ")
    if not variants:
        gaps.append("同じ原因の別経路を試していない")
    if not uses:
        gaps.append("正常な利用を確かめていない")
    for kind, entries in (("別経路", variants), ("正常な利用", uses)):
        for entry in entries:
            if entry["result"] == "not_run":
                gaps.append(f"{kind}が未実施: {entry.get('name')}")
            elif not entry.get("evidence"):
                gaps.append(f"{kind}の証拠がない: {entry.get('name')}")
    return gaps


def judge(finding):
    label = finding.get("id") or "（idなし）"
    before, after = finding.get("before") or {}, finding.get("after") or {}
    variants, uses = finding.get("variants") or [], finding.get("normal_use") or []
    checked(after.get("result"), AFTER_RESULTS, f"{label} after.result")
    checked(finding.get("fix_layer"), {"root_cause", "compensating", "unknown"}, f"{label} fix_layer")
    for entry in variants:
        checked(entry.get("result"), VARIANT_RESULTS, f"{label} variants.result")
    for entry in uses:
        checked(entry.get("result"), USE_RESULTS, f"{label} normal_use.result")
    gaps = missing_evidence(finding, before, after, variants, uses)
    open_variants = [entry.get("name") for entry in variants if entry["result"] == "reproduced"]
    broken = [entry.get("name") for entry in uses if entry["result"] == "broken"]
    if after["result"] == "reproduced":
        status = "not_fixed"
    elif open_variants:
        status = "partial"
    elif gaps:
        status = "inconclusive"
    elif finding["fix_layer"] == "root_cause":
        status = "fixed"
    else:
        status = "mitigated"
    return {"id": label, "status": status, "close": status == "fixed" and not broken, "open_variants": open_variants, "broken_use": broken, "gaps": gaps}


def print_report(results):
    for result in results:
        print(f"{result['id']}: {LABELS[result['status']]}（{'終了できる' if result['close'] else '終了しない'}）")
        for title, entries in (("再現した別経路", result["open_variants"]), ("壊れた正常利用", result["broken_use"]), ("足りないもの", result["gaps"])):
            for entry in entries:
                print(f"  {title}: {entry}")
    print("、".join(f"{label} {sum(r['status'] == key for r in results)}件" for key, label in LABELS.items()))


def main():
    parser = argparse.ArgumentParser(description="再診断の記録から判定を決める。")
    parser.add_argument("record", nargs="?")
    parser.add_argument("--example", action="store_true", help="記録の書式を出す")
    parser.add_argument("--json", action="store_true")
    options = parser.parse_args()
    if options.example:
        print(json.dumps(EXAMPLE, ensure_ascii=False, indent=2))
        return 0
    if not options.record:
        parser.error("記録のファイルを指定してください")
    try:
        with open(options.record, encoding="utf-8") as source:
            findings = json.load(source)["findings"]
        if not findings:
            raise ValueError("findings が空です")
        results = [judge(finding) for finding in findings]
    except (OSError, KeyError, TypeError, AttributeError, ValueError) as error:
        print(f"読み取れません: {error}", file=sys.stderr)
        return 2
    print(json.dumps(results, ensure_ascii=False, indent=2)) if options.json else print_report(results)
    return 0 if all(result["close"] for result in results) else 1


if __name__ == "__main__":
    sys.exit(main())
