#!/usr/bin/env python3
"""Decide a verdict for each finding in a retest record (JSON), and whether it may be closed.

Usage: python3 -I judge_retest.py <record.json> [--json]
        python3 -I judge_retest.py --example    print the record format
Exit codes: 0 = all may be closed, 1 = some may not be closed, 2 = invalid input
"""
import argparse
import json
import sys

LABELS = {"fixed": "fixed", "mitigated": "mitigated", "partial": "partially fixed", "not_fixed": "not fixed", "inconclusive": "inconclusive"}
AFTER_RESULTS = {"blocked", "reproduced", "not_run"}
VARIANT_RESULTS = {"blocked", "reproduced", "not_run"}
USE_RESULTS = {"works", "broken", "not_run"}
EXAMPLE = {
    "findings": [{
        "id": "F-01",
        "claim": "An ordinary user can read another user's invoice by its ID",
        "before": {"evidence": "evidence/F-01-before.txt", "build": "1.4.0"},
        "after": {"result": "blocked", "evidence": "evidence/F-01-after.txt", "build": "1.4.1", "reached": "Own invoice was readable with the same steps. The refusal was a 403 from the application"},
        "deployment": "X-Build: 1.4.1 in the response, on all 3 hosts",
        "fix_layer": "root_cause",
        "variants": [{"name": "Another user's ID through the bulk API", "result": "blocked", "evidence": "evidence/F-01-v1.txt"}],
        "normal_use": [{"name": "Viewing your own invoice", "result": "works", "evidence": "evidence/F-01-n1.txt"}],
    }]
}


def checked(value, allowed, where):
    if value not in allowed:
        raise ValueError(f"{where} must be one of {', '.join(sorted(allowed))}: {value!r}")
    return value


def missing_evidence(finding, before, after, variants, uses):
    """List what a verdict needs but the record lacks."""
    gaps = []
    if not before.get("evidence"):
        gaps.append("no evidence that it was reproduced before the fix")
    if after["result"] == "not_run":
        gaps.append("the original steps were not run after the fix")
    elif not after.get("evidence"):
        gaps.append("no evidence of the result after the fix")
    if after["result"] == "blocked" and not after.get("reached"):
        gaps.append("no evidence that the test reached the vulnerable code (it could be a block, expired credentials, or a disabled feature)")
    if not finding.get("deployment"):
        gaps.append("no evidence that the fix is deployed in the target environment")
    if before.get("build") and before.get("build") == after.get("build"):
        gaps.append("the build is the same before and after")
    if not variants:
        gaps.append("no other path to the same cause was tested")
    if not uses:
        gaps.append("normal use was not checked")
    for kind, entries in (("other path", variants), ("normal use", uses)):
        for entry in entries:
            if entry["result"] == "not_run":
                gaps.append(f"{kind} not run: {entry.get('name')}")
            elif not entry.get("evidence"):
                gaps.append(f"no evidence for {kind}: {entry.get('name')}")
    return gaps


def judge(finding):
    label = finding.get("id") or "(no id)"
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
        print(f"{result['id']}: {LABELS[result['status']]} ({'may be closed' if result['close'] else 'keep open'})")
        for title, entries in (("path still open", result["open_variants"]), ("broken normal use", result["broken_use"]), ("missing", result["gaps"])):
            for entry in entries:
                print(f"  {title}: {entry}")
    print(", ".join(f"{label} {sum(r['status'] == key for r in results)}" for key, label in LABELS.items()))


def main():
    parser = argparse.ArgumentParser(description="Decide verdicts from a retest record.")
    parser.add_argument("record", nargs="?")
    parser.add_argument("--example", action="store_true", help="print the record format")
    parser.add_argument("--json", action="store_true")
    options = parser.parse_args()
    if options.example:
        print(json.dumps(EXAMPLE, ensure_ascii=False, indent=2))
        return 0
    if not options.record:
        parser.error("give a record file")
    try:
        with open(options.record, encoding="utf-8") as source:
            findings = json.load(source)["findings"]
        if not findings:
            raise ValueError("findings is empty")
        results = [judge(finding) for finding in findings]
    except (OSError, KeyError, TypeError, AttributeError, ValueError) as error:
        print(f"Cannot read: {error}", file=sys.stderr)
        return 2
    print(json.dumps(results, ensure_ascii=False, indent=2)) if options.json else print_report(results)
    return 0 if all(result["close"] for result in results) else 1


if __name__ == "__main__":
    sys.exit(main())
