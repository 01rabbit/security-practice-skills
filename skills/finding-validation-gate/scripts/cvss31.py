#!/usr/bin/env python3
"""Compute CVSS v3.1 base scores from vectors and compare them with scores written in a document.

Usage:
  python3 -I cvss31.py "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"
  python3 -I cvss31.py --check report.md

Base scores only. Temporal, environmental, and v4.0 scores are not supported.
Exit codes: 0=ok 1=mismatch found 2=bad input
"""
import argparse
import math
import re
import sys

WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
PRIVILEGES = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}
VECTOR = re.compile(r"AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[UC]/C:[HLN]/I:[HLN]/A:[HLN]")
SCORE = re.compile(r"(?<![\d.])(10\.0|\d\.\d)(?![\d.])")


def roundup(value):
    """Round up as in Appendix A of the specification, avoiding floating-point error."""
    scaled = round(value * 100000)
    return scaled / 100000 if scaled % 10000 == 0 else (math.floor(scaled / 10000) + 1) / 10


def base_score(vector):
    if not VECTOR.fullmatch(vector):
        raise ValueError(f"Not a CVSS v3.1 base vector: {vector}")
    metric = dict(part.split(":") for part in vector.split("/"))
    changed = metric["S"] == "C"
    iss = 1 - math.prod(1 - WEIGHTS[key][metric[key]] for key in "CIA")
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    if impact <= 0:
        return 0.0
    exploitability = 8.22 * PRIVILEGES[metric["S"]][metric["PR"]] * math.prod(WEIGHTS[key][metric[key]] for key in ("AV", "AC", "UI"))
    return roundup(min((1.08 if changed else 1.0) * (impact + exploitability), 10))


def severity(score):
    bands = ((9.0, "Critical"), (7.0, "High"), (4.0, "Medium"), (0.1, "Low"))
    return next((name for floor, name in bands if score >= floor), "None")


def check_file(path):
    mismatches = compared = skipped = 0
    with open(path, encoding="utf-8") as handle:
        for number, line in enumerate(handle, 1):
            vectors = VECTOR.findall(line)
            if not vectors:
                continue
            scores = SCORE.findall(re.sub(r"(CVSS|v)[\s:v]*[34]\.[01]", "", line, flags=re.I))
            if len(vectors) != 1 or len(scores) != 1:
                skipped += 1
                print(f"{number}: cannot compare ({len(vectors)} vectors, {len(scores)} scores)")
                continue
            compared += 1
            actual = base_score(vectors[0])
            if float(scores[0]) != actual:
                mismatches += 1
                print(f"{number}: written {scores[0]} / computed {actual} ({severity(actual)}) {vectors[0]}")
    print(f"compared {compared}, mismatched {mismatches}, not comparable {skipped}")
    return 1 if mismatches else 0


def main():
    parser = argparse.ArgumentParser(description="Compute and compare CVSS v3.1 base scores")
    parser.add_argument("vector", nargs="?")
    parser.add_argument("--check", metavar="FILE", help="compare the vector and score on each line")
    args = parser.parse_args()
    try:
        if args.check:
            return check_file(args.check)
        if not args.vector:
            parser.error("give a vector or --check")
        score = base_score(re.sub(r"^CVSS:3\.1/", "", args.vector))
    except (ValueError, OSError) as error:
        print(error, file=sys.stderr)
        return 2
    print(f"{score} {severity(score)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
