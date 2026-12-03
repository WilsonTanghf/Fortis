import csv
import sys
from collections import defaultdict

path = sys.argv[1]
rows = list(csv.DictReader(open(path, encoding="utf-8-sig")))


def flag(v):
    return str(v).strip().lower() in ("true", "1", "yes")


for key in ("check_type", "case_type"):
    stats = defaultdict(lambda: [0, 0, 0])
    for r in rows:
        s = stats[r[key]]
        s[0] += 1
        s[1] += flag(r["passed"])
        s[2] += flag(r["needs_review"])
    print(f"\nBy {key}")
    print(f"{'group':35} {'n':>4} {'passed':>7} {'review':>7}")
    for k, (n, p, rv) in sorted(stats.items()):
        print(f"{k:35} {n:>4} {p:>7} {rv:>7}")

print("\nTotal:", len(rows),
      "passed:", sum(flag(r["passed"]) for r in rows),
      "review:", sum(flag(r["needs_review"]) for r in rows))