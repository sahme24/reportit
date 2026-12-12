"""Measure CatPhish against messages you have already labelled.

    python -m tools.benchmark CORPUS [--online] [--json results.json]

CORPUS holds two folders, `phish/` and `legit/`, with .eml files (emails) and
.txt files (text messages). The default is offline: built-in checks only, free
and repeatable. --online adds threat lookups and contacts the links' servers.
Neither mode runs the AI or the link sandbox, so this scores the checks
underneath the AI verdict, not what a signed-in user sees.
"""

from __future__ import annotations

import argparse
import json
import statistics
import time
from pathlib import Path

from threadline.scanner import scan
from threadline.sms import scan_sms

FLAGGED = ("MALICIOUS", "SUSPICIOUS")


def run(corpus: Path, offline: bool = True) -> dict:
    rows = []
    for label in ("phish", "legit"):
        folder = corpus / label
        if not folder.is_dir():
            raise SystemExit(f"Missing folder: {folder}")
        for path in sorted(folder.rglob("*")):
            if path.suffix.lower() not in (".eml", ".txt"):
                continue
            started = time.perf_counter()
            if path.suffix.lower() == ".txt":
                case = scan_sms(path.read_text(encoding="utf-8", errors="replace"),
                                offline=offline)
            else:
                case = scan(path.read_bytes(), offline=offline)
            rows.append({"file": f"{label}/{path.relative_to(folder)}", "label": label,
                         "verdict": case.verdict, "score": case.score,
                         "flagged": case.verdict in FLAGGED,
                         "seconds": round(time.perf_counter() - started, 3)})
    phish = [r for r in rows if r["label"] == "phish"]
    legit = [r for r in rows if r["label"] == "legit"]
    caught = sum(r["flagged"] for r in phish)
    false_alarms = sum(r["flagged"] for r in legit)
    return {
        "phish": len(phish), "legit": len(legit),
        "caught": caught, "false_alarms": false_alarms,
        "recall": caught / len(phish) if phish else None,
        "false_positive_rate": false_alarms / len(legit) if legit else None,
        "median_seconds": statistics.median(r["seconds"] for r in rows) if rows else None,
        "rows": rows,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("corpus", type=Path)
    parser.add_argument("--online", action="store_true")
    parser.add_argument("--json", type=Path)
    args = parser.parse_args()
    result = run(args.corpus, offline=not args.online)

    def pct(value):
        return "n/a" if value is None else f"{value:.1%}"
    print(f"Phish caught:  {result['caught']}/{result['phish']} ({pct(result['recall'])})")
    print(f"False alarms:  {result['false_alarms']}/{result['legit']} "
          f"({pct(result['false_positive_rate'])})")
    print(f"Median time:   {result['median_seconds']}s")
    for row in result["rows"]:
        if row["flagged"] != (row["label"] == "phish"):
            print(f"  wrong: {row['file']} -> {row['verdict']} ({row['score']})")
    if args.json:
        args.json.write_text(json.dumps(result, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
