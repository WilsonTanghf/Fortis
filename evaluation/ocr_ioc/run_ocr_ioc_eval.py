"""Evaluate generated SOC images and save JSON/CSV results."""

import argparse
import csv
import hashlib
import json
import platform
import statistics
import subprocess
import sys
import time
from datetime import datetime, timezone
from importlib.metadata import version, PackageNotFoundError
from pathlib import Path

# This file lives in <repo>/evaluation/ocr_ioc/, so the repo root is parents[2].
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from core.ocr_ioc import CATEGORIES, analyze_image


def pairs(values):
    if set(values) != set(CATEGORIES):
        raise ValueError(f"Expected categories: {CATEGORIES}")
    return {
        (category, value.strip().lower())
        for category in CATEGORIES
        for value in values[category]
    }


def scores(tp, fp, fn):
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": tp / (tp + fp) if tp + fp else None,
        "recall": tp / (tp + fn) if tp + fn else None,
        "f1": 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else None,
    }


def _git(*args):
    try:
        result = subprocess.run(
            ["git", *args],
            capture_output=True, text=True, cwd=ROOT, check=True,
        )
        return result.stdout.strip()
    except Exception:
        return None


def git_commit():
    return _git("rev-parse", "HEAD") or None


def git_dirty():
    """True if the working tree has uncommitted changes; None if unknown."""
    status = _git("status", "--porcelain")
    return None if status is None else bool(status)


def file_sha256(path):
    path = Path(path)
    if not path.is_file():
        return None
    return hashlib.sha256(path.read_bytes()).hexdigest()


def package_version(name):
    try:
        return version(name)
    except PackageNotFoundError:
        return None


def evaluate(ground_truth, out_dir, overwrite=False):
    gt = Path(ground_truth).expanduser().resolve()
    out = Path(out_dir).expanduser().resolve()
    json_path = out / "ocr_results.json"
    csv_path = out / "ocr_summary.csv"

    if not overwrite and (json_path.exists() or csv_path.exists()):
        raise FileExistsError("Results exist; choose a new output directory")

    manifest = json.loads(gt.read_text(encoding="utf-8"))
    records = manifest["records"]
    if not records:
        raise ValueError("No benchmark records found")

    results = []
    total_tp = total_fp = total_fn = errors = 0
    by_cat = {c: [0, 0, 0] for c in CATEGORIES}  # tp, fp, fn
    latencies = []

    for index, item in enumerate(records):
        expected = pairs(item["expected_iocs"])
        image_path = (gt.parent / item["image_path"]).resolve()
        if not image_path.is_relative_to(gt.parent):
            raise ValueError("Image path escapes dataset directory")

        t0 = time.perf_counter()
        try:
            analysis = analyze_image(image_path)
            predicted = pairs(analysis["iocs"])
            error = None
        except Exception as exc:
            analysis = None
            predicted = set()
            error = f"{type(exc).__name__}: {exc}"
            errors += 1
        elapsed = time.perf_counter() - t0
        if error is None:
            latencies.append(elapsed)

        tp = len(expected & predicted)
        fp = len(predicted - expected)
        fn = len(expected - predicted)
        total_tp += tp
        total_fp += fp
        total_fn += fn

        for cat in CATEGORIES:
            e = {v for k, v in expected if k == cat}
            p = {v for k, v in predicted if k == cat}
            by_cat[cat][0] += len(e & p)
            by_cat[cat][1] += len(p - e)
            by_cat[cat][2] += len(e - p)

        results.append({
            "filename": item["filename"],
            "status": "error" if error else "ok",
            "latency_seconds": round(elapsed, 3),
            **scores(tp, fp, fn),
            "negative_control_pass": (
                not predicted if not expected and error is None else None
            ),
            "error": error,
            "raw_text": analysis["raw_text"] if analysis else None,
            "predicted": analysis["iocs"] if analysis else None,
            "false_positives": sorted(predicted - expected),
            "false_negatives": sorted(expected - predicted),
        })

    # Exclude the first image: it includes EasyOCR model load time.
    steady = latencies[1:] if len(latencies) > 1 else latencies
    latency_summary = {
        "first_image_seconds": round(latencies[0], 3) if latencies else None,
        "median_excluding_first": (
            round(statistics.median(steady), 3) if steady else None
        ),
        "mean_excluding_first": (
            round(statistics.mean(steady), 3) if steady else None
        ),
        "scope": "analyze_image only (OCR + IOC extraction); "
                 "KEV lookup and LLM time are not included.",
        "note": "First image includes one-time EasyOCR model load.",
    }

    report = {
        "dataset_version": manifest.get("dataset_version"),
        "total_images": len(records),
        "failed_images": errors,
        "micro": scores(total_tp, total_fp, total_fn),
        "per_category": {
            cat: scores(*by_cat[cat]) for cat in CATEGORIES
        },
        "latency": latency_summary,
        "metadata": {
            "run_timestamp_utc": datetime.now(timezone.utc).isoformat(
                timespec="seconds"
            ),
            "git_commit": git_commit(),
            "git_dirty": git_dirty(),
            "ocr_ioc_sha256": file_sha256(ROOT / "core" / "ocr_ioc.py"),
            "easyocr": package_version("easyocr"),
            "torch": package_version("torch"),
            "python": platform.python_version(),
            "platform": platform.platform(),
            "processor": platform.processor() or None,
            "ocr_device": "cpu (gpu=False in core.ocr_ioc)",
            "dataset_font": manifest.get("font"),
            "ground_truth_sha256": hashlib.sha256(
                gt.read_bytes()
            ).hexdigest(),
            "note": "git_dirty=true means the code that ran may differ "
                    "from git_commit; ocr_ioc_sha256 identifies the exact "
                    "extractor file used.",
        },
        "policy": {
            "matching": "Unique type/value pairs per image, case-insensitive",
            "undefined_metrics": None,
            "errors": "Recorded separately; expected items count as FN",
            "latency": "First image excluded from median/mean "
                       "because it includes model load time",
        },
        "per_image": results,
    }

    out.mkdir(parents=True, exist_ok=True)
    json_path.write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    columns = [
        "filename", "status", "latency_seconds", "tp", "fp", "fn",
        "precision", "recall", "f1", "negative_control_pass", "error",
    ]
    with csv_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns)
        writer.writeheader()
        writer.writerows(
            {key: row[key] for key in columns} for row in results
        )

    return report


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--ground-truth", type=Path,
        default=ROOT / "evaluation/datasets/ocr_ioc_synthetic/ocr_ground_truth.json",
    )
    parser.add_argument(
        "--out-dir", type=Path,
        default=ROOT / "evaluation/results/ocr_ioc",
    )
    parser.add_argument("--overwrite", action="store_true")
    args = parser.parse_args(argv)

    report = evaluate(args.ground_truth, args.out_dir, args.overwrite)
    print(json.dumps({
        "total_images": report["total_images"],
        "failed_images": report["failed_images"],
        "micro": report["micro"],
        "per_category": report["per_category"],
        "latency": report["latency"],
    }, indent=2))
    print(f"Results saved to: {args.out_dir.resolve()}")

    if report["failed_images"]:
        raise SystemExit("Some images failed; inspect ocr_results.json")


if __name__ == "__main__":
    main()