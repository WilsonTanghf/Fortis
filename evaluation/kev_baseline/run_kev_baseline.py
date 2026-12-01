import argparse
import platform
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from .answer_evaluator import evaluate_answer, summarise
from .fortis_client import (
    FortisClient,
    FortisError,
    create_engagement,
    health_check,
)
from .question_selector import build_questions, load_dataset
from .result_writer import ResultWriter

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DATASET = (
    ROOT / "evaluation" / "datasets" / "curated_kev_40" / "curated_kev_40.json"
)
DEFAULT_OUTPUT = ROOT / "evaluation" / "results" / "kev_baseline"
MAX_CONSECUTIVE_ERRORS = 5
STUB_MARKER = "stub conversational reply"


def git_commit():
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
        ).strip()
    except Exception:
        return None


def parse_args():
    parser = argparse.ArgumentParser(description="Run KEV baseline on Fortis")
    parser.add_argument("--mode", choices=["subset", "full"], default="subset")
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument("--engagement-id", default=None,
                        help="Reuse an existing engagement (needed to resume)")
    parser.add_argument("--engagement-name", default=None)
    parser.add_argument("--base-url", default="http://127.0.0.1:8757")
    parser.add_argument("--role", default=None)
    parser.add_argument("--timeout", type=int, default=300)
    parser.add_argument("--dataset", default=str(DEFAULT_DATASET))
    parser.add_argument("--output-root", default=str(DEFAULT_OUTPUT))
    parser.add_argument("--run-dir", default=None, help="Reuse to resume")
    return parser.parse_args()


def main():
    args = parse_args()
    dataset = load_dataset(args.dataset)
    dataset_meta = dataset.get("metadata", {})
    questions = build_questions(dataset, mode=args.mode)
    if args.limit:
        questions = questions[: args.limit]

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    label = f"smoke{args.limit}" if args.limit else args.mode
    run_dir = args.run_dir or Path(args.output_root) / f"baseline_{label}_{stamp}"
    writer = ResultWriter(run_dir)

    if not health_check(args.base_url):
        print(f"Fortis is not reachable at {args.base_url}/health",
              file=sys.stderr)
        sys.exit(1)

    engagement_id = args.engagement_id
    if not engagement_id:
        name = args.engagement_name or f"kev-baseline-{stamp}"
        try:
            engagement_id = create_engagement(
                args.base_url, "KEV Evaluation", name
            )
        except FortisError as exc:
            print(f"Could not create engagement: {exc}", file=sys.stderr)
            sys.exit(1)
        print(f"Created engagement: {name} ({engagement_id})")

    started = datetime.now(timezone.utc).isoformat()
    metadata = {
        "mode": args.mode,
        "limit": args.limit,
        "started_utc": started,
        "finished_utc": None,
        "base_url": args.base_url,
        "engagement_id": engagement_id,
        "role": args.role,
        "dataset": str(args.dataset),
        "dataset_metadata": dataset_meta,
        "git_commit": git_commit(),
        "python": platform.python_version(),
        "question_count": len(questions),
    }
    previous = writer.read_json("metadata.json")
    if previous.get("started_utc"):
        metadata["started_utc"] = previous["started_utc"]
    writer.write_json("metadata.json", metadata)

    client = FortisClient(args.base_url, engagement_id, args.role, args.timeout)
    records = writer.load_records()
    done = {r["question_id"] for r in records}
    consecutive_errors = 0

    print(f"Run dir: {writer.run_dir}")
    print(f"Questions: {len(questions)} (already done: {len(done)})")

    for number, question in enumerate(questions, start=1):
        if question["question_id"] in done:
            continue

        began = time.perf_counter()
        reply, error = None, None
        try:
            reply = client.ask(question["question"])
        except FortisError as exc:
            error = str(exc)
        elapsed = round(time.perf_counter() - began, 2)

        if reply and STUB_MARKER in reply.lower():
            print("Fortis returned a stub reply. Load a real model and "
                  "restart the server. Stopping.", file=sys.stderr)
            sys.exit(2)

        if error:
            verdict = {
                "passed": False,
                "method": "error",
                "needs_review": False,
                "detail": "",
            }
            consecutive_errors += 1
        else:
            verdict = evaluate_answer(question, reply)
            consecutive_errors = 0

        record = {
            **question,
            "reply": reply,
            "error": error,
            "elapsed_seconds": elapsed,
            **verdict,
        }
        writer.append(record)
        records.append(record)

        status = "ERROR" if error else ("PASS" if record["passed"] else "FAIL")
        print(f"[{number}/{len(questions)}] {question['question_id']} "
              f"{status} ({elapsed}s)")

        if consecutive_errors >= MAX_CONSECUTIVE_ERRORS:
            print("Too many consecutive errors. Stopping.", file=sys.stderr)
            break

    summary = summarise(records)
    writer.write_csv(records)
    writer.write_json("summary.json", summary)
    metadata["finished_utc"] = datetime.now(timezone.utc).isoformat()
    metadata["record_count"] = len(records)
    writer.write_json("metadata.json", metadata)

    print("Overall:", summary["overall"])
    print("Errors:", summary["errors"])
    print("Needs manual review:", summary["needs_review"])


if __name__ == "__main__":
    main()
