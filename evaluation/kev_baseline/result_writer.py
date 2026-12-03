import csv
import json
from pathlib import Path


CSV_FIELDS = [
    "question_id", "case_type", "cve_id", "check_type", "question",
    "expected_answer", "reply", "passed", "needs_review", "method",
    "detail", "error", "elapsed_seconds",
]


class ResultWriter:
    def __init__(self, run_dir):
        self.run_dir = Path(run_dir)
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.jsonl_path = self.run_dir / "results.jsonl"
        self.jsonl_path.touch(exist_ok=True)

    def load_records(self):
        if not self.jsonl_path.exists():
            return []
        records = []
        with self.jsonl_path.open(encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if line:
                    records.append(json.loads(line))
        return records

    def append(self, record):
        with self.jsonl_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")

    def write_json(self, name, data):
        (self.run_dir / name).write_text(
            json.dumps(data, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

    def read_json(self, name):
        path = self.run_dir / name
        if not path.exists():
            return {}
        return json.loads(path.read_text(encoding="utf-8"))

    def write_csv(self, records):
        with (self.run_dir / "results.csv").open(
            "w", newline="", encoding="utf-8-sig"
        ) as handle:
            writer = csv.DictWriter(
                handle, fieldnames=CSV_FIELDS, extrasaction="ignore"
            )
            writer.writeheader()
            writer.writerows(records)
