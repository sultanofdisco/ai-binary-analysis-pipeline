"""Compare Flawfinder CSV with the pipeline's normalized candidate locations."""

from __future__ import annotations

import argparse
import csv
import json
from collections import Counter
from pathlib import Path
from typing import Any


EXCLUDED_SEGMENTS = {"test", "tests", "test_apps", "examples"}


def location_set(candidate: dict[str, Any]) -> set[tuple[str, int]]:
    locations: set[tuple[str, int]] = set()
    for key in ("source", "sink"):
        value = candidate.get(key) or {}
        locations.add((str(value.get("file", "")).replace("\\", "/"), int(value.get("line", 0))))
    for value in candidate.get("evidence", []):
        locations.add((str(value.get("file", "")).replace("\\", "/"), int(value.get("line", 0))))
    return {(file, line) for file, line in locations if file and line > 0}


def read_flawfinder(path: Path, repository: Path) -> list[dict[str, Any]]:
    results = []
    with path.open(encoding="utf-8-sig", newline="") as stream:
        for row in csv.DictReader(stream):
            if not row.get("File"):
                continue
            absolute = Path(row["File"])
            if set(absolute.parts) & EXCLUDED_SEGMENTS:
                continue
            try:
                relative = absolute.resolve().relative_to(repository.resolve()).as_posix()
            except ValueError:
                continue
            results.append({**row, "relative_file": relative, "line": int(row["Line"])})
    return results


def overlap(candidates: list[dict[str, Any]], rows: list[dict[str, Any]], radius: int) -> list[str]:
    matched = []
    for candidate in candidates:
        locations = location_set(candidate)
        if any(
            any(row["relative_file"] == file and abs(row["line"] - line) <= radius for file, line in locations)
            for row in rows
        ):
            matched.append(str(candidate.get("candidate_id", candidate.get("local_id", "unknown"))))
    return matched


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--flawfinder-csv", type=Path, required=True)
    parser.add_argument("--candidates", type=Path, required=True)
    parser.add_argument("--repository", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    rows = read_flawfinder(args.flawfinder_csv, args.repository)
    candidates = json.loads(args.candidates.read_text(encoding="utf-8"))["findings"]
    codeql = [item for item in candidates if "codeql" in item.get("origins", [])]
    llm_gap = [item for item in candidates if "llm_gap" in item.get("origins", [])]
    result = {
        "comparison_scope": {
            "repository": "https://github.com/raspberrypi/userland",
            "excluded_path_segments": sorted(EXCLUDED_SEGMENTS),
            "overlap_definition": "candidate source/sink/evidence location versus alert location",
        },
        "flawfinder": {
            "version": "2.0.19",
            "alerts": len(rows),
            "unique_locations": len({(row["relative_file"], row["line"]) for row in rows}),
            "levels": dict(sorted(Counter(row["Level"] for row in rows).items())),
            "categories": dict(Counter(row["Category"] for row in rows).most_common()),
            "top_api_names": dict(Counter(row["Name"] for row in rows).most_common(15)),
        },
        "pipeline": {
            "codeql_candidates": len(codeql),
            "llm_gap_candidates": len(llm_gap),
            "all_candidates": len(candidates),
        },
        "overlap": {
            "codeql_exact_candidate_ids": overlap(codeql, rows, 0),
            "codeql_within_3_lines_candidate_ids": overlap(codeql, rows, 3),
            "llm_gap_exact_candidate_ids": overlap(llm_gap, rows, 0),
            "llm_gap_within_3_lines_candidate_ids": overlap(llm_gap, rows, 3),
        },
        "limitations": [
            "No ground-truth labels are available, so alert counts and overlap are not precision or recall.",
            "Flawfinder is lexical while CodeQL is path/data-flow based; one candidate can span several locations.",
            "LLM-gap candidates remain hypotheses until independent static or dynamic confirmation.",
        ],
    }
    encoded = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(encoded, encoding="utf-8")
    print(encoded, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
