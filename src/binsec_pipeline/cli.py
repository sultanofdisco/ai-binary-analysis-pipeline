from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .core import analyze
from .repo_pipeline import analyze_repository


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description="Evidence-first multi-agent SAST and binary analysis pipeline")
    sub = result.add_subparsers(dest="command", required=True)
    analyze_parser = sub.add_parser("analyze", help="analyze one binary")
    analyze_parser.add_argument("target", type=Path)
    analyze_parser.add_argument("--output", type=Path, default=Path("runs"))
    analyze_parser.add_argument("--policy", type=Path, default=None)
    repo_parser = sub.add_parser("analyze-repo", help="run multi-agent SAST on a source repository")
    repo_parser.add_argument("target", type=Path)
    repo_parser.add_argument("--output", type=Path, default=Path("runs"))
    repo_parser.add_argument("--policy", type=Path, default=None)
    repo_parser.add_argument("--batch-limit", type=int, default=None)
    return result


def load_policy(path: Path | None) -> dict:
    if path is None:
        path = Path(__file__).resolve().parents[2] / "config" / "default_policy.json"
    with path.expanduser().open("r", encoding="utf-8") as stream:
        return json.load(stream)


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        if args.command == "analyze":
            run_dir = analyze(args.target, args.output, load_policy(args.policy))
            print(json.dumps({"analysis_complete": True, "run_dir": str(run_dir)}, ensure_ascii=False))
            return 0
        if args.command == "analyze-repo":
            run_dir = analyze_repository(
                args.target, args.output, load_policy(args.policy), args.batch_limit
            )
            compliance = json.loads((run_dir / "assignment_compliance.json").read_text(encoding="utf-8"))
            print(json.dumps({
                "analysis_complete": True,
                "assignment_ready": compliance["assignment_ready"],
                "run_dir": str(run_dir),
            }, ensure_ascii=False))
            return 0
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(json.dumps({"analysis_complete": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 2
    return 1
