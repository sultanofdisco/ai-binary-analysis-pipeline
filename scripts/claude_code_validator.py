"""Claude Code adapter for the contradiction-first FP validator agent.

Reads a validation prompt from UTF-8 stdin and emits only the validated JSON object.
Claude Code authentication is intentionally delegated to the installed `claude` CLI.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys


SCHEMA = {
    "type": "object",
    "properties": {
        "provider": {"const": "anthropic"},
        "model": {"type": "string"},
        "candidate_id": {"type": "string"},
        "verdict": {"enum": ["accept", "reject", "needs_more_context"]},
        "confidence": {"type": "number", "minimum": 0, "maximum": 1},
        "evidence_location_valid": {"type": "boolean"},
        "source_attacker_controlled": {"type": "boolean"},
        "sink_security_sensitive": {"type": "boolean"},
        "path_reachable": {"type": "boolean"},
        "guards_or_sanitizers": {"type": "array", "items": {"type": "string"}},
        "false_positive_reasons": {"type": "array", "items": {"type": "string"}},
        "missing_proof": {"type": "array", "items": {"type": "string"}},
        "reasoning_summary": {"type": "string"},
    },
    "required": [
        "provider", "model", "candidate_id", "verdict", "confidence",
        "evidence_location_valid", "source_attacker_controlled",
        "sink_security_sensitive", "path_reachable", "guards_or_sanitizers",
        "false_positive_reasons", "missing_proof", "reasoning_summary"
    ],
    "additionalProperties": False,
}


def main() -> int:
    prompt = sys.stdin.buffer.read().decode("utf-8")
    binary = os.environ.get("CLAUDE_BIN") or shutil.which("claude")
    if not binary:
        print("Claude Code CLI not found; set CLAUDE_BIN", file=sys.stderr)
        return 2
    argv = [
        binary, "-p", "--output-format", "json",
        "--json-schema", json.dumps(SCHEMA, separators=(",", ":")),
        "--tools", "", "--permission-mode", "plan",
        "--no-session-persistence", "--max-turns", os.environ.get("CLAUDE_MAX_TURNS", "2"),
        "Review the UTF-8 candidate and source context provided on stdin. Return the structured verdict."
    ]
    model = os.environ.get("CLAUDE_VALIDATOR_MODEL")
    if model:
        argv[1:1] = ["--model", model]
    budget = os.environ.get("CLAUDE_MAX_BUDGET_USD")
    if budget:
        argv[1:1] = ["--max-budget-usd", budget]
    completed = subprocess.run(
        argv, input=prompt, text=True, encoding="utf-8", errors="replace",
        capture_output=True, shell=False, check=False
    )
    if completed.returncode != 0:
        diagnostic = completed.stderr or completed.stdout or "Claude Code exited without diagnostic output"
        sys.stderr.buffer.write(diagnostic.encode("utf-8", errors="replace"))
        return completed.returncode
    try:
        envelope = json.loads(completed.stdout)
        structured = envelope.get("structured_output")
        if not isinstance(structured, dict):
            raise ValueError("Claude result has no structured_output object")
    except (json.JSONDecodeError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 3
    structured["provider"] = "anthropic"
    structured["model"] = model or str(structured.get("model", "default"))
    sys.stdout.buffer.write((json.dumps(structured, ensure_ascii=False) + "\n").encode("utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
