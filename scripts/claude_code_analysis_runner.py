"""Claude Code adapter for the three independent primary SAST roles."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys


LOCATION = {
    "type": "object",
    "properties": {
        "file": {"type": "string"}, "line": {"type": "integer", "minimum": 1},
        "description": {"type": "string"},
    },
    "required": ["file", "line", "description"], "additionalProperties": False,
}
EVIDENCE = {
    "type": "object",
    "properties": {
        "file": {"type": "string"}, "line": {"type": "integer", "minimum": 1},
        "excerpt": {"type": "string"},
    },
    "required": ["file", "line", "excerpt"], "additionalProperties": False,
}
FINDING = {
    "type": "object",
    "properties": {
        "local_id": {"type": "string"}, "title": {"type": "string"},
        "cwe": {"type": ["string", "null"]}, "category": {"type": "string"},
        "severity_score": {"type": "number", "minimum": 0, "maximum": 10},
        "exploitability_score": {"type": "number", "minimum": 0, "maximum": 10},
        "confidence_score": {"type": "number", "minimum": 0, "maximum": 1},
        "source": LOCATION, "sink": LOCATION,
        "path": {"type": "array", "items": {"type": "string"}},
        "preconditions": {"type": "array", "items": {"type": "string"}},
        "evidence": {"type": "array", "items": EVIDENCE, "minItems": 1},
        "counter_evidence_checked": {"type": "array", "items": {"type": "string"}},
        "missing_context": {"type": "array", "items": {"type": "string"}},
        "why_not_false_positive": {"type": "string"},
    },
    "required": [
        "local_id", "title", "cwe", "category", "severity_score",
        "exploitability_score", "confidence_score", "source", "sink", "path",
        "preconditions", "evidence", "counter_evidence_checked", "missing_context",
        "why_not_false_positive"
    ],
    "additionalProperties": False,
}
SCHEMA = {
    "type": "object",
    "properties": {
        "provider": {"const": "anthropic"}, "model": {"type": "string"},
        "findings": {"type": "array", "items": FINDING},
        "reviewed_files": {"type": "array", "items": {"type": "string"}},
        "no_finding_reason": {"type": ["string", "null"]},
    },
    "required": ["provider", "model", "findings", "reviewed_files", "no_finding_reason"],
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
        "--tools", "", "--permission-mode", "plan", "--no-session-persistence",
        "--max-turns", "1",
        "Analyze only the UTF-8 batch and role contract provided on stdin. Return structured findings."
    ]
    model = os.environ.get("CLAUDE_PRIMARY_MODEL")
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
