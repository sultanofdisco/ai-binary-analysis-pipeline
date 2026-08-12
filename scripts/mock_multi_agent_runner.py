"""Deterministic fixture runner. It does not perform security analysis."""

from __future__ import annotations

import json
import re
import sys


prompt = sys.stdin.buffer.read().decode("utf-8")
role_match = re.search(r"\[AGENT_ROLE:([^\]]+)\]", prompt)
batch_match = re.search(r"\[BATCH\]\s*(\{.*?\})\s*\[/BATCH\]", prompt, re.S)
role = role_match.group(1) if role_match else "unknown"
batch = json.loads(batch_match.group(1)) if batch_match else {"files": []}
findings = []
reviewed = []
for item in batch.get("files", []):
    reviewed.append(item["file"])
    lines = item["code"].splitlines()
    sink_line = next((line for line in lines if "strcpy(" in line), None)
    if sink_line:
        number, excerpt = sink_line.split(":", 1)
        findings.append({
            "local_id": f"{role}-1", "title": "Fixture unbounded copy",
            "cwe": "CWE-120", "category": "memory_safety",
            "severity_score": 8.0, "exploitability_score": 7.0, "confidence_score": 0.8,
            "source": {"file": item["file"], "line": 1, "description": "fixture external input"},
            "sink": {"file": item["file"], "line": int(number), "description": "strcpy sink"},
            "path": ["input", "strcpy"], "preconditions": ["fixture only"],
            "evidence": [{"file": item["file"], "line": int(number), "excerpt": excerpt.strip()}],
            "counter_evidence_checked": ["fixture has no bounds check"],
            "missing_context": [], "why_not_false_positive": "fixture candidate"
        })
        break
print(json.dumps({
    "findings": findings, "reviewed_files": reviewed,
    "no_finding_reason": None if findings else "fixture contains no strcpy"
}, ensure_ascii=False))

