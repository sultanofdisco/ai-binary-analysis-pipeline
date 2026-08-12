"""Deterministic Claude-shaped fixture. It is not Claude and must not be used as evidence."""

import json
import re
import sys


prompt = sys.stdin.buffer.read().decode("utf-8")
match = re.search(r'"candidate_id"\s*:\s*"([^"]+)"', prompt)
candidate_id = match.group(1) if match else "unknown"
print(json.dumps({
    "provider": "anthropic", "model": "fixture-not-real-claude",
    "candidate_id": candidate_id, "verdict": "accept", "confidence": 0.9,
    "evidence_location_valid": True, "source_attacker_controlled": True,
    "sink_security_sensitive": True, "path_reachable": True,
    "guards_or_sanitizers": [], "false_positive_reasons": [], "missing_proof": [],
    "reasoning_summary": "deterministic test fixture"
}))
