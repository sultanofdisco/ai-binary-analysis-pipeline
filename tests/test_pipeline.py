from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

from binsec_pipeline.core import clamp_number, gate, score


class ScoreAndGateTests(unittest.TestCase):
    def test_score_clamping(self) -> None:
        self.assertEqual(clamp_number(11, 0.0, 10.0), 10.0)
        self.assertEqual(clamp_number(-1, 0.0, 10.0), 0.0)
        self.assertEqual(clamp_number("0.55", 0.0, 1.0), 0.6)
        self.assertEqual(clamp_number("not-a-number", 0.0, 1.0), 0.0)

    def test_gate_decisions(self) -> None:
        policy = {
            "gate": {
                "min_severity_score": 4.0,
                "min_priority_score": 3.0,
                "min_confidence_score": 0.35,
                "high_severity_manual_review": 8.0,
                "max_dynamic_candidates": 20,
                "require_evidence": True,
            }
        }
        ingest = {
            "artifact": {"sha256": "a" * 64},
            "routing": {"dynamic_adapter": None},
        }
        findings = {
            "findings": [
                {
                    "candidate_id": "CAND-0001", "severity_score": 8.0,
                    "priority_score": 4.0, "confidence_score": 0.8,
                    "evidence": [{"evidence_id": "EV-1"}],
                    "dynamic_validation_needed": True,
                },
                {
                    "candidate_id": "CAND-0002", "severity_score": 3.0,
                    "priority_score": 1.0, "confidence_score": 0.8,
                    "evidence": [{"evidence_id": "EV-2"}],
                    "dynamic_validation_needed": True,
                },
                {
                    "candidate_id": "CAND-0003", "severity_score": 9.0,
                    "priority_score": 1.0, "confidence_score": 0.2,
                    "evidence": [{"evidence_id": "EV-3"}],
                    "dynamic_validation_needed": True,
                },
                {
                    "candidate_id": "CAND-0004", "severity_score": 9.0,
                    "priority_score": 5.0, "confidence_score": 0.8,
                    "evidence": [], "dynamic_validation_needed": True,
                },
            ]
        }
        with tempfile.TemporaryDirectory() as directory:
            result = gate(findings, ingest, Path(directory), policy)
            decisions = {item["candidate_id"]: item["decision"] for item in result["decisions"]}
            self.assertEqual(decisions["CAND-0001"], "pass")
            self.assertEqual(decisions["CAND-0002"], "hold")
            self.assertEqual(decisions["CAND-0003"], "manual_review")
            self.assertEqual(decisions["CAND-0004"], "reject")
            self.assertEqual(result["passed_candidate_ids"], ["CAND-0001"])
            saved = json.loads((Path(directory) / "gate_decisions.json").read_text(encoding="utf-8"))
            self.assertEqual(saved["counts"], {"pass": 1, "hold": 1, "manual_review": 1, "reject": 1})

    def test_score_is_recomputed_in_code(self) -> None:
        project = Path(__file__).resolve().parents[1]
        policy = {
            "limits": {
                "max_function_chars_per_batch": 10000,
                "max_batches": 2,
                "llm_timeout_seconds": 30,
            },
            "llm": {
                "command": [sys.executable, str(project / "scripts" / "mock_llm_runner.py")],
                "environment": {},
            },
        }
        ingest = {"artifact": {"sha256": "b" * 64, "name": "fixture", "format": "PE", "architecture": "x86_64"}, "analysis_mode": "static_only"}
        functions = [{
            "function_id": "fn_1000", "address": "0x1000", "name": "mock",
            "decompiled_code": "void mock(void) {}", "callers": [], "callees": []
        }]
        with tempfile.TemporaryDirectory() as directory:
            result = score(ingest, functions, Path(directory), policy)
            finding = result["findings"][0]
            self.assertEqual(finding["severity_score"], 10.0)
            self.assertEqual(finding["exploitability_score"], 5.0)
            self.assertEqual(finding["confidence_score"], 1.0)
            self.assertEqual(finding["priority_score"], 5.0)


if __name__ == "__main__":
    unittest.main()
