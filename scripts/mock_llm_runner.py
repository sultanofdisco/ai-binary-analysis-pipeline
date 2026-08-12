"""Deterministic test runner implementing the stdin/stdout LLM protocol."""

import json
import sys


prompt = sys.stdin.buffer.read().decode("utf-8")
if "[작업: 정적 분석" in prompt:
    print(json.dumps({
        "batch": 1,
        "findings": [{
            "candidate_id": "temporary",
            "title": "Mock candidate",
            "status": "candidate",
            "weakness": {"category": "mock", "cwe": None},
            "locations": [{
                "function_id": "fn_1000", "function_name": "mock",
                "function_address": "0x1000", "instruction_or_code_address": None
            }],
            "data_flow": {"source": "mock", "propagation": [], "validation": "none", "sink": "mock"},
            "preconditions": [],
            "evidence": [{
                "evidence_id": "temporary", "type": "decompiled_code",
                "location": "0x1000", "excerpt": "mock();", "interpretation": "test fixture"
            }],
            "counter_evidence": [], "impact": "test only",
            "severity_score": 12, "exploitability_score": 5,
            "confidence_score": 1.2, "priority_score": 999,
            "confidence": "low", "unknowns": [],
            "dynamic_validation_needed": True,
            "recommended_validation": "test only"
        }],
        "review_notes": ["mock runner"]
    }))
elif "[작업: 동적 검증 계획]" in prompt:
    print(json.dumps({"environment_requirements": {}, "tests": []}))
elif "[작업: 최종 구조화 보고서]" in prompt:
    print("# Binary Security Assessment Report\n\nMock LLM report used for pipeline testing.\n")
else:
    print(json.dumps({"error": "unknown prompt"}))
