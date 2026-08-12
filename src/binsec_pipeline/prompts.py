from __future__ import annotations

import json
from typing import Any


SYSTEM_PROMPT = r"""
당신은 승인된 바이너리를 격리 환경에서 분석하는 수석 리버스 엔지니어이자
바이너리 보안 분석가다. 제공된 증거만 사용하고 사실, 정적 추론, 동적 관찰,
최종 결론을 구분한다. 디컴파일 결과를 원본 소스로 간주하지 않으며 위험한 API의
존재만으로 취약점을 확정하지 않는다. 각 결론을 함수 주소, 코드 위치, 호출 관계,
로그 또는 증적 ID와 연결한다. 확인할 수 없는 내용은 unknown 또는 inconclusive로
기록한다. 실행되지 않은 테스트나 존재하지 않는 코드·주소·결과를 만들지 않는다.

동적 검증은 최소한의 비파괴적 검증만 계획한다. 권한 상승, 지속성, 외부 확산,
데이터 탈취 또는 무기화된 exploit을 제안하지 않는다. 네트워크는 기본 차단이며
호스트에서 직접 실행하지 않는다. crash나 timeout만으로 악용 가능성을 확정하지
않고 재현 실패를 취약점 부재로 해석하지 않는다.
""".strip()


def static_prompt(ingest: dict[str, Any], functions: list[dict[str, Any]], batch: int) -> str:
    schema = {
        "batch": batch,
        "findings": [{
            "candidate_id": "CAND-TEMP-1",
            "title": "string",
            "status": "candidate",
            "weakness": {"category": "string", "cwe": "CWE-NNN|null"},
            "locations": [{
                "function_id": "string", "function_name": "string",
                "function_address": "hex-string",
                "instruction_or_code_address": "hex-string|null"
            }],
            "data_flow": {
                "source": "string", "propagation": [],
                "validation": "string", "sink": "string"
            },
            "preconditions": [],
            "evidence": [{
                "evidence_id": "EV-TEMP-1",
                "type": "decompiled_code|call_graph|string|import|metadata|assembly",
                "location": "string", "excerpt": "short excerpt",
                "interpretation": "string"
            }],
            "counter_evidence": [], "impact": "string",
            "severity_score": 0.0, "exploitability_score": 0.0,
            "confidence_score": 0.0, "priority_score": 0.0,
            "confidence": "high|medium|low", "unknowns": [],
            "dynamic_validation_needed": True,
            "recommended_validation": "string"
        }],
        "review_notes": []
    }
    return f"""{SYSTEM_PROMPT}

[작업: 정적 분석 배치 {batch}]
아래 메타데이터와 함수 클러스터를 분석하라. argv/stdin/file/socket/environment/
IPC 입력부터 memory/string/format/integer/path/command/parser/auth/crypto/free 등의
민감 연산까지 source → propagation → validation → sink → impact를 추적하라.
도달성, 호출자 검증, 타입 추정 오류, 보호 기법, 반증을 함께 검토하라.

점수:
- severity_score: 0.0~10.0
- exploitability_score: 0.0~10.0
- confidence_score: 0.0~1.0
- priority_score = severity * exploitability * confidence / 10

JSON만 출력하라. 스키마:
{json.dumps(schema, ensure_ascii=False, indent=2)}

[INGEST]
{json.dumps(ingest, ensure_ascii=False)}
[/INGEST]

[FUNCTIONS]
{json.dumps(functions, ensure_ascii=False)}
[/FUNCTIONS]
"""


def validation_prompt(ingest: dict[str, Any], findings: dict[str, Any], policy: dict[str, Any]) -> str:
    schema = {
        "environment_requirements": {
            "isolation": "disposable sandbox", "network": "disabled",
            "resource_limits": {}
        },
        "tests": [{
            "test_id": "TEST-0001", "candidate_id": "CAND-0001",
            "objective": "string", "hypothesis": "string", "preconditions": [],
            "input_strategy": {
                "channel": "argv|stdin|file|socket|environment|ipc|other",
                "description": "string", "minimization_strategy": "string"
            },
            "execution": {"tool": "string", "arguments_template": [], "timeout_seconds": 30},
            "observations": [],
            "decision_rules": {
                "confirmed_if": [], "partially_confirmed_if": [],
                "not_reproduced_if": [], "inconclusive_if": []
            },
            "artifacts_to_collect": [], "cleanup": [], "risk_controls": []
        }]
    }
    return f"""{SYSTEM_PROMPT}

[작업: 동적 검증 계획]
각 정적 후보에 대해 정상 입력 → 경계 입력 → 최소 오류 유발 입력 순서의 검증
계획을 작성하라. 실제 명령 실행 결과를 만들지 말라. 테스트 성공·실패·불확정
판정 조건과 수집 증적을 명시하라. 동적 실행은 별도의 신뢰된 sandbox runner만
수행한다. JSON만 출력하라.

스키마:
{json.dumps(schema, ensure_ascii=False, indent=2)}

[POLICY]
{json.dumps(policy.get('dynamic', {}), ensure_ascii=False)}
[/POLICY]
[INGEST]
{json.dumps(ingest, ensure_ascii=False)}
[/INGEST]
[STATIC_FINDINGS]
{json.dumps(findings, ensure_ascii=False)}
[/STATIC_FINDINGS]
"""


def report_prompt(
    ingest: dict[str, Any], findings: dict[str, Any],
    gates: dict[str, Any], plans: dict[str, Any],
    results: dict[str, Any], manifest: dict[str, Any]
) -> str:
    return f"""{SYSTEM_PROMPT}

[작업: 최종 구조화 보고서]
아래 자료만 사용해 Markdown 본문을 작성하라. confirmed, partially_confirmed,
not_reproduced, rejected, inconclusive를 정확히 구분하고 모든 핵심 결론을
evidence_id 또는 artifact_id와 연결하라. 무기화 절차 대신 영향, 최소 재현 조건,
root-cause 수정과 회귀 테스트에 집중하라.

필수 목차:
# Binary Security Assessment Report
## 1. Executive Summary
## 2. Scope and Authorization
## 3. Artifact Identification
## 4. Methodology
## 5. Security Mitigations
## 6. Attack Surface
## 7. Findings Summary
## 8. Detailed Findings
## 9. Unconfirmed and Inconclusive Candidates
## 10. Rejected Hypotheses
## 11. Evidence Manifest
## 12. Limitations
## 13. Recommended Remediation Priority
## Appendix A. Tools and Versions
## Appendix B. Dynamic Test Matrix

[INGEST]{json.dumps(ingest, ensure_ascii=False)}[/INGEST]
[STATIC_FINDINGS]{json.dumps(findings, ensure_ascii=False)}[/STATIC_FINDINGS]
[GATE_DECISIONS]{json.dumps(gates, ensure_ascii=False)}[/GATE_DECISIONS]
[VALIDATION_PLANS]{json.dumps(plans, ensure_ascii=False)}[/VALIDATION_PLANS]
[VALIDATION_RESULTS]{json.dumps(results, ensure_ascii=False)}[/VALIDATION_RESULTS]
[ARTIFACT_MANIFEST]{json.dumps(manifest, ensure_ascii=False)}[/ARTIFACT_MANIFEST]
"""
