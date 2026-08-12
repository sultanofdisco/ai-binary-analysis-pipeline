# CodeQL-first Multi-Agent SAST and Binary Analysis Pipeline

제출용 한국어 종합 보고서: [`docs/SUBMISSION_REPORT_KO.md`](docs/SUBMISSION_REPORT_KO.md)

BlindSpot 하이브리드 실험과 기존 방식의 실측 비교: [`docs/BLINDSPOT_EXPERIMENT.md`](docs/BLINDSPOT_EXPERIMENT.md)

제출용 기본 구조는 `1 CodeQL 경보 배치 + 2 BlindSpot 함수`, 다중 에이전트 합의 우선 Claude 검증, 정적 `hold` 후보만 대상으로 하는 trusted ASan 검증이다.

CodeQL의 전역 정적 분석과 LLM의 의미론적 분석을 분리한 증거 중심 보안 분석 파이프라인입니다.

- GitHub: https://github.com/sultanofdisco/ai-binary-analysis-pipeline
- 검증 대상: https://github.com/raspberrypi/userland
- 실제 실행 요약: [`docs/RASPBERRYPI_USERLAND_RESULTS.md`](docs/RASPBERRYPI_USERLAND_RESULTS.md)
- 다른 SAST와의 실측 비교: [`docs/TOOL_COMPARISON.md`](docs/TOOL_COMPARISON.md)
- 선별 실행 증적: [`evidence/raspberrypi-userland`](evidence/raspberrypi-userland)

## 저장소 분석 경로

```text
repository ingest
  -> CodeQL DB / security-extended scan
  -> SARIF normalize / deterministic triage / coverage map
  -> CodeQL-hit batch prioritization
  -> State & Authorization Gap Agent
  -> Resource & Error-Path Gap Agent
  -> Parser & Protocol-Invariant Gap Agent
  -> candidate merge / score
  -> Claude contradiction-first validation
  -> deterministic FP gate
  -> optional dynamic validation
  -> Markdown report
```

CodeQL이 일반적인 메모리 안전성, 정수 연산, format string, injection 및 taint 경로를 먼저 찾습니다. LLM 에이전트는 같은 범주를 처음부터 다시 검색하지 않고 다음과 같은 의미론적 사각지대를 검토합니다.

- 호출 순서와 상태 머신
- 권한·신뢰 경계 로직
- 오류 경로와 부분 초기화
- parser/protocol 불변식
- forward progress와 자원 증폭
- 객체 간 lifetime과 cleanup 순서

Claude 검증 에이전트는 CodeQL 결과도 신뢰하지 않고 source 통제성, sink 민감도, 경로 도달성, sanitizer와 반증을 독립적으로 확인합니다.

## 토큰 절감

- 전체 저장소는 CodeQL이 분석하며 LLM에 전송하지 않습니다.
- SARIF 중복, 제외 경로, 낮은 precision, 규칙별 초과 후보를 코드로 제거합니다.
- CodeQL 후보가 있는 배치를 과제용 3개 배치에 우선 배치합니다.
- Gap Agent에는 CodeQL coverage map을 주고 `verify_only` 범주의 중복 탐색을 금지합니다.
- Claude에는 우선순위 상위 후보의 source/sink와 최대 6개 중간 경로 문맥만 전달합니다.
- CodeQL SARIF와 LLM 응답을 각각 캐시합니다.

## 실행

```powershell
$env:PYTHONPATH = "C:\path\to\ai-binary-analysis-pipeline\src"
python -m binsec_pipeline analyze-repo C:\src\userland `
  --output C:\analysis\runs `
  --policy C:\path\to\policy.json `
  --batch-limit 3
```

`codeql`과 `claude` 실행 파일은 `PATH`에서 찾습니다. 다른 위치에 설치했다면 정책의 `codeql.cli` 또는 실행 환경의 `CLAUDE_BIN`으로 지정할 수 있습니다. 테스트 정책의 `{python}`과 `{project}` 토큰은 실행 시 현재 Python과 이 프로젝트 루트로 자동 치환됩니다.

CodeQL 설정 예시:

```json
{
  "codeql": {
    "enabled": true,
    "required": true,
    "cli": "C:\\tools\\codeql\\codeql.exe",
    "build_mode": "none",
    "query_suite": "codeql/cpp-queries:codeql-suites/cpp-security-extended.qls",
    "minimum_precision": "medium",
    "max_candidates_per_rule": 12,
    "exclude_path_segments": ["test", "tests", "test_apps", "examples"],
    "reuse_results": true
  }
}
```

`required=true`인데 CodeQL이 없거나 분석이 실패하면 `assignment_ready`는 false입니다. 분석 누락을 LLM fallback 성공으로 숨기지 않습니다.

## 주요 산출물

- `codeql/status.json`: 실행·캐시·후보 수
- `codeql/results.sarif`: 원본 결과
- `codeql/normalized_candidates.json`: 공통 후보 스키마
- `codeql/suppressed_candidates.json`: 제외 후보와 이유
- `codeql/coverage_map.json`: CodeQL 담당 범주와 LLM semantic gaps
- `agent_results.json`: 3개 Gap Agent의 배치별 응답
- `candidates.json`: CodeQL/LLM 병합·채점 후보
- `gap_confirmation_queue.json`: LLM-only 가설의 추가 확인 대기열
- `claude_verifications.json`: Claude 반증 결과
- `fp_gate.json`: 결정론적 pass/hold/reject
- `assignment_compliance.json`: 과제 준수 판정
- `assignment_report.md`: 증거 포함 보고서

## Gate 원칙

CodeQL 단독 경고는 자동 취약점이 아닙니다. 높은 precision CodeQL 경로가 실제 코드 증거 검사를 통과하고 Claude가 충분한 신뢰도로 수락할 때만 단일 탐지 예외를 허용합니다. LLM-only 후보는 독립 에이전트 합의나 custom CodeQL/AST 확인 없이는 hold됩니다.

## 바이너리 경로

기존 바이너리 분석은 별도로 유지합니다.

```text
extract/checksec -> Ghidra decompile -> LLM score -> gate
-> sandboxed dynamic validation -> evidence report
```

## 테스트

```powershell
$env:PYTHONPATH = "C:\path\to\ai-binary-analysis-pipeline\src"
python -m unittest discover -s C:\path\to\ai-binary-analysis-pipeline\tests -v
```

Mock runner는 구조 테스트 전용이며 실제 보안 증거로 인정되지 않습니다.
