# CodeQL-first 설계

## 역할 분리

| 구성요소 | 책임 | 하지 않는 일 |
|---|---|---|
| CodeQL | 저장소 전체의 구조·데이터 흐름 분석 | 경고의 실제 공격 의미 확정 |
| SARIF triage | 중복·낮은 precision·test 경로 제거 | 확률적 판단 |
| Gap Agents | 상태·오류·parser 불변식 분석 | CodeQL 범주의 무차별 재탐색 |
| Claude validator | CodeQL/LLM 후보 반증 | 새로운 후보 생성 |
| Gate | 증거 조건으로 pass/hold/reject | LLM 점수 맹신 |
| Dynamic validator | pass 후보 재현 | hold 후보의 추측 실행 |

## IRIS와의 관계

IRIS의 neuro-symbolic 원칙, source/sink 중심 경로, contextual FP filtering을 적용했습니다. 현재 구현은 CodeQL 기본/확장 쿼리를 사용하며, LLM이 프로젝트별 taint model을 자동 생성하는 완전한 IRIS 명세 추론은 후속 확장으로 남겨 둡니다.

## 후보 출처

- `codeql`: CodeQL SARIF에서 생성
- `llm_gap`: semantic-gap 에이전트가 생성
- `codeql + llm_gap`: 동일 sink/CWE에 독립 증거가 상관됨

LLM-only 후보는 `gap_confirmation_queue.json`에 들어가며 custom CodeQL query 또는 deterministic AST checker가 권장됩니다.

## 토큰 예산

1. CodeQL은 토큰 0으로 저장소 전체를 분석합니다.
2. 3개 배치만 Gap Agent에 제공합니다.
3. CodeQL 후보 설명은 전체 SARIF가 아니라 ID·precision·source/sink만 전달합니다.
4. Claude 검증은 `max_validations`만큼의 우선순위·규칙 다양화 후보에만 수행합니다.
5. 변경되지 않은 prompt/model/runner는 SHA-256 캐시를 사용합니다.

## 보수적 실패 처리

- required CodeQL 실패: 과제 준비 실패
- 증거 excerpt 불일치: reject
- Claude reject: reject
- Claude needs-more-context: hold
- 낮은 precision CodeQL 단독 후보: hold
- LLM 단독 탐지: hold
- 동적 검증은 static pass 후보에만 허용
