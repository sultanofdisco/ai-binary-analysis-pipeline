# CodeQL-first 멀티에이전트 아키텍처

```mermaid
flowchart TD
    O["Orchestrator"] --> E["Extract: 저장소·빌드·보안 메타데이터"]
    E --> Q["CodeQL: 전체 저장소 SAST"]
    Q --> T["결정론적 triage: precision·경로·규칙별 상한"]
    T --> B["CodeQL 근거 중심 batch 선택"]
    B --> A1["State & Authorization Gap Agent"]
    B --> A2["Resource & Error Gap Agent"]
    B --> A3["Parser & Protocol Gap Agent"]
    A1 --> M["후보 병합·CodeQL 상관관계 분석"]
    A2 --> M
    A3 --> M
    T --> M
    M --> V["로컬 증거 검증"]
    V --> C["Claude 독립 FP 검증"]
    C --> G["정책 기반 Gate"]
    G --> R["증거 포함 Markdown 리포트"]
```

## 역할 분리

- CodeQL은 전체 저장소에서 데이터 흐름, 위험 API, 범위 검사, 초기화 오류처럼 쿼리로 표현 가능한 문제를 먼저 찾는다.
- 세 LLM 에이전트는 서로 격리된 호출로 실행되며 CodeQL 결과를 재발견하지 않는다. 상태·권한, 자원·오류 경로, 파서·프로토콜 의미처럼 SAST가 놓치기 쉬운 부분만 검토한다.
- Claude 검증기는 최초 분석과 분리된 독립 역할이다. 공격자 제어 가능성, 도달성, 가드·정화 로직, 실제 보안 영향을 반증 우선으로 평가한다.
- 최종 판정은 LLM이 아니라 코드로 구현된 gate가 수행한다.

## 후보 흐름

1. CodeQL SARIF를 공통 후보 스키마로 정규화한다.
2. 테스트·예제 경로, 낮은 precision, 동일 규칙 과다 결과를 제거한다.
3. 서로 다른 CodeQL 규칙을 포함하도록 분석 batch를 우선 선정한다.
4. 의미-gap 에이전트 결과를 파일·행·CWE·sink 기준으로 병합한다.
5. LLM 후보가 CodeQL 후보와 위치를 공유하면 `codeql_related`로 표시한다.
6. 상관관계가 없는 LLM 후보는 `confirmation_required` 큐에 남긴다.
7. 고우선 후보만 Claude에 전달하고, 나머지는 `manual_review`로 보존한다.

## Gate 원칙

- CodeQL 고정밀 후보도 로컬 코드 증거와 Claude 승인이 있어야 단일 탐지기 예외로 통과할 수 있다.
- LLM 단독 후보는 다중 에이전트 일치 또는 별도 정적 확인이 필요하다.
- 증거가 깨졌거나 Claude가 반증하면 `reject`한다.
- 신뢰도나 검증이 부족하면 `hold` 또는 `manual_review`로 남긴다.
- 동적 검증을 수행하지 않은 후보는 최종 취약점으로 단정하지 않는다.

## 토큰 절감

- CodeQL 저장소 분석에는 LLM 토큰이 들지 않는다.
- 전체 소스를 LLM에 보내지 않고, CodeQL이 가리킨 batch와 제한된 의미-gap batch만 전달한다.
- Claude에는 전체 batch가 아니라 source·sink 주변 코드와 경로 노드만 전달한다.
- 프롬프트 해시 캐시를 사용해 변경되지 않은 호출을 재사용한다.
- 검증되지 않은 후보를 삭제하지 않고 수동 검토 큐에 남겨 비용 절감과 누락 방지를 함께 관리한다.

