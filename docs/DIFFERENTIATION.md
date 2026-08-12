# 차별점과 FP 저감 전략

## 핵심 차별점

이 파이프라인은 LLM이 저장소 전체를 처음부터 읽는 구조가 아니다. CodeQL이 쿼리로 잘 찾는 취약점을 먼저 담당하고, LLM 멀티에이전트는 SAST의 의미적 사각지대를 조사한다. 두 결과는 독립적으로 생성된 뒤 코드 위치와 취약점 유형을 기준으로 상관 분석된다.

Raspberry Pi `userland`에서 수행한 Flawfinder·CodeQL·LLM-gap 실측 비교는 [`TOOL_COMPARISON.md`](TOOL_COMPARISON.md)에 있다.

## False-positive 저감 사다리

1. CodeQL 결과를 precision, 제외 경로, 규칙별 상한으로 선별한다.
2. 모든 후보에 실제 파일·행·source·sink·코드 발췌를 요구한다.
3. 로컬 파일과 행 범위가 일치하지 않으면 검증 전에 탈락시킨다.
4. LLM 에이전트는 CodeQL 후보를 반복 보고하지 않고 의미-gap만 생성한다.
5. LLM 후보와 CodeQL 후보의 위치 관계를 기록해 독립적 상관 증거를 만든다.
6. Claude는 공격자 제어, 도달성, 가드, 정화, 빌드 조건, 보안 영향을 반증 우선으로 평가한다.
7. 최종 gate는 `pass`, `hold`, `manual_review`, `reject`를 결정론적으로 선택한다.
8. 동적 재현이나 sanitizer 증거가 없는 결과는 확정 취약점으로 표현하지 않는다.

## 토큰 절감 효과를 해석하는 방법

- `candidate_validation_avoidance_ratio`는 CodeQL 원시 후보 중 Claude에 보내지 않은 비율이다.
- 이 수치는 후보를 버린 비율이 아니다. 검증되지 않은 후보는 `manual_review`에 남는다.
- `selected_batch_fraction`은 전체 저장소 소스 중 실제 의미-gap LLM 분석에 전달한 고유 batch 문자 비율이다.
- 모델별 비용 비교는 `metrics.jsonl`의 호출별 입력·출력 추정치와 캐시 적중 여부로 수행한다.

## 한계

- CodeQL `build-mode: none`은 빠르지만 플랫폼별 매크로와 실제 빌드 구성이 완전히 반영되지 않을 수 있다.
- Claude 승인도 실제 악용 가능성을 확정하지 않는다.
- 제보 전에는 재현 가능한 동적 증거, 영향 범위, 버전 확인과 사람의 최종 검토가 필요하다.
