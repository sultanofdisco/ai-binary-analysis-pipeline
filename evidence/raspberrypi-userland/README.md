# 선별 실행 증적

Raspberry Pi `userland` revision `5dccd546390bb322`에 대한 실제 실행 산출물 중 과제 검증에 필요한 최소 증거를 보존한다.

- `assignment_compliance.json`: 3개 batch, 9개 전문 에이전트 실행, Claude 검증 성공 여부
- `agent_results.json`: batch별 구조화 응답
- `claude_verifications.json`: 독립 FP 검증 결과
- `fp_gate.json`: 결정론적 gate 결과
- `gap_confirmation_queue.json`: LLM gap의 CodeQL 상관관계와 추가 확인 큐
- `token_savings.json`: 저장소 범위와 토큰 추정 지표
- `examples/`: 역할별 대표 실제 prompt/response

전체 SARIF, CodeQL 데이터베이스, 소스 batch, 캐시와 로컬 경로가 포함된 원본 실행 디렉터리는 크기와 환경 의존성 때문에 커밋하지 않았다. 이 디렉터리의 결과는 확정 취약점 목록이 아니며 동적 재현 전의 정적 분석 후보다.

