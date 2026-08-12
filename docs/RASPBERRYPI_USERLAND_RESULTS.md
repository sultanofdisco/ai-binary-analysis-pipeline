# Raspberry Pi userland 실행 결과

## 실행 대상

- 저장소: `https://github.com/raspberrypi/userland`
- revision: `5dccd546390bb322`
- 소스 파일: 654개
- 생성된 전체 batch: 910개
- LLM 의미 분석 batch: `BATCH-159`, `BATCH-479`, `BATCH-836`
- CodeQL: 2.26.2, C/C++ `security-extended`, `build-mode: none`

## 멀티에이전트 증적

3개 전문 역할을 서로 다른 프로세스 호출로 각 batch에 적용했다.

| 역할 | BATCH-159 | BATCH-479 | BATCH-836 | 실행 성공 |
|---|---:|---:|---:|---:|
| State & Authorization Gap | 1 | 1 | 1 | 3/3 |
| Resource & Error Gap | 0 | 1 | 1 | 3/3 |
| Parser & Protocol Gap | 0 | 1 | 1 | 3/3 |

독립 Claude FP validator는 우선순위 후보 5건을 요청받아 5건 모두 구조화 응답을 반환했다.

## 탐지·Gate 결과

| 항목 | 결과 |
|---|---:|
| CodeQL 원시 후보 | 92 |
| 결정론적 triage 후 CodeQL 후보 | 51 |
| LLM 의미-gap 후보 | 7 |
| CodeQL 위치와 상관된 LLM 후보 | 2 |
| 추가 확인이 필요한 LLM 후보 | 5 |
| Gate pass | 0 |
| Gate hold | 1 |
| Gate manual review | 50 |
| Gate reject | 7 |

`pass 0`은 실패가 아니다. 동적 재현 없이 정적 후보를 확정 취약점으로 승격하지 않는 보수적인 정책 결과다.

## 토큰 절감

- 전체 저장소 소스: 8,830,394자, 약 2,207,599 토큰으로 추정
- LLM에 전달한 고유 batch: 41,515자, 전체의 약 0.47%
- 실제 파이프라인 LLM 입력: 약 56,120 토큰
- LLM 중심 이전 실행의 약 73,271 입력 토큰 대비 약 23.4% 감소
- CodeQL 원시 후보 중 Claude에 직접 보내지 않고 검토 큐에 보존한 비율: 약 94.57%

토큰 수는 동일한 4자당 1토큰 근사식을 사용한 비교 값이며 공급자 청구량과 다를 수 있다.

## 해석상 제한

- `build-mode: none`은 실제 Raspberry Pi 빌드 플래그와 조건부 컴파일을 모두 재현하지 않는다.
- `hold`와 `manual_review`는 취약점 확정이 아니다.
- 외부 제보 전에는 실제 장치 또는 격리 환경에서의 동적 재현과 사람의 최종 검토가 필요하다.

