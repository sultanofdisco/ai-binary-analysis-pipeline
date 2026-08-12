# 과제 요구사항 Gap Audit

기준 문서: `정시형 멘토님의 과제.pdf`

## 결론

초기 버전은 과제 요구를 충족하지 못했다. 임의 바이너리의 Ghidra 분석용 단일
오케스트레이터였고, Raspberry Pi userland 소스 저장소 SAST, 실제 멀티에이전트,
3개 batch 결과와 제출용 설계 리포트가 없었다.

현재 버전은 필요한 구조를 구현했지만 아래 표에서 `실행 필요`로 표시한 항목은 실제
userland 저장소와 실제 LLM/Claude를 사용한 실행 증적이 생기기 전에는 완료가 아니다.

| 공지 요구/평가 요소 | 초기 상태 | 현재 상태 | 제출 전 남은 일 |
|---|---|---|---|
| Raspberry Pi userland 대상 | 미충족 | 저장소 입력 지원 | 공식 userland checkout으로 실행 필요 |
| 저장소용 SAST agent | 미충족 | `analyze-repo` 구현 | 실제 분석 품질 검증 필요 |
| 거대 저장소 코드 분할 | 바이너리 함수 분할만 존재 | 소스 파일 기반 batch 구현 | userland batch 통계 첨부 |
| 3개 batch 결과 | 미충족 | 기본 3개 선택 및 batch별 증적 구현 | 실제 3개 batch 결과 생성 필요 |
| 멀티에이전트 환경 | 미충족 | 3개 역할을 별도 프로세스로 병렬 실행 | 실제 runner 설정 및 성공 로그 필요 |
| agent별 role | 미충족 | memory/input/resource 역할 분리 | 발표에서 역할·handoff 설명 |
| 토큰 절약 방안 | 글자 제한만 존재 | 역할 분할, 후보 중심 문맥, cache, 계측 | 실제 전/후 토큰 비교 수치 필요 |
| GitHub repo URL | 미충족 | 해당 없음 | 사용자가 저장소 publish 후 URL 기재 |
| Agent 구성도·skill 주안점 | 미충족 | `ARCHITECTURE.md` 작성 | 필요 시 발표용 이미지화 |
| 실제 사용 prompt | 일부 존재 | runtime `agents/**/prompt.md` 보존 | 실제 실행 prompt를 제출본에 포함 |
| 다른 도구와 차별점 | 미충족 | `DIFFERENTIATION.md` 작성 | 실측 FP 비교표 추가 |
| md 또는 html 리포트 | 부분 충족 | `assignment_report.md` 자동 생성 | 실제 결과로 다시 생성 |
| 신뢰도·효용성 | 정량 증거 없음 | FP gate 및 Claude 반증 검증 구현 | labeled sample로 precision 측정 |
| 흔하지 않은 차별성 | 불명확 | cross-model contradiction gate | 기존 SAST 대비 사례 제시 |
| 아이디어의 prompt화 | prompt만 존재 | 역할·FP 규칙을 명시한 prompt 구현 | 설계 의도를 리포트에서 설명 |
| 설득력 있는 발표 | 미충족 | 문서 골격 생성 | 실제 결과·수치·오탐 제거 사례 필요 |

## 제출 운영 요건

코드 요구와 별도로 공지에는 다음 제출 조건이 있다. 파이프라인이 자동 충족할 수 없는
항목이므로 제출자가 직접 확인해야 한다.

- 제출처: `shjeong.in.bob@gmail.com`
- 이메일 제목: `[2026-이름]SAST과제`
- 마감: 2026-08-13 오전 8시
- 리포트 형식: Markdown 또는 HTML
- GitHub repository URL을 리포트에 포함

현재 프로젝트는 Markdown 리포트를 생성하지만 이메일 발송, 이름 입력 및 GitHub
publish는 수행하지 않는다.

## 제출 불가 조건

다음 중 하나라도 해당하면 `assignment_compliance.json`의 `assignment_ready`를 제출
완료의 근거로 사용해서는 안 된다.

- mock runner 사용
- 실제 Raspberry Pi userland가 아닌 fixture 사용
- 성공한 서로 다른 3개 batch 결과가 없음
- 각 batch에 독립 agent 실행 증적이 없음
- 실제 Claude 응답의 provider/model/원문 응답 증적이 없음
- GitHub URL이 없음
- 토큰 절약 전후 비교와 FP 평가가 없음

## FP 평가 시 권장 지표

- `Precision = TP / (TP + FP)`를 최우선 지표로 사용한다.
- Claude 검증 전 후보 수와 검증 후 통과 수를 모두 기록한다.
- Claude가 reject한 후보를 사람이 표본 검토해 실제 FP 제거인지 확인한다.
- `needs_more_context`는 TP나 FP로 억지 분류하지 않고 별도 집계한다.
- 알려진 취약·안전 함수가 섞인 labeled fixture를 회귀 테스트에 포함한다.
