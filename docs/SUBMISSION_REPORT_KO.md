# CodeQL-first 멀티에이전트 AI SAST 파이프라인

> 과제 제출 보고서 · 2026-08-13

- GitHub: <https://github.com/sultanofdisco/ai-binary-analysis-pipeline>
- 실험 대상: [Raspberry Pi userland](https://github.com/raspberrypi/userland), revision `5dccd546390bb322`
- 상세 실행 증적: [assignment_report.md](../evidence/raspberrypi-userland-blindspot/assignment_report.md)

## 1. 요약

이 프로젝트는 대규모 저장소 전체를 LLM에 입력하지 않는다. **CodeQL이 전체 저장소를 먼저 분석하고, `BlindSpotScore`가 CodeQL 경고가 관측되지 않은 고위험 함수를 고르면, 세 전문 LLM agent가 의미적 취약점 가능성을 검토한다. 이후 Claude와 결정론적 gate가 오탐을 걸러낸다.**

Raspberry Pi `userland` 실험 결과는 다음과 같다.

| 지표 | 결과 |
|---|---:|
| 분석 소스 파일 / 추출 함수 | 654 / 4,332 |
| 전체 소스 / LLM 선택 코드 | 8,830,394자 / 29,097자 |
| LLM에 전달한 코드 비율 | **0.3295%** |
| CodeQL 원시 경고 / 선별 후 후보 | 92 / 51 |
| 분석 단위 | **3개**: CodeQL batch 1 + BlindSpot 함수 2 |
| 주 agent 실행 | **9/9 성공**: 3개 단위 × 3개 역할 |
| Claude 검증 | **5/5 성공** |
| LLM 의미-gap 후보 | 7건, 이 중 6건은 CodeQL 무경보 함수에서 생성 |
| 최종 gate | pass 0 / hold 1 / manual review 52 / reject 5 |

가장 강한 후보는 격리 ASan harness에서 OOB read가 재현됐지만, 실제 제품 호출 경로가 입증되지 않아 `hold`로 유지했다. 후보 수를 실제 취약점 수로 과장하지 않는 것이 이 파이프라인의 중요한 원칙이다.

## 2. 과제 요구사항 대응

| 요구사항 | 구현 및 증적 |
|---|---|
| 거대한 저장소의 효율적 분석 | CodeQL로 전체 분석 후 LLM 입력을 전체 코드의 0.3295%로 제한 |
| 서로 다른 3개 코드 batch 결과 | `BATCH-159`, `BLINDSPOT-001`, `BLINDSPOT-002` |
| Multi-agent와 역할 분리 | 상태·권한, 자원·오류, 파서·프로토콜 agent를 독립 실행 |
| 토큰 절약 방안 | CodeQL-first, zero-token BlindSpot 선별, 최소 문맥, 검증 슬롯, 캐시 |
| FP 감소 | 로컬 증거 검사 → Claude 반증 검증 → 코드 gate → 선택적 ASan |
| 구조도·프롬프트·차별점 | 본 보고서 §4, §5, §8, §10 |
| GitHub와 실행 산출물 | 공개 저장소 및 [`evidence/`](../evidence/raspberrypi-userland-blindspot/) |

자동 점검 결과는 [`assignment_ready: true`](../evidence/raspberrypi-userland-blindspot/assignment_compliance.json)다.

## 3. 머릿속 아이디어를 프롬프트와 구현으로 바꾼 과정

이 설계는 처음부터 완성된 명세를 AI에 전달해 한 번에 만든 결과가 아니다. 작성자가 방향을 제시하고, AI가 이를 설계·프롬프트·코드로 구체화한 뒤, 작성자가 실제 실행 결과를 확인하며 제약을 추가하는 방식으로 발전했다.

```mermaid
flowchart LR
    H1["작성자의 초기 아이디어<br/>AI로 정적·동적 분석"] --> R["AI에 IRIS 기반<br/>1차 설계 요청"]
    R --> P1["1차 구현<br/>LLM → CodeQL → LLM 검증"]
    P1 --> V1["작성자 실행 검증<br/>시간·토큰 병목 확인"]
    V1 --> H2["방향 수정<br/>CodeQL을 먼저 실행하고<br/>SAST 사각지대는 별도 탐색"]
    H2 --> P2["AI가 최종 설계와<br/>역할별 프롬프트로 변환"]
    P2 --> V2["작성자 재검증<br/>3개 batch·토큰·Claude·ASan"]
    V2 --> F["최종 파이프라인 확정"]
```

### 3.1 1차 구현에서 확인한 문제

처음에는 IRIS의 흐름을 참고해 LLM이 프로젝트별 source/sink 사양과 가설을 먼저 만들고, CodeQL이 경로를 계산한 뒤 LLM이 다시 검증하도록 요청했다.

```text
LLM 사양·가설 생성 → CodeQL 경로 분석 → LLM 문맥 검증
```

의미적으로 풍부한 방식이지만 대규모 저장소에서는 LLM이 넓은 문맥을 먼저 읽어야 하고, 생성한 사양에 따라 CodeQL을 반복 실행할 수 있어 시간이 오래 걸렸다. 작성자는 이 실행 결과를 확인한 뒤 다음 두 조건을 AI에 다시 전달했다.

1. CodeQL이 잘 찾는 문제에는 LLM 토큰을 먼저 사용하지 않는다.
2. 그렇다고 LLM을 CodeQL 경고 검증기로만 만들지 말고, 기존 SAST의 의미적 사각지대도 찾아야 한다.

### 3.2 최종 프롬프트로 구체화한 방법

작성자는 해결책의 방향을 설명하고, AI에는 이를 구현 가능한 **역할·입력·출력·통과 조건**으로 변환하도록 요청했다.

| 프롬프트화 단계 | 작성자가 전달한 판단 | AI가 구체화한 내용 | 작성자의 검증 |
|---|---|---|---|
| 참고점 제시 | IRIS의 신경-기호 분석을 활용하고 싶음 | LLM·CodeQL 역할과 source–path–sink 증거 구조 | 논문 취지와 설계 비교 |
| 병목 전달 | LLM 선행 구조는 시간이 오래 걸림 | CodeQL-first 순서와 캐시·검증 예산 | 기존/최종 토큰·실행 결과 비교 |
| 차별화 조건 | CodeQL 결과 검증에만 머물면 안 됨 | `BlindSpotScore`와 `1 CodeQL + 2 BlindSpot` 선택 | 무경보 함수에서 후보 6건 생성 확인 |
| FP 조건 | LLM 후보를 그대로 믿으면 안 됨 | Claude 반증 검증, 다중 agent 합의, 코드 gate | 5개 Claude 결과와 최종 판정 확인 |
| 동적 조건 | 유의미한 후보만 실행하고 싶음 | 합의된 `hold`만 ASan으로 전달 | 격리 재현과 실제 경로 미입증을 구분 |

최종 흐름은 다음과 같이 바뀌었다.

```text
CodeQL 전체 분석 ───────────────┐
                                ├→ 후보 병합 → Claude 반증 검증 → Gate
BlindSpot 선별 → 선택 함수만 LLM ┘
```

### 3.3 IRIS에서 유지한 것과 다르게 만든 것

| IRIS에서 가져온 인사이트 | 적용 방법 |
|---|---|
| 정적 분석과 LLM의 분업 | CodeQL은 구조적 흐름, LLM은 상태·오류·프로토콜 의미 담당 |
| source–path–sink 중심 증거 | 위치, 공격자 입력, 도달 경로, 보안 sink를 후보의 필수 항목으로 지정 |
| 문맥 기반 FP 필터링 | 별도 Claude가 guard, sanitizer, 도달성과 정상 설계 가능성을 반증 우선 검토 |
| 프로젝트별 의미 이해 | 세 agent가 서로 다른 프로젝트 불변식을 독립적으로 분석 |

차별점은 **IRIS처럼 LLM을 먼저 실행하지 않고 CodeQL을 먼저 실행한 뒤, CodeQL이 경고하지 않은 함수는 zero-token BlindSpot 검사로 선별해 필요한 부분에만 LLM을 사용한 것**이다. 여기에 후보 생성 agent와 Claude 검증기를 분리하고, LLM이 아닌 코드 gate와 선택적 동적 검증을 추가했다.

즉, 작성자는 아이디어와 판단 기준을 제공하고 AI는 이를 구조화된 프롬프트와 구현으로 전환했으며, 작성자가 실측 결과를 검증해 다시 설계에 반영했다. 이 반복 과정이 막연한 아이디어를 실행 가능한 파이프라인으로 만든 핵심 방법이다.

## 4. 전체 구조

```mermaid
flowchart TD
    S["승인된 소스 저장소"] --> E["EXTRACT<br/>파일·함수·Git·빌드 정보"]
    E --> Q["CodeQL<br/>전체 저장소 분석"]
    Q --> T["SARIF 정규화·정적 선별"]
    E --> B["BlindSpotScore<br/>4,332개 함수 채점"]
    T --> H1["CodeQL 경고 batch 1개"]
    B --> H2["관측 경고 없는 함수 2개"]
    H1 --> A["3개 분석 단위"]
    H2 --> A
    A --> A1["State & Authorization Agent"]
    A --> A2["Resource & Error Agent"]
    A --> A3["Parser & Protocol Agent"]
    A1 --> M["MERGE & SCORE<br/>근거 대조·중복 병합·합의 계산"]
    A2 --> M
    A3 --> M
    T --> M
    M --> C["Claude<br/>반증 우선 FP 검증"]
    C --> G["결정론적 Static Gate"]
    G -->|"hold + 2개 이상 agent 합의"| D["ASan 동적 검증"]
    G -->|"그 외"| F["Final Gate"]
    D --> F
    F --> R["Markdown·JSON 증적"]
```

소스가 없는 바이너리는 별도 입력 경로를 사용한다.

```text
extract(checksec·hash·format) → decompile(Ghidra) → score → gate
                                               ↘ 허용된 후보만 sandbox 동적 검증
```

즉 요청한 `extract → decompile/normalize → score → gate` 구조를 유지한다. 이번 과제의 실측 결과는 대규모 저장소 요구에 맞춘 소스 경로에서 생성했다.

## 5. 멀티에이전트 역할

세 agent는 같은 프롬프트를 반복하는 것이 아니라 서로 다른 탐지 범위와 금지 조건을 가진다.

| 역할 | 집중하는 문제 | 주요 출력 |
|---|---|---|
| Orchestrator | CodeQL 실행, 함수 채점, batch·예산·캐시 관리 | 3개 분석 단위와 coverage map |
| State & Authorization | 상태 전이, 호출 순서, 신뢰 경계, flag scope | 상태·권한 의미 후보 |
| Resource & Error | 부분 초기화, 오류 덮어쓰기, cleanup, 진행 보장, lifetime | 자원·오류 경로 후보 |
| Parser & Protocol | 길이·offset 관계, parser sync, 교차 필드 제약 | 파서·프로토콜 후보 |
| Claude Validator | 공격자 통제, 도달성, guard, sanitizer, 정상 설계 가능성 | 반증과 누락 증거 |
| Static/Final Gate | 구조화된 정책으로 최종 판정 | pass / hold / manual / reject |
| Dynamic Validator | 합의된 `hold`만 sanitizer로 검증 | 실행 로그와 재현 범위 |

각 주 agent가 3개 분석 단위를 독립적으로 검토했으므로 실제 주 분석 실행은 `3 × 3 = 9회`다. Claude 5회는 후보 생성과 분리된 추가 검증이다.

## 6. 분석 대상 선택

### 6.1 `1 + 2` 하이브리드 선택

초기 버전은 CodeQL 경고 batch 3개에만 LLM을 사용했다. 이 경우 LLM은 CodeQL 결과 검증기에 가까웠다. 최종 버전은 호출 수를 늘리지 않고 분석 용량을 재배치했다.

```text
기존: CodeQL 경고 batch 3개
최종: CodeQL 경고 batch 1개 + CodeQL 관측 경고가 없는 함수 2개
```

### 6.2 BlindSpotScore

4,332개 함수에 다음 신호를 결정론적으로 채점한다. LLM 토큰은 사용하지 않는다.

- 파서·디코더와 외부 입력 연산
- 길이·개수·offset의 교차 사용
- 입력 의존 loop와 진행 조건
- 오류 상태 저장 후 성공 반환 가능성
- 다중 필드 상태 변경과 cleanup 경로
- 크기 기반 메모리 연산과 분기 밀도

`codeql_touched=false`는 **이번 CodeQL 실행에서 해당 함수에 경고가 관측되지 않았다**는 의미다. CodeQL이 함수를 분석하지 않았거나 모든 문제가 없다는 의미는 아니다.

| 분석 단위 | 선택 이유 | 함수 | 점수 | 주 agent 결과 |
|---|---|---|---:|---:|
| `BATCH-159` | CodeQL 경고 | CodeQL 근거 batch | - | 1건 |
| `BLINDSPOT-001` | 관측 경고 없음 | `avi_reader_open` | 30 | 3건 |
| `BLINDSPOT-002` | 관측 경고 없음 | `spdif_do_processing` | 21 | 5건 |

병합 후 LLM 의미-gap 후보는 7건이고, 이 중 6건이 두 BlindSpot 함수에서 생성됐다. LLM이 CodeQL 결과를 설명하는 데 그치지 않고 별도의 가설을 생성했다는 근거다.

## 7. 토큰 절약과 최소 문맥

### 7.1 사용한 방법

- 전체 저장소 coverage는 CodeQL이 담당한다.
- BlindSpotScore는 LLM 없이 모든 함수를 채점한다.
- LLM에는 선택 함수와 필요한 보조 문맥만 전달한다.
- Claude에는 전체 SARIF가 아니라 상위 후보의 source, sink, 경로만 전달한다.
- 검증 슬롯은 5개로 제한하되 BlindSpot 후보에 2개를 예약한다.
- 동일한 입력과 프롬프트는 hash cache로 재사용한다.

### 7.2 최소 문맥의 실제 예시

| 단계 | 전달한 문맥 예시 | 전달하지 않은 내용 |
|---|---|---|
| BlindSpot agent | `avi_reader_open` 1331–1513행, 6,570자 + score 신호 + 해당 CodeQL coverage 요약 | 654개 전체 파일, 전체 SARIF |
| BlindSpot agent | `spdif_do_processing` 98–281행, 6,020자 + `offset/length` 신호 | Raspberry Pi 저장소 전체 |
| Claude 검증 | 후보 source·sink 행, 코드 excerpt, 최대 6개 중간 경로, agent가 제시한 guard·누락 문맥 | 검증 우선순위 밖 후보와 전체 batch |
| 동적 검증 | `alloc_size=8, offset=4, length=4`처럼 후보를 판별하는 최소 precondition | 관련 없는 기능과 외부 시스템 |

예를 들어 SPDIF 후보에서 주 agent는 함수 전체를 보되, Claude에는 핵심 관계만 전달한다.

```text
source: in->offset, in->length
base:   in_data = in->data + in->offset
sink:   in_data[in->offset + i*2 + 1]
guard:  frame_size = MIN(in->length, ...)
질문:   offset이 두 번 적용되는가? 실제 non-zero offset 경로가 있는가?
```

이 방식은 단순히 코드를 자르는 것이 아니다. 취약점 판단에 필요한 source, 변환, sink, guard와 반증 질문을 한 묶음으로 전달한다. 문맥이 부족하면 모델이 추측하지 않고 `needs_more_context`를 반환하도록 했다.

### 7.3 실측 절감

| 지표 | 기존 CodeQL 3 batch | 최종 하이브리드 | 변화 |
|---|---:|---:|---:|
| 주 agent / Claude 호출 | 9 / 5 | 9 / 5 | 동일 |
| 선택 코드 문자 수 | 41,515 | 29,097 | **-29.9%** |
| 주 분석 입력 토큰 추정 | 45,906 | 38,874 | **-15.3%** |
| 전체 입력 토큰 추정 | 56,120 | 50,036 | **-10.8%** |
| 무경보 함수에서 생성한 후보 | 0 | 6 | **+6** |

토큰 수는 문자 수를 4로 나눈 동일 기준의 추정치다. 공급자의 실제 청구량이 아니라 두 구조의 상대 비교에 사용했다.

## 8. 구현에 전달한 통합 프롬프트

대화에서 나온 요구를 구현 가능한 형태로 정리한 핵심 프롬프트다. 세부 역할 계약은 [`REPOSITORY_MULTI_AGENT_PROMPT.md`](../prompts/REPOSITORY_MULTI_AGENT_PROMPT.md), 바이너리 계약은 [`MASTER_PROMPT.md`](../prompts/MASTER_PROMPT.md)에 보존했다.

```text
당신은 승인된 저장소와 바이너리만 분석하는 수석 보안 분석가이자
멀티에이전트 SAST 설계자다. 대규모 입력에서 토큰을 절약하면서
정적 분석부터 선택적 동적 검증까지 수행하고 증적을 Markdown으로 남겨라.

[공통 원칙]
- 전체 저장소를 LLM에 넣지 않는다.
- 후보, 코드 결함, 악용 가능한 취약점을 구분한다.
- 파일·함수·행·excerpt·source·path·sink 없이 확정하지 않는다.
- extract → decompile/normalize → score → gate 단계를 지킨다.

[저장소 분석]
1. 파일·함수·Git·빌드 정보를 추출하고 CodeQL로 전체 저장소를 분석한다.
2. SARIF 중복과 낮은 precision을 결정론적으로 선별한다.
3. 모든 함수에 BlindSpotScore를 계산한다. LLM은 사용하지 않는다.
4. CodeQL 경고 batch 1개와 관측 경고가 없는 고득점 함수 2개를 선택한다.
5. 각 단위를 다음 세 agent가 독립 분석한다.
   - State & Authorization: 상태, 순서, 신뢰 경계
   - Resource & Error: 오류, cleanup, 진행, lifetime
   - Parser & Protocol: 길이, offset, 동기화, 교차 필드 불변식
6. CodeQL이 이미 표현한 평범한 범주는 반복 보고하지 않는다.

[검증]
7. LLM 후보의 파일·행·excerpt를 원문과 대조하고 중복을 병합한다.
8. 다중 agent 합의 후보를 우선하며 BlindSpot Claude 슬롯 2개를 보장한다.
9. Claude는 공격자 통제, 도달성, sink, guard, sanitizer와 반대 증거를 검토한다.
10. 코드 gate가 pass, hold, manual_review, reject를 결정한다.
11. hold이며 2개 이상 agent가 합의한 후보만 ASan으로 실행한다.
12. isolated harness와 실제 target 경로 재현을 구분한다.

[바이너리]
- checksec으로 메타데이터를 추출하고 Ghidra로 함수와 호출관계를 decompile한다.
- 이후 동일한 score, Claude 검증, gate, sandbox 동적 검증을 적용한다.

[출력]
- 3개 분석 단위 × 3개 agent 결과
- CodeQL·LLM 후보와 Claude·gate 판정
- 토큰 추정치, 다른 SAST 비교, 동적 로그와 한계
- Agent 구조도와 증적 링크가 포함된 한국어 Markdown 보고서

[금지]
- CodeQL 무경보를 CodeQL 미분석으로 표현하지 않는다.
- 격리 재현을 실제 제품 경로 재현으로 표현하지 않는다.
- 미검증 후보를 확정 취약점으로 표현하지 않는다.
```

핵심은 도구 이름보다 **역할 경계, 선택 기준, 증거 계약, 통과 금지 조건**을 구체적으로 전달한 것이다.

## 9. FP 감소와 검증 결과

### 9.1 검증 사다리

```text
원시 후보
  → 파일·행·excerpt 원문 대조
  → 중복 병합·독립 agent 합의 계산
  → Claude 반증 우선 검증
  → 결정론적 static gate
  → 합의된 hold만 ASan
  → final gate
```

- 위치나 excerpt가 틀리면 Claude 호출 전에 거부한다.
- Claude의 `needs_more_context`는 승인하지 않고 `hold`로 남긴다.
- 최종 판정은 모델 confidence가 아니라 코드 정책이 수행한다.
- 동적 증거도 `isolated_harness`와 `target_repository`를 구분한다.

### 9.2 대표 후보

세 agent 모두 `spdif_do_processing`에서 `in->offset`이 base pointer와 index에 중복 적용될 가능성을 지적했다.

| 항목 | 결과 |
|---|---|
| 독립 탐지자 | 3개 agent |
| Claude | `needs_more_context`, confidence 0.45 |
| 격리 ASan | `offset=4`, `length=4`, `alloc_size=8`에서 OOB read 재현 |
| 실제 제품 경로 | non-zero offset producer 경로 미입증 |
| 최종 판정 | `hold` |

따라서 현재 확정·제보 가능한 취약점은 0건이다. 원문 실행 로그는 [`dynamic_validation.json`](../evidence/raspberrypi-userland-blindspot/dynamic_validation.json)에 있다.

## 10. 다른 도구와의 차별점

동일한 Raspberry Pi `userland`에서 비교했다. Ground truth가 없으므로 결과 수를 precision이나 실제 취약점 수로 해석하지 않는다.

| 방식 | 결과 | 잘 보는 영역 | 한계 |
|---|---:|---|---|
| Flawfinder | 608 경고 | 위험 API의 빠른 lexical scan | 실제 공격 경로와 단순 API 사용을 구분하기 어려움 |
| CodeQL-only | 선별 후 51 후보 | 데이터 흐름, 초기화, 범위, 산술 | 프로젝트 의미·상태 불변식이 쿼리에 없을 수 있음 |
| LLM semantic-gap | 7 후보 | 상태, 오류 전파, parser/protocol 의미 | 선택 문맥 부족과 hallucination 가능성 |
| 최종 hybrid | 51 + 7 후보 | 구조적 coverage와 의미적 사각지대 결합 | 미검증 후보는 수동 검토 필요 |

Flawfinder와 CodeQL은 정확 위치 5건, ±3줄 7건이 겹쳤다. LLM gap 7건은 Flawfinder와 위치 중복이 없었다. 이는 우열이 아니라 서로 다른 신호를 본다는 의미다.

순수 LLM SAST와 비교하면 전체 코드를 입력하지 않아 비용이 낮고, 선택 manifest와 코드 gate로 재현성이 높다. 단순 CodeQL 검증기와 비교하면 분석 용량의 2/3를 BlindSpot 함수에 배정해 신규 의미 가설을 만든다. IRIS와 비교하면 LLM 사양 생성보다 표준 CodeQL을 먼저 실행해 비용을 예측 가능하게 했다.

상세 비교는 [`TOOL_COMPARISON.md`](TOOL_COMPARISON.md)에 있다.

## 11. 한계

- CodeQL 무경보는 쿼리별 의미 coverage를 완전히 증명하지 않는다.
- 함수 단위 최소 문맥 때문에 caller/callee나 macro 정보가 부족할 수 있다.
- BlindSpot 함수 2개만 LLM으로 분석했으므로 저장소 전체 LLM coverage가 아니다.
- Ground truth가 없어 도구별 precision·recall을 계산하지 않았다.
- CodeQL `build-mode: none`은 실제 플랫폼별 빌드 구성을 완전히 반영하지 않을 수 있다.
- SPDIF 후보는 실제 non-zero offset producer와 공격자 통제 가능성을 추가로 입증해야 한다.

## 12. 재현 산출물

```powershell
$env:PYTHONPATH = "C:\path\to\ai-binary-analysis-pipeline\src"
python -m binsec_pipeline analyze-repo C:\src\userland `
  --output C:\analysis\runs `
  --policy C:\path\to\config\raspberrypi_blindspot_policy.json `
  --batch-limit 3
```

| 산출물 | 내용 |
|---|---|
| [selection_manifest.json](../evidence/raspberrypi-userland-blindspot/selection_manifest.json) | 3개 분석 단위와 선택 근거 |
| [agent_results.json](../evidence/raspberrypi-userland-blindspot/agent_results.json) | 9개 주 agent 응답 |
| [claude_verifications.json](../evidence/raspberrypi-userland-blindspot/claude_verifications.json) | Claude 반증 검증 |
| [final_gate.json](../evidence/raspberrypi-userland-blindspot/final_gate.json) | 최종 판정 근거 |
| [token_savings.json](../evidence/raspberrypi-userland-blindspot/token_savings.json) | 토큰 절감 지표 |
| [assignment_report.md](../evidence/raspberrypi-userland-blindspot/assignment_report.md) | 전체 실행 증적 |

## 13. 결론

이 파이프라인은 CodeQL로 저장소 전체를 넓게 분석하고, BlindSpotScore로 LLM이 볼 위치를 좁힌 뒤, 세 전문 agent가 서로 다른 의미적 결함을 검토한다. Claude와 결정론적 gate, 제한된 ASan 검증은 후보가 확정 취약점으로 과장되는 것을 막는다.

실험에서는 같은 LLM 호출 수로 입력 토큰 추정치를 10.8% 줄이면서 CodeQL 경고가 관측되지 않은 함수에서 후보 6건을 새로 만들었다. 다만 실제 제품 경로까지 입증된 후보는 없으므로 최종 확정은 0건이다. 이처럼 탐지 범위뿐 아니라 근거의 한계까지 구조화해 남기는 것이 프로젝트의 핵심 가치다.

## 참고문헌

- Ziyang Li, Saikat Dutta, Mayur Naik, [LLM-Assisted Static Analysis for Detecting Security Vulnerabilities](https://proceedings.iclr.cc/paper_files/paper/2025/file/582d4e27fa24168f3af1f4582655034b-Paper-Conference.pdf), ICLR 2025.
- [IRIS 공식 문서](https://iris-sast.github.io/iris/)
- [IRIS 공식 GitHub 저장소](https://github.com/iris-sast/iris)
