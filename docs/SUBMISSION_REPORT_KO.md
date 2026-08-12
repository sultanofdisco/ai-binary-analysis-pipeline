# CodeQL-first 멀티에이전트 AI SAST·바이너리 분석 파이프라인

> 과제 제출 보고서 · 2026-08-13 · Markdown

- GitHub 저장소: <https://github.com/sultanofdisco/ai-binary-analysis-pipeline>
- 실험 대상: [Raspberry Pi userland](https://github.com/raspberrypi/userland), revision `5dccd546390bb322`
- 핵심 산출물: [실행 결과](../evidence/raspberrypi-userland-blindspot/assignment_report.md), [과제 충족 판정](../evidence/raspberrypi-userland-blindspot/assignment_compliance.json), [도구 비교](TOOL_COMPARISON.md)

## 1. 한눈에 보는 결론

이 프로젝트는 **대규모 저장소 전체를 정적 분석 도구가 먼저 훑고, LLM은 CodeQL 경고 문맥과 도구가 경고하지 않은 의미적 사각지대 중 위험도가 높은 함수를 선택적으로 분석하며, 별도의 Claude 검증기와 결정론적 gate가 오탐을 억제하는 멀티에이전트 SAST 파이프라인**이다.

Raspberry Pi `userland`의 654개 소스 파일과 4,332개 함수를 대상으로 다음 결과를 얻었다.

| 핵심 지표 | 결과 | 의미 |
|---|---:|---|
| 전체 소스 문자 수 | 8,830,394 | 대규모 저장소 전체 분석 범위 |
| LLM에 전달한 선택 코드 | 29,097자, 전체의 **0.3295%** | 전체 코드를 프롬프트에 넣지 않음 |
| CodeQL 원시 경고 / 정적 선별 후 | 92 / 51 | 구조적 취약점 후보를 토큰 없이 우선 수집 |
| 분석 단위 | **3개** | CodeQL 경고 배치 1개 + 관측 경고가 없는 BlindSpot 함수 2개 |
| 주 분석 에이전트 실행 | **9/9 성공** | 3개 단위 × 3개 전문 역할 |
| Claude 독립 검증 | **5/5 성공** | 반증 우선 FP 검증 |
| LLM 의미-gap 후보 | 7건 | 이 중 6건은 CodeQL 경고가 관측되지 않은 함수에서 생성 |
| 동적 검증 | 1/1 실행·격리 재현 | 실제 대상 호출 경로는 미입증이므로 `hold` 유지 |
| 최종 gate | pass 0 / hold 1 / manual 52 / reject 5 | 증거 없는 자동 확정을 하지 않음 |
| 과제 자동 점검 | `assignment_ready: true` | 요구된 구조와 실행 증적 충족 |

중요하게도 후보 수를 곧바로 실제 취약점 수로 주장하지 않는다. 가장 강한 후보도 격리 ASan harness에서는 OOB read가 재현됐지만 실제 MMAL 생산자 경로에서 `offset != 0`이 도달하는지는 입증되지 않아 `hold`이다. 이 보수성이 FP를 줄이는 설계의 일부다.

## 2. 평가 기준과 요구사항 대응

| 평가·필수 조건 | 구현 내용 | 증적 |
|---|---|---|
| 거대한 저장소의 효율적 취약점 도출 | CodeQL로 전체 저장소를 분석하고, 결정론적 `BlindSpotScore`로 LLM 검토 대상을 축소 | 654개 파일, 4,332개 함수, 선택 코드 0.3295% |
| 분할한 코드 batch 중 3개 결과 | `BATCH-159`, `BLINDSPOT-001`, `BLINDSPOT-002`를 실제 분석 | [selection_manifest.json](../evidence/raspberrypi-userland-blindspot/selection_manifest.json) |
| Multi-agent 환경과 agent별 role | 3개 주 분석 역할, Claude 반증 검증 역할, 동적 검증 및 결정론적 gate로 분리 | 9회 주 분석 + 5회 Claude 검증 로그 |
| 토큰 절약 방안 | CodeQL-first, zero-token BlindSpot 선별, 최소 문맥, 검증 슬롯 제한, 캐시 | 기존 대비 전체 입력 토큰 추정 10.8% 감소 |
| GitHub repo URL | 공개 제출 저장소 제공 | <https://github.com/sultanofdisco/ai-binary-analysis-pipeline> |
| Agent 구성도와 역할 주안점 | 아래 멀티에이전트 구조도 및 역할표 제공 | §5, §6 |
| 작성·실행 프롬프트 | 대화 요구를 통합한 설계 프롬프트와 실행 역할 계약 제공 | §9 |
| 다른 도구와의 차별점 | CodeQL, Flawfinder, 순수 LLM, IRIS와 관점·실측 비교 | §12 |
| 신뢰도·효율성·선택성 | 근거 위치 확인, 독립 반증, 동적 검증, 최소 코드 선택 | §7, §8, §11 |
| 창의적이고 차별화된 가치 | `1+2` 하이브리드 batch, BlindSpotScore, 합의 우선·예약 검증 슬롯, hold-only 동적 검증 | §4, §7 |
| 막연한 아이디어의 효과적 프롬프트화 | IRIS 직역 설계의 병목을 측정하고 순서를 뒤집는 반복 설계 | §3, §9 |
| 설득력 있는 발표 구성 | 문제→시행착오→설계→증적→한계 순서의 발표안 제공 | §15 |

## 3. 아이디어를 프롬프트와 구현으로 구체화한 과정

초기 아이디어는 “AI로 정적 분석부터 동적 분석까지 자동화하고 싶다”는 넓은 요구였다. 이를 바로 코드로 옮기지 않고 입력, 분석 단계, 에이전트 책임, 판정 기준, 증적 형식으로 나눠 프롬프트화했다.

```mermaid
flowchart LR
    I["막연한 아이디어<br/>AI 정적·동적 분석"] --> P1["1차 프롬프트<br/>IRIS 기반 설계"]
    P1 --> M1["1차 구현·검증<br/>LLM 선행 비용과 시간 병목"]
    M1 --> R["설계 역전<br/>CodeQL-first"]
    R --> B["BlindSpotScore<br/>무경보 고위험 함수 선별"]
    B --> A["3개 전문 Agent<br/>의미적 사각지대 분석"]
    A --> C["Claude 반증 검증<br/>FP 감소"]
    C --> G["결정론적 Gate<br/>동적 증적에 따른 판정"]
    G --> V["사용자 검토·수치 비교<br/>최종 설계 확정"]
```

### 3.1 1차 설계: IRIS 흐름의 직접 적용

IRIS의 핵심인 LLM과 정적 분석의 결합을 그대로 따라, LLM이 프로젝트별 source/sink 사양과 취약점 가설을 먼저 만들고 CodeQL이 이를 추적하게 하는 방향을 검토했다. 의미적으로 풍부하지만 대규모 저장소에서는 LLM이 넓은 문맥을 먼저 읽어야 하고, 생성된 사양마다 정적 분석을 반복할 수 있어 실행 시간과 토큰 비용이 커졌다.

### 3.2 병목을 요구사항으로 재정의

“정확하게 많이 찾기”를 다음의 측정 가능한 조건으로 바꿨다.

1. 전체 저장소 coverage는 토큰을 사용하지 않는 정적 분석기가 담당한다.
2. LLM은 정적 분석기의 결과를 단순 설명하는 검증기에 머물러서는 안 된다.
3. 동시에 전체 저장소를 LLM에 보내지 않는다.
4. 후보 생성 모델과 FP 검증 모델의 역할을 분리한다.
5. 최종 확정은 LLM의 자신감이 아니라 증거 정책으로 결정한다.

### 3.3 최종 설계: 순서 역전과 선택적 의미 분석

따라서 IRIS의 신경-기호 결합 원리는 유지하되 실행 순서를 바꿨다. CodeQL을 먼저 실행해 잘 알려진 구조적 문제를 수집하고, 관측 경고 위치가 아닌 함수 중 위험 신호가 높은 곳을 `BlindSpotScore`로 선택한다. 이 함수들만 세 전문 LLM 에이전트가 서로 다른 의미 관점에서 분석한다. 결과는 Claude가 반증 우선으로 검증하고 코드로 작성된 gate가 최종 상태를 정한다.

이 과정에서 AI에는 단순히 “IRIS처럼 구현해줘”라고 지시하지 않았다. 병목 관찰, 변경하려는 순서, 토큰 상한, 정확한 agent 역할, 최소 증거 스키마, 통과 금지 조건을 함께 전달했다. 구현 결과는 3개 실제 batch, 토큰 추정치, Claude 응답, ASan 증적으로 다시 검증했다.

## 4. IRIS 논문 인사이트의 차용과 변형

IRIS는 LLM으로 프로젝트·CWE별 source/sink 사양을 추론하고, CodeQL의 정적 경로 분석을 확장하며, LLM의 문맥 검토로 FP를 거르는 neuro-symbolic 접근이다. 본 프로젝트는 IRIS의 재현 구현이 아니라 **과제의 실행 시간과 토큰 제약에 맞춘 운영적 변형**이다.

| 관점 | IRIS | 본 프로젝트 | 차별화 이유 |
|---|---|---|---|
| 전체 저장소 분석 | LLM이 source/sink 사양을 추론해 CodeQL을 확장 | 표준 CodeQL을 먼저 실행 | LLM 선행 비용 없이 기본 coverage 확보 |
| LLM의 후보 생성 | 프로젝트별 taint specification과 경로 문맥 보강 | BlindSpotScore가 고른 무경보 함수에서 의미적 가설 생성 | LLM이 CodeQL 설명기에 머무르지 않음 |
| 신경-기호 결합 | LLM 추론 + CodeQL 경로 계산 | CodeQL + 결정론적 선별 + 다중 LLM 의미 분석 | 도구별 강점을 명시적으로 분업 |
| FP 감소 | LLM이 취약 경로의 문맥을 필터링 | 별도 Claude 반증 검증 + 로컬 증거 검사 + 코드 gate | 생성자와 검증자의 판단을 분리 |
| LLM 관점 | 일반적인 사양·문맥 추론 | 상태/권한, 자원/오류, 파서/프로토콜 3개 독립 역할 | conventional SAST가 표현하기 어려운 불변식에 집중 |
| 동적 증거 | 주로 정적 분석 평가 | 합의된 `hold`만 ASan으로 검증 | 비용을 제한하면서 판정 근거 강화 |

차용한 핵심은 세 가지다.

- **기호 분석과 LLM의 분업:** CodeQL은 데이터 흐름과 구조적 관계를, LLM은 프로젝트 문맥과 의미 불변식을 담당한다.
- **source–path–sink 중심 증거:** 후보에는 공격자 제어 입력, 도달 경로, 보안 민감 sink와 코드 위치가 필요하다.
- **문맥 기반 FP 필터링:** 패턴 일치만으로 확정하지 않고 가드, sanitizer, 호출 조건, 반대 증거를 별도 모델이 검토한다.

반면, LLM이 CodeQL보다 먼저 넓은 사양을 만드는 순서는 채택하지 않았다. 이것이 IRIS에서 영감을 받았지만 과제 환경에 맞게 달라진 가장 중요한 지점이다.

## 5. 전체 파이프라인 구조

### 5.1 제출 실험의 소스 저장소 경로

```mermaid
flowchart TD
    U["승인된 저장소 입력"] --> E["EXTRACT<br/>파일·함수·빌드·Git 메타데이터"]
    E --> Q["CodeQL<br/>전체 저장소 security-extended 분석"]
    Q --> N["SARIF 정규화·결정론적 triage<br/>precision·경로·규칙 상한"]
    E --> BS["BlindSpotScore<br/>4,332개 함수 zero-token 채점"]
    N --> S["SELECT<br/>CodeQL 경고 batch 1개"]
    BS --> S2["SELECT<br/>관측 경고 없는 고득점 함수 2개"]
    S --> F["3개 분석 단위"]
    S2 --> F
    F --> A1["Agent 1<br/>State & Authorization"]
    F --> A2["Agent 2<br/>Resource & Error"]
    F --> A3["Agent 3<br/>Parser & Protocol"]
    A1 --> M["MERGE & SCORE<br/>증거 검증·중복 병합·합의 수 계산"]
    A2 --> M
    A3 --> M
    N --> M
    M --> V["Claude Validator<br/>반증 우선 독립 검증"]
    V --> G["STATIC GATE<br/>pass·hold·manual·reject"]
    G -->|"hold + 2개 이상 agent 합의"| D["Trusted ASan Runner<br/>격리 동적 검증"]
    G -->|"그 외"| FG["FINAL GATE"]
    D --> FG
    FG --> R["증적 포함 Markdown·JSON 리포트"]
```

이 경로는 요청한 `extract → decompile/정규화 → score → gate`의 목적을 다음처럼 구현한다.

| 공통 단계 | 소스 저장소 구현 |
|---|---|
| extract | 파일, 함수, Git, 빌드, CodeQL 메타데이터 추출 |
| decompile/normalize | 소스에서는 역컴파일 대신 함수 추출과 SARIF 정규화 수행 |
| score | CodeQL priority, BlindSpotScore, agent 합의, Claude 판정 반영 |
| gate | 정적 gate → 조건부 ASan → 최종 gate |

### 5.2 임의 바이너리용 경로

소스가 없는 바이너리는 동일한 증거·판정 체계를 다음 경로로 사용한다.

```mermaid
flowchart LR
    B["승인된 Binary"] --> X["EXTRACT<br/>hash·format·arch·checksec"]
    X --> DC["DECOMPILE<br/>Ghidra 함수·호출관계·문자열"]
    DC --> SC["SCORE<br/>정적 LLM 후보·위험도"]
    SC --> GT["GATE<br/>증거 무결성·FP 검증"]
    GT -->|"허용된 후보만"| DY["Sandbox Dynamic Validation"]
    DY --> RP["Markdown Evidence Report"]
```

즉 두 경로 모두 `extract → decompile/normalize → score → gate`를 지키되, 소스 저장소에는 CodeQL이, 바이너리에는 checksec과 Ghidra가 사용된다. 이번 과제의 실측 결과는 대규모 저장소 요구에 맞춘 소스 경로에서 생성했다.

## 6. 멀티에이전트 구성과 역할

단순히 같은 프롬프트를 세 번 호출한 구조가 아니다. 각 agent는 탐지 범위와 금지 범주가 다른 독립적인 역할 계약을 가진다.

| Agent | 주안점과 skill | 입력 | 출력·handoff |
|---|---|---|---|
| Orchestrator | 저장소 ingest, CodeQL 실행, batch 선택, 예산·캐시 관리 | 저장소·정책 | 3개 분석 단위와 coverage map |
| State & Authorization Gap Agent | 상태 전이, 호출 순서, 권한 경계, flag scope, 다중 호출 불변식 | 선택 함수 + CodeQL coverage | 새로운 의미 후보와 source/sink 근거 |
| Resource & Error Gap Agent | 부분 초기화, 오류 덮어쓰기, cleanup 비대칭, 진행 보장, lifetime | 동일하되 독립 호출 | 자원·오류 경로 후보 |
| Parser & Protocol Gap Agent | 선언/소비 길이, offset 단조성, 교차 필드 제약, parser sync | 동일하되 독립 호출 | 파서·프로토콜 후보 |
| Merger/Scorer | 위치 검증, 중복 병합, CodeQL 상관, 독립 탐지자 수 계산 | CodeQL + 3 agent 결과 | 공통 후보 스키마와 검증 우선순위 |
| Claude FP Validator | source 통제성, sink 민감성, 도달성, guard, sanitizer, 반대 증거 검토 | 상위 후보의 최소 문맥 | `accept/reject/needs_more_context`와 누락 증거 |
| Static/Final Gate | LLM과 분리된 정책 판정 | 모든 구조화 증거 | `pass/hold/manual_review/reject` |
| Dynamic Validator | 합의된 `hold` 후보만 sanitizer harness로 검증 | 허용된 후보·precondition | 재현 로그, scope, 한계 |

각 주 분석 agent는 모든 3개 단위를 분석했으므로 실제 주 분석 실행은 `3 batch × 3 role = 9회`다. Claude 5회는 후보 생성과 분리된 추가 검증이며, 동일 모델의 자기검증으로 취급하지 않는다.

## 7. Batch 선택과 BlindSpotScore

### 7.1 왜 `1 + 2`인가

초기 CodeQL-first 버전은 상위 CodeQL 경고 batch 3개에만 LLM을 실행했다. 이 구조는 FP 검증에는 유용하지만 LLM이 새로운 취약점 가설을 찾는 SAST라기보다 CodeQL 검증기에 가까웠다. 최종 버전은 LLM 호출 수를 그대로 유지하면서 선택 포트폴리오를 바꿨다.

```text
기존: CodeQL 경고 batch 3개
최종: CodeQL 경고 batch 1개 + CodeQL 관측 경고가 없는 함수 2개
```

CodeQL의 강점을 버리지 않으면서 분석 용량의 2/3를 의미적 사각지대 탐색에 예약한 것이다.

### 7.2 BlindSpotScore 신호

4,332개 함수에 대해 다음 신호를 정규식·구문적 휴리스틱으로 결정론적으로 채점한다. 이 단계에는 LLM 토큰이 들지 않는다.

- 파서·디코더 표면과 외부 입력 연산
- 길이·개수·offset의 교차 필드 사용
- 입력 의존 loop와 진행 조건
- 오류 상태 저장 후 성공 반환 가능성
- 여러 구조체 필드의 상태 변경
- cleanup/goto와 부분 초기화
- callback/dispatch, 크기 기반 메모리 연산
- 분기 밀도가 높은 상태 로직

92개 원시 CodeQL 경고 위치가 닿는 함수는 BlindSpot 후보에서 제외했다. 여기서 `codeql_touched=false`는 **이번 CodeQL 실행에서 해당 함수에 경고가 관측되지 않았다**는 뜻이다. CodeQL이 그 파일을 읽지 않았거나 그 함수의 모든 취약점을 탐지할 수 없다는 뜻은 아니다.

### 7.3 선택된 3개 분석 단위

| 분석 단위 | 선택 근거 | 함수 | 점수 | 주 agent 결과 |
|---|---|---|---:|---:|
| `BATCH-159` | CodeQL 경고 | CodeQL 근거 batch | - | 1건 |
| `BLINDSPOT-001` | 관측 CodeQL 경고 없음 | `avi_reader_open` | 30 | 3건 |
| `BLINDSPOT-002` | 관측 CodeQL 경고 없음 | `spdif_do_processing` | 21 | 5건 |

병합·중복 제거 후 LLM 의미-gap 후보는 7건이며 그중 6건이 두 BlindSpot 함수에서 나왔다. 이는 LLM이 CodeQL 결과를 설명하는 데 그치지 않고 별도의 검토 가설을 생성했음을 보여준다. 다만 “신규 후보”는 “확정 취약점”과 다르다.

## 8. FP를 줄이는 검증 사다리

```mermaid
flowchart LR
    C["원시 후보"] --> L["로컬 근거 검사<br/>파일·행·excerpt"]
    L -->|"불일치"| R["reject"]
    L -->|"일치"| X["중복 병합·CodeQL 상관"]
    X --> P["합의 우선 + BlindSpot 예약 슬롯"]
    P --> CL["Claude 반증 검증"]
    CL --> SG["결정론적 Static Gate"]
    SG -->|"증거 부족"| H["hold/manual_review"]
    SG -->|"2+ agent 합의 hold"| AS["ASan 동적 검증"]
    AS --> FG["Final Gate"]
```

FP 저감 장치는 다음처럼 누적된다.

1. CodeQL 원시 92건을 precision, 제외 경로, 규칙별 상한으로 51건까지 정적 선별한다.
2. LLM이 제시한 파일·행·코드 발췌를 로컬 원문과 대조한다. 일치하지 않으면 Claude 토큰을 사용하기 전에 거부한다.
3. 같은 위치와 원인의 후보를 병합하고, 서로 다른 agent가 독립적으로 같은 문제를 찾았는지 센다.
4. Claude 검증 큐는 다중 agent 합의를 먼저 처리하고, BlindSpot 후보용 슬롯 2개를 별도로 보장한다.
5. Claude는 “맞는 이유”보다 공격자 통제 불가, 경로 단절, guard/sanitizer, 정상 규격 의미 등 반대 증거를 먼저 찾는다.
6. Claude의 `needs_more_context`는 자동 승인하지 않고 `hold`로 남긴다.
7. 최종 판정은 LLM 문장이 아니라 코드로 작성된 gate 조건이 수행한다.
8. 동적 재현도 `isolated_harness`와 `target_repository` scope를 구분한다. 실제 대상 문맥이 없으면 `pass`로 승격하지 않는다.

이 때문에 최종 `pass`는 0건이다. 이는 실패가 아니라 근거 기준을 낮추지 않았다는 결과다.

## 9. 대화 요구를 통합한 최종 설계 프롬프트

아래는 구현 당시 대화에서 나온 요구를 하나의 실행 가능한 설계 프롬프트로 정리한 것이다. 실제 역할별 프롬프트 원문은 [`prompts/REPOSITORY_MULTI_AGENT_PROMPT.md`](../prompts/REPOSITORY_MULTI_AGENT_PROMPT.md)와 [`prompts/MASTER_PROMPT.md`](../prompts/MASTER_PROMPT.md)에 보존돼 있다.

```text
당신은 승인된 저장소와 바이너리만 분석하는 수석 리버스 엔지니어이자
SAST 파이프라인 설계자다. 목표는 대규모 입력에서 토큰을 낭비하지 않으면서
정적 분석부터 선택적 동적 검증까지 수행하고, 재현 가능한 증적을 Markdown으로
남기는 멀티에이전트 시스템을 구현하는 것이다.

[필수 원칙]
1. 허가된 대상만 분석하고, 외부 시스템 공격·지속성·데이터 유출을 수행하지 않는다.
2. 전체 저장소를 LLM 프롬프트에 넣지 않는다.
3. 후보, 결함, 악용 가능한 취약점을 구분하고 근거 없이는 확정하지 않는다.
4. extract → decompile/normalize → score → gate 단계를 명시적으로 거친다.
5. 모든 판단은 파일, 함수, 행, excerpt, source, path, sink, 누락 증거와 연결한다.

[소스 저장소 경로]
A. EXTRACT
- Git revision, 언어, 빌드 정보, 파일·함수 inventory를 수집한다.
- CodeQL database를 만들고 security-extended suite로 전체 저장소를 분석한다.
- SARIF를 공통 후보 schema로 정규화한다.

B. DETERMINISTIC TRIAGE AND BLINDSPOT SELECTION
- 테스트/예제 경로, 낮은 precision, 중복, 규칙별 과다 경고를 코드로 선별한다.
- 모든 함수에 parser surface, cross-field length/offset, input-dependent progress,
  status-then-success, multi-field state mutation, cleanup, callback, memory-size,
  branch density 신호로 BlindSpotScore를 계산한다. 이 단계에 LLM을 사용하지 않는다.
- 정확히 3개 분석 단위를 선택한다: CodeQL 경고 batch 1개와 이번 실행에서
  CodeQL 경고 위치가 닿지 않은 고득점 함수 2개.

C. MULTI-AGENT SEMANTIC ANALYSIS
- 선택된 각 단위를 다음 3개 독립 agent에 전달한다.
  1) State & Authorization Gap Agent:
     상태 전이, 호출 순서, 권한·신뢰 경계, flag scope와 다중 호출 불변식.
  2) Resource & Error Gap Agent:
     부분 초기화, 오류 덮어쓰기, cleanup 비대칭, 진행 보장, lifetime·자원 증폭.
  3) Parser & Protocol Gap Agent:
     선언/소비 길이, offset 단조성, 교차 필드 제약, parser sync와 protocol invariant.
- CodeQL coverage map에 이미 표현된 평범한 범주를 반복 보고하지 않는다.
- 보안 결과가 없는 품질 문제는 취약점 후보로 만들지 않는다.
- JSON schema 이외의 응답을 허용하지 않는다.

D. MERGE AND SCORE
- 파일·행·excerpt가 로컬 원문과 일치하는지 결정론적으로 확인한다.
- CodeQL/LLM 후보를 병합하고 중복, 상관 위치, 독립 탐지자 수를 기록한다.
- priority는 공격자 통제, sink 영향, 도달성, evidence 완전성, agent 합의를
  반영하되 model confidence만으로 통과시키지 않는다.

E. CLAUDE INDEPENDENT VALIDATION
- 최초 후보 생성과 분리된 Claude validator가 반증 우선으로 검토한다.
- evidence location, source attacker control, path reachability, sink sensitivity,
  guard/sanitizer, 빌드 조건, 정상 설계 가능성을 확인한다.
- accept, reject, needs_more_context 중 하나와 missing_proof를 구조화해 반환한다.
- 합의 후보를 우선하고 BlindSpot 후보용 검증 슬롯 2개를 예약한다.

F. STATIC AND DYNAMIC GATE
- 코드 기반 gate가 pass, hold, manual_review, reject를 결정한다.
- LLM-only 후보는 2개 이상 독립 agent 합의 또는 별도 정적 증거가 없으면
  자동 확정하지 않는다.
- static hold이며 2개 이상 agent가 합의한 후보만 trusted ASan runner로 보낸다.
- isolated harness 재현과 실제 target repository 경로 재현을 구분한다.
- 대상 경로와 공격자 제어 precondition이 입증되지 않으면 hold를 유지한다.

[바이너리 경로]
- checksec으로 hash, format, architecture, PIE/NX/RELRO/canary를 추출한다.
- Ghidra headless로 함수, decompile text, call graph, strings를 추출한다.
- 같은 score, Claude validation, gate, sandbox dynamic-validation 계약을 적용한다.

[토큰·시간 예산]
- 전체 coverage는 CodeQL/Ghidra/결정론적 분석으로 확보한다.
- LLM에는 선택 함수, 필요한 caller/callee, macro, source/sink 주변 문맥만 보낸다.
- Claude에는 상위 후보의 증거와 최대 6개 중간 경로 문맥만 전달한다.
- 입력 hash와 prompt hash로 캐시하고, 동일 결과를 재사용한다.
- 예산 초과 후보는 삭제하지 말고 manual_review에 보존한다.

[필수 산출물]
- 3개 분석 단위별 3개 role의 성공/실패와 후보 수
- CodeQL 원시/선별 후보, LLM gap 후보, 상관·중복 통계
- Claude 판정과 반대 증거, gate 판정, 동적 실행 로그와 scope
- 전체 대비 선택 코드 비율과 입력/출력 토큰 추정치
- Flawfinder 또는 다른 SAST와 동일 저장소 비교
- Agent 구성도, 역할, 실제 prompt 계약, 한계가 포함된 한국어 Markdown 리포트
- 원문 판단을 재현할 수 있는 JSON evidence

[금지]
- CodeQL 무경보를 CodeQL 미분석 또는 취약점 부재로 표현하지 않는다.
- isolated harness 재현을 실제 제품 경로 재현으로 표현하지 않는다.
- 미검증 후보를 확정 취약점이나 제보 가능한 문제로 표현하지 않는다.
```

이 프롬프트의 핵심은 도구 이름을 나열하는 것이 아니라, **책임 경계·선택 기준·증거 계약·금지 조건을 명시한 것**이다. 막연한 아이디어가 구현 가능한 파이프라인으로 바뀐 이유도 여기에 있다.

## 10. 토큰과 시간을 절약한 방법

### 10.1 정적 도구로 전체 coverage, LLM으로 선택적 의미 분석

전체 8,830,394자의 소스를 LLM에 전달하지 않았다. CodeQL은 LLM 토큰 없이 전체 저장소를 훑고, BlindSpotScore도 코드로 계산한다. LLM이 본 고유 선택 코드는 29,097자, 전체의 0.3295%다.

### 10.2 세분화된 최소 문맥

- 주 agent에는 선택 함수와 해당 batch의 CodeQL coverage map만 전달한다.
- 전체 SARIF 대신 중복 제거된 규칙·위치·범주를 준다.
- Claude에는 전체 함수가 아니라 후보 source/sink, 최대 6개 경로 노드, 반증에 필요한 주변 문맥만 준다.
- 함수 단위 문맥이 부족할 때는 사실을 만들어내지 않고 `missing_context`로 남긴다.

### 10.3 호출 수를 늘리지 않는 탐색 범위 재배치

기존 3개 CodeQL batch를 `1 CodeQL + 2 BlindSpot`으로 바꿨기 때문에 주 agent 호출은 두 방식 모두 9회다. 새로운 탐색 영역을 얻기 위해 호출 수를 늘리지 않았다.

### 10.4 검증 예산의 계층화

Claude 5개 슬롯을 전체 후보 점수순으로만 쓰면 CodeQL 후보가 모두 차지할 수 있다. 이를 막기 위해 다중 agent 합의를 먼저 처리하고 BlindSpot 전용 슬롯 2개를 예약했다. 검증되지 않은 후보는 버리지 않고 `manual_review`에 남겨 비용과 누락 위험을 함께 관리한다.

### 10.5 캐시와 재실행

CodeQL SARIF, 선택 입력, LLM prompt/response를 hash 기반으로 캐시한다. 최초 uncached 실행은 647.5초였고, 동일 입력의 최종 캐시 재실행은 10.2초였다. 조건이 다르므로 이를 순수 알고리즘 속도 향상으로 비교하지 않지만, 반복 개발과 재현 비용을 크게 줄이는 장치다.

### 10.6 실측 비교

| 지표 | 기존 CodeQL 경고 3 batch | 최종 BlindSpot 하이브리드 | 변화 |
|---|---:|---:|---:|
| 주 분석 호출 | 9 | 9 | 동일 |
| Claude 검증 | 5 | 5 | 동일 |
| 선택 코드 문자 수 | 41,515 | 29,097 | **-29.9%** |
| 주 분석 입력 토큰 추정 | 45,906 | 38,874 | **-15.3%** |
| 전체 입력 토큰 추정 | 56,120 | 50,036 | **-10.8%** |
| LLM gap 후보 | 7 | 7 | 동일 |
| 관측 CodeQL 무경보 함수에서 생성 | 0 | 6 | **+6** |

토큰 수는 문자를 4로 나눈 결정론적 추정치이며 모델 공급자의 실제 청구량과 다를 수 있다. 동일한 추정 기준으로 구조 간 상대 차이를 보기 위한 지표다.

## 11. 실제 결과와 증적

### 11.1 가장 강한 후보: `spdif_do_processing`

세 주 agent 모두 `in->offset`이 이미 `in_data = in->data + in->offset`에 반영된 뒤 loop index에서 다시 더해질 가능성을 독립적으로 지적했다.

- 독립 탐지자: 3개 역할 모두
- Claude: `needs_more_context`, confidence 0.45
- 정적 gate: `hold`
- 동적 조건: `alloc_size=8`, `offset=4`, `length=4`, `offset + length == alloc_size`
- 격리 ASan 결과: 두 번째 offset 적용 시 `stack-buffer-overflow` 재현
- 최종 gate: `hold`

격리 harness는 산술 결함과 sanitizer sink를 확인했지만 실제 Raspberry Pi MMAL 구성에서 non-zero offset buffer가 해당 함수에 도달함을 입증하지 않았다. 따라서 확정 취약점 또는 즉시 제보 가능한 결과로 분류하지 않았다. 원문 로그는 [dynamic_validation.json](../evidence/raspberrypi-userland-blindspot/dynamic_validation.json)에 있다.

### 11.2 나머지 BlindSpot 후보

| 후보 요약 | Agent 합의 | Claude/Gate | 해석 |
|---|---:|---|---|
| AVI trust flag 적용 불일치 | 1 | Claude `needs_more_context` → reject | security-sensitive sink와 정상 포맷 의미를 반증하지 못함 |
| `avih` 선언 길이와 56-byte 소비 불일치 | 1 | manual_review | parser desync 가설, macro·chunk boundary 문맥 필요 |
| open 실패 후 callback rollback 부재 | 1 | manual_review | 실패 후 callback 도달성 확인 필요 |
| SPDIF sample-rate 상태 전이 | 1 | manual_review | downstream state machine 문맥 필요 |
| 5-byte 검사 후 6번째 byte 접근 가능성 | 1 | manual_review | buffer contract 확인 필요 |

이 표가 보여주는 핵심은 LLM이 후보를 만들 수 있다는 사실뿐 아니라, 별도 검증 단계가 그 후보를 자동 취약점으로 부풀리지 않는다는 점이다.

## 12. 다른 도구·구조와의 차별점

### 12.1 동일 저장소 실측 비교

| 방식 | 결과 수 | 잘 보는 영역 | 한계 | 본 파이프라인에서의 위치 |
|---|---:|---|---|---|
| Flawfinder | 608 경고, 586 고유 위치 | 위험 API와 문자열 함수의 빠른 lexical scan | API 존재와 실제 위험 경로를 구분하기 어려움 | 비교 baseline |
| CodeQL-only | 정적 선별 후 51 후보 | 데이터 흐름, 범위, 초기화, 산술 관계 | 프로젝트 의미·상태 불변식이 쿼리에 없을 수 있음 | 전체 저장소 구조 분석기 |
| LLM semantic-gap | 7 후보 | 상태, 오류 전파, parser/protocol 의미 | 문맥 부족, hallucination, 비용 | 선택된 함수의 신규 가설 생성기 |
| 최종 hybrid | 51 + 7 후보 | 구조적 coverage + 의미적 사각지대 | 검증하지 않은 후보는 수동 검토 필요 | Claude와 gate로 보수적 통합 |

Flawfinder 608건 중 buffer 범주가 473건(77.8%)이었고, CodeQL과 정확 위치가 겹친 후보는 5건, ±3줄은 7건이었다. LLM gap 7건은 Flawfinder와 정확·근접 위치 중복이 모두 0건이었다. 이는 어느 도구가 무조건 우수하다는 뜻이 아니라 관찰하는 신호가 다름을 보여준다.

### 12.2 순수 LLM SAST와의 차이

- 저장소 전체를 넣지 않아 context window와 토큰 비용에 덜 의존한다.
- deterministic coverage와 선택 manifest가 있어 무엇을 보았는지 재현 가능하다.
- LLM의 자연어 confidence가 아니라 로컬 코드 대조, 독립 합의, Claude, gate로 판정한다.
- 반면 의미 분석은 선택된 함수에 한정되므로 저장소 전체 LLM coverage를 주장하지 않는다.

### 12.3 단순 “LLM으로 SAST 결과 검증”과의 차이

CodeQL 경고만 Claude에 보내는 구조라면 LLM은 SAST 검증 도구일 뿐이다. 이 프로젝트는 3개 분석 용량 중 2개를 CodeQL 관측 무경보 함수에 배정해 LLM이 새로운 의미 가설을 생성한다. 실제로 LLM 후보 7건 중 6건이 그 두 함수에서 나왔다.

### 12.4 IRIS와의 차이

IRIS가 LLM으로 정적 분석 사양을 확장하는 연구라면, 본 프로젝트는 과제 환경에서 비용을 예측 가능하게 만드는 운영 파이프라인이다. 표준 CodeQL을 앞에 두고, 결정론적 점수로 LLM 분석 위치를 선택하며, 역할 합의와 Claude 예약 슬롯, hold-only ASan을 추가했다. 즉 아이디어는 계승하되 실행 순서와 비용 통제 단위를 다르게 설계했다.

## 13. 신뢰성·효율성·선택성 평가

### 신뢰성

- 파일·행·excerpt를 실제 저장소와 대조한다.
- 후보 생성과 Claude 검증을 분리한다.
- 서로 다른 세 역할의 독립 합의를 센다.
- 동적 증거의 scope를 구분한다.
- 불충분한 결과를 `hold/manual_review`로 보존한다.

### 효율성

- 전체 coverage는 CodeQL과 결정론적 분석이 담당한다.
- LLM 입력은 전체 소스의 0.3295%다.
- 최종 구조는 기존보다 전체 입력 토큰 추정 10.8%, 주 분석 입력 15.3%를 줄였다.
- 동일 입력은 캐시로 재사용한다.

### 선택성

- CodeQL 경고 1개와 무경보 고득점 함수 2개를 의도적으로 혼합한다.
- agent별 탐지 범주를 겹치지 않게 제한한다.
- 다중 합의와 BlindSpot 예약 슬롯으로 검증 우선순위를 통제한다.
- 동적 실행은 `hold + 2명 이상 합의` 후보로 제한한다.

### 창의적 차별성

가장 큰 차별점은 더 많은 LLM을 호출한 것이 아니라 **같은 9회 호출의 배치를 재배치해 탐색 범위를 바꾼 것**이다. BlindSpotScore는 LLM 토큰 없이 “SAST 경고는 없지만 의미적으로 위험해 보이는 함수”를 선택하고, 세 역할은 서로 다른 불변식을 검토한다. 후보 생성, 반증, 최종 판정을 서로 다른 주체에 맡긴 것도 신뢰성 중심의 멀티에이전트 설계다.

## 14. 한계와 향후 과제

- `codeql_touched=false`는 해당 함수에 이번 경고가 없다는 관찰값일 뿐 CodeQL 의미 coverage의 완전한 증명이 아니다.
- 함수 단위 최소 문맥은 토큰을 줄이는 대신 caller/callee와 macro 정보가 부족할 수 있다.
- BlindSpot 함수 2개만 LLM으로 샘플링했으므로 저장소 전체 의미 분석 recall을 주장할 수 없다.
- 정답 데이터셋이 아니므로 Flawfinder·CodeQL·LLM 결과 수만으로 precision/recall을 계산할 수 없다.
- CodeQL `build-mode: none`은 플랫폼별 매크로와 실제 빌드 구성을 완전히 반영하지 않을 수 있다.
- 현재 SPDIF 후보는 실제 producer가 non-zero offset을 전달하는 경로와 공격자 통제 가능성을 추가로 입증해야 한다.
- 사람의 대표 후보 TP/FP/미확정 라벨링과 실제 target-context harness를 추가하면 평가가 더 강해진다.

## 15. 발표 구성 제안

| 순서 | 슬라이드 메시지 | 보여줄 증거 |
|---:|---|---|
| 1 | “전체 저장소를 LLM에 넣지 않고도 의미적 사각지대를 찾는다” | 한 문장 결론 + 0.3295% |
| 2 | 기존 문제: CodeQL-only는 의미 gap, pure LLM은 비용·재현성 문제 | 도구별 강점/한계 표 |
| 3 | 시행착오: IRIS 직접 적용은 시간이 오래 걸렸고 순서를 뒤집었다 | §3 설계 진화 구조도 |
| 4 | 최종 멀티에이전트 구조 | §5 전체 구조도, 역할표 |
| 5 | 선택성과 토큰 절약 | `3 CodeQL → 1+2`, -10.8% 입력 토큰 |
| 6 | FP 감소와 동적 증거 | Claude 반증, gate 사다리, ASan hold 사례 |
| 7 | 결과와 정직한 한계 | 7 gap 후보, 6 무경보 함수, pass 0의 의미 |

발표의 핵심 문장은 다음과 같이 정리할 수 있다.

> “CodeQL로 넓게 보고, BlindSpotScore로 좁히고, 세 LLM agent로 다르게 의심하고, Claude와 gate로 보수적으로 반증한다.”

## 16. 재현 방법과 산출물

```powershell
$env:PYTHONPATH = "C:\path\to\ai-binary-analysis-pipeline\src"
python -m binsec_pipeline analyze-repo C:\src\userland `
  --output C:\analysis\runs `
  --policy C:\path\to\ai-binary-analysis-pipeline\config\raspberrypi_blindspot_policy.json `
  --batch-limit 3
```

필요 도구는 `codeql`, `claude`, Python이며 동적 검증에는 WSL `clang`과 AddressSanitizer가 사용됐다. 실행 환경에 따라 CLI 경로를 정책에 지정해야 한다.

| 산출물 | 내용 |
|---|---|
| [assignment_compliance.json](../evidence/raspberrypi-userland-blindspot/assignment_compliance.json) | 과제 구조·실행 충족 자동 판정 |
| [selection_manifest.json](../evidence/raspberrypi-userland-blindspot/selection_manifest.json) | 3개 분석 단위와 BlindSpotScore 근거 |
| [agent_results.json](../evidence/raspberrypi-userland-blindspot/agent_results.json) | 9개 주 agent 응답 |
| [claude_verifications.json](../evidence/raspberrypi-userland-blindspot/claude_verifications.json) | Claude 5개 반증 검증 |
| [dynamic_validation.json](../evidence/raspberrypi-userland-blindspot/dynamic_validation.json) | ASan 실행 결과·scope·한계 |
| [final_gate.json](../evidence/raspberrypi-userland-blindspot/final_gate.json) | 최종 pass/hold/manual/reject 근거 |
| [token_savings.json](../evidence/raspberrypi-userland-blindspot/token_savings.json) | 선택 코드와 토큰 절감 지표 |
| [assignment_report.md](../evidence/raspberrypi-userland-blindspot/assignment_report.md) | 자동 생성된 전체 증적 리포트 |
| [TOOL_COMPARISON.md](TOOL_COMPARISON.md) | Flawfinder·CodeQL·LLM 실측 비교 |

## 17. 최종 평가

이 구현은 과제의 필수 구조를 충족한다. 대규모 저장소 전체를 CodeQL로 분석하고, 서로 다른 3개 batch에 서로 다른 3개 agent 역할을 실제 실행했으며, Claude 검증과 토큰 절감 장치, 동적 검증, Markdown·JSON 증적을 남겼다. 특히 LLM이 기존 SAST의 결과만 검증하지 않도록 BlindSpot 함수를 별도로 선택했다는 점이 핵심 차별점이다.

동시에 결과를 과장하지 않는다. 현재 확정·제보 가능한 취약점은 0건이며, 가장 유의미한 후보는 격리 재현에는 성공했지만 실제 대상 경로가 입증되지 않아 `hold`다. 이 결론은 “많이 찾았다”보다 **어디까지 확인했고 무엇이 아직 부족한지를 재현 가능하게 보여주는 SAST**라는 프로젝트의 방향을 잘 나타낸다.

## 참고문헌

- Ziyang Li, Saikat Dutta, Mayur Naik, [LLM-Assisted Static Analysis for Detecting Security Vulnerabilities](https://proceedings.iclr.cc/paper_files/paper/2025/file/582d4e27fa24168f3af1f4582655034b-Paper-Conference.pdf), ICLR 2025.
- [IRIS 공식 문서](https://iris-sast.github.io/iris/)
- [IRIS 공식 GitHub 저장소](https://github.com/iris-sast/iris)
- [CodeQL 공식 문서](https://codeql.github.com/docs/)
- [Flawfinder 공식 저장소](https://github.com/david-a-wheeler/flawfinder)
