# 다른 SAST 도구와의 실측 비교

## 비교 목적

현재 파이프라인의 경고 수가 적거나 많다는 주장 대신, 동일한 Raspberry Pi `userland`에서 각 분석 방식이 어떤 종류의 후보를 생성하는지 비교한다. Ground truth가 없으므로 이 결과를 precision, recall 또는 취약점 수로 해석하지 않는다.

## 공통 조건

- 대상: `https://github.com/raspberrypi/userland`, revision `5dccd546390bb322`
- C/C++ 소스 및 헤더
- 제외 경로 segment: `test`, `tests`, `test_apps`, `examples`
- CodeQL: 2.26.2, `cpp-security-extended`, `build-mode: none`
- Flawfinder: 2.0.19, `--minlevel=1 --falsepositive --neverignore`
- 위치 중복: Flawfinder 경고 위치가 후보의 source, sink 또는 evidence 위치와 정확히 같거나 ±3줄인 경우

Flawfinder가 일부 소스의 혼합 인코딩에서 중단되어 비교 실행에 사용한 임시 설치본은 파일을 `UTF-8, errors=replace`로 읽게 했다. ASCII API 토큰과 행 구조는 보존되지만 이 조건은 재현 시 고려해야 한다.

## 결과

| 분석 방식 | 전체 후보/경고 | 위치 단위 | 다른 방식과의 중복 | 해석 |
|---|---:|---:|---:|---|
| Flawfinder | 608 | 고유 위치 586 | CodeQL 후보 5개 정확 일치, 7개가 ±3줄 | 위험 API·문자열 함수 중심의 넓은 lexical 경고 |
| CodeQL-only | 51 | source/sink/path 후보 | Flawfinder와 정확 5/51, 근접 7/51 | 데이터 흐름·범위·초기화·산술 관계 중심 |
| LLM semantic-gap | 7 | source/sink 의미 후보 | Flawfinder와 정확 0/7, 근접 0/7 | 상태·오류 전파·파서 불변식처럼 API 이름으로 표현하기 어려운 가설 |
| 현재 hybrid | 58 | CodeQL 51 + LLM gap 7 | CodeQL 상관 LLM 후보 2 | 구조적 탐지와 의미적 사각지대를 병합하고 Claude/gate로 보수적으로 판정 |

Flawfinder 경고 등급 분포는 level 1이 236건, level 2가 293건, level 3이 6건, level 4가 73건이었다. 범주는 buffer 473건, misc 57건, format 38건, integer 33건, obsolete 6건, shell 1건이었다. 즉 총량의 77.8%가 buffer 범주였으며, `memcpy` 188건과 `strlen` 176건 같은 API 사용 지점이 큰 비중을 차지했다.

## 대표적인 관점 차이

### Flawfinder가 강한 영역

- `strcpy`, `sscanf`, `memcpy`, `sprintf`처럼 위험하게 사용되기 쉬운 API를 빠르게 넓게 열거한다.
- 빌드 데이터베이스 없이 동작하고 실행 시간이 짧다.
- 반면 API가 등장했다는 사실과 실제 공격자 제어 데이터가 위험 sink까지 도달한다는 사실을 구분하지 못하므로 후속 triage 부담이 크다.

### CodeQL이 추가한 영역

- `fread` 입력이 `strcpy`/`sscanf`로 이어지는 경로, 초기화되지 않은 값의 사용, 산술 변환 전 overflow처럼 단일 API 이름만으로는 확정하기 어려운 관계를 모델링했다.
- Flawfinder와 근접 중복된 CodeQL 후보는 7개뿐이었다. 이 수치는 우열이 아니라 두 도구의 탐지 단위가 다르다는 뜻이다.

### LLM gap agent가 추가로 검토한 영역

다음 대표 위치에서는 Flawfinder 경고가 없었다.

- `containers/mp4/mp4_reader.c:1626`: 파일 필드로부터 계산된 `samples`가 I/O 없는 반복문의 반복 횟수를 지배할 가능성
- `containers/mp4/mp4_reader.c:1773-1777`: 하위 track seek 오류를 저장한 뒤 무시하고 성공을 반환하는 상태 불일치
- `opensrc/helpers/libfdt/fdt_rw.c:414-442`: 예약 항목 수로 계산한 크기와 buffer-size gate 사이의 산술 불변식

이들은 취약점 확정 사례가 아니라 conventional lexical SAST가 직접 표현하기 어려운 검토 가설이다. 현재 gate는 LLM-gap 7건 중 4건을 reject하고 3건만 manual review로 남겼으며, 동적 검증 없이 `pass`로 승격한 후보는 없다.

## FP 저감 비교

| 단계 | 후보 수 | 자동 확정 | 보수적 처리 |
|---|---:|---:|---|
| CodeQL 원시 결과 | 92 | 0 | precision·경로·규칙 상한으로 51건까지 triage |
| CodeQL + LLM 병합 | 58 | 0 | LLM 위치 근거 검증 및 CodeQL 상관관계 기록 |
| Claude 검증 | 우선순위 5 | 0 | 반증 우선 검토 |
| 최종 gate | 58 | pass 0 | hold 1, manual review 50, reject 7 |

Flawfinder는 비교 baseline으로만 실행했으며 608건 모두를 사람이 라벨링하지 않았다. 따라서 “Flawfinder의 FP가 608건” 또는 “hybrid가 7개의 실제 취약점을 추가 발견했다”라고 주장해서는 안 된다.

## 재현

Flawfinder CSV를 생성한 뒤 다음 스크립트로 동일 기준 통계를 계산한다.

```powershell
python scripts/compare_sast_results.py `
  --flawfinder-csv C:\analysis\flawfinder-userland.csv `
  --candidates C:\analysis\repo-run\candidates.json `
  --repository C:\src\userland `
  --output evidence\raspberrypi-userland\tool_comparison.json
```

구조화된 실측 값은 `evidence/raspberrypi-userland/tool_comparison.json`에 보존한다.

