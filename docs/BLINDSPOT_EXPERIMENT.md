# BlindSpot LLM-SAST Experiment

## 결론

기존 CodeQL 우선 파이프라인과 동일한 Raspberry Pi `userland` 리비전, CodeQL SARIF, 3개 역할, 3개 분석 단위, 5개 Claude 검증 슬롯으로 비교했다. 새 방식은 LLM 호출을 추가하지 않고 분석 단위를 다음처럼 바꾼다.

```text
기존: CodeQL 경보가 있는 배치 3개
변경: CodeQL 경보 배치 1개 + CodeQL 관측 경보가 없는 고득점 함수 2개
```

새 방식은 LLM 후보 총수를 늘리지는 않았지만, 기존에는 전혀 검토하지 않던 CodeQL 무경보 함수에서 후보 6건을 만들었다. 그중 한 건은 Claude가 실제 코드 결함을 인정하고 추가 실행 문맥을 요구하는 `hold`로 분류했다. 따라서 이 실험은 파이프라인이 단순한 CodeQL 검증기에서 LLM 기반 신규 가설 생성기로 확장됐음을 보여준다.

최종 제출 구조는 여기에 다중 에이전트 합의 우선 검증과 `hold` 전용 동적 검증을 추가한다.

```text
CodeQL whole-repository scan
  -> 1 CodeQL-alert batch + 2 deterministic BlindSpot functions
  -> 3 semantic-gap agents per analysis unit
  -> consensus-first / BlindSpot-reserved Claude validation
  -> deterministic static FP gate
  -> hold-only trusted ASan runner
  -> final gate and evidence report
```

## 선택 방식

`BlindSpotScore`는 654개 소스 파일에서 추출한 4,332개 함수에 다음 신호를 결정론적으로 채점한다.

- 파서·디코더 표면과 입력 읽기
- 길이·개수·오프셋의 교차 필드 사용
- 입력 상태와 반복문의 진행 조건
- 오류 상태를 받은 뒤 성공을 반환하는 패턴
- 여러 구조체 필드의 상태 변경
- cleanup/goto, callback/dispatch, 크기 기반 메모리 연산
- 분기 밀도가 높은 상태 로직

92개의 원시 CodeQL 경보 위치가 닿는 함수는 제외한다. 이는 “CodeQL이 파일을 분석하지 않았다”는 뜻이 아니라 “현재 실행에서 그 함수에 관측된 경보가 없다”는 뜻이다. 점수 계산에는 LLM 토큰이 들지 않는다.

실제로 선택된 단위는 다음과 같다.

| 분석 단위 | 선택 근거 | 점수 | CodeQL 원시 경보 접촉 |
|---|---|---:|---|
| `BATCH-159` | CodeQL alert | - | 있음 |
| `avi_reader_open` | parser/protocol blind spot | 30 | 없음 |
| `spdif_do_processing` | resource/error-path blind spot | 21 | 없음 |

## 실측 비교

| 지표 | 기존 CodeQL 우선 | BlindSpot 하이브리드 | 변화 |
|---|---:|---:|---:|
| 주 분석 호출 | 9/9 성공 | 9/9 성공 | 동일 |
| Claude 검증 호출 | 5 | 5 | 동일 |
| 선택 코드 문자 수 | 41,515 | 29,097 | -29.9% |
| 주 분석 입력 토큰 추정 | 45,906 | 38,874 | -15.3% |
| 전체 입력 토큰 추정 | 56,120 | 50,036 | -10.8% |
| 전체 출력 토큰 추정 | 14,418 | 15,334 | +6.4% |
| LLM semantic-gap 후보 | 7 | 7 | 동일 |
| CodeQL 무경보 함수에서 생성 | 0 | 6 | +6 |
| Gate `pass / hold / manual / reject` | 0 / 1 / 50 / 7 | 0 / 1 / 52 / 5 | 검증 큐 구성이 다름 |
| 과제 실행 준비 상태 | `true` | `true` | 충족 |

최종 캐시 재실행은 10.2초에 완료됐으며 주 분석 9/9, Claude 검증 5/5, 동적 검증 1/1이 성공했다. 이는 캐시를 사용하지 않은 최초 실행 시간과 직접 비교할 수 없다.

토큰 수는 문자 수를 4로 나눈 결정론적 추정치이며 공급자 청구량과 다를 수 있다. 기존 실행은 캐시 재생 결과이고, 새 실행의 최초 실측 시간은 647.5초였다. 따라서 두 실행의 wall-clock 성능을 직접 비교해서는 안 된다.

## BlindSpot 신규 후보

| 후보 | 탐지 역할 수 | Claude | Gate | 해석 |
|---|---:|---|---|---|
| `spdif_do_processing`: `in->offset` 이중 적용으로 인한 OOB read | 3 | `needs_more_context` 0.45 | `hold` | isolated ASan harness에서 buffer overflow 재현. 실제 non-zero offset producer 경로는 미입증 |
| `avi_reader_open`: `AVIF_TRUSTCKTYPE` 적용 불일치 | 1 | `needs_more_context` 0.25 | `reject` | security-sensitive sink가 입증되지 않았고 정상 포맷 의미일 가능성이 있음 |
| `avi_reader_open`: `avih` 선언 길이와 56-byte 소비 불일치 | 1 | 미검증 | `manual_review` | parser desync 가설, 하위 stream macro와 chunk boundary 확인 필요 |
| `avi_reader_open`: open 실패 후 callback rollback 부재 | 1 | 미검증 | `manual_review` | 실패 후 callback 호출 가능성 확인 필요 |
| `spdif_do_processing`: sample-rate 변경 상태 전이 | 1 | 미검증 | `manual_review` | downstream state-machine 문맥 필요 |
| `spdif_do_processing`: 5-byte 검사 후 6번째 byte 읽기 | 1 | 미검증 | `manual_review` | `in->length` 의미와 buffer contract 확인 필요 |

가장 강한 후보도 아직 제보 가능한 확정 취약점은 아니다. `hold`는 정적 증거가 유의미하지만 실제 도달성이나 공격자 제어 조건이 부족하다는 뜻이다.

## FP 감소 장치

초기 구현에서는 전체 후보 우선순위 상위 5개가 모두 CodeQL 후보가 되어 BlindSpot 후보가 검증되지 않았다. 비교 실행 중 이 문제를 확인하고 검증 큐를 계층화했다.

- `blindspot_validation_slots: 2`로 CodeQL 무경보 후보 검증 용량 보장
- 나머지 슬롯은 전체 후보 우선순위에 따라 배정
- 위치·라인·excerpt 불일치는 Claude 호출 전에 결정론적으로 거부
- Claude는 `accept`보다 반증을 우선하며, 필수 문맥이 없으면 `needs_more_context`
- `needs_more_context`는 자동 취약점 확정이 아니라 `hold`

검증 큐는 두 역할 이상이 같은 후보를 찾은 다중 에이전트 합의를 최우선으로 한다. 그 다음 BlindSpot 전용 슬롯을 채우고, 남은 슬롯에 전체 우선순위 후보를 배정한다.

## 동적 검증 결과

정적 gate의 `hold` 중 두 개 이상의 주 분석 역할이 독립적으로 탐지한 후보만 동적 큐에 들어간다. 이번 실행에서는 `CAND-0056` 하나만 선택됐다.

- backend: WSL clang AddressSanitizer
- 조건: `alloc_size=8`, `offset=4`, `length=4`, 따라서 정상 buffer contract인 `offset + length == alloc_size`
- 결과: 두 번째 offset 적용 시 `AddressSanitizer: stack-buffer-overflow` 재현
- scope: `isolated_harness`
- 최종 gate: `hold`

격리 harness는 결함 산술과 sanitizer sink를 재현하지만 실제 Raspberry Pi MMAL 호출 경로를 실행한 것은 아니다. 파이프라인은 `scope=target_repository`이고 sanitizer 증적이 있는 결과만 `pass`로 승격한다.

## 한계와 다음 검증

- BlindSpotScore는 관측된 CodeQL 경보 위치를 기준으로 하므로 CodeQL 쿼리별 의미론적 coverage를 완전히 증명하지 않는다.
- 함수 단위 입력은 caller/callee와 macro 문맥을 절약하는 대신 일부 가설을 `hold`로 남긴다.
- 두 함수만 샘플링했으므로 저장소 전체 LLM coverage가 아니다.
- SPDIF 후보는 non-zero `in->offset`을 만드는 실제 producer 경로가 필요하다. 격리 ASan 재현만으로는 확정 취약점이나 제보 대상으로 표현하면 안 된다.

## 재현 산출물

측정값과 원문 판정은 `evidence/raspberrypi-userland-blindspot/`에 보존했다. 공개 정책은 `config/raspberrypi_blindspot_policy.json`이며, CodeQL CLI와 Claude 실행 경로는 환경에 맞게 지정해야 한다.
