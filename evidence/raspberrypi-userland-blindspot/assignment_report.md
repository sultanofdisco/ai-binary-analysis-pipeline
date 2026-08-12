# Multi-Agent SAST Assignment Report

## Execution Summary

- Repository: `<local-workspace>/work/userland`
- Source files: 654
- Git origin: `https://github.com/raspberrypi/userland.git`
- Expected target matched: True
- Repository batches: 910
- Selected batches: 3
- Reported batches: 3
- CodeQL: available `True`, executed `True`, candidates `51`
- Agent executions: 9
- FP gate: `{"pass": 0, "hold": 1, "manual_review": 52, "reject": 5}`

## Batch Selection Strategy

- Mode: `hybrid_blindspot`
- CodeQL-alert batches: `1`
- CodeQL-no-alert BlindSpot batches: `2`
- BlindSpot selection is deterministic and consumes no LLM ranking tokens.

## Agent Roles

### state_authorization_gap

You are the state, authorization, and call-order semantic-gap specialist. Focus on
security-relevant state transitions, guards that can never fire, incorrect flag scope,
initialization order, authorization check ordering, confused trust boundaries, and
multi-call invariants. Do not repeat ordinary memory-safety or injection categories
already covered by CodeQL unless the supplied code demonstrates a semantic condition
that a conventional data-flow query is unlikely to model.

### resource_error_gap

You are the resource and error-path semantic-gap specialist. Focus on partial
initialization, sticky or overwritten error state, cleanup asymmetry, retry behavior,
forward progress, resource amplification, and lifetime relationships spanning objects
or calls. Report a security candidate only when an attacker-controlled condition and
a security consequence are supported; otherwise leave it as no finding.

### parser_protocol_gap

You are the parser and protocol-invariant semantic-gap specialist. Focus on relations
between declared and consumed lengths, nested object limits, monotonic offsets,
cross-field constraints, parser synchronization, required progress, and protocol state
invariants. Do not duplicate a supplied CodeQL alert. Generate a new hypothesis only
when the semantic invariant itself is not represented by the CodeQL coverage map.

### claude_false_positive_validator

An independent, contradiction-first validator that checks cited locations, reachability, guards, and missing proof.

## Three Batch Results

### BATCH-159

| Agent | Findings | Error |
|---|---:|---|
| state_authorization_gap | 0 | None |
| resource_error_gap | 0 | None |
| parser_protocol_gap | 1 | None |

### BLINDSPOT-001

| Agent | Findings | Error |
|---|---:|---|
| state_authorization_gap | 1 | None |
| resource_error_gap | 0 | None |
| parser_protocol_gap | 2 | None |

### BLINDSPOT-002

| Agent | Findings | Error |
|---|---:|---|
| state_authorization_gap | 2 | None |
| resource_error_gap | 1 | None |
| parser_protocol_gap | 2 | None |

## CodeQL / LLM Division of Labor

| CodeQL raw | CodeQL after deterministic triage | CodeQL-only | LLM-gap-only | Correlated |
|---:|---:|---:|---:|---:|
| 92 | 51 | 51 | 7 | 0 |

CodeQL handles structural whole-repository detection. The LLM agents review semantic gaps, while Claude uses a stratified queue that reserves validation slots for CodeQL-no-alert BlindSpot findings.

## Hold-Only Dynamic Validation

- Mode: `execute`
- Routed hold candidates: `1`
- Executed: `1`
- Isolated/target reproductions: `1`
- Target-context confirmations: `0`

| Candidate | Status | Scope | Sanitizer evidence |
|---|---|---|---|
| CAND-0056 | reproduced | isolated_harness | True |

## Candidate Verdicts

| Candidate | Origin | Title | Detectors | Priority | Claude | Final gate |
|---|---|---|---|---:|---|---|
| CAND-0001 | codeql | The result of scanf is only checked against 0, but it can also return EOF. | codeql | 2.9 | reject (0.75) | reject |
| CAND-0002 | codeql | Multiplication result may overflow 'unsigned int' before it is converted to 'long long'. | codeql | 2.9 | needs_more_context (0.35) | reject |
| CAND-0003 | codeql | Multiplication result may overflow 'unsigned int' before it is converted to 'long long'. | codeql | 2.9 | missing (0) | manual_review |
| CAND-0004 | codeql | Multiplication result may overflow 'unsigned int' before it is converted to 'long long'. | codeql | 2.9 | missing (0) | manual_review |
| CAND-0005 | codeql | Multiplication result may overflow 'unsigned int' before it is converted to 'long long'. | codeql | 2.9 | missing (0) | manual_review |
| CAND-0006 | codeql | Multiplication result may overflow 'unsigned int' before it is converted to 'long long'. | codeql | 2.9 | missing (0) | manual_review |
| CAND-0007 | codeql | Multiplication result may overflow 'int' before it is converted to 'long long'. | codeql | 2.9 | missing (0) | manual_review |
| CAND-0008 | codeql | Multiplication result may overflow 'int' before it is converted to 'long long'. | codeql | 2.9 | missing (0) | manual_review |
| CAND-0009 | codeql | Multiplication result may overflow 'int' before it is converted to 'long long'. | codeql | 2.9 | missing (0) | manual_review |
| CAND-0010 | codeql | Multiplication result may overflow 'int' before it is converted to 'long long'. | codeql | 2.9 | missing (0) | manual_review |
| CAND-0011 | codeql | Multiplication result may overflow 'int' before it is converted to 'size_t'. | codeql | 2.9 | missing (0) | manual_review |
| CAND-0012 | codeql | Multiplication result may overflow 'int' before it is converted to 'unsigned long long'. | codeql | 2.9 | missing (0) | manual_review |
| CAND-0013 | codeql | Multiplication result may overflow 'int' before it is converted to 'unsigned long long'. | codeql | 2.9 | missing (0) | manual_review |
| CAND-0014 | codeql | Range check relying on pointer overflow. | codeql | 2.9 | reject (0.8) | reject |
| CAND-0015 | codeql | This variable is read, but may not have been written. It should be guarded by a check that the [call to sscanf](1) returns at least 4. | codeql | 2.5 | missing (0) | manual_review |
| CAND-0016 | codeql | This variable is read, but may not have been written. It should be guarded by a check that the [call to sscanf](1) returns at least 4. | codeql | 2.5 | missing (0) | manual_review |
| CAND-0017 | codeql | This variable is read, but may not have been written. It should be guarded by a check that the [call to sscanf](1) returns at least 5. | codeql | 2.5 | missing (0) | manual_review |
| CAND-0018 | codeql | This variable is read, but may not have been written. It should be guarded by a check that the [call to sscanf](1) returns at least 3. | codeql | 2.5 | missing (0) | manual_review |
| CAND-0019 | codeql | This variable is read, but may not have been written. It should be guarded by a check that the [call to sscanf](1) returns at least 3. | codeql | 2.5 | missing (0) | manual_review |
| CAND-0020 | codeql | This variable is read, but may not have been written. It should be guarded by a check that the [call to sscanf](1) returns at least 4. | codeql | 2.5 | missing (0) | manual_review |
| CAND-0021 | codeql | This variable is read, but may not have been written. It should be guarded by a check that the [call to sscanf](1) returns at least 4. | codeql | 2.5 | missing (0) | manual_review |
| CAND-0022 | codeql | This variable is read, but may not have been written. It should be guarded by a check that the [call to sscanf](1) returns at least 4. | codeql | 2.5 | missing (0) | manual_review |
| CAND-0023 | codeql | This variable is read, but may not have been written. It should be guarded by a check that the [call to sscanf](1) returns at least 5. | codeql | 2.5 | missing (0) | manual_review |
| CAND-0024 | codeql | This variable is read, but may not have been written. It should be guarded by a check that the [call to sscanf](1) returns at least 3. | codeql | 2.5 | missing (0) | manual_review |
| CAND-0025 | codeql | This variable is read, but may not have been written. It should be guarded by a check that the [call to sscanf](1) returns at least 4. | codeql | 2.5 | missing (0) | manual_review |
| CAND-0026 | codeql | This variable is read, but may not have been written. It should be guarded by a check that the [call to sscanf](1) returns at least 5. | codeql | 2.5 | missing (0) | manual_review |
| CAND-0027 | codeql | Allocated memory (296 bytes) is not a multiple of the size of 'VC_CONTAINER_T' (96 bytes). | codeql | 2.5 | missing (0) | manual_review |
| CAND-0028 | codeql | Allocated memory (308 bytes) is not a multiple of the size of 'VC_CONTAINER_T' (96 bytes). | codeql | 2.5 | missing (0) | manual_review |
| CAND-0029 | codeql | Allocated memory (56 bytes) is not a multiple of the size of 'VC_CONTAINER_FILTER_T' (48 bytes). | codeql | 2.5 | missing (0) | manual_review |
| CAND-0030 | codeql | Allocated memory (232 bytes) is not a multiple of the size of 'VC_PACKETIZER_T' (40 bytes). | codeql | 2.5 | missing (0) | manual_review |
| CAND-0031 | codeql | Allocated memory (38 bytes) is not a multiple of the size of 'QSYNTH_SEGMENT_T' (24 bytes). | codeql | 2.5 | missing (0) | manual_review |
| CAND-0032 | codeql | The variable [size](1) may not be initialized at this access. | codeql | 2.5 | missing (0) | manual_review |
| CAND-0033 | codeql | The variable [flags](1) may not be initialized at this access. | codeql | 2.5 | missing (0) | manual_review |
| CAND-0034 | codeql | The variable [pts](1) may not be initialized at this access. | codeql | 2.5 | missing (0) | manual_review |
| CAND-0035 | codeql | This 'call to strcpy' with input from [string read by fread](1) may overflow the destination. | codeql | 2.5 | missing (0) | manual_review |
| CAND-0036 | codeql | This 'sscanf string argument' with input from [string read by fread](1) may overflow the destination.
This 'sscanf string argument' with input from [string read by fread](2) may overflow the destination. | codeql | 2.5 | missing (0) | manual_review |
| CAND-0037 | codeql | This 'sscanf string argument' with input from [string read by fread](1) may overflow the destination.
This 'sscanf string argument' with input from [string read by fread](2) may overflow the destination. | codeql | 2.5 | missing (0) | manual_review |
| CAND-0038 | codeql | This allocation size is derived from [user input (string read by fread)](1) and could allocate arbitrary amounts of memory.
This allocation size is derived from [user input (string read by fread)](2) and could allocate arbitrary amounts of memory. | codeql | 2.5 | missing (0) | manual_review |
| CAND-0039 | codeql | This pointer might have type [unsigned int](1) (size 4), but this pointer arithmetic is done with type unsigned short * (size 2). | codeql | 2.5 | missing (0) | manual_review |
| CAND-0040 | codeql | This pointer might have type [unsigned int](1) (size 4), but this pointer arithmetic is done with type unsigned short * (size 2). | codeql | 2.5 | missing (0) | manual_review |
| CAND-0041 | codeql | This pointer might have type [unsigned int](1) (size 4), but this pointer arithmetic is done with type unsigned short * (size 2). | codeql | 2.5 | missing (0) | manual_review |
| CAND-0042 | codeql | This pointer might have type [unsigned int](1) (size 4), but this pointer arithmetic is done with type unsigned short * (size 2). | codeql | 2.5 | missing (0) | manual_review |
| CAND-0043 | codeql | This pointer might have type [unsigned int](1) (size 4), but this pointer arithmetic is done with type unsigned short * (size 2). | codeql | 2.5 | missing (0) | manual_review |
| CAND-0044 | codeql | This pointer might have type [unsigned int](1) (size 4), but this pointer arithmetic is done with type unsigned short * (size 2). | codeql | 2.5 | missing (0) | manual_review |
| CAND-0045 | codeql | This allocation cannot return null. [This check](1) is unnecessary. | codeql | 2.5 | missing (0) | manual_review |
| CAND-0046 | codeql | Call to 'localtime' is potentially dangerous. | codeql | 2.5 | missing (0) | manual_review |
| CAND-0047 | codeql | Call to 'localtime' is potentially dangerous. | codeql | 2.5 | missing (0) | manual_review |
| CAND-0048 | codeql | Call to 'localtime' is potentially dangerous. | codeql | 2.5 | missing (0) | manual_review |
| CAND-0049 | codeql | Call to 'localtime' is potentially dangerous. | codeql | 2.5 | missing (0) | manual_review |
| CAND-0050 | codeql | Call to 'localtime' is potentially dangerous. | codeql | 2.5 | missing (0) | manual_review |
| CAND-0051 | codeql | A file may be created here with mode 0666, which would make it world-writable. | codeql | 2.5 | missing (0) | manual_review |
| CAND-0052 | llm_gap | raspipreview_parse_cmdline returns 0 consumed-parameters on failed numeric parse for recognized options, violating its own contract and breaking caller argv synchronization | parser_protocol_gap | 0.4 | missing (0) | reject |
| CAND-0053 | llm_gap | AVIF_TRUSTCKTYPE trust flag inconsistently enforced when granting DATA_HAS_KEYFRAME_FLAG capability | state_authorization_gap | 0.5 | needs_more_context (0.25) | reject |
| CAND-0054 | llm_gap | avih chunk declared size never validated against fixed 56-byte field consumption (parser desync) | parser_protocol_gap | 0.7 | missing (0) | manual_review |
| CAND-0055 | llm_gap | Stream read/seek callbacks installed before open success is finalized are not rolled back on the error path | parser_protocol_gap | 0.5 | missing (0) | manual_review |
| CAND-0056 | llm_gap | Redundant application of in->offset causes out-of-bounds read during AC3 byte-swap copy | parser_protocol_gap, resource_error_gap, state_authorization_gap | 2.3 | needs_more_context (0.45) | hold |
| CAND-0057 | llm_gap | Sample-rate mismatch path mutates port format and signals reconfiguration without setting the needs_configuring gate used to pause processing | state_authorization_gap | 0.5 | missing (0) | manual_review |
| CAND-0058 | llm_gap | Length validation checks for >=5 bytes but code later reads a 6th byte | parser_protocol_gap | 0.4 | missing (0) | manual_review |

### CAND-0001: The result of scanf is only checked against 0, but it can also return EOF.

- Source: `host_applications/linux/apps/raspicam/RaspiPreview.c:248`
- Sink: `host_applications/linux/apps/raspicam/RaspiPreview.c:248`
- Detected by: `codeql`
- Origin: `codeql`
- Local evidence valid: `True`
- Claude verdict: `reject`; confidence `0.75`
- Final gate: `reject`

Evidence:

- `host_applications/linux/apps/raspicam/RaspiPreview.c:248` — `tmp = sscanf(arg2, "%d,%d,%d,%d",`
- `host_applications/linux/apps/raspicam/RaspiPreview.c:248` — `tmp = sscanf(arg2, "%d,%d,%d,%d",`

Counter-evidence / missing proof:

- Claude found that the claimed source is not attacker-controlled

### CAND-0002: Multiplication result may overflow 'unsigned int' before it is converted to 'long long'.

- Source: `containers/mp4/mp4_reader.c:1662`
- Sink: `containers/mp4/mp4_reader.c:1662`
- Detected by: `codeql`
- Origin: `codeql`
- Local evidence valid: `True`
- Claude verdict: `needs_more_context`; confidence `0.35`
- Final gate: `reject`

Evidence:

- `containers/mp4/mp4_reader.c:1662` — `state->duration += state->sample_duration * state->sample_duration_count;`
- `containers/mp4/mp4_reader.c:1662` — `state->duration += state->sample_duration * state->sample_duration_count;`

Counter-evidence / missing proof:

- Claude found that the claimed sink is not security-sensitive

### CAND-0003: Multiplication result may overflow 'unsigned int' before it is converted to 'long long'.

- Source: `containers/mp4/mp4_reader.c:1667`
- Sink: `containers/mp4/mp4_reader.c:1667`
- Detected by: `codeql`
- Origin: `codeql`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `containers/mp4/mp4_reader.c:1667` — `state->duration += samples * state->sample_duration;`
- `containers/mp4/mp4_reader.c:1667` — `state->duration += samples * state->sample_duration;`

Counter-evidence / missing proof:

- Claude verification is missing

### CAND-0004: Multiplication result may overflow 'unsigned int' before it is converted to 'long long'.

- Source: `containers/mp4/mp4_reader.c:1253`
- Sink: `containers/mp4/mp4_reader.c:1253`
- Detected by: `codeql`
- Origin: `codeql`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `containers/mp4/mp4_reader.c:1253` — `track_module->sample_table[table].entry_size * state->sample_table[table].entry;`
- `containers/mp4/mp4_reader.c:1253` — `track_module->sample_table[table].entry_size * state->sample_table[table].entry;`

Counter-evidence / missing proof:

- Claude verification is missing

### CAND-0005: Multiplication result may overflow 'unsigned int' before it is converted to 'long long'.

- Source: `containers/core/containers_time.h:98`
- Sink: `containers/core/containers_time.h:98`
- Detected by: `codeql`
- Origin: `codeql`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `containers/core/containers_time.h:98` — `time->time += increment * time->time_base;`
- `containers/core/containers_time.h:98` — `time->time += increment * time->time_base;`

Counter-evidence / missing proof:

- Claude verification is missing

### CAND-0006: Multiplication result may overflow 'unsigned int' before it is converted to 'long long'.

- Source: `containers/raw/raw_video_reader.c:343`
- Sink: `containers/raw/raw_video_reader.c:343`
- Detected by: `codeql`
- Origin: `codeql`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `containers/raw/raw_video_reader.c:343` — `SEEK(ctx, module->data_offset + module->frames *`
- `containers/raw/raw_video_reader.c:343` — `SEEK(ctx, module->data_offset + module->frames *`

Counter-evidence / missing proof:

- Claude verification is missing

### CAND-0007: Multiplication result may overflow 'int' before it is converted to 'long long'.

- Source: `host_applications/linux/apps/raspicam/RaspiStill.c:1493`
- Sink: `host_applications/linux/apps/raspicam/RaspiStill.c:1493`
- Detected by: `codeql`
- Origin: `codeql`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `host_applications/linux/apps/raspicam/RaspiStill.c:1493` — `this_delay_ms += nskip * state->timelapse;`
- `host_applications/linux/apps/raspicam/RaspiStill.c:1493` — `this_delay_ms += nskip * state->timelapse;`

Counter-evidence / missing proof:

- Claude verification is missing

### CAND-0008: Multiplication result may overflow 'int' before it is converted to 'long long'.

- Source: `host_applications/linux/apps/raspicam/RaspiStill.c:1495`
- Sink: `host_applications/linux/apps/raspicam/RaspiStill.c:1495`
- Detected by: `codeql`
- Origin: `codeql`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `host_applications/linux/apps/raspicam/RaspiStill.c:1495` — `next_frame_ms += (nskip + 1) * state->timelapse;`
- `host_applications/linux/apps/raspicam/RaspiStill.c:1495` — `next_frame_ms += (nskip + 1) * state->timelapse;`

Counter-evidence / missing proof:

- Claude verification is missing

### CAND-0009: Multiplication result may overflow 'int' before it is converted to 'long long'.

- Source: `host_applications/linux/apps/raspicam/RaspiStillYUV.c:923`
- Sink: `host_applications/linux/apps/raspicam/RaspiStillYUV.c:923`
- Detected by: `codeql`
- Origin: `codeql`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `host_applications/linux/apps/raspicam/RaspiStillYUV.c:923` — `this_delay_ms += nskip * state->timelapse;`
- `host_applications/linux/apps/raspicam/RaspiStillYUV.c:923` — `this_delay_ms += nskip * state->timelapse;`

Counter-evidence / missing proof:

- Claude verification is missing

### CAND-0010: Multiplication result may overflow 'int' before it is converted to 'long long'.

- Source: `host_applications/linux/apps/raspicam/RaspiStillYUV.c:925`
- Sink: `host_applications/linux/apps/raspicam/RaspiStillYUV.c:925`
- Detected by: `codeql`
- Origin: `codeql`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `host_applications/linux/apps/raspicam/RaspiStillYUV.c:925` — `next_frame_ms += (nskip + 1) * state->timelapse;`
- `host_applications/linux/apps/raspicam/RaspiStillYUV.c:925` — `next_frame_ms += (nskip + 1) * state->timelapse;`

Counter-evidence / missing proof:

- Claude verification is missing

### CAND-0011: Multiplication result may overflow 'int' before it is converted to 'size_t'.

- Source: `host_applications/linux/apps/raspicam/RaspiTexUtil.c:474`
- Sink: `host_applications/linux/apps/raspicam/RaspiTexUtil.c:474`
- Detected by: `codeql`
- Origin: `codeql`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `host_applications/linux/apps/raspicam/RaspiTexUtil.c:474` — `*buffer_size = state->width * state->height * bytes_per_pixel;`
- `host_applications/linux/apps/raspicam/RaspiTexUtil.c:474` — `*buffer_size = state->width * state->height * bytes_per_pixel;`

Counter-evidence / missing proof:

- Claude verification is missing

### CAND-0012: Multiplication result may overflow 'int' before it is converted to 'unsigned long long'.

- Source: `host_applications/linux/apps/raspicam/imv_examples/imv2pgm.c:70`
- Sink: `host_applications/linux/apps/raspicam/imv_examples/imv2pgm.c:70`
- Detected by: `codeql`
- Origin: `codeql`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `host_applications/linux/apps/raspicam/imv_examples/imv2pgm.c:70` — `imv = malloc((mbx+1)*mby*sizeof(INLINE_MOTION_VECTOR));`
- `host_applications/linux/apps/raspicam/imv_examples/imv2pgm.c:70` — `imv = malloc((mbx+1)*mby*sizeof(INLINE_MOTION_VECTOR));`

Counter-evidence / missing proof:

- Claude verification is missing

### CAND-0013: Multiplication result may overflow 'int' before it is converted to 'unsigned long long'.

- Source: `host_applications/linux/apps/raspicam/imv_examples/imv2pgm.c:71`
- Sink: `host_applications/linux/apps/raspicam/imv_examples/imv2pgm.c:71`
- Detected by: `codeql`
- Origin: `codeql`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `host_applications/linux/apps/raspicam/imv_examples/imv2pgm.c:71` — `memcpy ( &imv[0], &buffer[0], (mbx+1)*mby*sizeof(INLINE_MOTION_VECTOR) );`
- `host_applications/linux/apps/raspicam/imv_examples/imv2pgm.c:71` — `memcpy ( &imv[0], &buffer[0], (mbx+1)*mby*sizeof(INLINE_MOTION_VECTOR) );`

Counter-evidence / missing proof:

- Claude verification is missing

### CAND-0014: Range check relying on pointer overflow.

- Source: `opensrc/helpers/libfdt/fdt_rw.c:57`
- Sink: `opensrc/helpers/libfdt/fdt_rw.c:57`
- Detected by: `codeql`
- Origin: `codeql`
- Local evidence valid: `True`
- Claude verdict: `reject`; confidence `0.8`
- Final gate: `reject`

Evidence:

- `opensrc/helpers/libfdt/fdt_rw.c:57` — `if (((p + oldlen) < p) || ((p + oldlen) > end))`
- `opensrc/helpers/libfdt/fdt_rw.c:57` — `if (((p + oldlen) < p) || ((p + oldlen) > end))`

Counter-evidence / missing proof:

- Claude found that the claimed source is not attacker-controlled

### CAND-0015: This variable is read, but may not have been written. It should be guarded by a check that the [call to sscanf](1) returns at least 4.

- Source: `containers/io/io_http.c:184`
- Sink: `containers/io/io_http.c:190`
- Detected by: `codeql`
- Origin: `codeql`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `containers/io/io_http.c:184` — `if (sscanf(status_line, "HTTP/%u.%u %u", &major_version, &minor_version, &status_code) != 3)`
- `containers/io/io_http.c:190` — `if (major_version != HTTP_MAJOR_VERSION || minor_version != HTTP_MINOR_VERSION)`

Counter-evidence / missing proof:

- Claude verification is missing

### CAND-0016: This variable is read, but may not have been written. It should be guarded by a check that the [call to sscanf](1) returns at least 4.

- Source: `containers/io/io_http.c:184`
- Sink: `containers/io/io_http.c:192`
- Detected by: `codeql`
- Origin: `codeql`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `containers/io/io_http.c:184` — `if (sscanf(status_line, "HTTP/%u.%u %u", &major_version, &minor_version, &status_code) != 3)`
- `containers/io/io_http.c:192` — `LOG_ERROR(NULL, "HTTP: Unexpected response HTTP version: %u.%u", major_version, minor_version);`

Counter-evidence / missing proof:

- Claude verification is missing

### CAND-0017: This variable is read, but may not have been written. It should be guarded by a check that the [call to sscanf](1) returns at least 5.

- Source: `containers/io/io_http.c:184`
- Sink: `containers/io/io_http.c:196`
- Detected by: `codeql`
- Origin: `codeql`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `containers/io/io_http.c:184` — `if (sscanf(status_line, "HTTP/%u.%u %u", &major_version, &minor_version, &status_code) != 3)`
- `containers/io/io_http.c:196` — `if (status_code != HTTP_STATUS_OK && status_code != HTTP_STATUS_PARTIAL_CONTENT)`

Counter-evidence / missing proof:

- Claude verification is missing

### CAND-0018: This variable is read, but may not have been written. It should be guarded by a check that the [call to sscanf](1) returns at least 3.

- Source: `containers/raw/raw_video_reader.c:194`
- Sink: `containers/raw/raw_video_reader.c:195`
- Detected by: `codeql`
- Origin: `codeql`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `containers/raw/raw_video_reader.c:194` — `if (module->non_standard && sscanf(module->option, "S%i", &value1) == 1)`
- `containers/raw/raw_video_reader.c:195` — `module->block_size = value1;`

Counter-evidence / missing proof:

- Claude verification is missing

### CAND-0019: This variable is read, but may not have been written. It should be guarded by a check that the [call to sscanf](1) returns at least 3.

- Source: `containers/raw/raw_video_reader.c:132`
- Sink: `containers/raw/raw_video_reader.c:133`
- Detected by: `codeql`
- Origin: `codeql`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `containers/raw/raw_video_reader.c:132` — `if (sscanf(module->option, "W%i", &value1) == 1)`
- `containers/raw/raw_video_reader.c:133` — `ctx->tracks[0]->format->type->video.width = value1;`

Counter-evidence / missing proof:

- Claude verification is missing

### CAND-0020: This variable is read, but may not have been written. It should be guarded by a check that the [call to sscanf](1) returns at least 4.

- Source: `containers/raw/raw_video_reader.c:138`
- Sink: `containers/raw/raw_video_reader.c:141`
- Detected by: `codeql`
- Origin: `codeql`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `containers/raw/raw_video_reader.c:138` — `else if (sscanf(module->option, "F%i:%i", &value1, &value2) == 2)`
- `containers/raw/raw_video_reader.c:141` — `ctx->tracks[0]->format->type->video.frame_rate_den = value2;`

Counter-evidence / missing proof:

- Claude verification is missing

### CAND-0021: This variable is read, but may not have been written. It should be guarded by a check that the [call to sscanf](1) returns at least 4.

- Source: `containers/rtsp/rtsp_reader.c:386`
- Sink: `containers/rtsp/rtsp_reader.c:392`
- Detected by: `codeql`
- Origin: `codeql`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `containers/rtsp/rtsp_reader.c:386` — `if (sscanf(status_line, "RTSP/%u.%u %u", &major_version, &minor_version, &status_code) != 3)`
- `containers/rtsp/rtsp_reader.c:392` — `if (major_version != RTSP_MAJOR_VERSION || minor_version != RTSP_MINOR_VERSION)`

Counter-evidence / missing proof:

- Claude verification is missing

### CAND-0022: This variable is read, but may not have been written. It should be guarded by a check that the [call to sscanf](1) returns at least 4.

- Source: `containers/rtsp/rtsp_reader.c:386`
- Sink: `containers/rtsp/rtsp_reader.c:394`
- Detected by: `codeql`
- Origin: `codeql`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `containers/rtsp/rtsp_reader.c:386` — `if (sscanf(status_line, "RTSP/%u.%u %u", &major_version, &minor_version, &status_code) != 3)`
- `containers/rtsp/rtsp_reader.c:394` — `LOG_ERROR(p_ctx, "RTSP: Unexpected response RTSP version: %u.%u", major_version, minor_version);`

Counter-evidence / missing proof:

- Claude verification is missing

### CAND-0023: This variable is read, but may not have been written. It should be guarded by a check that the [call to sscanf](1) returns at least 5.

- Source: `containers/rtsp/rtsp_reader.c:386`
- Sink: `containers/rtsp/rtsp_reader.c:398`
- Detected by: `codeql`
- Origin: `codeql`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `containers/rtsp/rtsp_reader.c:386` — `if (sscanf(status_line, "RTSP/%u.%u %u", &major_version, &minor_version, &status_code) != 3)`
- `containers/rtsp/rtsp_reader.c:398` — `if (status_code < RTSP_STATUS_OK || status_code >= RTSP_STATUS_MULTIPLE_CHOICES)`

Counter-evidence / missing proof:

- Claude verification is missing

### CAND-0024: This variable is read, but may not have been written. It should be guarded by a check that the [call to sscanf](1) returns at least 3.

- Source: `containers/simple/simple_reader.c:181`
- Sink: `containers/simple/simple_reader.c:184`
- Detected by: `codeql`
- Origin: `codeql`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `containers/simple/simple_reader.c:181` — `(char *)&fourcc, &width, &height)) > 0)`
- `containers/simple/simple_reader.c:184` — `track->format->codec = fourcc;`

Counter-evidence / missing proof:

- Claude verification is missing

### CAND-0025: This variable is read, but may not have been written. It should be guarded by a check that the [call to sscanf](1) returns at least 4.

- Source: `containers/simple/simple_reader.c:181`
- Sink: `containers/simple/simple_reader.c:185`
- Detected by: `codeql`
- Origin: `codeql`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `containers/simple/simple_reader.c:181` — `(char *)&fourcc, &width, &height)) > 0)`
- `containers/simple/simple_reader.c:185` — `if (matches > 1) track->format->type->video.width = width;`

Counter-evidence / missing proof:

- Claude verification is missing

### CAND-0026: This variable is read, but may not have been written. It should be guarded by a check that the [call to sscanf](1) returns at least 5.

- Source: `containers/simple/simple_reader.c:181`
- Sink: `containers/simple/simple_reader.c:186`
- Detected by: `codeql`
- Origin: `codeql`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `containers/simple/simple_reader.c:181` — `(char *)&fourcc, &width, &height)) > 0)`
- `containers/simple/simple_reader.c:186` — `if (matches > 2) track->format->type->video.height = height;`

Counter-evidence / missing proof:

- Claude verification is missing

### CAND-0027: Allocated memory (296 bytes) is not a multiple of the size of 'VC_CONTAINER_T' (96 bytes).

- Source: `containers/core/containers.c:151`
- Sink: `containers/core/containers.c:151`
- Detected by: `codeql`
- Origin: `codeql`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `containers/core/containers.c:151` — `p_ctx = malloc( sizeof(*p_ctx) + sizeof(*p_ctx->priv));`
- `containers/core/containers.c:151` — `p_ctx = malloc( sizeof(*p_ctx) + sizeof(*p_ctx->priv));`

Counter-evidence / missing proof:

- Claude verification is missing

### CAND-0028: Allocated memory (308 bytes) is not a multiple of the size of 'VC_CONTAINER_T' (96 bytes).

- Source: `containers/core/containers.c:63`
- Sink: `containers/core/containers.c:63`
- Detected by: `codeql`
- Origin: `codeql`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `containers/core/containers.c:63` — `p_ctx = malloc( sizeof(*p_ctx) + sizeof(*p_ctx->priv) + sizeof(*p_ctx->drm));`
- `containers/core/containers.c:63` — `p_ctx = malloc( sizeof(*p_ctx) + sizeof(*p_ctx->priv) + sizeof(*p_ctx->drm));`

Counter-evidence / missing proof:

- Claude verification is missing

### CAND-0029: Allocated memory (56 bytes) is not a multiple of the size of 'VC_CONTAINER_FILTER_T' (48 bytes).

- Source: `containers/core/containers_filters.c:110`
- Sink: `containers/core/containers_filters.c:110`
- Detected by: `codeql`
- Origin: `codeql`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `containers/core/containers_filters.c:110` — `p_ctx = malloc(sizeof(*p_ctx) + sizeof(*priv));`
- `containers/core/containers_filters.c:110` — `p_ctx = malloc(sizeof(*p_ctx) + sizeof(*priv));`

Counter-evidence / missing proof:

- Claude verification is missing

### CAND-0030: Allocated memory (232 bytes) is not a multiple of the size of 'VC_PACKETIZER_T' (40 bytes).

- Source: `containers/core/packetizers.c:79`
- Sink: `containers/core/packetizers.c:79`
- Detected by: `codeql`
- Origin: `codeql`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `containers/core/packetizers.c:79` — `p_ctx = malloc( sizeof(*p_ctx) + sizeof(*p_ctx->priv));`
- `containers/core/packetizers.c:79` — `p_ctx = malloc( sizeof(*p_ctx) + sizeof(*p_ctx->priv));`

Counter-evidence / missing proof:

- Claude verification is missing

### CAND-0031: Allocated memory (38 bytes) is not a multiple of the size of 'QSYNTH_SEGMENT_T' (24 bytes).

- Source: `containers/qsynth/qsynth_reader.c:222`
- Sink: `containers/qsynth/qsynth_reader.c:222`
- Detected by: `codeql`
- Origin: `codeql`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `containers/qsynth/qsynth_reader.c:222` — `if((*seg = malloc(sizeof(QSYNTH_SEGMENT_T) + HEADER_LENGTH)) == NULL)`
- `containers/qsynth/qsynth_reader.c:222` — `if((*seg = malloc(sizeof(QSYNTH_SEGMENT_T) + HEADER_LENGTH)) == NULL)`

Counter-evidence / missing proof:

- Claude verification is missing

### CAND-0032: The variable [size](1) may not be initialized at this access.

- Source: `containers/simple/simple_reader.c:369`
- Sink: `containers/simple/simple_reader.c:369`
- Detected by: `codeql`
- Origin: `codeql`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `containers/simple/simple_reader.c:369` — `state->data_size = state->data_left = size;`
- `containers/simple/simple_reader.c:369` — `state->data_size = state->data_left = size;`

Counter-evidence / missing proof:

- Claude verification is missing

### CAND-0033: The variable [flags](1) may not be initialized at this access.

- Source: `containers/simple/simple_reader.c:371`
- Sink: `containers/simple/simple_reader.c:371`
- Detected by: `codeql`
- Origin: `codeql`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `containers/simple/simple_reader.c:371` — `state->flags = simple_convert_packet_flags(ctx, track_num, flags);`
- `containers/simple/simple_reader.c:371` — `state->flags = simple_convert_packet_flags(ctx, track_num, flags);`

Counter-evidence / missing proof:

- Claude verification is missing

### CAND-0034: The variable [pts](1) may not be initialized at this access.

- Source: `containers/simple/simple_reader.c:372`
- Sink: `containers/simple/simple_reader.c:372`
- Detected by: `codeql`
- Origin: `codeql`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `containers/simple/simple_reader.c:372` — `state->pts = simple_convert_packet_pts(ctx, track_num, pts, flags);`
- `containers/simple/simple_reader.c:372` — `state->pts = simple_convert_packet_pts(ctx, track_num, pts, flags);`

Counter-evidence / missing proof:

- Claude verification is missing

### CAND-0035: This 'call to strcpy' with input from [string read by fread](1) may overflow the destination.

- Source: `helpers/dtoverlay/dtoverlay.c:2469`
- Sink: `helpers/dtoverlay/dtoverlay.c:1402`
- Detected by: `codeql`
- Origin: `codeql`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `helpers/dtoverlay/dtoverlay.c:2469` — `bytes_read = fread(fdt, 1, len, fp);`
- `helpers/dtoverlay/dtoverlay.c:2481` — `dtb = dtoverlay_import_fdt(fdt, max_size);`
- `helpers/dtoverlay/dtoverlay.c:2667` — `DTBLOB_T *dtoverlay_import_fdt(void *fdt, int buf_size)`
- `helpers/dtoverlay/dtoverlay.c:2699` — `dtb->fdt = fdt;`
- `helpers/dtoverlay/dtoverlay.c:2699` — `dtb->fdt = fdt;`
- `helpers/dtoverlay/dtoverlay.c:2700` — `dtb->max_phandle = 0; // Not a valid phandle`
- `helpers/dtoverlay/dtoverlay.c:2715` — `return dtb;`
- `helpers/dtoverlay/dtoverlay.c:2667` — `DTBLOB_T *dtoverlay_import_fdt(void *fdt, int buf_size)`
- `helpers/dtoverlay/dtoverlay.c:2481` — `dtb = dtoverlay_import_fdt(fdt, max_size);`
- `helpers/dtoverlay/dtoverlay.c:2481` — `dtb = dtoverlay_import_fdt(fdt, max_size);`
- `helpers/dtoverlay/dtoverlay.c:2485` — `dtb->fdt_is_malloced = 1;`
- `helpers/dtoverlay/dtoverlay.c:2502` — `return dtb;`
- `helpers/dtoverlay/dtoverlay.c:2431` — `DTBLOB_T *dtoverlay_load_dtb_from_fp(FILE *fp, int max_size)`
- `helpers/dtoverlay/dtoverlay.c:2516` — `return dtoverlay_load_dtb_from_fp(fp, max_size);`
- `helpers/dtoverlay/dtoverlay.c:2516` — `return dtoverlay_load_dtb_from_fp(fp, max_size);`
- `helpers/dtoverlay/dtoverlay.c:2512` — `DTBLOB_T *dtoverlay_load_dtb(const char *filename, int max_size)`
- `host_applications/linux/apps/dtoverlay/dtoverlay_main.c:520` — `overlay_dtb = dtoverlay_load_dtb(overlay_file, DTOVERLAY_PADDING(4096));`
- `host_applications/linux/apps/dtoverlay/dtoverlay_main.c:520` — `overlay_dtb = dtoverlay_load_dtb(overlay_file, DTOVERLAY_PADDING(4096));`
- `host_applications/linux/apps/dtoverlay/dtoverlay_main.c:555` — `err = dtoverlay_merge_overlay(NULL, overlay_dtb);`
- `helpers/dtoverlay/dtoverlay.c:1129` — `int dtoverlay_merge_overlay(DTBLOB_T *base_dtb, DTBLOB_T *overlay_dtb)`
- `helpers/dtoverlay/dtoverlay.c:1138` — `dtoverlay_filter_symbols(overlay_dtb);`
- `helpers/dtoverlay/dtoverlay.c:1354` — `int dtoverlay_filter_symbols(DTBLOB_T *dtb)`
- `helpers/dtoverlay/dtoverlay.c:1385` — `fdt_getprop_by_offset(dtb->fdt, prop_off, &name, NULL);`
- `helpers/dtoverlay/dtoverlay.c:1385` — `fdt_getprop_by_offset(dtb->fdt, prop_off, &name, NULL);`
- `opensrc/helpers/libfdt/fdt_ro.c:454` — `const void *fdt_getprop_by_offset(const void *fdt, int offset,`
- `opensrc/helpers/libfdt/fdt_ro.c:465` — `name = fdt_get_string(fdt, fdt32_ld(&prop->nameoff),`
- `opensrc/helpers/libfdt/fdt_ro.c:35` — `const char *fdt_get_string(const void *fdt, int stroffset, int *lenp)`
- `opensrc/helpers/libfdt/fdt_ro.c:72` — `s = (const char *)fdt + absoffset;`
- `opensrc/helpers/libfdt/fdt_ro.c:82` — `return s;`
- `opensrc/helpers/libfdt/fdt_ro.c:35` — `const char *fdt_get_string(const void *fdt, int stroffset, int *lenp)`
- `opensrc/helpers/libfdt/fdt_ro.c:465` — `name = fdt_get_string(fdt, fdt32_ld(&prop->nameoff),`
- `opensrc/helpers/libfdt/fdt_ro.c:465` — `name = fdt_get_string(fdt, fdt32_ld(&prop->nameoff),`
- `opensrc/helpers/libfdt/fdt_ro.c:472` — `*namep = name;`
- `opensrc/helpers/libfdt/fdt_ro.c:455` — `const char **namep, int *lenp)`
- `helpers/dtoverlay/dtoverlay.c:1385` — `fdt_getprop_by_offset(dtb->fdt, prop_off, &name, NULL);`
- `helpers/dtoverlay/dtoverlay.c:1402` — `strcpy(new_str->str, name);`
- `helpers/dtoverlay/dtoverlay.c:2469` — `bytes_read = fread(fdt, 1, len, fp);`
- `helpers/dtoverlay/dtoverlay.c:2481` — `dtb = dtoverlay_import_fdt(fdt, max_size);`
- `helpers/dtoverlay/dtoverlay.c:2667` — `DTBLOB_T *dtoverlay_import_fdt(void *fdt, int buf_size)`
- `helpers/dtoverlay/dtoverlay.c:2690` — `fdt_set_totalsize(fdt, buf_size);`
- `opensrc/helpers/libfdt/libfdt.h:254` — `fdt_set_hdr_(totalsize);`
- `opensrc/helpers/libfdt/libfdt.h:254` — `fdt_set_hdr_(totalsize);`
- `helpers/dtoverlay/dtoverlay.c:2690` — `fdt_set_totalsize(fdt, buf_size);`
- `helpers/dtoverlay/dtoverlay.c:2699` — `dtb->fdt = fdt;`
- `helpers/dtoverlay/dtoverlay.c:2699` — `dtb->fdt = fdt;`
- `helpers/dtoverlay/dtoverlay.c:2700` — `dtb->max_phandle = 0; // Not a valid phandle`
- `helpers/dtoverlay/dtoverlay.c:2711` — `dtb->max_phandle = phandle;`
- `helpers/dtoverlay/dtoverlay.c:2715` — `return dtb;`
- `helpers/dtoverlay/dtoverlay.c:2667` — `DTBLOB_T *dtoverlay_import_fdt(void *fdt, int buf_size)`
- `helpers/dtoverlay/dtoverlay.c:2481` — `dtb = dtoverlay_import_fdt(fdt, max_size);`
- `helpers/dtoverlay/dtoverlay.c:2481` — `dtb = dtoverlay_import_fdt(fdt, max_size);`
- `helpers/dtoverlay/dtoverlay.c:2485` — `dtb->fdt_is_malloced = 1;`
- `helpers/dtoverlay/dtoverlay.c:2490` — `dtb->trailer_len = len - dtb_len;`
- `helpers/dtoverlay/dtoverlay.c:2491` — `dtb->trailer = malloc(dtb->trailer_len);`
- `helpers/dtoverlay/dtoverlay.c:2497` — `dtb->trailer_is_malloced = 1;`
- `helpers/dtoverlay/dtoverlay.c:2502` — `return dtb;`
- `helpers/dtoverlay/dtoverlay.c:2431` — `DTBLOB_T *dtoverlay_load_dtb_from_fp(FILE *fp, int max_size)`
- `helpers/dtoverlay/dtoverlay.c:2516` — `return dtoverlay_load_dtb_from_fp(fp, max_size);`
- `helpers/dtoverlay/dtoverlay.c:2516` — `return dtoverlay_load_dtb_from_fp(fp, max_size);`
- `helpers/dtoverlay/dtoverlay.c:2512` — `DTBLOB_T *dtoverlay_load_dtb(const char *filename, int max_size)`
- `host_applications/linux/apps/dtoverlay/dtoverlay_main.c:520` — `overlay_dtb = dtoverlay_load_dtb(overlay_file, DTOVERLAY_PADDING(4096));`
- `host_applications/linux/apps/dtoverlay/dtoverlay_main.c:520` — `overlay_dtb = dtoverlay_load_dtb(overlay_file, DTOVERLAY_PADDING(4096));`
- `host_applications/linux/apps/dtoverlay/dtoverlay_main.c:537` — `err = apply_parameter(overlay_dtb, override, is_dtparam,`
- `host_applications/linux/apps/dtoverlay/dtoverlay_main.c:413` — `static int apply_parameter(DTBLOB_T *overlay_dtb, const char *arg, int is_dtparam,`
- `host_applications/linux/apps/dtoverlay/dtoverlay_main.c:413` — `static int apply_parameter(DTBLOB_T *overlay_dtb, const char *arg, int is_dtparam,`
- `host_applications/linux/apps/dtoverlay/dtoverlay_main.c:537` — `err = apply_parameter(overlay_dtb, override, is_dtparam,`
- `host_applications/linux/apps/dtoverlay/dtoverlay_main.c:555` — `err = dtoverlay_merge_overlay(NULL, overlay_dtb);`
- `helpers/dtoverlay/dtoverlay.c:1129` — `int dtoverlay_merge_overlay(DTBLOB_T *base_dtb, DTBLOB_T *overlay_dtb)`
- `helpers/dtoverlay/dtoverlay.c:1138` — `dtoverlay_filter_symbols(overlay_dtb);`
- `helpers/dtoverlay/dtoverlay.c:1354` — `int dtoverlay_filter_symbols(DTBLOB_T *dtb)`
- `helpers/dtoverlay/dtoverlay.c:1367` — `symbols_off = dtoverlay_find_node(dtb, "/__symbols__", 0);`
- `helpers/dtoverlay/dtoverlay.c:216` — `int dtoverlay_find_node(DTBLOB_T *dtb, const char *node_path, int path_len)`
- `helpers/dtoverlay/dtoverlay.c:216` — `int dtoverlay_find_node(DTBLOB_T *dtb, const char *node_path, int path_len)`
- `helpers/dtoverlay/dtoverlay.c:1367` — `symbols_off = dtoverlay_find_node(dtb, "/__symbols__", 0);`
- `helpers/dtoverlay/dtoverlay.c:1385` — `fdt_getprop_by_offset(dtb->fdt, prop_off, &name, NULL);`
- `helpers/dtoverlay/dtoverlay.c:1385` — `fdt_getprop_by_offset(dtb->fdt, prop_off, &name, NULL);`
- `helpers/dtoverlay/dtoverlay.c:1385` — `fdt_getprop_by_offset(dtb->fdt, prop_off, &name, NULL);`
- `opensrc/helpers/libfdt/fdt_ro.c:454` — `const void *fdt_getprop_by_offset(const void *fdt, int offset,`
- `opensrc/helpers/libfdt/fdt_ro.c:465` — `name = fdt_get_string(fdt, fdt32_ld(&prop->nameoff),`
- `opensrc/helpers/libfdt/fdt_ro.c:35` — `const char *fdt_get_string(const void *fdt, int stroffset, int *lenp)`
- `opensrc/helpers/libfdt/fdt_ro.c:72` — `s = (const char *)fdt + absoffset;`
- `opensrc/helpers/libfdt/fdt_ro.c:82` — `return s;`
- `opensrc/helpers/libfdt/fdt_ro.c:35` — `const char *fdt_get_string(const void *fdt, int stroffset, int *lenp)`
- `opensrc/helpers/libfdt/fdt_ro.c:465` — `name = fdt_get_string(fdt, fdt32_ld(&prop->nameoff),`
- `opensrc/helpers/libfdt/fdt_ro.c:465` — `name = fdt_get_string(fdt, fdt32_ld(&prop->nameoff),`
- `opensrc/helpers/libfdt/fdt_ro.c:472` — `*namep = name;`
- `opensrc/helpers/libfdt/fdt_ro.c:455` — `const char **namep, int *lenp)`
- `helpers/dtoverlay/dtoverlay.c:1385` — `fdt_getprop_by_offset(dtb->fdt, prop_off, &name, NULL);`
- `helpers/dtoverlay/dtoverlay.c:1402` — `strcpy(new_str->str, name);`
- `helpers/dtoverlay/dtoverlay.c:2469` — `bytes_read = fread(fdt, 1, len, fp);`
- `helpers/dtoverlay/dtoverlay.c:2481` — `dtb = dtoverlay_import_fdt(fdt, max_size);`
- `helpers/dtoverlay/dtoverlay.c:2667` — `DTBLOB_T *dtoverlay_import_fdt(void *fdt, int buf_size)`
- `helpers/dtoverlay/dtoverlay.c:2699` — `dtb->fdt = fdt;`
- `helpers/dtoverlay/dtoverlay.c:2699` — `dtb->fdt = fdt;`
- `helpers/dtoverlay/dtoverlay.c:2700` — `dtb->max_phandle = 0; // Not a valid phandle`
- `helpers/dtoverlay/dtoverlay.c:2715` — `return dtb;`
- `helpers/dtoverlay/dtoverlay.c:2667` — `DTBLOB_T *dtoverlay_import_fdt(void *fdt, int buf_size)`
- `helpers/dtoverlay/dtoverlay.c:2481` — `dtb = dtoverlay_import_fdt(fdt, max_size);`
- `helpers/dtoverlay/dtoverlay.c:2481` — `dtb = dtoverlay_import_fdt(fdt, max_size);`
- `helpers/dtoverlay/dtoverlay.c:2485` — `dtb->fdt_is_malloced = 1;`
- `helpers/dtoverlay/dtoverlay.c:2502` — `return dtb;`
- `helpers/dtoverlay/dtoverlay.c:2431` — `DTBLOB_T *dtoverlay_load_dtb_from_fp(FILE *fp, int max_size)`
- `helpers/dtoverlay/dtoverlay.c:2516` — `return dtoverlay_load_dtb_from_fp(fp, max_size);`
- `helpers/dtoverlay/dtoverlay.c:2516` — `return dtoverlay_load_dtb_from_fp(fp, max_size);`
- `helpers/dtoverlay/dtoverlay.c:2512` — `DTBLOB_T *dtoverlay_load_dtb(const char *filename, int max_size)`
- `host_applications/linux/apps/dtoverlay/dtoverlay_main.c:520` — `overlay_dtb = dtoverlay_load_dtb(overlay_file, DTOVERLAY_PADDING(4096));`
- `host_applications/linux/apps/dtoverlay/dtoverlay_main.c:520` — `overlay_dtb = dtoverlay_load_dtb(overlay_file, DTOVERLAY_PADDING(4096));`
- `host_applications/linux/apps/dtoverlay/dtoverlay_main.c:548` — `err = apply_parameter(overlay_dtb, argv[i], is_dtparam,`
- `host_applications/linux/apps/dtoverlay/dtoverlay_main.c:413` — `static int apply_parameter(DTBLOB_T *overlay_dtb, const char *arg, int is_dtparam,`
- `host_applications/linux/apps/dtoverlay/dtoverlay_main.c:436` — `override = dtoverlay_find_override(overlay_dtb, param, &override_len);`
- `helpers/dtoverlay/dtoverlay.c:1446` — `const char *dtoverlay_find_override(DTBLOB_T *dtb, const char *override_name,`
- `helpers/dtoverlay/dtoverlay.c:1446` — `const char *dtoverlay_find_override(DTBLOB_T *dtb, const char *override_name,`
- `host_applications/linux/apps/dtoverlay/dtoverlay_main.c:436` — `override = dtoverlay_find_override(overlay_dtb, param, &override_len);`
- `host_applications/linux/apps/dtoverlay/dtoverlay_main.c:413` — `static int apply_parameter(DTBLOB_T *overlay_dtb, const char *arg, int is_dtparam,`
- `host_applications/linux/apps/dtoverlay/dtoverlay_main.c:548` — `err = apply_parameter(overlay_dtb, argv[i], is_dtparam,`
- `host_applications/linux/apps/dtoverlay/dtoverlay_main.c:555` — `err = dtoverlay_merge_overlay(NULL, overlay_dtb);`
- `helpers/dtoverlay/dtoverlay.c:1129` — `int dtoverlay_merge_overlay(DTBLOB_T *base_dtb, DTBLOB_T *overlay_dtb)`
- `helpers/dtoverlay/dtoverlay.c:1138` — `dtoverlay_filter_symbols(overlay_dtb);`
- `helpers/dtoverlay/dtoverlay.c:1354` — `int dtoverlay_filter_symbols(DTBLOB_T *dtb)`
- `helpers/dtoverlay/dtoverlay.c:1385` — `fdt_getprop_by_offset(dtb->fdt, prop_off, &name, NULL);`
- `helpers/dtoverlay/dtoverlay.c:1385` — `fdt_getprop_by_offset(dtb->fdt, prop_off, &name, NULL);`
- `opensrc/helpers/libfdt/fdt_ro.c:454` — `const void *fdt_getprop_by_offset(const void *fdt, int offset,`
- `opensrc/helpers/libfdt/fdt_ro.c:465` — `name = fdt_get_string(fdt, fdt32_ld(&prop->nameoff),`
- `opensrc/helpers/libfdt/fdt_ro.c:35` — `const char *fdt_get_string(const void *fdt, int stroffset, int *lenp)`
- `opensrc/helpers/libfdt/fdt_ro.c:72` — `s = (const char *)fdt + absoffset;`
- `opensrc/helpers/libfdt/fdt_ro.c:82` — `return s;`
- `opensrc/helpers/libfdt/fdt_ro.c:35` — `const char *fdt_get_string(const void *fdt, int stroffset, int *lenp)`
- `opensrc/helpers/libfdt/fdt_ro.c:465` — `name = fdt_get_string(fdt, fdt32_ld(&prop->nameoff),`
- `opensrc/helpers/libfdt/fdt_ro.c:465` — `name = fdt_get_string(fdt, fdt32_ld(&prop->nameoff),`
- `opensrc/helpers/libfdt/fdt_ro.c:472` — `*namep = name;`
- `opensrc/helpers/libfdt/fdt_ro.c:455` — `const char **namep, int *lenp)`
- `helpers/dtoverlay/dtoverlay.c:1385` — `fdt_getprop_by_offset(dtb->fdt, prop_off, &name, NULL);`
- `helpers/dtoverlay/dtoverlay.c:1402` — `strcpy(new_str->str, name);`

Counter-evidence / missing proof:

- Claude verification is missing

### CAND-0036: This 'sscanf string argument' with input from [string read by fread](1) may overflow the destination.
This 'sscanf string argument' with input from [string read by fread](2) may overflow the destination.

- Source: `host_applications/linux/apps/hello_pi/hello_teapot/models.c:222`
- Sink: `host_applications/linux/apps/hello_pi/hello_teapot/models.c:243`
- Detected by: `codeql`
- Origin: `codeql`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `host_applications/linux/apps/hello_pi/hello_teapot/models.c:222` — `valid = fread(line, 1, sizeof(line)-1, fp);`
- `host_applications/linux/apps/hello_pi/hello_teapot/models.c:234` — `s = line;`
- `host_applications/linux/apps/hello_pi/hello_teapot/models.c:243` — `if (sscanf(s, "usemtl %s", /*MAX_MATERIAL_NAME-1, */model->material[m->num_materials].name) == 1) {`
- `host_applications/linux/apps/hello_pi/hello_teapot/models.c:222` — `valid = fread(line, 1, sizeof(line)-1, fp);`
- `host_applications/linux/apps/hello_pi/hello_teapot/models.c:225` — `char *s, *end = line;`
- `host_applications/linux/apps/hello_pi/hello_teapot/models.c:229` — `*end++ = 0;`
- `host_applications/linux/apps/hello_pi/hello_teapot/models.c:229` — `*end++ = 0;`
- `host_applications/linux/apps/hello_pi/hello_teapot/models.c:234` — `s = line;`
- `host_applications/linux/apps/hello_pi/hello_teapot/models.c:236` — `if (s[strlen(s)-1] == 10) s[strlen(s)-1]=0;`
- `host_applications/linux/apps/hello_pi/hello_teapot/models.c:243` — `if (sscanf(s, "usemtl %s", /*MAX_MATERIAL_NAME-1, */model->material[m->num_materials].name) == 1) {`
- `host_applications/linux/apps/hello_pi/hello_teapot/models.c:314` — `valid += fread(line+valid, 1, sizeof(line)-1-valid, fp);`
- `host_applications/linux/apps/hello_pi/hello_teapot/models.c:234` — `s = line;`
- `host_applications/linux/apps/hello_pi/hello_teapot/models.c:243` — `if (sscanf(s, "usemtl %s", /*MAX_MATERIAL_NAME-1, */model->material[m->num_materials].name) == 1) {`
- `host_applications/linux/apps/hello_pi/hello_teapot/models.c:314` — `valid += fread(line+valid, 1, sizeof(line)-1-valid, fp);`
- `host_applications/linux/apps/hello_pi/hello_teapot/models.c:225` — `char *s, *end = line;`
- `host_applications/linux/apps/hello_pi/hello_teapot/models.c:229` — `*end++ = 0;`
- `host_applications/linux/apps/hello_pi/hello_teapot/models.c:229` — `*end++ = 0;`
- `host_applications/linux/apps/hello_pi/hello_teapot/models.c:234` — `s = line;`
- `host_applications/linux/apps/hello_pi/hello_teapot/models.c:236` — `if (s[strlen(s)-1] == 10) s[strlen(s)-1]=0;`
- `host_applications/linux/apps/hello_pi/hello_teapot/models.c:243` — `if (sscanf(s, "usemtl %s", /*MAX_MATERIAL_NAME-1, */model->material[m->num_materials].name) == 1) {`

Counter-evidence / missing proof:

- Claude verification is missing

### CAND-0037: This 'sscanf string argument' with input from [string read by fread](1) may overflow the destination.
This 'sscanf string argument' with input from [string read by fread](2) may overflow the destination.

- Source: `host_applications/linux/apps/raspicam/gl_scenes/models.c:228`
- Sink: `host_applications/linux/apps/raspicam/gl_scenes/models.c:249`
- Detected by: `codeql`
- Origin: `codeql`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `host_applications/linux/apps/raspicam/gl_scenes/models.c:228` — `valid = fread(line, 1, sizeof(line)-1, fp);`
- `host_applications/linux/apps/raspicam/gl_scenes/models.c:240` — `s = line;`
- `host_applications/linux/apps/raspicam/gl_scenes/models.c:249` — `if (sscanf(s, "usemtl %s", /*MAX_MATERIAL_NAME-1, */model->material[m->num_materials].name) == 1) {`
- `host_applications/linux/apps/raspicam/gl_scenes/models.c:228` — `valid = fread(line, 1, sizeof(line)-1, fp);`
- `host_applications/linux/apps/raspicam/gl_scenes/models.c:231` — `char *s, *end = line;`
- `host_applications/linux/apps/raspicam/gl_scenes/models.c:235` — `*end++ = 0;`
- `host_applications/linux/apps/raspicam/gl_scenes/models.c:235` — `*end++ = 0;`
- `host_applications/linux/apps/raspicam/gl_scenes/models.c:240` — `s = line;`
- `host_applications/linux/apps/raspicam/gl_scenes/models.c:242` — `if (s[strlen(s)-1] == 10) s[strlen(s)-1]=0;`
- `host_applications/linux/apps/raspicam/gl_scenes/models.c:249` — `if (sscanf(s, "usemtl %s", /*MAX_MATERIAL_NAME-1, */model->material[m->num_materials].name) == 1) {`
- `host_applications/linux/apps/raspicam/gl_scenes/models.c:320` — `valid += fread(line+valid, 1, sizeof(line)-1-valid, fp);`
- `host_applications/linux/apps/raspicam/gl_scenes/models.c:240` — `s = line;`
- `host_applications/linux/apps/raspicam/gl_scenes/models.c:249` — `if (sscanf(s, "usemtl %s", /*MAX_MATERIAL_NAME-1, */model->material[m->num_materials].name) == 1) {`
- `host_applications/linux/apps/raspicam/gl_scenes/models.c:320` — `valid += fread(line+valid, 1, sizeof(line)-1-valid, fp);`
- `host_applications/linux/apps/raspicam/gl_scenes/models.c:231` — `char *s, *end = line;`
- `host_applications/linux/apps/raspicam/gl_scenes/models.c:235` — `*end++ = 0;`
- `host_applications/linux/apps/raspicam/gl_scenes/models.c:235` — `*end++ = 0;`
- `host_applications/linux/apps/raspicam/gl_scenes/models.c:240` — `s = line;`
- `host_applications/linux/apps/raspicam/gl_scenes/models.c:242` — `if (s[strlen(s)-1] == 10) s[strlen(s)-1]=0;`
- `host_applications/linux/apps/raspicam/gl_scenes/models.c:249` — `if (sscanf(s, "usemtl %s", /*MAX_MATERIAL_NAME-1, */model->material[m->num_materials].name) == 1) {`

Counter-evidence / missing proof:

- Claude verification is missing

### CAND-0038: This allocation size is derived from [user input (string read by fread)](1) and could allocate arbitrary amounts of memory.
This allocation size is derived from [user input (string read by fread)](2) and could allocate arbitrary amounts of memory.

- Source: `host_applications/linux/apps/raspicam/tga.c:77`
- Sink: `host_applications/linux/apps/raspicam/tga.c:98`
- Detected by: `codeql`
- Origin: `codeql`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `host_applications/linux/apps/raspicam/tga.c:77` — `TGA_READ(fp, header->image_info.width);`
- `host_applications/linux/apps/raspicam/tga.c:77` — `TGA_READ(fp, header->image_info.width);`
- `host_applications/linux/apps/raspicam/tga.c:77` — `TGA_READ(fp, header->image_info.width);`
- `host_applications/linux/apps/raspicam/tga.c:68` — `static int read_header(FILE *fp, struct tga_header *header) {`
- `host_applications/linux/apps/raspicam/tga.c:92` — `if(read_header(fp, header) == 0) {`
- `host_applications/linux/apps/raspicam/tga.c:96` — `int buflen = header->image_info.width *`
- `host_applications/linux/apps/raspicam/tga.c:96` — `int buflen = header->image_info.width *`
- `host_applications/linux/apps/raspicam/tga.c:96` — `int buflen = header->image_info.width *`
- `host_applications/linux/apps/raspicam/tga.c:98` — `image = malloc(buflen);`
- `host_applications/linux/apps/raspicam/tga.c:77` — `TGA_READ(fp, header->image_info.width);`
- `host_applications/linux/apps/raspicam/tga.c:77` — `TGA_READ(fp, header->image_info.width);`
- `host_applications/linux/apps/raspicam/tga.c:77` — `TGA_READ(fp, header->image_info.width);`
- `host_applications/linux/apps/raspicam/tga.c:68` — `static int read_header(FILE *fp, struct tga_header *header) {`
- `host_applications/linux/apps/raspicam/tga.c:92` — `if(read_header(fp, header) == 0) {`
- `host_applications/linux/apps/raspicam/tga.c:96` — `int buflen = header->image_info.width *`
- `host_applications/linux/apps/raspicam/tga.c:96` — `int buflen = header->image_info.width *`
- `host_applications/linux/apps/raspicam/tga.c:96` — `int buflen = header->image_info.width *`
- `host_applications/linux/apps/raspicam/tga.c:98` — `image = malloc(buflen);`
- `host_applications/linux/apps/raspicam/tga.c:78` — `TGA_READ(fp, header->image_info.height);`
- `host_applications/linux/apps/raspicam/tga.c:78` — `TGA_READ(fp, header->image_info.height);`
- `host_applications/linux/apps/raspicam/tga.c:78` — `TGA_READ(fp, header->image_info.height);`
- `host_applications/linux/apps/raspicam/tga.c:68` — `static int read_header(FILE *fp, struct tga_header *header) {`
- `host_applications/linux/apps/raspicam/tga.c:92` — `if(read_header(fp, header) == 0) {`
- `host_applications/linux/apps/raspicam/tga.c:97` — `header->image_info.height * (header->image_info.bpp / 8);`
- `host_applications/linux/apps/raspicam/tga.c:97` — `header->image_info.height * (header->image_info.bpp / 8);`
- `host_applications/linux/apps/raspicam/tga.c:96` — `int buflen = header->image_info.width *`
- `host_applications/linux/apps/raspicam/tga.c:98` — `image = malloc(buflen);`
- `host_applications/linux/apps/raspicam/tga.c:78` — `TGA_READ(fp, header->image_info.height);`
- `host_applications/linux/apps/raspicam/tga.c:78` — `TGA_READ(fp, header->image_info.height);`
- `host_applications/linux/apps/raspicam/tga.c:78` — `TGA_READ(fp, header->image_info.height);`
- `host_applications/linux/apps/raspicam/tga.c:68` — `static int read_header(FILE *fp, struct tga_header *header) {`
- `host_applications/linux/apps/raspicam/tga.c:92` — `if(read_header(fp, header) == 0) {`
- `host_applications/linux/apps/raspicam/tga.c:97` — `header->image_info.height * (header->image_info.bpp / 8);`
- `host_applications/linux/apps/raspicam/tga.c:97` — `header->image_info.height * (header->image_info.bpp / 8);`
- `host_applications/linux/apps/raspicam/tga.c:96` — `int buflen = header->image_info.width *`
- `host_applications/linux/apps/raspicam/tga.c:98` — `image = malloc(buflen);`

Counter-evidence / missing proof:

- Claude verification is missing

### CAND-0039: This pointer might have type [unsigned int](1) (size 4), but this pointer arithmetic is done with type unsigned short * (size 2).

- Source: `host_applications/linux/apps/hello_pi/hello_teapot/models.c:413`
- Sink: `host_applications/linux/apps/hello_pi/hello_teapot/models.c:413`
- Detected by: `codeql`
- Origin: `codeql`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `host_applications/linux/apps/hello_pi/hello_teapot/models.c:413` — `deindex(temp, qv, qf+3*offset+0, 3, mat->numverts);`
- `host_applications/linux/apps/hello_pi/hello_teapot/models.c:413` — `deindex(temp, qv, qf+3*offset+0, 3, mat->numverts);`

Counter-evidence / missing proof:

- Claude verification is missing

### CAND-0040: This pointer might have type [unsigned int](1) (size 4), but this pointer arithmetic is done with type unsigned short * (size 2).

- Source: `host_applications/linux/apps/hello_pi/hello_teapot/models.c:416`
- Sink: `host_applications/linux/apps/hello_pi/hello_teapot/models.c:416`
- Detected by: `codeql`
- Origin: `codeql`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `host_applications/linux/apps/hello_pi/hello_teapot/models.c:416` — `deindex(temp, qt, qf+3*offset+1, 2, mat->numverts);`
- `host_applications/linux/apps/hello_pi/hello_teapot/models.c:416` — `deindex(temp, qt, qf+3*offset+1, 2, mat->numverts);`

Counter-evidence / missing proof:

- Claude verification is missing

### CAND-0041: This pointer might have type [unsigned int](1) (size 4), but this pointer arithmetic is done with type unsigned short * (size 2).

- Source: `host_applications/linux/apps/hello_pi/hello_teapot/models.c:419`
- Sink: `host_applications/linux/apps/hello_pi/hello_teapot/models.c:419`
- Detected by: `codeql`
- Origin: `codeql`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `host_applications/linux/apps/hello_pi/hello_teapot/models.c:419` — `deindex(temp, qn, qf+3*offset+2, 3, mat->numverts);`
- `host_applications/linux/apps/hello_pi/hello_teapot/models.c:419` — `deindex(temp, qn, qf+3*offset+2, 3, mat->numverts);`

Counter-evidence / missing proof:

- Claude verification is missing

### CAND-0042: This pointer might have type [unsigned int](1) (size 4), but this pointer arithmetic is done with type unsigned short * (size 2).

- Source: `host_applications/linux/apps/raspicam/gl_scenes/models.c:419`
- Sink: `host_applications/linux/apps/raspicam/gl_scenes/models.c:419`
- Detected by: `codeql`
- Origin: `codeql`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `host_applications/linux/apps/raspicam/gl_scenes/models.c:419` — `deindex(temp, qv, qf+3*offset+0, 3, mat->numverts);`
- `host_applications/linux/apps/raspicam/gl_scenes/models.c:419` — `deindex(temp, qv, qf+3*offset+0, 3, mat->numverts);`

Counter-evidence / missing proof:

- Claude verification is missing

### CAND-0043: This pointer might have type [unsigned int](1) (size 4), but this pointer arithmetic is done with type unsigned short * (size 2).

- Source: `host_applications/linux/apps/raspicam/gl_scenes/models.c:422`
- Sink: `host_applications/linux/apps/raspicam/gl_scenes/models.c:422`
- Detected by: `codeql`
- Origin: `codeql`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `host_applications/linux/apps/raspicam/gl_scenes/models.c:422` — `deindex(temp, qt, qf+3*offset+1, 2, mat->numverts);`
- `host_applications/linux/apps/raspicam/gl_scenes/models.c:422` — `deindex(temp, qt, qf+3*offset+1, 2, mat->numverts);`

Counter-evidence / missing proof:

- Claude verification is missing

### CAND-0044: This pointer might have type [unsigned int](1) (size 4), but this pointer arithmetic is done with type unsigned short * (size 2).

- Source: `host_applications/linux/apps/raspicam/gl_scenes/models.c:425`
- Sink: `host_applications/linux/apps/raspicam/gl_scenes/models.c:425`
- Detected by: `codeql`
- Origin: `codeql`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `host_applications/linux/apps/raspicam/gl_scenes/models.c:425` — `deindex(temp, qn, qf+3*offset+2, 3, mat->numverts);`
- `host_applications/linux/apps/raspicam/gl_scenes/models.c:425` — `deindex(temp, qn, qf+3*offset+2, 3, mat->numverts);`

Counter-evidence / missing proof:

- Claude verification is missing

### CAND-0045: This allocation cannot return null. [This check](1) is unnecessary.

- Source: `interface/mmal/components/android_media_codec.cpp:772`
- Sink: `interface/mmal/components/android_media_codec.cpp:772`
- Detected by: `codeql`
- Origin: `codeql`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `interface/mmal/components/android_media_codec.cpp:772` — `component->priv->module = module = new MMAL_COMPONENT_MODULE_T;`
- `interface/mmal/components/android_media_codec.cpp:772` — `component->priv->module = module = new MMAL_COMPONENT_MODULE_T;`

Counter-evidence / missing proof:

- Claude verification is missing

### CAND-0046: Call to 'localtime' is potentially dangerous.

- Source: `host_applications/linux/apps/raspicam/RaspiGPS.c:205`
- Sink: `host_applications/linux/apps/raspicam/RaspiGPS.c:205`
- Detected by: `codeql`
- Origin: `codeql`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `host_applications/linux/apps/raspicam/RaspiGPS.c:205` — `timeinfo = localtime(&rawtime);`
- `host_applications/linux/apps/raspicam/RaspiGPS.c:205` — `timeinfo = localtime(&rawtime);`

Counter-evidence / missing proof:

- Claude verification is missing

### CAND-0047: Call to 'localtime' is potentially dangerous.

- Source: `host_applications/linux/apps/raspicam/RaspiStill.c:1823`
- Sink: `host_applications/linux/apps/raspicam/RaspiStill.c:1823`
- Detected by: `codeql`
- Origin: `codeql`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `host_applications/linux/apps/raspicam/RaspiStill.c:1823` — `timeinfo = localtime(&rawtime);`
- `host_applications/linux/apps/raspicam/RaspiStill.c:1823` — `timeinfo = localtime(&rawtime);`

Counter-evidence / missing proof:

- Claude verification is missing

### CAND-0048: Call to 'localtime' is potentially dangerous.

- Source: `host_applications/linux/apps/raspicam/RaspiStill.c:1220`
- Sink: `host_applications/linux/apps/raspicam/RaspiStill.c:1220`
- Detected by: `codeql`
- Origin: `codeql`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `host_applications/linux/apps/raspicam/RaspiStill.c:1220` — `timeinfo = localtime(&rawtime);`
- `host_applications/linux/apps/raspicam/RaspiStill.c:1220` — `timeinfo = localtime(&rawtime);`

Counter-evidence / missing proof:

- Claude verification is missing

### CAND-0049: Call to 'localtime' is potentially dangerous.

- Source: `host_applications/linux/apps/raspicam/RaspiStill.c:1267`
- Sink: `host_applications/linux/apps/raspicam/RaspiStill.c:1267`
- Detected by: `codeql`
- Origin: `codeql`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `host_applications/linux/apps/raspicam/RaspiStill.c:1267` — `timeinfo = localtime(&rawtime);`
- `host_applications/linux/apps/raspicam/RaspiStill.c:1267` — `timeinfo = localtime(&rawtime);`

Counter-evidence / missing proof:

- Claude verification is missing

### CAND-0050: Call to 'localtime' is potentially dangerous.

- Source: `host_applications/linux/apps/raspicam/RaspiVid.c:997`
- Sink: `host_applications/linux/apps/raspicam/RaspiVid.c:997`
- Detected by: `codeql`
- Origin: `codeql`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `host_applications/linux/apps/raspicam/RaspiVid.c:997` — `struct tm *tm = localtime(&t);`
- `host_applications/linux/apps/raspicam/RaspiVid.c:997` — `struct tm *tm = localtime(&t);`

Counter-evidence / missing proof:

- Claude verification is missing

### CAND-0051: A file may be created here with mode 0666, which would make it world-writable.

- Source: `interface/vcos/pthreads/vcos_pthreads.c:331`
- Sink: `interface/vcos/pthreads/vcos_pthreads.c:331`
- Detected by: `codeql`
- Origin: `codeql`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `interface/vcos/pthreads/vcos_pthreads.c:331` — `log_fhandle = fopen(log_fname, "w");`
- `interface/vcos/pthreads/vcos_pthreads.c:331` — `log_fhandle = fopen(log_fname, "w");`

Counter-evidence / missing proof:

- Claude verification is missing

### CAND-0052: raspipreview_parse_cmdline returns 0 consumed-parameters on failed numeric parse for recognized options, violating its own contract and breaking caller argv synchronization

- Source: `host_applications/linux/apps/raspicam/RaspiPreview.c:270`
- Sink: `host_applications/linux/apps/raspicam/RaspiPreview.c:290`
- Detected by: `parser_protocol_gap`
- Origin: `llm_gap`
- Local evidence valid: `False`
- Claude verdict: `missing`; confidence `0`
- Final gate: `reject`

Evidence:

- `host_applications/linux/apps/raspicam/RaspiPreview.c:227` — `int raspipreview_parse_cmdline(RASPIPREVIEW_PARAMETERS *params, const char *arg1, const char *arg2)`
- `host_applications/linux/apps/raspicam/RaspiPreview.c:229` — `int command_id, used = 0, num_parameters;`
- `host_applications/linux/apps/raspicam/RaspiPreview.c:270` — `case CommandOpacity: // Define preview window opacity
      if (sscanf(arg2, "%u", &params->opacity) != 1)
         params->opacity = 255;
      else
         used = 2;
      break;`
- `host_applications/linux/apps/raspicam/RaspiPreview.c:282` — `case CommandDisplayNum:
      if (sscanf(arg2, "%d", &params->display_num) != 1)
         params->display_num = -1;
      else
         used = 2;
      break;`
- `host_applications/linux/apps/raspicam/RaspiPreview.c:225` — `* @return How many parameters were used, 0,1,2`
- `host_applications/linux/apps/raspicam/RaspiPreview.c:263` — `case CommandFullScreen: // Want full screen preview mode (overrides display rect)
      params->wantPreview = 1;
      params->wantFullScreenPreview = 1;

      used = 1;
      break;`
- `host_applications/linux/apps/raspicam/RaspiPreview.c:290` — `return used;`

Counter-evidence / missing proof:

- evidence excerpt mismatch: host_applications/linux/apps/raspicam/RaspiPreview.c:270
- evidence excerpt mismatch: host_applications/linux/apps/raspicam/RaspiPreview.c:282
- evidence excerpt mismatch: host_applications/linux/apps/raspicam/RaspiPreview.c:263

### CAND-0053: AVIF_TRUSTCKTYPE trust flag inconsistently enforced when granting DATA_HAS_KEYFRAME_FLAG capability

- Source: `containers/avi/avi_reader.c:1378`
- Sink: `containers/avi/avi_reader.c:1476`
- Detected by: `state_authorization_gap`
- Origin: `llm_gap`
- Local evidence valid: `True`
- Claude verdict: `needs_more_context`; confidence `0.25`
- Final gate: `reject`

Evidence:

- `containers/avi/avi_reader.c:1460` — `if (flags & AVIF_TRUSTCKTYPE)
            p_ctx->capabilities |= VC_CONTAINER_CAPS_DATA_HAS_KEYFRAME_FLAG;`
- `containers/avi/avi_reader.c:1475` — `p_ctx->capabilities |= VC_CONTAINER_CAPS_HAS_INDEX;
            p_ctx->capabilities |= VC_CONTAINER_CAPS_DATA_HAS_KEYFRAME_FLAG;`

Counter-evidence / missing proof:

- Claude found that the claimed sink is not security-sensitive

### CAND-0054: avih chunk declared size never validated against fixed 56-byte field consumption (parser desync)

- Source: `containers/avi/avi_reader.c:1367`
- Sink: `containers/avi/avi_reader.c:1388`
- Detected by: `parser_protocol_gap`
- Origin: `llm_gap`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `containers/avi/avi_reader.c:1367` — `status = avi_find_chunk(p_ctx, VC_FOURCC('a','v','i','h'), &chunk_size);`
- `containers/avi/avi_reader.c:1375` — `SKIP_U32(p_ctx, "dwMicroSecPerFrame");`
- `containers/avi/avi_reader.c:1381` — `num_streams = READ_U32(p_ctx, "dwStreams");`
- `containers/avi/avi_reader.c:1388` — `SKIP_U32(p_ctx, "dwReserved3");`

Counter-evidence / missing proof:

- Claude verification is missing

### CAND-0055: Stream read/seek callbacks installed before open success is finalized are not rolled back on the error path

- Source: `containers/avi/avi_reader.c:1434`
- Sink: `containers/avi/avi_reader.c:1510`
- Detected by: `parser_protocol_gap`
- Origin: `llm_gap`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `containers/avi/avi_reader.c:1434` — `p_ctx->priv->pf_close = avi_reader_close;
   p_ctx->priv->pf_read = avi_reader_read;
   p_ctx->priv->pf_seek = avi_reader_seek;`
- `containers/avi/avi_reader.c:1501` — `if((status = STREAM_STATUS(p_ctx)) != VC_CONTAINER_SUCCESS) goto error;`
- `containers/avi/avi_reader.c:1510` — `if (module) free(module);
   p_ctx->priv->module = NULL;
   return status;`

Counter-evidence / missing proof:

- Claude verification is missing

### CAND-0056: Redundant application of in->offset causes out-of-bounds read during AC3 byte-swap copy

- Source: `interface/mmal/components/spdif.c:195`
- Sink: `interface/mmal/components/spdif.c:249`
- Detected by: `parser_protocol_gap, resource_error_gap, state_authorization_gap`
- Origin: `llm_gap`
- Local evidence valid: `True`
- Claude verdict: `needs_more_context`; confidence `0.45`
- Final gate: `hold`

Evidence:

- `interface/mmal/components/spdif.c:195` — `in_data = in->data + in->offset;`
- `interface/mmal/components/spdif.c:245` — `if (in_data[0] == 0x0B)`
- `interface/mmal/components/spdif.c:249` — `out->data[8+i*2] = in_data[in->offset+i*2+1];`
- `interface/mmal/components/spdif.c:250` — `out->data[8+i*2+1] = in_data[in->offset+i*2];`
- `interface/mmal/components/spdif.c:254` — `memcpy(out->data + 8, in_data, in->length);`

Counter-evidence / missing proof:

- Whether any real caller/pipeline configuration delivers buffers with in->offset != 0 to this spdif component (e.g., a preceding splitter/passthrough that partially consumes buffers)
- The relationship between alloc_size and offset+length for buffers on this port, to confirm the extra +offset read actually escapes the allocation rather than staying within already-allocated slack
- Whether in->offset itself is influenced by attacker-controlled container/stream data or is purely an internal buffer-management artifact (affects whether this is attacker-triggerable vs. only latent-defect)
- isolated harness reproduced the defect, but target reachability remains unproven

### CAND-0057: Sample-rate mismatch path mutates port format and signals reconfiguration without setting the needs_configuring gate used to pause processing

- Source: `interface/mmal/components/spdif.c:220`
- Sink: `interface/mmal/components/spdif.c:230`
- Detected by: `state_authorization_gap`
- Origin: `llm_gap`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `interface/mmal/components/spdif.c:108` — `if (port_out->priv->module->needs_configuring)
      return 0;`
- `interface/mmal/components/spdif.c:220` — `if (sample_rate != port_out->format->es->audio.sample_rate)`
- `interface/mmal/components/spdif.c:224` — `port_in->format->es->audio.sample_rate = sample_rate;`
- `interface/mmal/components/spdif.c:225` — `spdif_send_event_format_changed(component, port_out, port_in->format);`
- `interface/mmal/components/spdif.c:230` — `return 0;`

Counter-evidence / missing proof:

- Claude verification is missing

### CAND-0058: Length validation checks for >=5 bytes but code later reads a 6th byte

- Source: `interface/mmal/components/spdif.c:198`
- Sink: `interface/mmal/components/spdif.c:240`
- Detected by: `parser_protocol_gap`
- Origin: `llm_gap`
- Local evidence valid: `True`
- Claude verdict: `missing`; confidence `0`
- Final gate: `manual_review`

Evidence:

- `interface/mmal/components/spdif.c:198` — `if (in->length < 5)`
- `interface/mmal/components/spdif.c:240` — `out->data[5] = in_data[5] & 0x7; /* bsmod */`

Counter-evidence / missing proof:

- Claude verification is missing

## Token-Saving Design

- CodeQL performs whole-repository structural analysis before any LLM review.
- Semantic-gap agents avoid broad rediscovery of CodeQL `verify_only` categories.
- One alert-led batch preserves SAST verification while deterministic BlindSpotScore selects CodeQL-no-alert functions without an extra LLM call.
- Claude receives only candidate-centered source/sink windows.
- Prompt-hash cache avoids paying for unchanged batches.
- Deterministic evidence checks reject malformed candidates before Claude calls.

## Token Metrics

| Calls | Estimated input | Estimated output | Cache hits |
|---:|---:|---:|---:|
| 14 | 50036 | 15334 | 14 |

## False-Positive Controls

Candidate locations and excerpts are checked against disk, independent detectors are counted, Claude performs contradiction-first review, and only deterministic gate decisions are accepted.

## Limitations

This run covers the three assignment batches listed above, not every function or source batch in the repository.
An isolated harness reproduction proves the local defect condition, not reachability in the target. Only target-context sanitizer evidence may promote a hold candidate.
Token counts are deterministic character-based estimates and may differ from provider billing.
