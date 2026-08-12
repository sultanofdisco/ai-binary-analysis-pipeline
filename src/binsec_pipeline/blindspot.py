from __future__ import annotations

import re
from pathlib import Path
from typing import Any


CONTROL_WORDS = {"if", "for", "while", "switch", "catch", "sizeof", "return"}
PARSER_WORDS = re.compile(r"(?i)(parse|parser|decode|reader|read_|unpack|packet|container|stream|frame|chunk|seek|fdt|mp4)")
INPUT_APIS = re.compile(r"\b(?:fread|read|recv|recvfrom|sscanf|scanf|fscanf|getenv|_READ_U(?:8|16|24|32|64)|STREAM_STATUS)\b")
DIMENSION_WORDS = re.compile(r"(?i)\b(?:len|length|size|count|offset|index|cursor|position|entries|chunks?|samples?)\w*\b")
SUCCESS_RETURNS = re.compile(r"(?m)\breturn\s+(?:0|true|SUCCESS|VC_CONTAINER_SUCCESS|MMAL_SUCCESS)\s*;")
STATUS_ASSIGNMENT = re.compile(r"(?m)\b(?:status|result|ret|err|rc)\s*=\s*[A-Za-z_]\w*\s*\(")
STATE_WRITES = re.compile(r"(?:->|\.)[A-Za-z_]\w*\s*(?:=|\+=|-=|\+\+|--)")
CALLBACK_WORDS = re.compile(r"(?i)\b(?:callback|handler|dispatch|function_table|ops|vtable)\b")
ALLOCATION_APIS = re.compile(r"\b(?:malloc|calloc|realloc|memcpy|memmove)\s*\(")


def _mask_noncode(text: str) -> str:
    """Mask comments and literals while preserving newlines and brace positions."""
    chars = list(text)
    state, index = "code", 0
    while index < len(chars):
        char = chars[index]
        nxt = chars[index + 1] if index + 1 < len(chars) else ""
        if state == "code":
            if char == "/" and nxt == "/":
                chars[index] = chars[index + 1] = " "
                state, index = "line_comment", index + 2
                continue
            if char == "/" and nxt == "*":
                chars[index] = chars[index + 1] = " "
                state, index = "block_comment", index + 2
                continue
            if char in {'"', "'"}:
                state = "string" if char == '"' else "char"
                chars[index] = " "
        elif state == "line_comment":
            if char == "\n":
                state = "code"
            else:
                chars[index] = " "
        elif state == "block_comment":
            if char == "*" and nxt == "/":
                chars[index] = chars[index + 1] = " "
                state, index = "code", index + 2
                continue
            if char != "\n":
                chars[index] = " "
        else:
            if char == "\\" and index + 1 < len(chars):
                chars[index] = " "
                if chars[index + 1] != "\n":
                    chars[index + 1] = " "
                index += 2
                continue
            quote = '"' if state == "string" else "'"
            if char == quote:
                state = "code"
            if char != "\n":
                chars[index] = " "
        index += 1
    return "".join(chars)


def _matching_brace(masked: str, opening: int) -> int | None:
    depth = 0
    for index in range(opening, len(masked)):
        if masked[index] == "{":
            depth += 1
        elif masked[index] == "}":
            depth -= 1
            if depth == 0:
                return index
    return None


def _signature(masked: str, opening: int) -> tuple[int, str] | None:
    boundary = max(masked.rfind(";", max(0, opening - 1200), opening),
                   masked.rfind("}", max(0, opening - 1200), opening),
                   masked.rfind("{", max(0, opening - 1200), opening))
    start = boundary + 1
    value = masked[start:opening].strip()
    if not value or value.count("\n") > 12 or "#" in value or "=" in value:
        return None
    matches = list(re.finditer(r"([A-Za-z_]\w*)\s*\([^;{}]*\)\s*(?:[A-Za-z_]\w*(?:\s*\([^)]*\))?\s*)*$", value, re.S))
    if not matches:
        return None
    name = matches[-1].group(1)
    if name in CONTROL_WORDS:
        return None
    leading = value[:matches[-1].start(1)].strip()
    if not leading or leading.endswith((".", "->")):
        return None
    signature_start = start + len(masked[start:opening]) - len(value)
    return signature_start, name


def score_function(record: dict[str, Any]) -> tuple[int, list[dict[str, Any]], str]:
    body = record["code"]
    identity = f"{record['file']} {record['name']}"
    signals: list[dict[str, Any]] = []

    def add(name: str, points: int, category: str, detail: str) -> None:
        signals.append({"signal": name, "points": points, "category": category, "detail": detail})

    if PARSER_WORDS.search(identity):
        add("parser_or_decoder_surface", 3, "parser_protocol", "function or path has parser/reader semantics")
    input_hits = len(INPUT_APIS.findall(body))
    if input_hits:
        add("external_input_operations", min(4, 2 + input_hits), "parser_protocol", f"{input_hits} input-read operations")
    dimensions = len(DIMENSION_WORDS.findall(body))
    if dimensions >= 4:
        add("cross_field_dimensions", min(4, 1 + dimensions // 4), "parser_protocol", f"{dimensions} size/count/offset references")
    loops = len(re.findall(r"\b(?:for|while)\s*\(", body))
    if loops and dimensions:
        add("input_dependent_progress", min(4, 1 + loops), "parser_protocol", f"{loops} loops with dimension-like state")
    status_calls = len(STATUS_ASSIGNMENT.findall(body))
    if status_calls and SUCCESS_RETURNS.search(body):
        add("status_then_success_return", 4, "resource_error", "status/result assignments coexist with a success return")
    state_writes = len(STATE_WRITES.findall(body))
    if state_writes >= 3:
        add("multi_field_state_mutation", min(4, 1 + state_writes // 4), "state_authorization", f"{state_writes} structure field writes")
    if re.search(r"(?m)^\s*(?:error|fail|cleanup|end)\s*:", body) or "goto " in body:
        add("multi_path_error_cleanup", 2, "resource_error", "goto or cleanup/error label")
    if CALLBACK_WORDS.search(identity + " " + body):
        add("callback_or_dispatch", 2, "state_authorization", "callback/handler/dispatch semantics")
    if ALLOCATION_APIS.search(body) and dimensions:
        add("size_driven_memory_operation", 2, "resource_error", "memory operation uses size/count-like state")
    branches = len(re.findall(r"\b(?:if|case|switch)\b", body))
    if branches >= 6:
        add("branch_dense_logic", min(3, branches // 6), "state_authorization", f"{branches} branch points")

    totals: dict[str, int] = {}
    for signal in signals:
        totals[signal["category"]] = totals.get(signal["category"], 0) + int(signal["points"])
    dominant = max(totals, key=totals.get) if totals else "low_signal"
    return sum(int(signal["points"]) for signal in signals), signals, dominant


def extract_functions(repo: Path, files: list[Path], codeql_candidates: list[dict[str, Any]]) -> list[dict[str, Any]]:
    codeql_locations: dict[str, set[int]] = {}
    for candidate in codeql_candidates:
        locations = [candidate.get("source") or {}, candidate.get("sink") or {}, *candidate.get("evidence", [])]
        for location in locations:
            file, line = str(location.get("file", "")), int(location.get("line") or 0)
            if file and line > 0:
                codeql_locations.setdefault(file, set()).add(line)

    functions: list[dict[str, Any]] = []
    for path in files:
        relative = path.relative_to(repo).as_posix()
        text = path.read_text(encoding="utf-8", errors="replace")
        masked = _mask_noncode(text)
        consumed_until = -1
        for opening_match in re.finditer(r"\{", masked):
            opening = opening_match.start()
            if opening <= consumed_until:
                continue
            identified = _signature(masked, opening)
            if not identified:
                continue
            signature_start, name = identified
            closing = _matching_brace(masked, opening)
            if closing is None:
                continue
            consumed_until = closing
            start_line = text.count("\n", 0, signature_start) + 1
            end_line = text.count("\n", 0, closing) + 1
            code = text[signature_start:closing + 1].strip()
            if not code:
                continue
            record = {
                "function_id": f"{relative}:{start_line}:{name}", "name": name,
                "file": relative, "start_line": start_line, "end_line": end_line,
                "char_count": len(code), "code": code,
                "codeql_touched": any(start_line <= line <= end_line for line in codeql_locations.get(relative, set())),
            }
            score, signals, dominant = score_function(record)
            record.update({"blindspot_score": score, "signals": signals, "dominant_category": dominant})
            functions.append(record)
    return functions


def public_function(record: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in record.items() if key != "code"}


def select_blindspot_functions(
    functions: list[dict[str, Any]], count: int, max_chars: int, min_score: int = 6,
    excluded_ranges: set[tuple[str, int, int]] | None = None,
) -> list[dict[str, Any]]:
    excluded_ranges = excluded_ranges or set()
    candidates = [
        item for item in functions
        if not item["codeql_touched"] and item["blindspot_score"] >= min_score
        and item["char_count"] <= max_chars
        and not any(
            item["file"] == file and not (item["end_line"] < start or item["start_line"] > end)
            for file, start, end in excluded_ranges
        )
    ]
    candidates.sort(key=lambda item: (-item["blindspot_score"], item["char_count"], item["function_id"]))
    selected, files, categories = [], set(), set()
    for strict in (True, False):
        for item in candidates:
            if item in selected:
                continue
            if strict and (item["file"] in files or item["dominant_category"] in categories):
                continue
            selected.append(item)
            files.add(item["file"])
            categories.add(item["dominant_category"])
            if len(selected) >= count:
                return selected
    return selected


def function_batch(record: dict[str, Any], index: int) -> dict[str, Any]:
    numbered = "\n".join(
        f"{line:6d}: {text}"
        for line, text in enumerate(record["code"].splitlines(), int(record["start_line"]))
    )
    return {
        "batch_id": f"BLINDSPOT-{index:03d}",
        "selection_origin": "blindspot_no_codeql_alert",
        "selection_reasons": record["signals"],
        "blindspot_score": record["blindspot_score"],
        "functions": [public_function(record)],
        "files": [{
            "file": record["file"], "start_line": record["start_line"],
            "end_line": record["end_line"], "code": numbered,
        }],
    }
