from __future__ import annotations

import hashlib
import json
import os
import subprocess
import configparser
import sys
from copy import deepcopy
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .blindspot import extract_functions, function_batch, public_function, select_blindspot_functions
from .codeql import run_codeql
from .core import clamp_number, parse_json_response, write_json
from .repo_prompts import AGENT_ROLES, analysis_prompt, claude_validation_prompt


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def estimate_tokens(text: str) -> int:
    return max(1, (len(text) + 3) // 4)


def portable_command(command: list[str]) -> list[str]:
    """Expand portable policy tokens without depending on the target repository cwd."""
    project_root = Path(__file__).resolve().parents[2]
    return [
        str(item)
        .replace("{python}", sys.executable)
        .replace("{project}", str(project_root))
        for item in command
    ]


def source_files(repo: Path, policy: dict[str, Any]) -> list[Path]:
    cfg = policy.get("repository", {})
    extensions = {str(item).lower() for item in cfg.get("source_extensions", [])}
    excluded = set(cfg.get("exclude_directories", []))
    max_bytes = int(cfg.get("max_file_bytes", 524288))
    result = []
    for path in sorted(repo.rglob("*")):
        if not path.is_file() or any(part in excluded for part in path.relative_to(repo).parts):
            continue
        if path.suffix.lower() not in extensions or path.stat().st_size > max_bytes:
            continue
        result.append(path)
    return result


def git_origin(repo: Path) -> str | None:
    try:
        completed = subprocess.run(
            ["git", "-C", str(repo), "config", "--get", "remote.origin.url"],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            shell=False, timeout=10, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        completed = None
    if completed:
        value = completed.stdout.strip()
        if value:
            return value
    config_path = repo / ".git" / "config"
    if config_path.is_file():
        parser = configparser.ConfigParser()
        parser.read(config_path, encoding="utf-8")
        section = 'remote "origin"'
        if parser.has_option(section, "url"):
            return parser.get(section, "url")
    return None


def normalized_repo_url(value: str | None) -> str:
    if not value:
        return ""
    normalized = value.strip().lower().replace("git@github.com:", "https://github.com/")
    return normalized[:-4] if normalized.endswith(".git") else normalized


def make_batches(repo: Path, files: list[Path], policy: dict[str, Any]) -> list[dict[str, Any]]:
    max_chars = int(policy.get("repository", {}).get("batch_max_chars", 60000))
    if max_chars <= 0:
        raise ValueError("repository.batch_max_chars must be positive")

    segments_by_file: list[list[dict[str, Any]]] = []
    for path in files:
        rel = path.relative_to(repo).as_posix()
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        file_segments: list[dict[str, Any]] = []
        segment_lines: list[str] = []
        segment_chars = 0
        start_line = 1
        for line_number, line in enumerate(lines, 1):
            numbered = f"{line_number:6d}: {line}"
            added_chars = len(numbered) + (1 if segment_lines else 0)
            if segment_lines and segment_chars + added_chars > max_chars:
                file_segments.append({
                    "file": rel, "start_line": start_line, "end_line": line_number - 1,
                    "code": "\n".join(segment_lines)
                })
                segment_lines = []
                segment_chars = 0
                start_line = line_number
                added_chars = len(numbered)
            segment_lines.append(numbered)
            segment_chars += added_chars
        if segment_lines:
            file_segments.append({
                "file": rel, "start_line": start_line, "end_line": len(lines),
                "code": "\n".join(segment_lines)
            })
        if file_segments:
            segments_by_file.append(file_segments)

    # Interleave file segments so the first assignment batches cover distinct files
    # instead of spending all three required results on one unusually large source.
    segments: list[dict[str, Any]] = []
    depth = 0
    while any(depth < len(items) for items in segments_by_file):
        for items in segments_by_file:
            if depth < len(items):
                segments.append(items[depth])
        depth += 1

    batches: list[dict[str, Any]] = []
    current: list[dict[str, Any]] = []
    current_chars = 0
    for record in segments:
        size = len(record["code"])
        if current and current_chars + size > max_chars:
            batches.append({"batch_id": f"BATCH-{len(batches)+1:03d}", "files": current})
            current, current_chars = [], 0
        current.append(record)
        current_chars += size
    if current:
        batches.append({"batch_id": f"BATCH-{len(batches)+1:03d}", "files": current})
    return batches


def candidate_batch_ids(batches: list[dict[str, Any]], candidates: list[dict[str, Any]]) -> dict[str, list[str]]:
    result: dict[str, list[str]] = {}
    for candidate in candidates:
        matched = []
        for batch in batches:
            for segment in batch["files"]:
                for kind in ("sink", "source"):
                    location = candidate.get(kind) or {}
                    if (
                        location.get("file") == segment.get("file")
                        and int(segment.get("start_line", 1)) <= int(location.get("line") or 0)
                        <= int(segment.get("end_line", 0))
                    ):
                        matched.append(batch["batch_id"])
                        break
                if batch["batch_id"] in matched:
                    break
        result[str(candidate.get("local_id") or candidate.get("candidate_id"))] = sorted(set(matched))
    return result


def diverse_priority(candidates: list[dict[str, Any]]) -> list[dict[str, Any]]:
    ordered = sorted(
        candidates,
        key=lambda item: (
            float(item.get("priority_score", 0.0))
            or float(item.get("severity_score", 0.0)) * float(item.get("confidence_score", 0.0))
        ),
        reverse=True,
    )
    first_by_family, remainder, seen = [], [], set()
    for candidate in ordered:
        family = str((candidate.get("codeql") or {}).get("rule_id") or candidate.get("category") or "unknown")
        if family not in seen:
            seen.add(family)
            first_by_family.append(candidate)
        else:
            remainder.append(candidate)
    return first_by_family + remainder


def primary_detector_count(candidate: dict[str, Any]) -> int:
    return len({
        str(item) for item in candidate.get("detected_by", [])
        if str(item) in AGENT_ROLES
    })


def select_verification_queue(
    candidates: list[dict[str, Any]], max_validations: int, blindspot_slots: int = 0,
) -> list[dict[str, Any]]:
    """Prioritize agent consensus, then reserve CodeQL-no-alert capacity."""
    if max_validations <= 0:
        return []
    ordered = diverse_priority(candidates)
    consensus = sorted(
        (item for item in candidates if primary_detector_count(item) >= 2),
        key=lambda item: (-primary_detector_count(item), -float(item.get("priority_score", 0.0))),
    )
    blindspot = [
        item for item in ordered
        if any(str(batch_id).startswith("BLINDSPOT-") for batch_id in item.get("batch_ids", []))
    ]
    selected = consensus[:max_validations]
    selected_ids = {id(item) for item in selected}
    selected_blindspots = sum(item in blindspot for item in selected)
    for item in blindspot:
        if len(selected) >= max_validations or selected_blindspots >= max(0, blindspot_slots):
            break
        if id(item) in selected_ids:
            continue
        selected.append(item)
        selected_ids.add(id(item))
        selected_blindspots += 1
    selected.extend(item for item in ordered if id(item) not in selected_ids)
    return selected[:max_validations]


def select_analysis_batches(
    batches: list[dict[str, Any]], codeql_candidates: list[dict[str, Any]], limit: int
) -> list[dict[str, Any]]:
    if limit <= 0:
        return []
    mapping = candidate_batch_ids(batches, codeql_candidates)
    priority_ids = []
    for candidate in diverse_priority(codeql_candidates):
        for batch_id in mapping.get(str(candidate.get("local_id")), []):
            if batch_id not in priority_ids:
                priority_ids.append(batch_id)
    selected_ids = priority_ids[:limit]
    for batch in batches:
        if len(selected_ids) >= limit:
            break
        if batch["batch_id"] not in selected_ids:
            selected_ids.append(batch["batch_id"])
    by_id = {batch["batch_id"]: batch for batch in batches}
    return [by_id[item] for item in selected_ids if item in by_id]


def select_hybrid_analysis_batches(
    repo: Path, files: list[Path], batches: list[dict[str, Any]],
    codeql_candidates: list[dict[str, Any]], observed_codeql_candidates: list[dict[str, Any]],
    policy: dict[str, Any], limit: int,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    """Mix alert-led review with deterministic CodeQL-no-alert function review."""
    cfg = policy.get("selection", {})
    codeql_count = min(max(0, int(cfg.get("codeql_batches", 1))), limit)
    blindspot_count = min(max(0, int(cfg.get("blindspot_batches", limit - codeql_count))), limit - codeql_count)
    codeql_selected = select_analysis_batches(batches, codeql_candidates, codeql_count)
    for batch in codeql_selected:
        batch["selection_origin"] = "codeql_alert"

    excluded_ranges = {
        (segment["file"], int(segment["start_line"]), int(segment["end_line"]))
        for batch in codeql_selected for segment in batch["files"]
    }
    functions = extract_functions(repo, files, observed_codeql_candidates)
    chosen_functions = select_blindspot_functions(
        functions, blindspot_count,
        max_chars=int(policy.get("repository", {}).get("batch_max_chars", 60000)),
        min_score=int(cfg.get("blindspot_min_score", 6)),
        excluded_ranges=excluded_ranges,
    )
    blindspot_batches = [function_batch(record, index) for index, record in enumerate(chosen_functions, 1)]
    selected = [*codeql_selected, *blindspot_batches]

    # If a small repository has too few scored functions, preserve the requested
    # execution count with ordinary batches and make the fallback explicit.
    selected_ids = {item["batch_id"] for item in selected}
    for batch in batches:
        if len(selected) >= limit:
            break
        if batch["batch_id"] in selected_ids:
            continue
        batch["selection_origin"] = "coverage_fallback"
        selected.append(batch)
        selected_ids.add(batch["batch_id"])

    manifest = {
        "mode": "hybrid_blindspot",
        "requested_batches": limit,
        "codeql_alert_batches": sum(item.get("selection_origin") == "codeql_alert" for item in selected),
        "blindspot_no_alert_batches": sum(item.get("selection_origin") == "blindspot_no_codeql_alert" for item in selected),
        "coverage_fallback_batches": sum(item.get("selection_origin") == "coverage_fallback" for item in selected),
        "functions_extracted": len(functions),
        "functions_touched_by_observed_codeql_alerts": sum(bool(item["codeql_touched"]) for item in functions),
        "observed_codeql_alerts": len(observed_codeql_candidates),
        "selected": [{
            "batch_id": item["batch_id"],
            "selection_origin": item.get("selection_origin", "unknown"),
            "blindspot_score": item.get("blindspot_score"),
            "functions": item.get("functions", []),
        } for item in selected],
    }
    return selected, functions, manifest


def invoke_runner(
    command: list[str], environment: dict[str, Any], prompt: str,
    cwd: Path, timeout: int, result_dir: Path, cache_dir: Path | None
) -> tuple[dict[str, Any] | None, dict[str, Any]]:
    result_dir.mkdir(parents=True, exist_ok=True)
    public_environment = {
        str(key): str(value) for key, value in environment.items()
        if not any(marker in str(key).upper() for marker in ("KEY", "TOKEN", "SECRET", "PASSWORD"))
    }
    runner_files = {}
    for item in command:
        candidate = Path(str(item))
        if candidate.is_file() and candidate.suffix.lower() in {".py", ".ps1", ".js", ".mjs"}:
            runner_files[str(candidate)] = hashlib.sha256(candidate.read_bytes()).hexdigest()
    request_identity = json.dumps({
        "prompt": prompt, "command": command, "environment": public_environment,
        "runner_files": runner_files,
    }, ensure_ascii=False, sort_keys=True)
    prompt_hash = hashlib.sha256(request_identity.encode("utf-8")).hexdigest()
    (result_dir / "prompt.md").write_text(prompt, encoding="utf-8")
    cache_path = cache_dir / f"{prompt_hash}.json" if cache_dir else None
    if cache_path and cache_path.exists():
        raw = cache_path.read_text(encoding="utf-8")
        (result_dir / "response.json").write_text(raw, encoding="utf-8")
        return json.loads(raw), {
            "cached": True, "prompt_sha256": prompt_hash,
            "estimated_input_tokens": estimate_tokens(prompt), "estimated_output_tokens": estimate_tokens(raw)
        }
    if not command:
        return None, {
            "cached": False, "prompt_sha256": prompt_hash,
            "estimated_input_tokens": estimate_tokens(prompt), "estimated_output_tokens": 0,
            "error": "runner command is not configured"
        }
    env = os.environ.copy()
    env.update({str(key): str(value) for key, value in environment.items()})
    try:
        completed = subprocess.run(
            command, input=prompt, text=True, encoding="utf-8", errors="replace",
            capture_output=True, shell=False, cwd=str(cwd), env=env,
            timeout=timeout, check=False
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, {
            "cached": False, "prompt_sha256": prompt_hash,
            "estimated_input_tokens": estimate_tokens(prompt), "estimated_output_tokens": 0,
            "error": str(exc)
        }
    (result_dir / "stderr.txt").write_text(completed.stderr, encoding="utf-8")
    (result_dir / "stdout.txt").write_text(completed.stdout, encoding="utf-8")
    metrics = {
        "cached": False, "prompt_sha256": prompt_hash, "exit_code": completed.returncode,
        "estimated_input_tokens": estimate_tokens(prompt),
        "estimated_output_tokens": estimate_tokens(completed.stdout)
    }
    if completed.returncode != 0:
        metrics["error"] = "runner returned non-zero exit code"
        return None, metrics
    try:
        parsed = parse_json_response(completed.stdout)
    except (ValueError, json.JSONDecodeError) as exc:
        metrics["error"] = f"invalid JSON: {exc}"
        return None, metrics
    write_json(result_dir / "response.json", parsed)
    if cache_path:
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        write_json(cache_path, parsed)
    return parsed, metrics


def normalize_findings(
    agent_results: list[dict[str, Any]], codeql_candidates: list[dict[str, Any]] | None = None
) -> list[dict[str, Any]]:
    groups: dict[tuple[str, int, str], dict[str, Any]] = {}
    for finding in codeql_candidates or []:
        sink = finding.get("sink") or {}
        key = (
            str(sink.get("file", "")), int(sink.get("line") or 0),
            str(finding.get("cwe") or finding.get("category")),
        )
        groups[key] = {
            **finding,
            "detected_by": sorted(set(finding.get("detected_by", ["codeql"]))),
            "batch_ids": sorted(set(finding.get("batch_ids", []))),
            "origins": ["codeql"],
        }
    for result in agent_results:
        role = result["role"]
        batch_id = result["batch_id"]
        for finding in (result.get("response") or {}).get("findings", []):
            sink = finding.get("sink") or {}
            key = (str(sink.get("file", "")), int(sink.get("line") or 0), str(finding.get("cwe") or finding.get("category")))
            if key not in groups:
                groups[key] = {**finding, "detected_by": [], "batch_ids": [], "origins": ["llm_gap"]}
            groups[key]["detected_by"].append(role)
            groups[key]["batch_ids"].append(batch_id)
            groups[key].setdefault("origins", []).append("llm_gap")
    normalized = []
    for index, finding in enumerate(groups.values(), 1):
        finding["candidate_id"] = f"CAND-{index:04d}"
        finding["detected_by"] = sorted(set(finding["detected_by"]))
        finding["batch_ids"] = sorted(set(finding["batch_ids"]))
        finding["origins"] = sorted(set(finding.get("origins", [])))
        for key in ("severity_score", "exploitability_score"):
            finding[key] = clamp_number(finding.get(key), 0.0, 10.0)
        finding["confidence_score"] = clamp_number(finding.get("confidence_score"), 0.0, 1.0)
        finding["priority_score"] = round(
            finding["severity_score"] * finding["exploitability_score"] * finding["confidence_score"] / 10.0, 1
        )
        normalized.append(finding)
    codeql_only = [item for item in normalized if set(item.get("origins", [])) == {"codeql"}]
    for finding in normalized:
        if "llm_gap" not in finding.get("origins", []):
            continue
        locations = {
            (str((finding.get(kind) or {}).get("file", "")), int((finding.get(kind) or {}).get("line") or 0))
            for kind in ("source", "sink")
        }
        locations.update(
            (str(item.get("file", "")), int(item.get("line") or 0)) for item in finding.get("evidence", [])
        )
        related = []
        for codeql in codeql_only:
            codeql_locations = {
                (str((codeql.get(kind) or {}).get("file", "")), int((codeql.get(kind) or {}).get("line") or 0))
                for kind in ("source", "sink")
            }
            if locations & codeql_locations:
                related.append(codeql["candidate_id"])
        if related:
            finding["related_codeql_candidates"] = sorted(related)
            finding["origins"] = sorted(set(finding.get("origins", [])) | {"codeql_related"})
    return normalized


def line_context(repo: Path, candidate: dict[str, Any], radius: int = 20) -> dict[str, Any]:
    contexts = []
    for kind in ("source", "sink"):
        location = candidate.get(kind) or {}
        rel = str(location.get("file", ""))
        line = int(location.get("line") or 0)
        path = (repo / rel).resolve()
        if not rel or repo not in path.parents or not path.is_file():
            contexts.append({"kind": kind, "file": rel, "line": line, "error": "invalid file"})
            continue
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        start, end = max(1, line - radius), min(len(lines), line + radius)
        contexts.append({
            "kind": kind, "file": rel, "line": line,
            "start_line": start, "end_line": end,
            "code": "\n".join(f"{i:6d}: {lines[i-1]}" for i in range(start, end + 1))
        })
    primary = {(item.get("file"), int(item.get("line") or 0)) for item in contexts}
    path_contexts = []
    for evidence in candidate.get("evidence", []):
        key = (str(evidence.get("file", "")), int(evidence.get("line") or 0))
        if key in primary or key in {(item.get("file"), item.get("line")) for item in path_contexts}:
            continue
        rel, line = key
        path = (repo / rel).resolve()
        if not rel or repo not in path.parents or not path.is_file() or line <= 0:
            continue
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        start, end = max(1, line - 5), min(len(lines), line + 5)
        path_contexts.append({
            "file": rel, "line": line, "start_line": start, "end_line": end,
            "code": "\n".join(f"{i:6d}: {lines[i-1]}" for i in range(start, end + 1)),
        })
        if len(path_contexts) >= 6:
            break
    return {"contexts": contexts, "path_contexts": path_contexts, "codeql": candidate.get("codeql")}


def local_evidence_checks(repo: Path, candidate: dict[str, Any], policy: dict[str, Any]) -> dict[str, Any]:
    cfg = policy.get("fp_gate", {})
    failures = []
    if cfg.get("require_source_and_sink", True) and (not candidate.get("source") or not candidate.get("sink")):
        failures.append("source or sink is missing")
    for kind in ("source", "sink"):
        location = candidate.get(kind) or {}
        rel = str(location.get("file", ""))
        line = int(location.get("line") or 0)
        path = (repo / rel).resolve()
        if cfg.get("require_existing_file", True) and (repo not in path.parents or not path.is_file()):
            failures.append(f"{kind} file does not exist: {rel}")
            continue
        if path.is_file():
            line_count = len(path.read_text(encoding="utf-8", errors="replace").splitlines())
            if cfg.get("require_valid_line", True) and not (1 <= line <= line_count):
                failures.append(f"invalid {kind} line: {rel}:{line}")
    for evidence in candidate.get("evidence", []):
        rel = str(evidence.get("file", ""))
        line = int(evidence.get("line") or 0)
        path = (repo / rel).resolve()
        if cfg.get("require_existing_file", True) and (repo not in path.parents or not path.is_file()):
            failures.append(f"evidence file does not exist: {rel}")
            continue
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        if cfg.get("require_valid_line", True) and not (1 <= line <= len(lines)):
            failures.append(f"invalid evidence line: {rel}:{line}")
            continue
        excerpt = " ".join(str(evidence.get("excerpt", "")).split())
        window = " ".join(" ".join(lines[max(0, line-3):min(len(lines), line+2)]).split())
        if cfg.get("require_excerpt_match", True) and excerpt and excerpt not in window:
            failures.append(f"evidence excerpt mismatch: {rel}:{line}")
    if not candidate.get("evidence"):
        failures.append("no evidence supplied")
    return {"passed": not failures, "failures": failures}


def fp_gate(
    repo: Path, candidates: list[dict[str, Any]], verifications: dict[str, dict[str, Any]],
    policy: dict[str, Any]
) -> dict[str, Any]:
    cfg = policy.get("fp_gate", {})
    claude_cfg = policy.get("multi_agent", {}).get("claude_validator", {})
    precision_rank = {"unknown": 0, "low": 1, "medium": 2, "high": 3, "very-high": 4}
    decisions = []
    for candidate in candidates:
        cid = candidate["candidate_id"]
        checks = local_evidence_checks(repo, candidate, policy)
        verification = verifications.get(cid)
        detector_count = len(candidate.get("detected_by", []))
        reasons = list(checks["failures"])
        decision = "pass"
        if not checks["passed"]:
            decision = "reject"
        elif not verification:
            decision = "manual_review" if claude_cfg.get("required_for_pass", True) else "hold"
            reasons.append("Claude verification is missing")
        elif verification.get("provider") != claude_cfg.get("required_provider", "anthropic"):
            decision = "manual_review"
            reasons.append("validator did not attest the required Claude provider")
        elif not verification.get("evidence_location_valid", False):
            decision = "reject"
            reasons.append("Claude found the evidence location invalid")
        elif not verification.get("source_attacker_controlled", False):
            decision = "reject"
            reasons.append("Claude found that the claimed source is not attacker-controlled")
        elif not verification.get("sink_security_sensitive", False):
            decision = "reject"
            reasons.append("Claude found that the claimed sink is not security-sensitive")
        elif not verification.get("path_reachable", False):
            decision = "reject"
            reasons.append("Claude found the claimed path unreachable")
        elif verification.get("verdict") == "reject":
            decision = "reject"
            reasons.extend(verification.get("false_positive_reasons", []))
        elif verification.get("verdict") != "accept":
            decision = "hold"
            reasons.extend(verification.get("missing_proof", []))
        elif float(verification.get("confidence", 0.0)) < float(claude_cfg.get("accept_confidence", 0.75)):
            decision = "hold"
            reasons.append("Claude acceptance confidence is below threshold")
        elif detector_count < int(cfg.get("minimum_independent_detectors", 2)):
            codeql = candidate.get("codeql") or {}
            codeql_precision = str(codeql.get("precision") or "unknown").lower()
            minimum_precision = str(cfg.get("minimum_codeql_precision_for_single_detector", "high")).lower()
            codeql_exception = (
                "codeql" in candidate.get("origins", [])
                and cfg.get("allow_codeql_with_claude_accept", True)
                and precision_rank.get(codeql_precision, 0) >= precision_rank.get(minimum_precision, 3)
            )
            if not codeql_exception and not cfg.get("allow_single_detector_with_claude_accept", False):
                decision = "hold"
                reasons.append("insufficient independent detectors")
        decisions.append({
            "candidate_id": cid, "decision": decision, "reasons": reasons,
            "local_evidence_checks": checks, "independent_detector_count": detector_count,
            "claude_verification": verification
        })
    return {
        "decisions": decisions,
        "counts": {name: sum(item["decision"] == name for item in decisions) for name in ("pass", "hold", "manual_review", "reject")}
    }


def select_dynamic_candidates(
    candidates: list[dict[str, Any]], gate: dict[str, Any], policy: dict[str, Any]
) -> list[dict[str, Any]]:
    """Route only evidence-valid hold candidates to expensive execution."""
    cfg = policy.get("dynamic", {})
    maximum = max(0, int(cfg.get("max_candidates", 3)))
    minimum_detectors = max(1, int(cfg.get("minimum_independent_detectors", 2)))
    decisions = {item["candidate_id"]: item for item in gate.get("decisions", [])}
    eligible = [
        item for item in candidates
        if (decisions.get(item["candidate_id"]) or {}).get("decision") == "hold"
        and (decisions.get(item["candidate_id"]) or {}).get("local_evidence_checks", {}).get("passed", False)
        and primary_detector_count(item) >= minimum_detectors
    ]
    eligible.sort(
        key=lambda item: (-primary_detector_count(item), -float(item.get("priority_score", 0.0)))
    )
    return eligible[:maximum]


def apply_dynamic_gate(gate: dict[str, Any], dynamic: dict[str, Any]) -> dict[str, Any]:
    """Promote only sanitizer-backed reproduction in the real target context."""
    result = deepcopy(gate)
    by_id = {item.get("candidate_id"): item for item in dynamic.get("results", [])}
    for decision in result.get("decisions", []):
        if decision.get("decision") != "hold":
            continue
        execution = by_id.get(decision.get("candidate_id"))
        if not execution:
            continue
        decision["dynamic_validation"] = execution
        status = execution.get("status")
        if (
            status == "reproduced"
            and execution.get("scope") == "target_repository"
            and execution.get("sanitizer_evidence") is True
        ):
            decision["decision"] = "pass"
            decision["reasons"].append("target-context sanitizer reproduction confirmed")
        elif status == "reproduced":
            decision["reasons"].append(
                "isolated harness reproduced the defect, but target reachability remains unproven"
            )
        elif status == "not_reproduced":
            decision["reasons"].append("configured dynamic test did not reproduce the candidate")
        else:
            decision["reasons"].append("dynamic validation was inconclusive")
    result["counts"] = {
        name: sum(item["decision"] == name for item in result.get("decisions", []))
        for name in ("pass", "hold", "manual_review", "reject")
    }
    return result


def run_repository_dynamic_validation(
    repo: Path, run_dir: Path, candidates: list[dict[str, Any]],
    gate: dict[str, Any], policy: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    cfg = policy.get("dynamic", {})
    mode = str(cfg.get("mode", "plan_only"))
    selected = select_dynamic_candidates(candidates, gate, policy)
    public_policy = {
        key: value for key, value in cfg.items()
        if key not in {"environment"} and not any(marker in key.upper() for marker in ("KEY", "TOKEN", "SECRET", "PASSWORD"))
    }
    queue = {
        "mode": mode,
        "selection_policy": "hold_only_then_primary_agent_consensus",
        "items": [{
            "candidate_id": item["candidate_id"],
            "primary_detector_count": primary_detector_count(item),
            "priority_score": item.get("priority_score", 0),
            "batch_ids": item.get("batch_ids", []),
            "title": item.get("title"),
        } for item in selected],
    }
    write_json(run_dir / "dynamic_validation_queue.json", queue)
    dynamic: dict[str, Any] = {
        "mode": mode, "requested_candidates": len(selected), "results": [], "warnings": []
    }
    command = portable_command(cfg.get("sandbox_runner_command") or [])
    environment = cfg.get("environment") or {}
    timeout = int(cfg.get("timeout_seconds", 300))
    if not selected:
        dynamic["warnings"].append("No eligible hold candidate met the dynamic routing policy")
    elif mode != "execute":
        dynamic["warnings"].append("Dynamic execution is plan-only by policy")
    elif not command:
        dynamic["warnings"].append("Execute requested without a trusted sandbox runner")
    else:
        for candidate in selected:
            request = {
                "candidate": candidate,
                "source_context": line_context(repo, candidate),
                "policy": public_policy,
            }
            response, metrics = invoke_runner(
                command, environment, json.dumps(request, ensure_ascii=False), repo, timeout,
                run_dir / "dynamic" / candidate["candidate_id"], None,
            )
            allowed = {"reproduced", "not_reproduced", "inconclusive"}
            if not response or response.get("status") not in allowed:
                dynamic["results"].append({
                    "candidate_id": candidate["candidate_id"], "status": "error",
                    "scope": "unknown", "sanitizer_evidence": False,
                    "error": metrics.get("error") or "runner returned an invalid dynamic result",
                })
                continue
            dynamic["results"].append({**response, "candidate_id": candidate["candidate_id"]})
    dynamic["executed_candidates"] = sum(item.get("status") != "error" for item in dynamic["results"])
    dynamic["reproduced_candidates"] = sum(item.get("status") == "reproduced" for item in dynamic["results"])
    dynamic["target_confirmed_candidates"] = sum(
        item.get("status") == "reproduced"
        and item.get("scope") == "target_repository"
        and item.get("sanitizer_evidence") is True
        for item in dynamic["results"]
    )
    write_json(run_dir / "dynamic_validation.json", dynamic)
    final_gate = apply_dynamic_gate(gate, dynamic)
    write_json(run_dir / "final_gate.json", final_gate)
    return dynamic, final_gate


def build_gap_confirmation_queue(candidates: list[dict[str, Any]]) -> dict[str, Any]:
    items = []
    for candidate in candidates:
        origins = set(candidate.get("origins", []))
        if "llm_gap" not in origins:
            continue
        confirmed = bool(candidate.get("related_codeql_candidates"))
        items.append({
            "candidate_id": candidate["candidate_id"],
            "status": "codeql_correlated" if confirmed else "confirmation_required",
            "recommended_method": None if confirmed else "custom_codeql_query_or_deterministic_AST_checker",
            "related_codeql_candidates": candidate.get("related_codeql_candidates", []),
            "category": candidate.get("category"),
            "source": candidate.get("source"), "sink": candidate.get("sink"),
            "detected_by": candidate.get("detected_by", []),
        })
    return {
        "items": items,
        "counts": {
            "codeql_correlated": sum(item["status"] == "codeql_correlated" for item in items),
            "confirmation_required": sum(item["status"] == "confirmation_required" for item in items),
        },
    }


def write_token_savings(
    run_dir: Path, files: list[Path], selected: list[dict[str, Any]],
    codeql_status: dict[str, Any], metrics: list[dict[str, Any]], verification_queue: list[dict[str, Any]],
) -> None:
    source_chars = sum(path.stat().st_size for path in files)
    batch_chars = sum(len(item["code"]) for batch in selected for item in batch["files"])
    raw = int(codeql_status.get("raw_candidate_count", 0))
    validated = len(verification_queue)
    write_json(run_dir / "token_savings.json", {
        "full_repository_source_chars": source_chars,
        "estimated_full_repository_tokens_once": estimate_tokens("x" * source_chars),
        "selected_unique_batch_chars": batch_chars,
        "selected_batch_fraction": round(batch_chars / source_chars, 6) if source_chars else 0,
        "llm_calls": len(metrics),
        "estimated_llm_input_tokens": sum(item.get("estimated_input_tokens", 0) for item in metrics),
        "estimated_llm_output_tokens": sum(item.get("estimated_output_tokens", 0) for item in metrics),
        "codeql_raw_candidates": raw,
        "codeql_after_deterministic_triage": int(codeql_status.get("candidate_count", 0)),
        "claude_validated_candidates": validated,
        "candidate_validation_avoidance_ratio": round((raw - validated) / raw, 4) if raw else 0,
        "notes": [
            "CodeQL repository analysis consumes no LLM tokens.",
            "Token estimates use a deterministic four-characters-per-token approximation.",
            "Deferred candidates remain manual_review; they are not silently accepted or rejected.",
        ],
    })


def write_assignment_report(
    run_dir: Path, manifest: dict[str, Any], batches: list[dict[str, Any]],
    agents: list[dict[str, Any]], candidates: list[dict[str, Any]],
    gate: dict[str, Any], metrics: list[dict[str, Any]], codeql_status: dict[str, Any],
    dynamic: dict[str, Any] | None = None,
) -> None:
    dynamic = dynamic or {"mode": "plan_only", "results": [], "warnings": []}
    lines = [
        "# Multi-Agent SAST Assignment Report", "", "## Execution Summary", "",
        f"- Repository: `{manifest['repository']}`", f"- Source files: {manifest['source_file_count']}",
        f"- Git origin: `{manifest.get('git_origin')}`",
        f"- Expected target matched: {manifest.get('target_repository_match')}",
        f"- Repository batches: {manifest.get('total_batches', len(batches))}",
        f"- Selected batches: {len(batches)}",
        f"- Reported batches: {len(set(item['batch_id'] for item in agents))}",
        f"- CodeQL: available `{codeql_status.get('available')}`, executed `{codeql_status.get('executed')}`, candidates `{codeql_status.get('candidate_count', 0)}`",
        f"- Agent executions: {len(agents)}", f"- FP gate: `{json.dumps(gate['counts'])}`", "",
        "## Batch Selection Strategy", "",
        f"- Mode: `{(manifest.get('selection') or {}).get('mode', 'codeql_priority')}`",
        f"- CodeQL-alert batches: `{(manifest.get('selection') or {}).get('codeql_alert_batches', len(batches))}`",
        f"- CodeQL-no-alert BlindSpot batches: `{(manifest.get('selection') or {}).get('blindspot_no_alert_batches', 0)}`",
        "- BlindSpot selection is deterministic and consumes no LLM ranking tokens.", "",
        "## Agent Roles", ""
    ]
    for role, description in AGENT_ROLES.items():
        lines.extend([f"### {role}", "", description, ""])
    lines.extend([
        "### claude_false_positive_validator", "",
        "An independent, contradiction-first validator that checks cited locations, reachability, guards, and missing proof.", "",
        "## Three Batch Results", ""
    ])
    batch_ids = sorted(set(item["batch_id"] for item in agents))[:3]
    for batch_id in batch_ids:
        selected = [item for item in agents if item["batch_id"] == batch_id]
        lines.extend([f"### {batch_id}", "", "| Agent | Findings | Error |", "|---|---:|---|"])
        for item in selected:
            response = item.get("response") or {}
            lines.append(f"| {item['role']} | {len(response.get('findings', []))} | {item.get('error', '')} |")
        lines.append("")
    origin_counts = {
        "codeql_only": sum(set(item.get("origins", [])) == {"codeql"} for item in candidates),
        "llm_gap_only": sum(set(item.get("origins", [])) == {"llm_gap"} for item in candidates),
        "correlated": sum(
            "codeql_related" in set(item.get("origins", []))
            or {"codeql", "llm_gap"}.issubset(set(item.get("origins", [])))
            for item in candidates
        ),
    }
    lines.extend([
        "## CodeQL / LLM Division of Labor", "",
        "| CodeQL raw | CodeQL after deterministic triage | CodeQL-only | LLM-gap-only | Correlated |",
        "|---:|---:|---:|---:|---:|",
        f"| {codeql_status.get('raw_candidate_count', 0)} | {codeql_status.get('candidate_count', 0)} | "
        f"{origin_counts['codeql_only']} | {origin_counts['llm_gap_only']} | {origin_counts['correlated']} |", "",
        "CodeQL handles structural whole-repository detection. The LLM agents review semantic gaps, while Claude uses a stratified queue that reserves validation slots for CodeQL-no-alert BlindSpot findings.", "",
        "## Hold-Only Dynamic Validation", "",
        f"- Mode: `{dynamic.get('mode', 'plan_only')}`",
        f"- Routed hold candidates: `{dynamic.get('requested_candidates', 0)}`",
        f"- Executed: `{dynamic.get('executed_candidates', 0)}`",
        f"- Isolated/target reproductions: `{dynamic.get('reproduced_candidates', 0)}`",
        f"- Target-context confirmations: `{dynamic.get('target_confirmed_candidates', 0)}`", "",
    ])
    if dynamic.get("results"):
        lines.extend(["| Candidate | Status | Scope | Sanitizer evidence |", "|---|---|---|---|"])
        for item in dynamic["results"]:
            lines.append(
                f"| {item.get('candidate_id')} | {item.get('status')} | {item.get('scope')} | "
                f"{item.get('sanitizer_evidence', False)} |"
            )
        lines.append("")
    candidate_map = {item["candidate_id"]: item for item in candidates}
    lines.extend([
        "## Candidate Verdicts", "",
        "| Candidate | Origin | Title | Detectors | Priority | Claude | Final gate |",
        "|---|---|---|---|---:|---|---|",
    ])
    for decision in gate["decisions"]:
        candidate = candidate_map.get(decision["candidate_id"], {})
        verification = decision.get("claude_verification") or {}
        lines.append(
            f"| {decision['candidate_id']} | {', '.join(candidate.get('origins', []))} | {candidate.get('title', '')} | "
            f"{', '.join(candidate.get('detected_by', []))} | {candidate.get('priority_score', 0)} | "
            f"{verification.get('verdict', 'missing')} ({verification.get('confidence', 0)}) | "
            f"{decision['decision']} |"
        )
    if not gate["decisions"]:
        lines.append("| - | - | No candidates | - | - | - | - |")
    lines.append("")
    for decision in gate["decisions"]:
        candidate = candidate_map.get(decision["candidate_id"], {})
        verification = decision.get("claude_verification") or {}
        lines.extend([
            f"### {decision['candidate_id']}: {candidate.get('title', '')}", "",
            f"- Source: `{(candidate.get('source') or {}).get('file', '')}:{(candidate.get('source') or {}).get('line', '')}`",
            f"- Sink: `{(candidate.get('sink') or {}).get('file', '')}:{(candidate.get('sink') or {}).get('line', '')}`",
            f"- Detected by: `{', '.join(candidate.get('detected_by', []))}`",
            f"- Origin: `{', '.join(candidate.get('origins', []))}`",
            f"- Local evidence valid: `{decision.get('local_evidence_checks', {}).get('passed', False)}`",
            f"- Claude verdict: `{verification.get('verdict', 'missing')}`; confidence `{verification.get('confidence', 0)}`",
            f"- Final gate: `{decision['decision']}`", "",
            "Evidence:", "",
        ])
        for evidence in candidate.get("evidence", []):
            lines.append(
                f"- `{evidence.get('file')}:{evidence.get('line')}` — `{evidence.get('excerpt', '')}`"
            )
        lines.extend(["", "Counter-evidence / missing proof:", ""])
        reasons = (
            decision.get("reasons", [])
            or verification.get("false_positive_reasons", [])
            or verification.get("missing_proof", [])
        )
        for reason in reasons:
            lines.append(f"- {reason}")
        if not reasons:
            lines.append("- No unresolved gate reason recorded.")
        lines.append("")
    lines.extend([
        "## Token-Saving Design", "",
        "- CodeQL performs whole-repository structural analysis before any LLM review.",
        "- Semantic-gap agents avoid broad rediscovery of CodeQL `verify_only` categories.",
        "- One alert-led batch preserves SAST verification while deterministic BlindSpotScore selects CodeQL-no-alert functions without an extra LLM call.",
        "- Claude receives only candidate-centered source/sink windows.",
        "- Prompt-hash cache avoids paying for unchanged batches.",
        "- Deterministic evidence checks reject malformed candidates before Claude calls.", "",
        "## Token Metrics", "", "| Calls | Estimated input | Estimated output | Cache hits |",
        "|---:|---:|---:|---:|",
        f"| {len(metrics)} | {sum(item.get('estimated_input_tokens',0) for item in metrics)} | {sum(item.get('estimated_output_tokens',0) for item in metrics)} | {sum(bool(item.get('cached')) for item in metrics)} |", "",
        "## False-Positive Controls", "",
        "Candidate locations and excerpts are checked against disk, independent detectors are counted, Claude performs contradiction-first review, and only deterministic gate decisions are accepted.", "",
        "## Limitations", "",
        "This run covers the three assignment batches listed above, not every function or source batch in the repository.",
        "An isolated harness reproduction proves the local defect condition, not reachability in the target. Only target-context sanitizer evidence may promote a hold candidate.",
        "Token counts are deterministic character-based estimates and may differ from provider billing.", ""
    ])
    (run_dir / "assignment_report.md").write_text("\n".join(lines), encoding="utf-8")


def analyze_repository(repo: Path, output_root: Path, policy: dict[str, Any], batch_limit: int | None = None) -> Path:
    repo = repo.expanduser().resolve(strict=True)
    if not repo.is_dir():
        raise ValueError("repository target must be a directory")
    digest = hashlib.sha256(str(repo).encode("utf-8")).hexdigest()[:16]
    run_dir = output_root.expanduser().resolve() / f"repo-{digest}"
    run_dir.mkdir(parents=True, exist_ok=True)
    files = source_files(repo, policy)
    batches = make_batches(repo, files, policy)
    required = int(policy.get("repository", {}).get("required_batch_results", 3))
    codeql_candidates, codeql_status, coverage = run_codeql(repo, run_dir, policy)
    observed_codeql_candidates = list(codeql_candidates)
    suppressed_path = run_dir / "codeql" / "suppressed_candidates.json"
    if suppressed_path.is_file():
        suppressed = json.loads(suppressed_path.read_text(encoding="utf-8")).get("items", [])
        observed_codeql_candidates.extend(item["candidate"] for item in suppressed if item.get("candidate"))
    limit = batch_limit or required
    selection_mode = str(policy.get("selection", {}).get("mode", "codeql_priority"))
    if selection_mode == "hybrid_blindspot":
        selected, functions, selection_manifest = select_hybrid_analysis_batches(
            repo, files, batches, codeql_candidates, observed_codeql_candidates, policy, limit
        )
        write_json(run_dir / "function_index.json", {"functions": [public_function(item) for item in functions]})
        write_json(run_dir / "blindspot_scores.json", {
            "functions": [
                public_function(item) for item in sorted(
                    functions, key=lambda value: (-int(value["blindspot_score"]), value["function_id"])
                )
            ]
        })
    else:
        selected = select_analysis_batches(batches, codeql_candidates, limit)
        for batch in selected:
            batch["selection_origin"] = "codeql_alert" if codeql_candidates else "coverage_fallback"
        selection_manifest = {
            "mode": "codeql_priority",
            "requested_batches": limit,
            "codeql_alert_batches": sum(item["selection_origin"] == "codeql_alert" for item in selected),
            "blindspot_no_alert_batches": 0,
            "coverage_fallback_batches": sum(item["selection_origin"] == "coverage_fallback" for item in selected),
            "selected": [{"batch_id": item["batch_id"], "selection_origin": item["selection_origin"]} for item in selected],
        }
    write_json(run_dir / "selection_manifest.json", selection_manifest)
    codeql_batch_map = candidate_batch_ids(batches, codeql_candidates)
    for candidate in codeql_candidates:
        candidate["batch_ids"] = codeql_batch_map.get(str(candidate.get("local_id")), [])
    origin = git_origin(repo)
    expected_origin = policy.get("repository", {}).get("expected_repository_url")
    target_match = bool(origin and expected_origin) and normalized_repo_url(origin) == normalized_repo_url(expected_origin)
    manifest = {
        "repository": str(repo), "source_file_count": len(files), "generated_at": now(),
        "git_origin": origin, "expected_repository_url": expected_origin,
        "target_repository_match": target_match,
        "total_batches": len(batches), "selected_batches": [item["batch_id"] for item in selected],
        "codeql": codeql_status, "selection": selection_manifest,
    }
    write_json(run_dir / "repo_manifest.json", manifest)
    for batch in selected:
        write_json(run_dir / "batches" / f"{batch['batch_id']}.json", batch)

    ma = policy.get("multi_agent", {})
    runner = ma.get("primary_runner", {})
    command = portable_command(runner.get("command") or [])
    env = runner.get("environment") or {}
    role_environments = runner.get("role_environment") or {}
    timeout = int(policy.get("limits", {}).get("llm_timeout_seconds", 300))
    cache_dir = run_dir / "agent_cache" if ma.get("cache_enabled", True) else None
    summary = {"source_file_count": len(files), "selected_batch_count": len(selected)}
    jobs = []
    with ThreadPoolExecutor(max_workers=int(ma.get("max_parallel_agents", 3))) as executor:
        for batch in selected:
            for role in AGENT_ROLES:
                batch_codeql = [
                    {
                        "local_id": item.get("local_id"), "title": item.get("title"),
                        "rule_id": (item.get("codeql") or {}).get("rule_id"),
                        "precision": (item.get("codeql") or {}).get("precision"),
                        "source": item.get("source"), "sink": item.get("sink"),
                    }
                    for item in codeql_candidates if batch["batch_id"] in item.get("batch_ids", [])
                ]
                prompt = analysis_prompt(role, batch, summary, coverage, batch_codeql)
                result_dir = run_dir / "agents" / role / batch["batch_id"]
                role_env = {**env, **(role_environments.get(role) or {})}
                future = executor.submit(
                    invoke_runner, command, role_env, prompt, repo, timeout, result_dir, cache_dir
                )
                jobs.append((role, batch["batch_id"], future))
        agent_results = []
        metrics = []
        for role, batch_id, future in jobs:
            response, call_metrics = future.result()
            metrics.append({"role": role, "batch_id": batch_id, **call_metrics})
            agent_results.append({
                "role": role, "batch_id": batch_id, "response": response,
                "error": call_metrics.get("error")
            })
    write_json(run_dir / "agent_results.json", {"results": agent_results})
    candidates = normalize_findings(agent_results, codeql_candidates)
    write_json(run_dir / "candidates.json", {"findings": candidates})
    write_json(run_dir / "gap_confirmation_queue.json", build_gap_confirmation_queue(candidates))

    validator = ma.get("claude_validator", {})
    v_command = portable_command(validator.get("command") or [])
    v_env = validator.get("environment") or {}
    verifications: dict[str, dict[str, Any]] = {}
    max_validations = max(0, int(validator.get("max_validations", 10)))
    verification_queue = select_verification_queue(
        candidates, max_validations, int(validator.get("blindspot_validation_slots", 0))
    )
    failed_validator_executions = 0
    for candidate in verification_queue:
        prompt = claude_validation_prompt(candidate, line_context(repo, candidate))
        response, call_metrics = invoke_runner(
            v_command, v_env, prompt, repo, timeout,
            run_dir / "agents" / "claude_false_positive_validator" / candidate["candidate_id"], cache_dir
        )
        metrics.append({"role": "claude_false_positive_validator", "candidate_id": candidate["candidate_id"], **call_metrics})
        if response:
            response["candidate_id"] = candidate["candidate_id"]
            verifications[candidate["candidate_id"]] = response
        else:
            failed_validator_executions += 1
    write_json(run_dir / "claude_verifications.json", {"verifications": list(verifications.values())})
    gate_result = fp_gate(repo, candidates, verifications, policy)
    write_json(run_dir / "fp_gate.json", gate_result)
    dynamic_result, final_gate = run_repository_dynamic_validation(
        repo, run_dir, candidates, gate_result, policy
    )
    write_json(run_dir / "token_metrics.json", {"calls": metrics})
    write_token_savings(run_dir, files, selected, codeql_status, metrics, verification_queue)
    write_assignment_report(
        run_dir, manifest, selected, agent_results, candidates, final_gate, metrics, codeql_status,
        dynamic_result,
    )
    successful_pairs = {
        (item["role"], item["batch_id"]) for item in agent_results if item.get("response")
    }
    distinct_roles = sorted({role for role, _ in successful_pairs})
    completed_batch_ids = {
        batch["batch_id"] for batch in selected
        if all((role, batch["batch_id"]) in successful_pairs for role in AGENT_ROLES)
    }
    completed_batches = len(completed_batch_ids)
    failed_primary_executions = sum(not bool(item.get("response")) for item in agent_results)
    real_claude = bool(verifications) and all(
        item.get("provider") == "anthropic" and "fixture" not in str(item.get("model", "")).lower()
        for item in verifications.values()
    )
    structural_ready = (
        set(distinct_roles) == set(AGENT_ROLES)
        and completed_batches >= required
        and failed_primary_executions == 0
        and failed_validator_executions == 0
        and (not codeql_status.get("required") or codeql_status.get("executed"))
    )
    dynamic_cfg = policy.get("dynamic", {})
    dynamic_required = bool(dynamic_cfg.get("required_for_hold", False))
    dynamic_ready = (
        not dynamic_required
        or dynamic_result.get("requested_candidates", 0) == 0
        or (
            dynamic_result.get("mode") == "execute"
            and dynamic_result.get("executed_candidates", 0) == dynamic_result.get("requested_candidates", 0)
            and all(item.get("status") != "error" for item in dynamic_result.get("results", []))
        )
    )
    compliance = {
        "multi_agent_executions": len(agent_results),
        "distinct_primary_roles": distinct_roles,
        "required_batch_results": required,
        "completed_batch_results": completed_batches,
        "completed_batch_ids": sorted(completed_batch_ids),
        "failed_primary_executions": failed_primary_executions,
        "claude_verifications": len(verifications),
        "requested_claude_verifications": len(verification_queue),
        "failed_claude_verifications": failed_validator_executions,
        "actual_claude_verified": real_claude,
        "codeql_required": codeql_status.get("required", False),
        "codeql_available": codeql_status.get("available", False),
        "codeql_executed": codeql_status.get("executed", False),
        "codeql_candidates": codeql_status.get("candidate_count", 0),
        "target_repository_match": target_match,
        "dynamic_required_for_hold": dynamic_required,
        "dynamic_requested_candidates": dynamic_result.get("requested_candidates", 0),
        "dynamic_executed_candidates": dynamic_result.get("executed_candidates", 0),
        "dynamic_reproduced_candidates": dynamic_result.get("reproduced_candidates", 0),
        "dynamic_target_confirmed_candidates": dynamic_result.get("target_confirmed_candidates", 0),
        "dynamic_ready": dynamic_ready,
        "structural_ready": structural_ready,
        "assignment_ready": structural_ready and real_claude and target_match and dynamic_ready
    }
    write_json(run_dir / "assignment_compliance.json", compliance)
    return run_dir
