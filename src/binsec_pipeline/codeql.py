from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

from .core import write_json


DEFAULT_COVERAGE = [
    {"category": "buffer_bounds", "cwes": ["CWE-119", "CWE-120", "CWE-787"], "llm_policy": "verify_and_gap_check"},
    {"category": "format_string", "cwes": ["CWE-134"], "llm_policy": "verify_only"},
    {"category": "integer_arithmetic", "cwes": ["CWE-190", "CWE-191", "CWE-192"], "llm_policy": "verify_and_gap_check"},
    {"category": "lifetime", "cwes": ["CWE-401", "CWE-415", "CWE-416"], "llm_policy": "verify_and_gap_check"},
    {"category": "injection", "cwes": ["CWE-22", "CWE-78", "CWE-89"], "llm_policy": "verify_only"},
    {"category": "uncontrolled_allocation", "cwes": ["CWE-789"], "llm_policy": "verify_and_gap_check"},
]

SEMANTIC_GAPS = [
    "state_machine_and_call_order",
    "authorization_and_trust_boundary_logic",
    "error_path_and_partial_initialization",
    "parser_and_protocol_invariants",
    "resource_amplification_and_forward_progress",
    "cross_object_lifetime_and_cleanup_order",
]


def _resolve_cli(configured: str | None) -> str | None:
    if configured:
        candidate = Path(configured).expanduser()
        if candidate.is_file():
            return str(candidate.resolve())
    return shutil.which("codeql")


def _repository_revision(repo: Path) -> str:
    head_path = repo / ".git" / "HEAD"
    if not head_path.is_file():
        return "unversioned"
    head = head_path.read_text(encoding="utf-8", errors="replace").strip()
    if head.startswith("ref: "):
        ref_path = repo / ".git" / head[5:]
        if ref_path.is_file():
            return ref_path.read_text(encoding="utf-8", errors="replace").strip()
    return head


def _run(command: list[str], cwd: Path, timeout: int, log_prefix: Path) -> subprocess.CompletedProcess[str]:
    completed = subprocess.run(
        command, cwd=str(cwd), capture_output=True, text=True, encoding="utf-8",
        errors="replace", shell=False, timeout=timeout, check=False,
    )
    log_prefix.parent.mkdir(parents=True, exist_ok=True)
    log_prefix.with_suffix(".stdout.txt").write_text(completed.stdout, encoding="utf-8")
    log_prefix.with_suffix(".stderr.txt").write_text(completed.stderr, encoding="utf-8")
    return completed


def _uri_to_relative(uri: str, repo: Path) -> str:
    value = uri.replace("\\", "/")
    if value.startswith("file:///"):
        value = value[8:]
    candidate = Path(value)
    if candidate.is_absolute():
        try:
            return candidate.resolve().relative_to(repo).as_posix()
        except ValueError:
            return value
    return value.lstrip("./")


def _location(location: dict[str, Any], repo: Path) -> dict[str, Any] | None:
    physical = location.get("physicalLocation") or {}
    uri = str((physical.get("artifactLocation") or {}).get("uri") or "")
    region = physical.get("region") or {}
    line = int(region.get("startLine") or 0)
    if not uri or line <= 0:
        return None
    return {"file": _uri_to_relative(uri, repo), "line": line}


def _excerpt(repo: Path, location: dict[str, Any]) -> str:
    path = (repo / str(location.get("file", ""))).resolve()
    line = int(location.get("line") or 0)
    if repo not in path.parents or not path.is_file() or line <= 0:
        return ""
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    return lines[line - 1].strip() if line <= len(lines) else ""


def _properties_by_rule(run: dict[str, Any]) -> dict[str, dict[str, Any]]:
    driver = ((run.get("tool") or {}).get("driver") or {})
    result = {}
    for rule in driver.get("rules", []):
        rid = str(rule.get("id") or "")
        if rid:
            result[rid] = rule
    return result


def sarif_to_candidates(sarif: dict[str, Any], repo: Path) -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    seen: set[tuple[str, str, int]] = set()
    for run in sarif.get("runs", []):
        rules = _properties_by_rule(run)
        for result in run.get("results", []):
            rule_id = str(result.get("ruleId") or "unknown")
            rule = rules.get(rule_id, {})
            locations = [item for item in (_location(loc, repo) for loc in result.get("locations", [])) if item]
            thread_locations = []
            for flow in result.get("codeFlows", []):
                for thread_flow in flow.get("threadFlows", []):
                    for item in thread_flow.get("locations", []):
                        loc = _location(item.get("location") or {}, repo)
                        if loc:
                            thread_locations.append(loc)
            ordered = thread_locations or locations
            if not ordered:
                continue
            source, sink = ordered[0], ordered[-1]
            key = (rule_id, sink["file"], sink["line"])
            if key in seen:
                continue
            seen.add(key)
            properties = {**(rule.get("properties") or {}), **(result.get("properties") or {})}
            tags = [str(tag) for tag in properties.get("tags", [])]
            cwes = sorted({tag.upper() for tag in tags if tag.lower().startswith("external/cwe/cwe-")})
            cwes = [item.rsplit("/", 1)[-1] for item in cwes]
            message = str((result.get("message") or {}).get("text") or rule.get("name") or rule_id)
            precision = str(properties.get("precision") or "unknown").lower()
            severity = {"error": 8.0, "warning": 6.0, "note": 4.0}.get(str(result.get("level") or "warning"), 6.0)
            confidence = {"very-high": 0.95, "high": 0.85, "medium": 0.65, "low": 0.45}.get(precision, 0.55)
            evidence_locations = []
            for loc in [source, *ordered[1:-1], sink]:
                evidence_locations.append({**loc, "excerpt": _excerpt(repo, loc)})
            candidates.append({
                "local_id": f"CODEQL-{len(candidates)+1:04d}", "origin": "codeql",
                "title": message, "cwe": cwes[0] if cwes else None,
                "category": rule_id, "severity_score": severity,
                "exploitability_score": 6.0, "confidence_score": confidence,
                "source": {**source, "description": "CodeQL data-flow source or first result location"},
                "sink": {**sink, "description": "CodeQL sink or primary result location"},
                "path": [f"{loc['file']}:{loc['line']}" for loc in ordered],
                "preconditions": ["CodeQL result requires contextual validation"],
                "evidence": evidence_locations, "counter_evidence_checked": [],
                "missing_context": [], "why_not_false_positive": "Pending independent LLM verification",
                "detected_by": ["codeql"], "batch_ids": [], "codeql": {
                    "rule_id": rule_id, "precision": precision,
                    "security_severity": properties.get("security-severity"),
                    "help_uri": rule.get("helpUri"), "raw_message": message,
                },
            })
    return candidates


def coverage_map(status: dict[str, Any], candidates: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "codeql_status": status,
        "codeql_covered": DEFAULT_COVERAGE,
        "semantic_gaps": SEMANTIC_GAPS,
        "observed_rule_ids": sorted({item["codeql"]["rule_id"] for item in candidates}),
        "policy": {
            "verify_codeql_candidates": True,
            "do_not_repeat_verify_only_categories": True,
            "absence_of_codeql_result_is_not_proof_of_safety": True,
        },
    }


def filter_candidates(candidates: list[dict[str, Any]], config: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    excluded_segments = {str(item).lower() for item in config.get("exclude_path_segments", [])}
    minimum = str(config.get("minimum_precision", "medium")).lower()
    ranks = {"unknown": 0, "low": 1, "medium": 2, "high": 3, "very-high": 4}
    max_per_rule = max(1, int(config.get("max_candidates_per_rule", 20)))
    kept, suppressed = [], []
    counts: dict[str, int] = {}
    for candidate in candidates:
        sink_path = str((candidate.get("sink") or {}).get("file", ""))
        parts = {part.lower() for part in Path(sink_path).parts}
        precision = str((candidate.get("codeql") or {}).get("precision") or "unknown").lower()
        rule_id = str((candidate.get("codeql") or {}).get("rule_id") or "unknown")
        reason = None
        if excluded_segments & parts:
            reason = "excluded path segment"
        elif ranks.get(precision, 0) < ranks.get(minimum, 2):
            reason = "query precision below policy"
        elif counts.get(rule_id, 0) >= max_per_rule:
            reason = "per-rule candidate cap"
        if reason:
            suppressed.append({"candidate": candidate, "reason": reason})
            continue
        counts[rule_id] = counts.get(rule_id, 0) + 1
        kept.append(candidate)
    return kept, suppressed


def run_codeql(repo: Path, run_dir: Path, policy: dict[str, Any]) -> tuple[list[dict[str, Any]], dict[str, Any], dict[str, Any]]:
    cfg = policy.get("codeql", {})
    enabled = bool(cfg.get("enabled", False))
    required = bool(cfg.get("required", False))
    status: dict[str, Any] = {"enabled": enabled, "required": required, "available": False, "executed": False}
    if not enabled:
        coverage = coverage_map(status, [])
        write_json(run_dir / "codeql" / "coverage_map.json", coverage)
        return [], status, coverage
    cli = _resolve_cli(cfg.get("cli"))
    status["cli"] = cli
    status["available"] = bool(cli)
    if not cli:
        status["error"] = "CodeQL CLI was not found"
        coverage = coverage_map(status, [])
        write_json(run_dir / "codeql" / "status.json", status)
        write_json(run_dir / "codeql" / "coverage_map.json", coverage)
        return [], status, coverage

    codeql_dir = run_dir / "codeql"
    codeql_dir.mkdir(parents=True, exist_ok=True)
    database = Path(cfg.get("database") or codeql_dir / "database")
    sarif_path = Path(cfg.get("sarif_input") or codeql_dir / "results.sarif")
    timeout = int(cfg.get("timeout_seconds", 3600))
    reuse_results = bool(cfg.get("reuse_results", True))
    cli_stat = Path(cli).stat()
    identity = {
        "repository_revision": _repository_revision(repo),
        "cli": str(Path(cli).resolve()), "cli_size": cli_stat.st_size,
        "cli_mtime_ns": cli_stat.st_mtime_ns,
        "build_mode": str(cfg.get("build_mode", "none")),
        "build_command": cfg.get("build_command"),
        "query_suite": str(cfg.get("query_suite", "codeql/cpp-queries:codeql-suites/cpp-security-extended.qls")),
    }
    identity_path = codeql_dir / "cache_identity.json"
    existing_identity = None
    if identity_path.is_file():
        existing_identity = json.loads(identity_path.read_text(encoding="utf-8"))
    can_reuse = reuse_results and sarif_path.is_file() and existing_identity == identity
    if not cfg.get("sarif_input") and not can_reuse:
        create = [cli, "database", "create", str(database), "--language=c-cpp", "--source-root", str(repo), "--overwrite"]
        build_mode = str(cfg.get("build_mode", "none"))
        create.extend(["--build-mode", build_mode])
        if build_mode == "manual" and cfg.get("build_command"):
            create.extend(["--command", str(cfg["build_command"])])
        completed = _run(create, repo, timeout, codeql_dir / "database-create")
        status["database_exit_code"] = completed.returncode
        if completed.returncode != 0:
            status["error"] = "CodeQL database creation failed"
            coverage = coverage_map(status, [])
            write_json(codeql_dir / "status.json", status)
            write_json(codeql_dir / "coverage_map.json", coverage)
            return [], status, coverage
        analyze = [
            cli, "database", "analyze", str(database), str(cfg.get("query_suite", "codeql/cpp-queries:codeql-suites/cpp-security-extended.qls")),
            "--format=sarifv2.1.0", f"--output={sarif_path}", "--rerun",
        ]
        completed = _run(analyze, repo, timeout, codeql_dir / "database-analyze")
        status["analyze_exit_code"] = completed.returncode
        if completed.returncode != 0:
            status["error"] = "CodeQL analysis failed"
            coverage = coverage_map(status, [])
            write_json(codeql_dir / "status.json", status)
            write_json(codeql_dir / "coverage_map.json", coverage)
            return [], status, coverage
        write_json(identity_path, identity)
    elif sarif_path.is_file():
        status["cached"] = True
    if not sarif_path.is_file():
        status["error"] = f"SARIF output does not exist: {sarif_path}"
        coverage = coverage_map(status, [])
        write_json(codeql_dir / "status.json", status)
        write_json(codeql_dir / "coverage_map.json", coverage)
        return [], status, coverage
    sarif = json.loads(sarif_path.read_text(encoding="utf-8-sig"))
    raw_candidates = sarif_to_candidates(sarif, repo)
    candidates, suppressed = filter_candidates(raw_candidates, cfg)
    status.update({
        "executed": True, "sarif": str(sarif_path),
        "raw_candidate_count": len(raw_candidates), "candidate_count": len(candidates),
        "suppressed_candidate_count": len(suppressed),
    })
    coverage = coverage_map(status, candidates)
    write_json(codeql_dir / "status.json", status)
    write_json(codeql_dir / "normalized_candidates.json", {"findings": candidates})
    write_json(codeql_dir / "suppressed_candidates.json", {"items": suppressed})
    write_json(codeql_dir / "coverage_map.json", coverage)
    return candidates, status, coverage
