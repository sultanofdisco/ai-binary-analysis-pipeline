from __future__ import annotations

import hashlib
import json
import os
import platform
import shlex
import shutil
import struct
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .prompts import report_prompt, static_prompt, validation_prompt


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def resolve_tool(configured: str | None, names: list[str]) -> str | None:
    if configured:
        candidate = Path(configured).expanduser()
        if candidate.is_file():
            return str(candidate.resolve())
    for name in names:
        found = shutil.which(name)
        if found:
            return found
    return None


MACHINES = {
    0x03: "x86", 0x3E: "x86_64", 0x28: "ARM", 0xB7: "AArch64",
    0x08: "MIPS", 0xF3: "RISC-V", 0x14: "PowerPC", 0x15: "PowerPC64"
}
PE_MACHINES = {
    0x014C: "x86", 0x8664: "x86_64", 0x01C0: "ARM",
    0xAA64: "AArch64", 0x0200: "Itanium"
}


def classify(path: Path) -> dict[str, Any]:
    data = path.read_bytes()[:4096]
    result: dict[str, Any] = {
        "format": "unknown", "runtime": "unknown", "architecture": None,
        "bits": None, "endianness": "unknown", "os_abi": None,
        "entry_point": None, "confidence": 0.2
    }
    if data.startswith(b"\x7fELF") and len(data) >= 64:
        bits = 32 if data[4] == 1 else 64 if data[4] == 2 else None
        endian = "little" if data[5] == 1 else "big" if data[5] == 2 else "unknown"
        prefix = "<" if endian == "little" else ">"
        machine = struct.unpack(prefix + "H", data[18:20])[0]
        entry_slice = data[24:28] if bits == 32 else data[24:32]
        entry_fmt = "I" if bits == 32 else "Q"
        entry = struct.unpack(prefix + entry_fmt, entry_slice)[0]
        result.update({
            "format": "ELF", "runtime": "native", "architecture": MACHINES.get(machine, hex(machine)),
            "bits": bits, "endianness": endian, "os_abi": f"ELF_OSABI_{data[7]}",
            "entry_point": hex(entry), "confidence": 1.0
        })
    elif data.startswith(b"MZ") and len(data) >= 0x40:
        peoff = struct.unpack("<I", data[0x3C:0x40])[0]
        if peoff + 26 <= len(data) and data[peoff:peoff + 4] == b"PE\0\0":
            machine = struct.unpack("<H", data[peoff + 4:peoff + 6])[0]
            optional = peoff + 24
            magic = struct.unpack("<H", data[optional:optional + 2])[0]
            bits = 64 if magic == 0x20B else 32 if magic == 0x10B else None
            entry_rva = struct.unpack("<I", data[optional + 16:optional + 20])[0]
            result.update({
                "format": "PE", "runtime": "native", "architecture": PE_MACHINES.get(machine, hex(machine)),
                "bits": bits, "endianness": "little", "os_abi": "Windows",
                "entry_point": hex(entry_rva), "confidence": 1.0
            })
    elif data[:4] in (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"):
        little = data[:4] in (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe")
        bits = 64 if data[:4] in (b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe") else 32
        prefix = "<" if little else ">"
        cpu = struct.unpack(prefix + "I", data[4:8])[0]
        cpu_name = {7: "x86", 0x01000007: "x86_64", 12: "ARM", 0x0100000C: "AArch64"}.get(cpu, hex(cpu))
        result.update({
            "format": "Mach-O", "runtime": "native", "architecture": cpu_name,
            "bits": bits, "endianness": "little" if little else "big",
            "os_abi": "Darwin", "confidence": 1.0
        })
    elif data.startswith(b"\x00asm"):
        result.update({"format": "WASM", "runtime": "wasm", "bits": 32, "confidence": 1.0})
    elif data.startswith(b"dex\n"):
        result.update({"format": "DEX", "runtime": "android", "bits": 32, "confidence": 1.0})
    elif data.startswith(b"\xca\xfe\xba\xbe"):
        result.update({"format": "Java class", "runtime": "jvm", "confidence": 1.0})
    return result


def safe_run(argv: list[str], cwd: Path, timeout: int) -> dict[str, Any]:
    started = utcnow()
    try:
        completed = subprocess.run(
            argv, cwd=str(cwd), shell=False, capture_output=True,
            text=True, errors="replace", timeout=timeout, check=False
        )
        return {
            "argv": argv, "started_at": started, "finished_at": utcnow(),
            "exit_code": completed.returncode,
            "stdout": completed.stdout, "stderr": completed.stderr,
            "timed_out": False
        }
    except subprocess.TimeoutExpired as exc:
        return {
            "argv": argv, "started_at": started, "finished_at": utcnow(),
            "exit_code": None, "stdout": exc.stdout or "", "stderr": exc.stderr or "",
            "timed_out": True
        }
    except OSError as exc:
        return {
            "argv": argv, "started_at": started, "finished_at": utcnow(),
            "exit_code": None, "stdout": "", "stderr": str(exc), "timed_out": False
        }


def extract(target: Path, run_dir: Path, policy: dict[str, Any]) -> dict[str, Any]:
    """Extract identity, format, protection-tool output, and routing metadata."""
    digest = sha256_file(target)
    classification = classify(target)
    tools_cfg = policy.get("tools", {})
    timeout = int(policy.get("limits", {}).get("tool_timeout_seconds", 120))
    llvm = resolve_tool(tools_cfg.get("llvm_readobj"), ["llvm-readobj"])
    checksec = resolve_tool(tools_cfg.get("checksec"), ["checksec"])
    raw_dir = run_dir / "raw" / "ingest"
    raw_dir.mkdir(parents=True, exist_ok=True)
    tool_versions: dict[str, Any] = {"python": sys.version.split()[0]}
    warnings: list[str] = []

    if llvm:
        result = safe_run([llvm, "--file-headers", "--sections", "--symbols", str(target)], raw_dir, timeout)
        (raw_dir / "llvm-readobj.stdout.txt").write_text(result["stdout"], encoding="utf-8")
        (raw_dir / "llvm-readobj.stderr.txt").write_text(result["stderr"], encoding="utf-8")
        write_json(raw_dir / "llvm-readobj.execution.json", {k: v for k, v in result.items() if k not in ("stdout", "stderr")})
        tool_versions["llvm-readobj"] = llvm
        if result["exit_code"] != 0:
            warnings.append("llvm-readobj did not complete successfully")
    else:
        warnings.append("llvm-readobj unavailable")

    if classification["format"] == "ELF":
        if checksec:
            result = safe_run([checksec, f"--file={target}"], raw_dir, timeout)
            (raw_dir / "checksec.stdout.txt").write_text(result["stdout"], encoding="utf-8")
            (raw_dir / "checksec.stderr.txt").write_text(result["stderr"], encoding="utf-8")
            write_json(raw_dir / "checksec.execution.json", {k: v for k, v in result.items() if k not in ("stdout", "stderr")})
            tool_versions["checksec"] = checksec
        else:
            warnings.append("checksec unavailable for ELF")

    ghidra = resolve_tool(tools_cfg.get("ghidra_headless"), ["analyzeHeadless", "analyzeHeadless.bat"])
    if classification["format"] in {"ELF", "PE", "Mach-O", "WASM", "DEX", "Java class"}:
        analysis_mode = "static_only" if ghidra else "metadata_only"
    else:
        analysis_mode = "static_only" if ghidra else "metadata_only"
    dynamic_configured = bool(policy.get("dynamic", {}).get("sandbox_runner_command"))
    if ghidra and dynamic_configured:
        analysis_mode = "full"

    result = {
        "schema_version": "1.0",
        "collected_at": utcnow(),
        "analysis_mode": analysis_mode,
        "artifact": {
            "name": target.name, "path": str(target), "sha256": digest,
            "size_bytes": target.stat().st_size, "format": classification["format"],
            "architecture": classification["architecture"], "bits": classification["bits"],
            "endianness": classification["endianness"], "os_abi": classification["os_abi"],
            "entry_point": classification["entry_point"], "stripped": None,
            "static_linked": None, "interpreter": None
        },
        "classification": classification,
        "protections": {
            "nx": "unknown", "pie": "unknown", "relro": "unknown",
            "stack_canary": "unknown", "fortify": "unknown",
            "cet_shadow_stack": "unknown", "cet_ibt": "unknown"
        },
        "dependencies": [], "imports_of_interest": [], "analysis_implications": [],
        "routing": {
            "ingest_adapter": classification["format"].lower().replace(" ", "_"),
            "decompiler_adapter": "ghidra" if ghidra else None,
            "dynamic_adapter": "external_sandbox_runner" if dynamic_configured else None,
            "fallbacks_used": []
        },
        "special_conditions": {
            "packed": "unknown", "encrypted": "unknown",
            "managed_code": "yes" if classification["runtime"] in {"jvm", "android"} else "unknown",
            "self_modifying_suspected": False,
            "requires_emulation": classification["architecture"] not in {platform.machine(), "x86_64"},
            "requires_privileged_runtime": False
        },
        "tool_versions": tool_versions,
        "collection_warnings": warnings
    }
    write_json(run_dir / "ingest.json", result)
    return result


def decompile(target: Path, run_dir: Path, policy: dict[str, Any], ingest_data: dict[str, Any]) -> list[dict[str, Any]]:
    tools_cfg = policy.get("tools", {})
    ghidra = resolve_tool(tools_cfg.get("ghidra_headless"), ["analyzeHeadless", "analyzeHeadless.bat"])
    functions_path = run_dir / "functions.jsonl"
    graph_path = run_dir / "callgraph.json"
    queue_path = run_dir / "analysis_queue.json"
    functions_path.write_text("", encoding="utf-8")
    write_json(graph_path, {"nodes": [], "edges": [], "warnings": []})
    if not ghidra:
        write_json(queue_path, {"analysis_queue": [], "excluded_functions": [], "warnings": ["Ghidra headless unavailable"]})
        return []

    configured_scripts = tools_cfg.get("ghidra_script_dir")
    script_dir = Path(configured_scripts).resolve() if configured_scripts else Path(__file__).resolve().parents[2] / "ghidra_scripts"
    project_dir = run_dir / "ghidra_project"
    project_dir.mkdir(parents=True, exist_ok=True)
    timeout = int(policy.get("limits", {}).get("ghidra_timeout_seconds", 1800))
    argv = [
        ghidra, str(project_dir), "BinaryAnalysis", "-import", str(target),
        "-scriptPath", str(script_dir), "-postScript", "ExportFunctions.py",
        str(functions_path), str(graph_path)
    ]
    result = safe_run(argv, run_dir, timeout)
    raw_dir = run_dir / "raw" / "ghidra"
    raw_dir.mkdir(parents=True, exist_ok=True)
    (raw_dir / "stdout.txt").write_text(result["stdout"], encoding="utf-8")
    (raw_dir / "stderr.txt").write_text(result["stderr"], encoding="utf-8")
    write_json(raw_dir / "execution.json", {k: v for k, v in result.items() if k not in ("stdout", "stderr")})

    functions: list[dict[str, Any]] = []
    if functions_path.exists():
        for line in functions_path.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.strip():
                try:
                    functions.append(json.loads(line))
                except json.JSONDecodeError:
                    continue

    queue = []
    risky_names = ("strcpy", "strcat", "sprintf", "memcpy", "scanf", "system", "exec", "malloc", "free", "recv", "read", "open")
    for function in functions:
        text = (function.get("decompiled_code") or "").lower()
        imports = " ".join(function.get("imports_used", [])).lower()
        score = sum(1 for name in risky_names if name in text or name in imports)
        if score:
            queue.append({
                "function_id": function.get("function_id"), "address": function.get("address"),
                "priority": "high" if score >= 3 else "medium",
                "reasons": ["security-sensitive operation reference"],
                "related_functions": function.get("callers", []) + function.get("callees", [])
            })
    write_json(queue_path, {
        "analysis_queue": sorted(queue, key=lambda item: item["priority"] == "high", reverse=True),
        "excluded_functions": [],
        "warnings": [] if result["exit_code"] == 0 else ["Ghidra did not complete successfully"]
    })
    return functions


def parse_json_response(text: str) -> dict[str, Any]:
    stripped = text.strip()
    if stripped.startswith("```"):
        lines = stripped.splitlines()
        stripped = "\n".join(lines[1:-1])
    value = json.loads(stripped)
    if not isinstance(value, dict):
        raise ValueError("LLM response must be a JSON object")
    return value


def run_llm(prompt: str, policy: dict[str, Any], run_dir: Path, name: str) -> str | None:
    prompt_dir = run_dir / "prompts"
    prompt_dir.mkdir(parents=True, exist_ok=True)
    (prompt_dir / f"{name}.md").write_text(prompt, encoding="utf-8")
    command = policy.get("llm", {}).get("command") or []
    if not command:
        return None
    if not isinstance(command, list) or not all(isinstance(part, str) for part in command):
        raise ValueError("llm.command must be an argv array")
    env = os.environ.copy()
    env.update({str(k): str(v) for k, v in policy.get("llm", {}).get("environment", {}).items()})
    timeout = int(policy.get("limits", {}).get("llm_timeout_seconds", 300))
    completed = subprocess.run(
        command, input=prompt, text=True, encoding="utf-8", errors="replace",
        capture_output=True, shell=False, cwd=str(run_dir), env=env,
        timeout=timeout, check=False
    )
    raw = run_dir / "raw" / "llm"
    raw.mkdir(parents=True, exist_ok=True)
    (raw / f"{name}.stdout.txt").write_text(completed.stdout, encoding="utf-8")
    (raw / f"{name}.stderr.txt").write_text(completed.stderr, encoding="utf-8")
    if completed.returncode != 0:
        return None
    return completed.stdout


def chunks(functions: list[dict[str, Any]], max_chars: int) -> list[list[dict[str, Any]]]:
    batches: list[list[dict[str, Any]]] = []
    current: list[dict[str, Any]] = []
    size = 0
    for function in functions:
        encoded = json.dumps(function, ensure_ascii=False)
        if current and size + len(encoded) > max_chars:
            batches.append(current)
            current, size = [], 0
        current.append(function)
        size += len(encoded)
    if current:
        batches.append(current)
    return batches


def clamp_number(value: Any, low: float, high: float) -> float:
    try:
        return round(max(low, min(high, float(value))), 1)
    except (TypeError, ValueError):
        return low


def score(ingest_data: dict[str, Any], functions: list[dict[str, Any]], run_dir: Path, policy: dict[str, Any]) -> dict[str, Any]:
    """Generate candidates with the LLM, validate scores, and recompute priority."""
    findings: list[dict[str, Any]] = []
    errors: list[str] = []
    max_chars = int(policy.get("limits", {}).get("max_function_chars_per_batch", 80000))
    max_batches = int(policy.get("limits", {}).get("max_batches", 100))
    for index, batch in enumerate(chunks(functions, max_chars)[:max_batches], start=1):
        response = run_llm(static_prompt(ingest_data, batch, index), policy, run_dir, f"static-{index:04d}")
        if response is None:
            errors.append(f"batch {index}: LLM runner unavailable or failed")
            continue
        try:
            parsed = parse_json_response(response)
            findings.extend(parsed.get("findings", []))
        except (ValueError, json.JSONDecodeError) as exc:
            errors.append(f"batch {index}: invalid JSON: {exc}")

    for index, finding in enumerate(findings, start=1):
        finding["candidate_id"] = f"CAND-{index:04d}"
        finding["severity_score"] = clamp_number(finding.get("severity_score"), 0.0, 10.0)
        finding["exploitability_score"] = clamp_number(finding.get("exploitability_score"), 0.0, 10.0)
        finding["confidence_score"] = clamp_number(finding.get("confidence_score"), 0.0, 1.0)
        finding["priority_score"] = round(
            finding["severity_score"]
            * finding["exploitability_score"]
            * finding["confidence_score"]
            / 10.0,
            1,
        )
        for ev_index, evidence in enumerate(finding.get("evidence", []), start=1):
            evidence["evidence_id"] = f"EV-{index:04d}-{ev_index:02d}"
    result = {
        "schema_version": "1.0", "binary_sha256": ingest_data["artifact"]["sha256"],
        "generated_at": utcnow(), "findings": findings, "analysis_errors": errors,
        "limitations": ([] if functions else ["No decompiled functions were available"])
    }
    write_json(run_dir / "static_findings.json", result)
    write_static_markdown(run_dir / "static_analysis.md", ingest_data, result)
    return result


def gate(findings: dict[str, Any], ingest_data: dict[str, Any], run_dir: Path, policy: dict[str, Any]) -> dict[str, Any]:
    """Apply deterministic policy before any candidate reaches dynamic validation."""
    cfg = policy.get("gate", {})
    min_severity = float(cfg.get("min_severity_score", 4.0))
    min_priority = float(cfg.get("min_priority_score", 3.0))
    min_confidence = float(cfg.get("min_confidence_score", 0.35))
    manual_threshold = float(cfg.get("high_severity_manual_review", 8.0))
    max_candidates = max(0, int(cfg.get("max_dynamic_candidates", 20)))
    require_evidence = bool(cfg.get("require_evidence", True))
    dynamic_capable = bool(ingest_data.get("routing", {}).get("dynamic_adapter"))

    decisions: list[dict[str, Any]] = []
    passed: list[dict[str, Any]] = []
    ordered = sorted(
        findings.get("findings", []),
        key=lambda item: float(item.get("priority_score", 0.0)),
        reverse=True,
    )
    for finding in ordered:
        severity = float(finding.get("severity_score", 0.0))
        priority = float(finding.get("priority_score", 0.0))
        confidence = float(finding.get("confidence_score", 0.0))
        reasons: list[str] = []

        if require_evidence and not finding.get("evidence"):
            decision = "reject"
            reasons.append("required static evidence is missing")
        elif not bool(finding.get("dynamic_validation_needed", True)):
            decision = "hold"
            reasons.append("candidate does not request dynamic validation")
        elif severity >= min_severity and priority >= min_priority and confidence >= min_confidence:
            decision = "pass"
            reasons.append("severity, priority, and confidence meet gate thresholds")
        elif severity >= manual_threshold:
            decision = "manual_review"
            reasons.append("high potential severity but automatic gate thresholds are not all met")
        else:
            decision = "hold"
            reasons.append("automatic gate thresholds are not met")

        if decision == "pass" and len(passed) >= max_candidates:
            decision = "hold"
            reasons.append("dynamic candidate limit reached")
        if decision == "pass":
            passed.append(finding)
        if decision == "pass" and not dynamic_capable:
            reasons.append("passed for planning, but no dynamic sandbox adapter is configured")

        finding["gate"] = {
            "decision": decision,
            "reasons": reasons,
            "dynamic_execution_available": dynamic_capable,
        }
        decisions.append({
            "candidate_id": finding.get("candidate_id"),
            "decision": decision,
            "reasons": reasons,
            "scores": {
                "severity_score": severity,
                "priority_score": priority,
                "confidence_score": confidence,
            },
        })

    gated = {
        "schema_version": "1.0",
        "binary_sha256": ingest_data["artifact"]["sha256"],
        "policy": {
            "min_severity_score": min_severity,
            "min_priority_score": min_priority,
            "min_confidence_score": min_confidence,
            "high_severity_manual_review": manual_threshold,
            "max_dynamic_candidates": max_candidates,
            "require_evidence": require_evidence,
        },
        "decisions": decisions,
        "passed_candidate_ids": [item.get("candidate_id") for item in passed],
        "counts": {
            name: sum(1 for item in decisions if item["decision"] == name)
            for name in ("pass", "hold", "manual_review", "reject")
        },
    }
    write_json(run_dir / "gate_decisions.json", gated)
    write_json(run_dir / "static_findings.json", findings)
    return gated


def write_static_markdown(path: Path, ingest_data: dict[str, Any], findings: dict[str, Any]) -> None:
    artifact = ingest_data["artifact"]
    rows = [
        "# Static Security Analysis", "", "## 1. Executive Summary", "",
        f"- Target: `{artifact['name']}`", f"- SHA-256: `{artifact['sha256']}`",
        f"- Findings: {len(findings['findings'])}", "", "## 2. Artifact Information", "",
        f"- Format: {artifact['format']}", f"- Architecture: {artifact['architecture']}",
        f"- Analysis mode: {ingest_data['analysis_mode']}", "", "## 3. Binary Security Posture", "",
        "Protection values remain `unknown` unless a format-specific tool produced evidence.", "",
        "## 4. Attack Surface", "", "See extracted functions and call graph artifacts.", "",
        "## 5. Findings Overview", "", "| ID | Title | Status | Severity | Confidence |",
        "|---|---|---|---:|---|"
    ]
    for finding in findings["findings"]:
        rows.append(f"| {finding.get('candidate_id')} | {finding.get('title')} | {finding.get('status')} | {finding.get('severity_score')} | {finding.get('confidence')} |")
    rows.extend(["", "## 6. Detailed Findings", ""])
    if not findings["findings"]:
        rows.append("No findings were generated. This does not establish that the binary is safe.")
    for finding in findings["findings"]:
        rows.extend([
            f"### {finding.get('candidate_id')} — {finding.get('title')}", "",
            finding.get("impact", "No impact statement supplied."), "",
            f"- Status: {finding.get('status')}",
            f"- Confidence: {finding.get('confidence')}", ""
        ])
    rows.extend([
        "## 7. Rejected or Downgraded Hypotheses", "", "None recorded.", "",
        "## 8. Dynamic Validation Plan", "", "See `validation_plans.json`.", "",
        "## 9. Analysis Limitations", ""
    ])
    rows.extend(f"- {item}" for item in findings.get("limitations", []) + findings.get("analysis_errors", []))
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")


def validation(
    ingest_data: dict[str, Any], findings: dict[str, Any], gates: dict[str, Any],
    run_dir: Path, policy: dict[str, Any]
) -> tuple[dict[str, Any], dict[str, Any]]:
    passed_ids = set(gates.get("passed_candidate_ids", []))
    gated_findings = {
        **findings,
        "findings": [
            item for item in findings.get("findings", [])
            if item.get("candidate_id") in passed_ids
        ],
    }
    response = None
    if gated_findings.get("findings"):
        response = run_llm(validation_prompt(ingest_data, gated_findings, policy), policy, run_dir, "validation-plan")
    plans: dict[str, Any] = {"environment_requirements": {}, "tests": [], "warnings": []}
    if response:
        try:
            plans = parse_json_response(response)
        except (ValueError, json.JSONDecodeError) as exc:
            plans["warnings"].append(f"Invalid LLM validation plan: {exc}")
    elif gated_findings.get("findings"):
        plans["warnings"].append("LLM runner unavailable; validation plans were not generated")
    write_json(run_dir / "validation_plans.json", plans)

    dynamic_cfg = policy.get("dynamic", {})
    mode = dynamic_cfg.get("mode", "plan_only")
    runner = dynamic_cfg.get("sandbox_runner_command") or []
    results: dict[str, Any] = {"mode": mode, "results": [], "warnings": []}
    if mode == "execute":
        if not runner:
            results["warnings"].append("execute requested but no trusted sandbox_runner_command is configured")
        else:
            request = run_dir / "sandbox_request.json"
            write_json(request, {
                "target": str(Path(ingest_data["artifact"]["path"])),
                "binary_sha256": ingest_data["artifact"]["sha256"],
                "plans": plans, "artifact_root": str(run_dir / "artifacts"),
                "policy": dynamic_cfg
            })
            timeout = int(dynamic_cfg.get("timeout_seconds", 300))
            completed = safe_run([*runner, str(request)], run_dir, timeout)
            raw = run_dir / "raw" / "dynamic"
            raw.mkdir(parents=True, exist_ok=True)
            (raw / "runner.stdout.txt").write_text(completed["stdout"], encoding="utf-8")
            (raw / "runner.stderr.txt").write_text(completed["stderr"], encoding="utf-8")
            try:
                results = parse_json_response(completed["stdout"])
            except (ValueError, json.JSONDecodeError):
                results["warnings"].append("sandbox runner did not return valid JSON")
    else:
        results["warnings"].append("Dynamic execution is plan-only by policy")
    write_json(run_dir / "validation_results.json", results)
    return plans, results


def artifact_manifest(run_dir: Path) -> dict[str, Any]:
    artifacts = []
    root = run_dir / "artifacts"
    if root.exists():
        for index, path in enumerate(sorted(p for p in root.rglob("*") if p.is_file()), start=1):
            artifacts.append({
                "artifact_id": f"ART-{index:04d}", "type": path.suffix.lstrip(".") or "other",
                "path": str(path.relative_to(run_dir)), "sha256": sha256_file(path),
                "created_at": utcnow(), "contains_sensitive_data": None,
                "description": "Collected by trusted sandbox runner"
            })
    result = {"artifacts": artifacts}
    write_json(run_dir / "artifact_manifest.json", result)
    return result


def final_report(
    ingest_data: dict[str, Any], findings: dict[str, Any], gates: dict[str, Any], plans: dict[str, Any],
    results: dict[str, Any], manifest: dict[str, Any], run_dir: Path, policy: dict[str, Any]
) -> None:
    prompt = report_prompt(ingest_data, findings, gates, plans, results, manifest)
    response = run_llm(prompt, policy, run_dir, "final-report")
    path = run_dir / "security_report.md"
    if response and response.lstrip().startswith("#"):
        path.write_text(response.strip() + "\n", encoding="utf-8")
        return
    artifact = ingest_data["artifact"]
    status_counts: dict[str, int] = {}
    for result in results.get("results", []):
        status = result.get("status", "inconclusive")
        status_counts[status] = status_counts.get(status, 0) + 1
    text = f"""# Binary Security Assessment Report

## 1. Executive Summary

- Target: `{artifact['name']}`
- SHA-256: `{artifact['sha256']}`
- Analysis mode: `{ingest_data['analysis_mode']}`
- Static candidates: {len(findings.get('findings', []))}
- Gate decisions: {json.dumps(gates.get('counts', {}), ensure_ascii=False)}
- Dynamic results: {json.dumps(status_counts, ensure_ascii=False)}

No LLM-generated final narrative was available. This report is a deterministic summary and does not establish that the binary is safe.

## 2. Scope and Authorization

The pipeline assumes the operator is authorized to analyze the supplied binary. Dynamic execution is delegated exclusively to a separately configured trusted sandbox runner.

## 3. Artifact Identification

| Item | Value |
|---|---|
| Name | `{artifact['name']}` |
| SHA-256 | `{artifact['sha256']}` |
| Format | {artifact['format']} |
| Architecture | {artifact['architecture']} |
| Size | {artifact['size_bytes']} bytes |
| Entry point | {artifact['entry_point']} |

## 4. Methodology

Metadata ingest, optional Ghidra headless extraction, batched LLM static analysis, sandbox validation planning, evidence correlation, and reporting.

## 5. Security Mitigations

See `ingest.json`. Unknown values were not inferred.

## 6. Attack Surface

See `functions.jsonl` and `callgraph.json`.

## 7. Findings Summary

See `static_findings.json`.

## 8. Detailed Findings

See `static_analysis.md`.

## 9. Unconfirmed and Inconclusive Candidates

See `validation_results.json`.

## 10. Rejected Hypotheses

None recorded by the deterministic fallback reporter.

## 11. Evidence Manifest

See `artifact_manifest.json`.

## 12. Limitations

{os.linesep.join('- ' + item for item in ingest_data.get('collection_warnings', []) + findings.get('analysis_errors', [])) or '- None recorded.'}

## 13. Recommended Remediation Priority

Prioritize confirmed findings by observed impact, then partially confirmed and high-confidence static candidates.

## Appendix A. Tools and Versions

```json
{json.dumps(ingest_data.get('tool_versions', {}), ensure_ascii=False, indent=2)}
```

## Appendix B. Dynamic Test Matrix

See `validation_plans.json` and `validation_results.json`.
"""
    path.write_text(text, encoding="utf-8")


def analyze(target: Path, output_root: Path, policy: dict[str, Any]) -> Path:
    target = target.expanduser().resolve(strict=True)
    if not target.is_file():
        raise ValueError("target must be a regular file")
    digest = sha256_file(target)
    run_dir = output_root.expanduser().resolve() / digest
    run_dir.mkdir(parents=True, exist_ok=True)
    input_dir = run_dir / "input"
    input_dir.mkdir(exist_ok=True)
    write_json(run_dir / "run.json", {
        "schema_version": "1.0", "started_at": utcnow(), "target": str(target),
        "binary_sha256": digest, "original_is_read_only": True
    })
    pipeline_state = {
        "stages": {
            "extract": "in_progress",
            "decompile": "pending",
            "score": "pending",
            "gate": "pending",
            "validate": "pending",
            "report": "pending",
        }
    }
    write_json(run_dir / "pipeline_state.json", pipeline_state)
    ingest_data = extract(target, run_dir, policy)
    pipeline_state["stages"].update({"extract": "completed", "decompile": "in_progress"})
    write_json(run_dir / "pipeline_state.json", pipeline_state)
    functions = decompile(target, run_dir, policy, ingest_data)
    pipeline_state["stages"].update({
        "decompile": "completed" if functions else "degraded",
        "score": "in_progress",
    })
    write_json(run_dir / "pipeline_state.json", pipeline_state)
    findings = score(ingest_data, functions, run_dir, policy)
    pipeline_state["stages"].update({
        "score": "degraded" if findings.get("analysis_errors") or not functions else "completed",
        "gate": "in_progress",
    })
    write_json(run_dir / "pipeline_state.json", pipeline_state)
    gates = gate(findings, ingest_data, run_dir, policy)
    pipeline_state["stages"].update({"gate": "completed", "validate": "in_progress"})
    write_json(run_dir / "pipeline_state.json", pipeline_state)
    plans, results = validation(ingest_data, findings, gates, run_dir, policy)
    pipeline_state["stages"].update({"validate": "completed", "report": "in_progress"})
    write_json(run_dir / "pipeline_state.json", pipeline_state)
    manifest = artifact_manifest(run_dir)
    final_report(ingest_data, findings, gates, plans, results, manifest, run_dir, policy)
    pipeline_state["stages"]["report"] = "completed"
    write_json(run_dir / "pipeline_state.json", pipeline_state)
    write_json(run_dir / "completion.json", {
        "completed_at": utcnow(), "analysis_complete": True,
        "degraded": bool(ingest_data.get("collection_warnings") or findings.get("analysis_errors")),
        "outputs": [
            "pipeline_state.json", "ingest.json", "functions.jsonl", "callgraph.json",
            "analysis_queue.json", "gate_decisions.json",
            "static_findings.json", "static_analysis.md", "validation_plans.json",
            "validation_results.json", "artifact_manifest.json", "security_report.md"
        ]
    })
    return run_dir
