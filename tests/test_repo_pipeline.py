from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

from binsec_pipeline.codeql import sarif_to_candidates
from binsec_pipeline.repo_pipeline import (
    analyze_repository, fp_gate, local_evidence_checks, make_batches,
    run_repository_dynamic_validation, select_analysis_batches,
    select_dynamic_candidates, select_hybrid_analysis_batches, select_verification_queue,
)
from binsec_pipeline.blindspot import extract_functions


class MultiAgentRepositoryTests(unittest.TestCase):
    def test_consensus_candidate_is_first_in_verification_queue(self) -> None:
        candidates = [
            {"candidate_id": "CODEQL-HIGH", "priority_score": 10, "category": "memory", "batch_ids": [], "detected_by": ["codeql"]},
            {"candidate_id": "CONSENSUS", "priority_score": 2, "category": "parser", "batch_ids": ["BLINDSPOT-001"],
             "detected_by": ["state_authorization_gap", "resource_error_gap", "parser_protocol_gap"]},
        ]
        queue = select_verification_queue(candidates, 2, blindspot_slots=1)
        self.assertEqual(queue[0]["candidate_id"], "CONSENSUS")

    def test_validation_queue_reserves_blindspot_slots(self) -> None:
        candidates = [
            {"candidate_id": "CODEQL-HIGH", "priority_score": 10, "category": "memory", "batch_ids": []},
            {"candidate_id": "CODEQL-MID", "priority_score": 9, "category": "integer", "batch_ids": []},
            {"candidate_id": "BLIND-A", "priority_score": 3, "category": "parser", "batch_ids": ["BLINDSPOT-001"]},
            {"candidate_id": "BLIND-B", "priority_score": 2, "category": "state", "batch_ids": ["BLINDSPOT-002"]},
        ]
        queue = select_verification_queue(candidates, 3, blindspot_slots=2)
        self.assertEqual([item["candidate_id"] for item in queue[:2]], ["BLIND-A", "BLIND-B"])
        self.assertEqual(queue[2]["candidate_id"], "CODEQL-HIGH")

    def test_hold_only_dynamic_runner_keeps_isolated_reproduction_on_hold(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            repo, run_dir = root / "repo", root / "run"
            repo.mkdir()
            source = repo / "candidate.c"
            source.write_text("int candidate(void) { return 0; }\n", encoding="utf-8")
            runner = root / "runner.py"
            runner.write_text(
                "import json, sys\n"
                "request = json.load(sys.stdin)\n"
                "print(json.dumps({'status':'reproduced','scope':'isolated_harness',"
                "'sanitizer_evidence':True,'summary':'fixture','evidence':[]}))\n",
                encoding="utf-8",
            )
            candidate = {
                "candidate_id": "CAND-0001", "title": "candidate", "priority_score": 4,
                "detected_by": ["state_authorization_gap", "resource_error_gap"],
                "source": {"file": "candidate.c", "line": 1},
                "sink": {"file": "candidate.c", "line": 1}, "evidence": [],
            }
            gate = {"decisions": [{
                "candidate_id": "CAND-0001", "decision": "hold", "reasons": [],
                "local_evidence_checks": {"passed": True, "failures": []},
                "independent_detector_count": 2, "claude_verification": None,
            }], "counts": {"pass": 0, "hold": 1, "manual_review": 0, "reject": 0}}
            policy = {"dynamic": {
                "mode": "execute", "sandbox_runner_command": [sys.executable, str(runner)],
                "timeout_seconds": 30, "max_candidates": 1,
                "minimum_independent_detectors": 2,
            }}
            self.assertEqual(select_dynamic_candidates([candidate], gate, policy), [candidate])
            dynamic, final_gate = run_repository_dynamic_validation(
                repo, run_dir, [candidate], gate, policy
            )
            self.assertEqual(dynamic["reproduced_candidates"], 1)
            self.assertEqual(dynamic["target_confirmed_candidates"], 0)
            self.assertEqual(final_gate["counts"]["hold"], 1)
            self.assertIn("target reachability remains unproven", final_gate["decisions"][0]["reasons"][-1])

    def test_blindspot_extraction_marks_observed_codeql_function(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)
            source = repo / "parser.c"
            source.write_text(
                "int alerted(char *p, int len) { return p[len]; }\n"
                "int parse_frame(char *p, int length, int count) {\n"
                "  int status = read(0, p, length);\n"
                "  while (count--) { if (length > 0) length--; }\n"
                "  return 0;\n}\n",
                encoding="utf-8",
            )
            alerts = [{"sink": {"file": "parser.c", "line": 1}, "source": {"file": "parser.c", "line": 1}}]
            functions = extract_functions(repo, [source], alerts)
            by_name = {item["name"]: item for item in functions}
            self.assertTrue(by_name["alerted"]["codeql_touched"])
            self.assertFalse(by_name["parse_frame"]["codeql_touched"])
            self.assertGreaterEqual(by_name["parse_frame"]["blindspot_score"], 6)

    def test_hybrid_selection_adds_no_alert_functions(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)
            files = []
            for name in ("alerted.c", "parse.c", "resource.c"):
                path = repo / name
                path.write_text(
                    ("int alerted(char *p, int len) { return p[len]; }\n" if name == "alerted.c" else "")
                    + f"int parse_{name.replace('.', '_')}(char *p, int length, int count) {{\n"
                    "  int status = read(0, p, length);\n"
                    "  while (count--) { if (length > 0) length--; }\n"
                    "  return 0;\n}\n",
                    encoding="utf-8",
                )
                files.append(path)
            batches = make_batches(repo, files, {"repository": {"batch_max_chars": 250}})
            alert = {
                "local_id": "CODEQL-0001", "category": "test", "severity_score": 8,
                "confidence_score": .8, "source": {"file": "alerted.c", "line": 1},
                "sink": {"file": "alerted.c", "line": 1}, "evidence": [],
            }
            policy = {
                "repository": {"batch_max_chars": 1000},
                "selection": {"codeql_batches": 1, "blindspot_batches": 2, "blindspot_min_score": 6},
            }
            selected, _, manifest = select_hybrid_analysis_batches(
                repo, files, batches, [alert], [alert], policy, 3
            )
            self.assertEqual([item["selection_origin"] for item in selected].count("codeql_alert"), 1)
            self.assertEqual([item["selection_origin"] for item in selected].count("blindspot_no_codeql_alert"), 2)
            self.assertTrue(all(not item["codeql_touched"] for batch in selected[1:] for item in batch["functions"]))
            self.assertEqual(manifest["blindspot_no_alert_batches"], 2)

    def test_high_precision_codeql_plus_claude_can_pass_without_duplicate_llm_detection(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)
            (repo / "flow.c").write_text("char *input;\nvoid sink(void) { puts(input); }\n", encoding="utf-8")
            candidate = {
                "candidate_id": "CAND-0001", "origins": ["codeql"], "detected_by": ["codeql"],
                "codeql": {"rule_id": "cpp/test", "precision": "high"},
                "source": {"file": "flow.c", "line": 1}, "sink": {"file": "flow.c", "line": 2},
                "evidence": [{"file": "flow.c", "line": 2, "excerpt": "puts(input)"}],
            }
            verification = {
                "provider": "anthropic", "model": "claude-test", "verdict": "accept",
                "confidence": 0.9, "evidence_location_valid": True,
                "source_attacker_controlled": True, "sink_security_sensitive": True,
                "path_reachable": True, "false_positive_reasons": [], "missing_proof": [],
            }
            policy = {
                "multi_agent": {"claude_validator": {
                    "required_for_pass": True, "required_provider": "anthropic", "accept_confidence": 0.75,
                }},
                "fp_gate": {
                    "require_existing_file": True, "require_valid_line": True,
                    "require_excerpt_match": True, "require_source_and_sink": True,
                    "minimum_independent_detectors": 2, "allow_single_detector_with_claude_accept": False,
                    "allow_codeql_with_claude_accept": True,
                    "minimum_codeql_precision_for_single_detector": "high",
                },
            }
            result = fp_gate(repo, [candidate], {"CAND-0001": verification}, policy)
            self.assertEqual(result["counts"]["pass"], 1)

    def test_sarif_normalization_and_codeql_batch_priority(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)
            first = repo / "first.c"
            second = repo / "second.c"
            first.write_text("int safe(void) { return 0; }\n", encoding="utf-8")
            second.write_text("char *input;\nvoid sink(char *p) { strcpy(p, input); }\n", encoding="utf-8")
            sarif = {"runs": [{
                "tool": {"driver": {"rules": [{
                    "id": "cpp/test-flow", "name": "Test flow",
                    "properties": {"precision": "high", "tags": ["external/cwe/cwe-120"]},
                }]}},
                "results": [{
                    "ruleId": "cpp/test-flow", "level": "error",
                    "message": {"text": "Unbounded copy"},
                    "locations": [{"physicalLocation": {
                        "artifactLocation": {"uri": "second.c"}, "region": {"startLine": 2},
                    }}],
                    "codeFlows": [{"threadFlows": [{"locations": [
                        {"location": {"physicalLocation": {
                            "artifactLocation": {"uri": "second.c"}, "region": {"startLine": 1},
                        }}},
                        {"location": {"physicalLocation": {
                            "artifactLocation": {"uri": "second.c"}, "region": {"startLine": 2},
                        }}},
                    ]}]}],
                }],
            }]}
            findings = sarif_to_candidates(sarif, repo)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["cwe"], "CWE-120")
            self.assertEqual(findings[0]["codeql"]["precision"], "high")
            batches = make_batches(repo, [first, second], {"repository": {"batch_max_chars": 100}})
            selected = select_analysis_batches(batches, findings, 1)
            self.assertEqual(selected[0]["files"][0]["file"], "second.c")

    def test_large_files_are_split_and_initial_batches_cover_distinct_files(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)
            files = []
            for index in range(3):
                path = repo / f"large{index}.c"
                path.write_text("\n".join(f"int value_{line} = {line};" for line in range(40)), encoding="utf-8")
                files.append(path)
            policy = {"repository": {"batch_max_chars": 200}}
            batches = make_batches(repo, files, policy)
            self.assertGreaterEqual(len(batches), 3)
            self.assertTrue(all(sum(len(item["code"]) for item in batch["files"]) <= 200 for batch in batches))
            first_files = [batch["files"][0]["file"] for batch in batches[:3]]
            self.assertEqual(len(set(first_files)), 3)

    def test_false_evidence_and_claude_counterexample_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)
            (repo / "safe.c").write_text("int safe(void) { return 0; }\n", encoding="utf-8")
            candidate = {
                "candidate_id": "CAND-0001", "detected_by": ["memory_safety", "input_boundary"],
                "source": {"file": "safe.c", "line": 1},
                "sink": {"file": "safe.c", "line": 1},
                "evidence": [{"file": "safe.c", "line": 1, "excerpt": "strcpy(x, y)"}],
            }
            policy = {
                "multi_agent": {"claude_validator": {
                    "required_for_pass": True, "required_provider": "anthropic",
                    "accept_confidence": 0.75,
                }},
                "fp_gate": {
                    "require_existing_file": True, "require_valid_line": True,
                    "require_excerpt_match": True, "require_source_and_sink": True,
                    "minimum_independent_detectors": 2,
                    "allow_single_detector_with_claude_accept": True,
                },
            }
            checks = local_evidence_checks(repo, candidate, policy)
            self.assertFalse(checks["passed"])
            verification = {
                "provider": "anthropic", "model": "claude-test",
                "verdict": "reject", "confidence": 0.99,
                "evidence_location_valid": False,
                "source_attacker_controlled": False,
                "sink_security_sensitive": False, "path_reachable": False,
                "false_positive_reasons": ["the cited operation is absent"],
                "missing_proof": [],
            }
            result = fp_gate(repo, [candidate], {"CAND-0001": verification}, policy)
            self.assertEqual(result["counts"]["reject"], 1)

    def test_three_batches_roles_claude_and_fp_gate(self) -> None:
        project = Path(__file__).resolve().parents[1]
        primary = project / "scripts" / "mock_multi_agent_runner.py"
        claude = project / "scripts" / "mock_claude_validator.py"
        policy = {
            "limits": {"llm_timeout_seconds": 30},
            "repository": {
                "source_extensions": [".c"], "exclude_directories": [".git"],
                "max_file_bytes": 10000, "batch_max_chars": 100,
                "required_batch_results": 3,
            },
            "multi_agent": {
                "primary_runner": {"command": [sys.executable, str(primary)], "environment": {}},
                "claude_validator": {
                    "command": [sys.executable, str(claude)], "environment": {},
                    "required_for_pass": True, "accept_confidence": 0.75,
                },
                "max_parallel_agents": 3, "cache_enabled": True,
            },
            "fp_gate": {
                "require_existing_file": True, "require_valid_line": True,
                "require_excerpt_match": True, "require_source_and_sink": True,
                "minimum_independent_detectors": 2,
                "allow_single_detector_with_claude_accept": True,
            },
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            repo = root / "repo"
            repo.mkdir()
            for index in range(3):
                (repo / f"file{index}.c").write_text(
                    "char *input;\nvoid f(char *buf) { strcpy(buf, input); }\n",
                    encoding="utf-8",
                )
            run_dir = analyze_repository(repo, root / "runs", policy)
            compliance = json.loads((run_dir / "assignment_compliance.json").read_text(encoding="utf-8"))
            gate = json.loads((run_dir / "fp_gate.json").read_text(encoding="utf-8"))
            metrics = json.loads((run_dir / "token_metrics.json").read_text(encoding="utf-8"))
            self.assertEqual(compliance["distinct_primary_roles"], [
                "parser_protocol_gap", "resource_error_gap", "state_authorization_gap"
            ])
            self.assertEqual(compliance["completed_batch_results"], 3)
            self.assertGreaterEqual(compliance["claude_verifications"], 3)
            self.assertTrue(compliance["structural_ready"])
            self.assertFalse(compliance["actual_claude_verified"])
            self.assertFalse(compliance["target_repository_match"])
            self.assertFalse(compliance["assignment_ready"])
            self.assertEqual(gate["counts"]["reject"], 0)
            self.assertGreater(gate["counts"]["pass"], 0)
            self.assertTrue(any(item["role"] == "claude_false_positive_validator" for item in metrics["calls"]))


if __name__ == "__main__":
    unittest.main()
