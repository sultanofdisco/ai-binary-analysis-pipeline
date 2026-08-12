"""Trusted local runner for narrowly-scoped sanitizer reproduction harnesses.

The runner never executes repository binaries. It recognizes a reviewed candidate
shape, compiles a minimal reproducer in a temporary directory, and clearly labels
the result as isolated_harness so it cannot be mistaken for target reachability.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any


SPDIF_HARNESS = r"""
int main(void) {
    const unsigned long long alloc_size = 8;
    const unsigned long long offset = 4;
    const unsigned long long length = 4;
    unsigned char data[8];
    for (unsigned long long i = 0; i < alloc_size; ++i) data[i] = (unsigned char)i;

    /* Mirrors: in_data = in->data + in->offset, followed by the second
       in->offset in spdif_do_processing's byte-swap loop. The ordinary
       buffer contract offset + length <= alloc_size still holds. */
    unsigned char *in_data = data + offset;
    const unsigned long long frame_size = length / 2;
    volatile unsigned char output = 0;
    for (unsigned long long i = 0; i < frame_size; ++i) {
        output ^= in_data[offset + i * 2 + 1];
        output ^= in_data[offset + i * 2];
    }
    return output == 255;
}
"""


def result(**values: Any) -> int:
    sys.stdout.write(json.dumps(values, ensure_ascii=False) + "\n")
    return 0


def main() -> int:
    try:
        request = json.loads(sys.stdin.buffer.read().decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return result(
            status="inconclusive", scope="isolated_harness", sanitizer_evidence=False,
            summary=f"invalid runner request: {exc}", evidence=[],
        )
    candidate = request.get("candidate") or {}
    sink = candidate.get("sink") or {}
    title = str(candidate.get("title", "")).lower()
    if sink.get("file") != "interface/mmal/components/spdif.c" or "offset" not in title:
        return result(
            status="inconclusive", scope="isolated_harness", sanitizer_evidence=False,
            summary="no reviewed dynamic harness is registered for this candidate",
            evidence=[], limitations=["candidate-specific harness is unavailable"],
        )

    backend = os.environ.get("ASAN_BACKEND", "auto").lower()
    clang = os.environ.get("CLANG_BIN") or shutil.which("clang")
    wsl = shutil.which("wsl.exe") or shutil.which("wsl")
    if backend == "auto":
        backend = "wsl" if os.name == "nt" and wsl else "native"
    if backend == "wsl" and not wsl:
        return result(
            status="inconclusive", scope="isolated_harness", sanitizer_evidence=False,
            summary="WSL was not found", evidence=[], limitations=["ASan toolchain unavailable"],
        )
    if backend != "wsl" and not clang:
        return result(
            status="inconclusive", scope="isolated_harness", sanitizer_evidence=False,
            summary="clang was not found", evidence=[], limitations=["ASan toolchain unavailable"],
        )
    with tempfile.TemporaryDirectory(prefix="binsec-spdif-") as directory:
        root = Path(directory)
        source, binary = root / "spdif_offset_harness.c", root / "spdif_offset_harness.exe"
        source.write_text(SPDIF_HARNESS, encoding="utf-8")
        if backend == "wsl":
            converted = []
            for path in (source, binary):
                conversion = subprocess.run(
                    [wsl, "-e", "wslpath", "-a", "-u", str(path)],
                    capture_output=True, text=True, encoding="utf-8", errors="replace",
                    shell=False, timeout=30, check=False,
                )
                if conversion.returncode != 0:
                    return result(
                        status="inconclusive", scope="isolated_harness", sanitizer_evidence=False,
                        summary="WSL path conversion failed", evidence=[{
                            "kind": "toolchain", "excerpt": conversion.stderr[-3000:],
                        }], limitations=["ASan harness was not executed"],
                    )
                converted.append(conversion.stdout.strip())
            source_arg, binary_arg = converted
            compile_command = [
                wsl, "-e", "clang", "-fsanitize=address", "-fno-omit-frame-pointer",
                "-O1", source_arg, "-o", binary_arg,
            ]
            execution_command = [wsl, "-e", binary_arg]
        else:
            compile_command = [
                clang, "-fsanitize=address", "-fno-omit-frame-pointer", "-O1",
                str(source), "-o", str(binary),
            ]
            execution_command = [str(binary)]
        compile_result = subprocess.run(
            compile_command,
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            shell=False, timeout=60, check=False,
        )
        if compile_result.returncode != 0:
            return result(
                status="inconclusive", scope="isolated_harness", sanitizer_evidence=False,
                summary="ASan harness compilation failed", evidence=[{
                    "kind": "compiler", "excerpt": compile_result.stderr[-3000:],
                }], limitations=["target code was not executed"],
            )
        execution = subprocess.run(
            execution_command, capture_output=True, text=True, encoding="utf-8", errors="replace",
            shell=False, timeout=30, check=False,
        )
        output = (execution.stderr + "\n" + execution.stdout).strip()
        reproduced = "AddressSanitizer" in output and "buffer-overflow" in output
        return result(
            status="reproduced" if reproduced else "not_reproduced",
            scope="isolated_harness", sanitizer="address", backend=backend,
            sanitizer_evidence=reproduced,
            summary=(
                "ASan reproduced an out-of-bounds read when a valid non-zero buffer offset is applied twice"
                if reproduced else "the isolated ASan harness did not report the expected out-of-bounds read"
            ),
            preconditions={"alloc_size": 8, "offset": 4, "length": 4, "offset_plus_length_valid": True},
            evidence=[{
                "kind": "asan", "exit_code": execution.returncode, "excerpt": output[-5000:],
            }],
            limitations=[
                "isolated arithmetic reproduction; the Raspberry Pi target function was not linked or executed",
                "a real producer path delivering non-zero MMAL_BUFFER_HEADER_T.offset remains to be proven",
            ],
        )


if __name__ == "__main__":
    raise SystemExit(main())
