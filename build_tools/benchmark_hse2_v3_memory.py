"""Compare HSE2 v2-v5 memory, runtime, artifact size, and sampled workspace use on Windows."""

from __future__ import annotations

import argparse
import contextlib
import ctypes
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import tracemalloc


class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("cb", ctypes.c_ulong),
        ("PageFaultCount", ctypes.c_ulong),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


def _peak_working_set(pid: int) -> int:
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    psapi = ctypes.WinDLL("psapi", use_last_error=True)
    kernel32.OpenProcess.argtypes = (ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong)
    kernel32.OpenProcess.restype = ctypes.c_void_p
    kernel32.CloseHandle.argtypes = (ctypes.c_void_p,)
    psapi.GetProcessMemoryInfo.argtypes = (ctypes.c_void_p, ctypes.POINTER(PROCESS_MEMORY_COUNTERS), ctypes.c_ulong)
    psapi.GetProcessMemoryInfo.restype = ctypes.c_int
    handle = kernel32.OpenProcess(0x410, False, pid)  # PROCESS_QUERY_INFORMATION | PROCESS_VM_READ
    if not handle:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        counters = PROCESS_MEMORY_COUNTERS()
        counters.cb = ctypes.sizeof(counters)
        if not psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):
            raise ctypes.WinError(ctypes.get_last_error())
        return int(counters.PeakWorkingSetSize)
    finally:
        kernel32.CloseHandle(handle)


def _write_payload(path: Path, size_bytes: int) -> None:
    block = bytes(range(256)) * 4096
    remaining = size_bytes
    with path.open("wb") as stream:
        while remaining:
            part = block[: min(len(block), remaining)]
            stream.write(part)
            remaining -= len(part)


def _write_manifest_payload(root: Path, size_bytes: int, file_count: int) -> None:
    if size_bytes < file_count or file_count <= 0:
        raise ValueError("manifest size must provide at least one byte per file")
    base_size, remainder = divmod(size_bytes, file_count)
    for index in range(file_count):
        relative = Path(f"nested-{index // 4:03d}") / f"payload-{index:04d}.bin"
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        _write_payload(path, base_size + (index < remainder))


def _workspace_bytes(root: Path) -> int:
    total = 0
    for path in root.rglob("*"):
        if path.is_file():
            try:
                total += path.stat().st_size
            except OSError:
                continue
    return total


def _manifest_hashes(root: Path, *, single_file: bool = False) -> dict[str, str]:
    paths = [root] if single_file else [path for path in root.rglob("*") if path.is_file()]
    result: dict[str, str] = {}
    for path in paths:
        relative = path.name if single_file else path.relative_to(root).as_posix()
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(block)
        result[relative] = digest.hexdigest()
    return result


def _worker(
    operation: str, source: Path, archive: Path, output_dir: Path, keyfile: Path, format_version: int,
) -> dict[str, int]:
    from high_security_encryptor.hse2_create_cli import main as create_main
    from high_security_encryptor.hse2_open_cli import main as open_main

    tracemalloc.start()
    if format_version in (4, 5):
        files = [
            (path.relative_to(source).as_posix(), path)
            for path in sorted(source.rglob("*"))
            if path.is_file()
        ] if source.is_dir() else [(source.name, source)]
        view_files = (files, files)
        if operation == "create" and format_version == 4:
            from high_security_encryptor.hse2.container_v4_records import V4_RECORD_PAYLOAD_SIZE
            from high_security_encryptor.hse2.container_v4_workflows import create_v4_archive

            records_per_view = sum(
                (path.stat().st_size + V4_RECORD_PAYLOAD_SIZE - 1) // V4_RECORD_PAYLOAD_SIZE
                for _name, path in files
            )
            create_v4_archive(
                output_path=archive,
                view_passwords=("benchmark-primary", "benchmark-secondary"),
                view_files=view_files,
                capacity_records=max(2, records_per_view * 2),
            )
        elif operation == "create":
            from high_security_encryptor.hse2.container_v5_workflows import create_v5_archive

            create_v5_archive(
                output_path=archive,
                view_passwords=("benchmark-primary", "benchmark-secondary"),
                view_files=view_files,
            )
        elif format_version == 4:
            from high_security_encryptor.hse2.container_v4_workflows import restore_v4_archive

            restore_v4_archive(input_path=archive, password="benchmark-primary", output_dir=output_dir)  # pragma: allowlist secret
        else:
            from high_security_encryptor.hse2.container_v5_workflows import restore_v5_archive

            restore_v5_archive(input_path=archive, password="benchmark-primary", output_dir=output_dir)  # pragma: allowlist secret
        _current_bytes, peak_python_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        return {"peak_python_bytes": peak_python_bytes, "peak_working_set_bytes": _peak_working_set(os.getpid())}
    if operation == "create":
        call = create_main
        args = ["--root", str(source), "--output", str(archive), "--keyfile", str(keyfile),
                "--chunk-size", "1048576", "--format-version", str(format_version), "--compact"]
    else:
        call = open_main
        args = ["--input", str(archive), "--output-dir", str(output_dir), "--keyfile", str(keyfile), "--compact"]

    stdout = io.StringIO()
    stderr = io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        exit_code = call(args)
    _current_bytes, peak_python_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    if exit_code:
        raise RuntimeError(f"{operation} failed ({exit_code}): {stderr.getvalue().strip()}")
    return {"peak_python_bytes": peak_python_bytes, "peak_working_set_bytes": _peak_working_set(os.getpid())}


def _measure(
    operation: str, source: Path, archive: Path, output_dir: Path, keyfile: Path, format_version: int,
) -> dict[str, int]:
    command = [sys.executable, str(Path(__file__).resolve()), "--worker", operation,
               "--source", str(source), "--archive", str(archive),
               "--output-dir", str(output_dir), "--keyfile", str(keyfile),
               "--format-version", str(format_version)]
    started = time.perf_counter()
    workspace_baseline_bytes = _workspace_bytes(source.parent)
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    sampled_peak_workspace_bytes = 0
    while process.poll() is None:
        workspace_growth = _workspace_bytes(source.parent) - workspace_baseline_bytes
        sampled_peak_workspace_bytes = max(sampled_peak_workspace_bytes, workspace_growth)
        time.sleep(0.02)
    stdout, stderr = process.communicate()
    sampled_peak_workspace_bytes = max(
        sampled_peak_workspace_bytes,
        _workspace_bytes(source.parent) - workspace_baseline_bytes,
    )
    elapsed_seconds = time.perf_counter() - started
    if process.returncode:
        raise RuntimeError(f"{operation} worker failed: {stderr.strip() or stdout.strip()}")
    result = json.loads(stdout)
    source_bytes = _workspace_bytes(source) if source.is_dir() else source.stat().st_size
    size_mib = source_bytes // (1024 * 1024)
    file_count = sum(1 for path in source.rglob("*") if path.is_file()) if source.is_dir() else 1
    measured = {
        "format_version": format_version,
        "operation": f"v{format_version}-{operation}-{size_mib}MiB-{file_count}files",
        "source_file_count": file_count,
        "source_size_bytes": source_bytes,
        "elapsed_seconds": round(elapsed_seconds, 3),
        "sampled_peak_workspace_bytes": sampled_peak_workspace_bytes,
        "peak_python_heap_mib": round(result["peak_python_bytes"] / (1024 * 1024), 2),
        "peak_working_set_mib": round(result["peak_working_set_bytes"] / (1024 * 1024), 2),
    }
    if operation == "create":
        measured["archive_size_bytes"] = archive.stat().st_size
    else:
        measured["restored_size_bytes"] = sum(path.stat().st_size for path in output_dir.rglob("*") if path.is_file())
        expected = _manifest_hashes(source, single_file=source.is_file())
        actual = _manifest_hashes(output_dir)
        if source.is_dir() and format_version in (2, 3):
            root_prefix = f"{source.name}/"
            if actual and all(name.startswith(root_prefix) for name in actual):
                actual = {name.removeprefix(root_prefix): digest for name, digest in actual.items()}
        if actual != expected:
            raise RuntimeError("restored manifest paths or SHA-256 digests do not match the source")
        measured["restored_file_count"] = len(actual)
        measured["restored_manifest_sha256"] = hashlib.sha256(
            json.dumps(actual, sort_keys=True).encode("utf-8")
        ).hexdigest()
    print(json.dumps(measured, sort_keys=True))
    result["elapsed_milliseconds"] = int(elapsed_seconds * 1000)
    return result


def main(argv: list[str] | None = None) -> int:
    args_list = sys.argv[1:] if argv is None else argv
    if args_list and args_list[0] == "--worker":
        parser = argparse.ArgumentParser()
        parser.add_argument("--worker", choices=("create", "open"), required=True)
        parser.add_argument("--source", type=Path, required=True)
        parser.add_argument("--archive", type=Path, required=True)
        parser.add_argument("--output-dir", type=Path, required=True)
        parser.add_argument("--keyfile", type=Path, required=True)
        parser.add_argument("--format-version", type=int, choices=(2, 3, 4, 5), required=True)
        args = parser.parse_args(args_list)
        try:
            print(json.dumps(_worker(
                args.worker, args.source, args.archive, args.output_dir, args.keyfile, args.format_version,
            )))
            return 0
        except Exception as exc:
            print(str(exc), file=sys.stderr)
            return 1

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--small-mib", type=int, default=8)
    parser.add_argument("--large-mib", type=int, default=128)
    parser.add_argument("--file-count", type=int, default=16, help="Files in each nested multi-file manifest sample.")
    parser.add_argument("--max-growth-mib", type=float, default=32.0)
    parser.add_argument("--format-versions", type=int, nargs="+", choices=(2, 3, 4, 5), default=(3,))
    parser.add_argument("--report-only", action="store_true", help="Measure all requested formats without enforcing the memory-growth budget.")
    args = parser.parse_args(args_list)
    if os.name != "nt":
        parser.error("this benchmark measures Windows working set and must run on Windows")
    if args.small_mib <= 0 or args.large_mib <= args.small_mib or args.max_growth_mib <= 0:
        parser.error("require 0 < --small-mib < --large-mib and a positive --max-growth-mib")
    if args.file_count <= 0 or args.file_count > args.small_mib * 1024 * 1024:
        parser.error("--file-count must be positive and no larger than the smallest sample in bytes")

    with tempfile.TemporaryDirectory(prefix="hse2-v3-memory-") as temp_dir:
        base = Path(temp_dir)
        keyfile = base / "benchmark.key"
        keyfile.write_bytes(b"HSE2-MEMORY-BENCHMARK-KEY-000000")
        measurements: dict[str, dict[str, dict[str, dict[str, int]]]] = {}
        for format_version in args.format_versions:
            measurements[str(format_version)] = {}
            for size_mib in (args.small_mib, args.large_mib):
                source = base / f"payload-{size_mib}MiB"
                archive = base / f"archive-v{format_version}-{size_mib}MiB.hse2"
                output_dir = base / f"opened-v{format_version}-{size_mib}MiB"
                _write_manifest_payload(source, size_mib * 1024 * 1024, args.file_count)
                measurements[str(format_version)][str(size_mib)] = {
                    operation: _measure(operation, source, archive, output_dir, keyfile, format_version)
                    for operation in ("create", "open")
                }

        growth: dict[str, dict[str, dict[str, float]]] = {}
        for format_version, sizes in measurements.items():
            growth[format_version] = {}
            for operation in ("create", "open"):
                small = sizes[str(args.small_mib)][operation]
                large = sizes[str(args.large_mib)][operation]
                growth[format_version][operation] = {
                    metric: round((large[field] - small[field]) / (1024 * 1024), 2)
                    for metric, field in (("python_heap_mib", "peak_python_bytes"), ("working_set_mib", "peak_working_set_bytes"))
                }
        print(json.dumps({"growth_mib": growth, "budget_mib": args.max_growth_mib}, sort_keys=True))
        exceeded = {
            f"v{format_version}-{operation}": metrics
            for format_version, operations in growth.items()
            for operation, metrics in operations.items()
            if any(value > args.max_growth_mib for value in metrics.values())
        }
        if exceeded and not args.report_only:
            print(f"FAIL: memory growth exceeded budget: {exceeded}", file=sys.stderr)
            return 1
        if args.report_only:
            print("PASS: measurements collected in report-only mode; growth is evidence, not a release gate")
        else:
            print("PASS: Python heap and peak working-set growth stayed within budget")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
