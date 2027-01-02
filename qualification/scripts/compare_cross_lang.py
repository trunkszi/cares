"""Compare cares (C++26) vs cares-rs (Rust 2024) benchmark and golden-corpus parity ledgers.

Accepts either top-level multi-suite results.jsonl or suite-level bench_soak_tma_parity/results.jsonl.
Speedup ratios above 1.0 favor C++ (`cpp / rust` for throughput, `rust / cpp` for latency / ns_per_op).
"""
import argparse
import json
import math
import os
import subprocess
import time
from pathlib import Path

import dns_peers
import ledger

SUITE = "bench_soak_tma_parity"
ABBA_MICRO_METRICS = (
    "query_table_ns_per_op",
    "record_extract_ns_per_op",
    "flush_unchanged_ns_per_op",
)
ABBA_E2E_SPECS = (
    ("e2e_udp_event_driven", "normal", "event", "e2e-udp", "e2e_samples", "e2e_target_qps"),
    ("e2e_udp_sqpoll", "normal", "sqpoll", "e2e-sqpoll", "e2e_samples", "e2e_target_qps"),
    ("e2e_tcp_fallback", "tc-fallback", "tcp", "e2e-tcp", "tcp_samples", "tcp_target_qps"),
)


def _cross_spec():
    return ledger.check_specs()[SUITE]["parameters"]["cross_language"]


def _load_corpus_cases():
    raw = json.loads((ledger.ROOT / "spec" / ledger.CORPUS).read_text(encoding="utf-8"))
    return {case["id"]: case for case in raw["cases"]}


def _read_suite_ledger(path, expected_repo):
    spec = _cross_spec()
    bench_values = {}
    micro_values = None
    parity_row = None
    modes = set()

    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        if (
            not isinstance(row, dict)
            or type(row.get("schema_version")) is not int
            or row["schema_version"] != 1
            or row.get("repo") != expected_repo
        ):
            raise ValueError(f"{path}: incompatible ledger header")
        if row.get("suite") != SUITE:
            continue
        prefix = SUITE + "."
        if not str(row.get("case_id", "")).startswith(prefix) or row.get("mode") not in ledger.MODES:
            raise ValueError(f"{path}: invalid case_id or mode")
        name = row["case_id"][len(prefix) :]
        modes.add(row["mode"])
        if row.get("status") not in {"PASS", "NEG_CAUGHT"}:
            raise ValueError(f"{path}: failed case {name}")
        if name == "golden_corpus_parity":
            if row["status"] != "PASS" or parity_row is not None:
                raise ValueError(f"{path}: invalid or duplicate golden_corpus_parity")
            parity_row = row["metrics"]
            continue
        if name == "micro_hotpath_tma":
            if row["status"] != "PASS" or micro_values is not None:
                raise ValueError(f"{path}: invalid or duplicate micro_hotpath_tma")
            micro_values = {}
            for key in spec.get("micro_metrics", ()):
                val = row["metrics"].get(key)
                if type(val) not in (int, float) or not math.isfinite(val) or val <= 0:
                    raise ValueError(f"{path}: invalid micro_hotpath_tma.{key} = {val!r}")
                micro_values[key] = float(val)
            continue
        if name not in spec["cases"]:
            continue
        if row["status"] != "PASS" or name in bench_values:
            raise ValueError(f"{path}: failed or duplicate benchmark case {name}")
        bench_values[name] = {}
        for key in spec["metrics"]:
            val = row["metrics"].get(key)
            if type(val) not in (int, float) or not math.isfinite(val) or val <= 0:
                raise ValueError(f"{path}: invalid {name}.{key} = {val!r}")
            bench_values[name][key] = float(val)

    if len(modes) != 1:
        raise ValueError(f"{path}: missing or mixed modes for {SUITE}")
    if bench_values.keys() != set(spec["cases"]):
        missing = sorted(set(spec["cases"]) - bench_values.keys())
        raise ValueError(f"{path}: missing benchmark cases: {missing}")
    if parity_row is None:
        raise ValueError(f"{path}: missing golden_corpus_parity row")
    return modes.pop(), bench_values, micro_values, parity_row


def _compare_parity(cpp_parity, rust_parity):
    cpp_sha = cpp_parity.get("corpus_sha256")
    rust_sha = rust_parity.get("corpus_sha256")
    if not cpp_sha or cpp_sha != rust_sha:
        raise ValueError(f"golden corpus sha256 mismatch: cpp={cpp_sha!r}, rust={rust_sha!r}")

    cpp_summary = cpp_parity.get("semantic_summary")
    rust_summary = rust_parity.get("semantic_summary")
    if not isinstance(cpp_summary, dict) or not isinstance(rust_summary, dict) or not cpp_summary:
        raise ValueError("golden_corpus_parity missing non-empty semantic_summary dict")

    corpus_cases = _load_corpus_cases()
    cpp_track = cpp_parity.get("cares_track", "c-ares-1.34.x")
    rust_track = rust_parity.get("cares_track", "c-ares-1.34.x")

    diffs = []
    documented_deltas = 0
    all_ids = sorted(set(corpus_cases) | set(cpp_summary) | set(rust_summary))
    for case_id in all_ids:
        if case_id not in cpp_summary:
            diffs.append({"id": case_id, "reason": "missing_in_cpp"})
            continue
        if case_id not in rust_summary:
            diffs.append({"id": case_id, "reason": "missing_in_rust"})
            continue
        c_obj, r_obj = cpp_summary[case_id], rust_summary[case_id]
        meta = corpus_cases.get(case_id, {})

        if meta.get("kind") == "malformed":
            if c_obj.get("kind") != "malformed" or r_obj.get("kind") != "malformed" or c_obj.get("parsed") is not False or r_obj.get("parsed") is not False:
                diffs.append({"id": case_id, "cpp": c_obj, "rust": r_obj})
            continue

        compat = meta.get("cares_track_compat") or {}
        if compat and cpp_track != rust_track:
            by_track = {cpp_track: c_obj, rust_track: r_obj}
            s134 = by_track.get("c-ares-1.34.x")
            smain = by_track.get("c-ares-main")
            if (
                s134 is not None
                and smain is not None
                and compat.get("c-ares-1.34.x") == "ebadresp_upstream_bug"
                and s134.get("parsed") is False
                and s134.get("ares_status") == "ARES_EBADRESP"
                and smain.get("parsed") is True
                and smain.get("caa_tag") == "issue"
                and smain.get("caa_value_len") == 0
            ):
                documented_deltas += 1
                continue
            diffs.append({"id": case_id, "reason": "invalid_track_compat_delta", "cpp": c_obj, "rust": r_obj})
            continue

        if c_obj != r_obj:
            diffs.append({"id": case_id, "cpp": c_obj, "rust": r_obj})

    if diffs:
        raise ValueError(f"golden_corpus_parity semantic mismatch on {len(diffs)} case(s): {diffs[0]}")
    return {
        "corpus_sha256": cpp_sha,
        "cpp_track": cpp_track,
        "rust_track": rust_track,
        "cases_compared": len(all_ids),
        "documented_upstream_deltas": documented_deltas,
        "mismatches": 0,
        "equal": True,
    }


def compare(cpp_path, rust_path):
    spec = _cross_spec()
    cpp_mode, cpp_bench, cpp_micro, cpp_parity = _read_suite_ledger(cpp_path, "cares")
    rust_mode, rust_bench, rust_micro, rust_parity = _read_suite_ledger(rust_path, spec["repo"])
    if cpp_mode != rust_mode:
        raise ValueError(f"mode mismatch: cpp={cpp_mode}, rust={rust_mode}")

    parity = _compare_parity(cpp_parity, rust_parity)
    cases = {}
    for name in spec["cases"]:
        cases[name] = {}
        for key in spec["metrics"]:
            a, b = cpp_bench[name][key], rust_bench[name][key]
            speedup = (a / b) if key.startswith("throughput") else (b / a)
            cases[name][key] = {"cpp": a, "rust": b, "speedup": round(speedup, 6)}

    micro = {}
    if cpp_micro is not None and rust_micro is not None:
        for key in spec.get("micro_metrics", ()):
            a, b = cpp_micro[key], rust_micro[key]
            micro[key] = {"cpp": a, "rust": b, "speedup": round(b / a, 6)}

    return {
        "schema_version": 1,
        "mode": cpp_mode,
        "cpp_repo": "cares",
        "rust_repo": spec["repo"],
        "golden_corpus_parity": parity,
        "micro_hotpath_tma": micro,
        "cases": cases,
    }


def markdown(report):
    p = report["golden_corpus_parity"]
    lines = [
        f"# Cross-Language Parity & Benchmark Report ({report['mode']})",
        "",
        "## Golden Corpus Semantic Parity",
        "",
        f"- Corpus SHA-256: `{p['corpus_sha256']}`",
        f"- Tracks: cares=`{p['cpp_track']}`, cares-rs=`{p['rust_track']}`",
        f"- Cases compared: {p['cases_compared']}",
        f"- Documented upstream 1.34.x deltas: {p['documented_upstream_deltas']}",
        f"- Semantic mismatches: {p['mismatches']}",
        "",
        "## Throughput & Latency (Speedup > 1.0 favors C++)",
        "",
        "| Case | Metric | cares (C++26) | cares-rs (Rust) | Speedup |",
        "| :--- | :--- | ---: | ---: | ---: |",
    ]
    for key, item in report.get("micro_hotpath_tma", {}).items():
        lines.append(f"| micro_hotpath_tma | {key} | {item['cpp']:.3f} | {item['rust']:.3f} | {item['speedup']:.4g}x |")
    for name, metrics in report["cases"].items():
        for key, item in metrics.items():
            lines.append(f"| {name} | {key} | {item['cpp']:.3f} | {item['rust']:.3f} | {item['speedup']:.4g}x |")
    return "\n".join(lines) + "\n"


def _read_proc_stat_cpus():
    stats = {}
    try:
        text = Path("/proc/stat").read_text(encoding="utf-8")
    except OSError:
        return stats
    for line in text.splitlines():
        if not line.startswith("cpu") or line.startswith("cpu "):
            continue
        parts = line.split()
        cpu_tag = parts[0][3:]
        if not cpu_tag.isdigit() or len(parts) < 6:
            continue
        vals = [int(x) for x in parts[1:] if x.isdigit()]
        idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
        stats[int(cpu_tag)] = (sum(vals), idle)
    return stats


def _select_least_busy_core(sample_sec=0.05):
    allowed = sorted(os.sched_getaffinity(0))
    if not allowed:
        return 0
    candidates = [c for c in allowed if c != 0] or allowed
    first = _read_proc_stat_cpus()
    if first and sample_sec > 0:
        time.sleep(sample_sec)
        second = _read_proc_stat_cpus()
        scored = []
        for cpu in candidates:
            if cpu in first and cpu in second:
                dt = max(1, second[cpu][0] - first[cpu][0])
                di = max(0, second[cpu][1] - first[cpu][1])
                busy = max(0.0, float(dt - di) / float(dt))
                scored.append((busy, cpu))
        if scored:
            scored.sort()
            return scored[0][1]
    return candidates[min(1, len(candidates) - 1)]


def _run_driver_json(cmd, timeout=300):
    done = subprocess.run(
        [str(part) for part in cmd],
        env=ledger.clean_env(),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=timeout,
        check=False,
    )
    if done.returncode != 0:
        raise RuntimeError(f"driver {cmd[:4]} exited {done.returncode}: {done.stdout[-600:]}")
    lines = [ln for ln in done.stdout.splitlines() if ln.strip()]
    if not lines:
        raise RuntimeError(f"driver {cmd[:4]} produced no JSON output")
    return json.loads(lines[-1])


def _abba_stats(cpp_runs, rust_runs, keys):
    out = {}
    for key in keys:
        a1, a2 = float(cpp_runs[0][key]), float(cpp_runs[1][key])
        b1, b2 = float(rust_runs[0][key]), float(rust_runs[1][key])
        for label, val in (("cpp", a1), ("cpp", a2), ("rust", b1), ("rust", b2)):
            if not math.isfinite(val) or val <= 0:
                raise ValueError(f"invalid ABBA {label} metric {key} = {val!r}")
        cpp_avg = (a1 + a2) * 0.5
        rust_avg = (b1 + b2) * 0.5
        cpp_drift = round(abs(a2 - a1) / max(1e-9, cpp_avg) * 100.0, 3)
        rust_drift = round(abs(b2 - b1) / max(1e-9, rust_avg) * 100.0, 3)
        speedup = (cpp_avg / rust_avg) if key.startswith("throughput") else (rust_avg / cpp_avg)
        out[key] = {
            "cpp": round(cpp_avg, 6),
            "cpp_runs": [a1, a2],
            "cpp_drift_pct": cpp_drift,
            "rust": round(rust_avg, 6),
            "rust_runs": [b1, b2],
            "rust_drift_pct": rust_drift,
            "speedup": round(speedup, 6),
        }
    return out


def _run_abba_sequence(cpp_cmd, rust_cmd, *, check_allocs=False, check_errors=False):
    cpp_runs, rust_runs = [], []
    for side, cmd in (("cpp", cpp_cmd), ("rust", rust_cmd), ("rust", rust_cmd), ("cpp", cpp_cmd)):
        data = _run_driver_json(cmd)
        if check_allocs and data.get("hotpath_allocs", 0) != 0:
            raise ValueError(f"{side} micro run reported non-zero hotpath_allocs: {data}")
        if check_errors:
            if data.get("errors", 0) != 0:
                raise ValueError(f"{side} e2e run reported errors: {data}")
            if not (data["p50_us"] <= data["p99_us"] <= data["p999_us"]):
                raise ValueError(f"{side} e2e run reported non-monotonic percentiles: {data}")
        (cpp_runs if side == "cpp" else rust_runs).append(data)
    return cpp_runs, rust_runs


def run_interleaved_abba(cpp_driver, rust_driver, responder, mode="quick"):
    """Run micro (same least-busy core) and E2E (shared responder) in A-B-B-A order."""
    if mode not in ledger.MODES:
        raise ValueError(f"unsupported mode: {mode}")
    params = ledger.check_specs()[SUITE]["parameters"]
    spec = params["cross_language"]
    core = _select_least_busy_core()
    iters = params["micro_iterations"][mode]

    micro_cpp_cmd = ["taskset", "-c", str(core), str(cpp_driver), "micro", "--iters", str(iters)]
    micro_rust_cmd = ["taskset", "-c", str(core), str(rust_driver), "--mode", "micro", "--iters", str(iters)]
    m_cpp, m_rust = _run_abba_sequence(micro_cpp_cmd, micro_rust_cmd, check_allocs=True)
    micro_summary = _abba_stats(m_cpp, m_rust, ABBA_MICRO_METRICS)

    cases = {}
    for resp_mode in ("normal", "tc-fallback"):
        mode_specs = [entry for entry in ABBA_E2E_SPECS if entry[1] == resp_mode]
        with dns_peers.fast_dns_responder(responder, mode=resp_mode) as port:
            for case_name, _, cpp_mode, rust_mode, samples_key, qps_key in mode_specs:
                samples = params[samples_key][mode]
                target_qps = params[qps_key][mode]
                cpp_cmd = [
                    str(cpp_driver),
                    "e2e",
                    "--mode",
                    cpp_mode,
                    "--port",
                    str(port),
                    "--samples",
                    str(samples),
                    "--target-qps",
                    str(target_qps),
                ]
                rust_cmd = [
                    str(rust_driver),
                    "--mode",
                    rust_mode,
                    "--host",
                    "127.0.0.1",
                    "--port",
                    str(port),
                    "--queries",
                    str(samples),
                    "--target-qps",
                    str(target_qps),
                ]
                c_runs, r_runs = _run_abba_sequence(cpp_cmd, rust_cmd, check_errors=True)
                cases[case_name] = _abba_stats(c_runs, r_runs, spec["metrics"])

    return {
        "schema_version": 1,
        "protocol": "interleaved_abba",
        "order": ["cpp", "rust", "rust", "cpp"],
        "mode": mode,
        "pinned_core": core,
        "cpp_repo": "cares",
        "rust_repo": spec["repo"],
        "micro_hotpath_tma": micro_summary,
        "cases": cases,
    }


def markdown_abba(report):
    lines = [
        f"# Interleaved A-B-B-A Cross-Language Benchmark ({report['mode']})",
        "",
        f"- Order: `{' -> '.join(report['order'])}`",
        f"- Pinned physical core (micro): `{report['pinned_core']}`",
        "- Shared loopback responder: single `fast_dns_responder` per mode (`normal`, `tc-fallback`)",
        "",
        "| Case | Metric | cares avg (drift%) | cares-rs avg (drift%) | Speedup |",
        "| :--- | :--- | ---: | ---: | ---: |",
    ]
    for key, item in report["micro_hotpath_tma"].items():
        lines.append(
            f"| micro_hotpath_tma | {key} | {item['cpp']:.3f} ({item['cpp_drift_pct']:.2f}%) | "
            f"{item['rust']:.3f} ({item['rust_drift_pct']:.2f}%) | {item['speedup']:.4g}x |"
        )
    for name, metrics in report["cases"].items():
        for key, item in metrics.items():
            lines.append(
                f"| {name} | {key} | {item['cpp']:.3f} ({item['cpp_drift_pct']:.2f}%) | "
                f"{item['rust']:.3f} ({item['rust_drift_pct']:.2f}%) | {item['speedup']:.4g}x |"
            )
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--interleaved-abba", action="store_true", help="run same-session A-B-B-A benchmark")
    parser.add_argument("--cpp-ledger", type=Path)
    parser.add_argument("--rust-ledger", type=Path)
    parser.add_argument("--cpp-driver", type=Path)
    parser.add_argument("--rust-driver", type=Path)
    parser.add_argument("--responder", type=Path)
    parser.add_argument("--mode", choices=ledger.MODES, default="quick")
    parser.add_argument("--out-json", type=Path)
    parser.add_argument("--out-md", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.interleaved_abba:
            if not args.cpp_driver or not args.rust_driver or not args.responder:
                raise ValueError("--interleaved-abba requires --cpp-driver, --rust-driver, and --responder")
            with ledger.unwind_on_termination(), ledger.heavy_lock():
                report = run_interleaved_abba(args.cpp_driver, args.rust_driver, args.responder, mode=args.mode)
            md_text = markdown_abba(report)
        else:
            if not args.cpp_ledger or not args.rust_ledger:
                raise ValueError("ledger mode requires --cpp-ledger and --rust-ledger")
            report = compare(args.cpp_ledger, args.rust_ledger)
            md_text = markdown(report)
        text = json.dumps(report, indent=2, allow_nan=False) + "\n"
        if args.out_json:
            ledger.write_text(args.out_json, text)
        if args.out_md:
            ledger.write_text(args.out_md, md_text)
        if not args.out_json and not args.out_md:
            print(text, end="")
        return 0
    except (ValueError, TypeError, KeyError, OSError, RuntimeError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    raise SystemExit(main())
