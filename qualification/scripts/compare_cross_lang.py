"""Compare cares (C++26) vs cares-rs (Rust 2024) benchmark and golden-corpus parity ledgers.

Accepts either top-level multi-suite results.jsonl or suite-level bench_soak_tma_parity/results.jsonl.
Speedup ratios above 1.0 favor C++ (`cpp / rust` for throughput, `rust / cpp` for latency / ns_per_op).
"""
import argparse
import json
import math
from pathlib import Path

import ledger

SUITE = "bench_soak_tma_parity"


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


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cpp-ledger", required=True, type=Path)
    parser.add_argument("--rust-ledger", required=True, type=Path)
    parser.add_argument("--out-json", type=Path)
    parser.add_argument("--out-md", type=Path)
    args = parser.parse_args(argv)
    try:
        report = compare(args.cpp_ledger, args.rust_ledger)
        text = json.dumps(report, indent=2, allow_nan=False) + "\n"
        if args.out_json:
            ledger.write_text(args.out_json, text)
        if args.out_md:
            ledger.write_text(args.out_md, markdown(report))
        if not args.out_json and not args.out_md:
            print(text, end="")
        return 0
    except (ValueError, TypeError, KeyError, OSError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    raise SystemExit(main())
