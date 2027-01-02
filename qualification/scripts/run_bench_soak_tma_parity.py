"""Pillar 6: Micro-hotpath TMA, CO-corrected E2E benchmarks, mixed soak, and golden-corpus parity."""
import functools
import json
import os
import re
import subprocess
import sys
import time

import dns_peers
import ledger
import prepare_host
import run_dns_wire_conformance

SUITE = "bench_soak_tma_parity"


@functools.cache
def build():
    return ledger.build("clang-release", "fast_dns_responder", "bench_soak_tma_driver", "wire_conformance_driver")


def responder_bin():
    return build() / "bin/fast_dns_responder"


def driver_bin():
    return build() / "bin/bench_soak_tma_driver"


def _run(cmd, *, timeout=600, allow_nonzero=False):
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
    if done.returncode != 0 and not allow_nonzero:
        raise RuntimeError(f"command {cmd[:3]} exited {done.returncode}: {done.stdout[-800:]}")
    return done.returncode, done.stdout


def _read_cpu_busy():
    busy = {}
    try:
        with open("/proc/stat", encoding="utf-8") as fh:
            for line in fh:
                if not line.startswith("cpu") or line.startswith("cpu "):
                    continue
                parts = line.split()
                cid = int(parts[0][3:])
                vals = [int(x) for x in parts[1:]]
                idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
                busy[cid] = sum(vals) - idle
    except OSError:
        return {}
    return busy


def _smt_siblings(cid):
    path = f"/sys/devices/system/cpu/cpu{cid}/topology/thread_siblings_list"
    try:
        text = open(path, encoding="utf-8").read().strip()
        out = []
        for tok in text.split(","):
            if "-" in tok:
                lo, hi = (int(x) for x in tok.split("-", 1))
                out.extend(range(lo, hi + 1))
            elif tok:
                out.append(int(tok))
        return out or [cid]
    except OSError:
        return [cid]


def _select_pinned_core():
    allowed = sorted(os.sched_getaffinity(0))
    if not allowed:
        return 0
    s0 = _read_cpu_busy()
    if s0:
        time.sleep(0.05)
        s1 = _read_cpu_busy()
        if s1:
            scored = []
            for cid in allowed:
                sibs = _smt_siblings(cid)
                delta = sum(max(0, s1.get(c, 0) - s0.get(c, 0)) for c in sibs)
                scored.append((delta, cid))
            scored.sort()
            return scored[0][1]
    return allowed[min(2, len(allowed) - 1)]


def _parse_perf_stat(text):
    values = {}
    for event in ("cycles", "instructions", "branches", "branch-misses"):
        match = re.search(rf"^([0-9]+),[^,]*,{re.escape(event)}(?::[a-z]+)?,", text, re.MULTILINE)
        if not match:
            raise ValueError(f"missing perf counter {event} in output: {text[-400:]}")
        values[event] = int(match.group(1))
    return values


def _three_point_linearity_pct(points):
    """Compute deviation (%) between consecutive differential slopes across [1x, 5x, 9x] PMU points."""
    (n1, c1), (n2, c2), (n3, c3) = points
    s1 = (c2 - c1) / max(1, n2 - n1)
    s2 = (c3 - c2) / max(1, n3 - n2)
    denom = max(1e-9, (s1 + s2) * 0.5)
    return round(abs(s2 - s1) / denom * 100.0, 3)


def micro_hotpath_tma(ctx):
    core = _select_pinned_core()
    iters = ctx.parameters["micro_iterations"][ctx.mode]
    _, micro_out = _run(["taskset", "-c", str(core), driver_bin(), "micro", "--iters", iters], timeout=120)
    micro = json.loads(micro_out.strip().splitlines()[-1])

    perf_path, _ = prepare_host.find_tool("perf", r"^perf version \d")
    three_pts = list(ctx.parameters["tma_three_points"])
    samples_by_n = {n: [] for n in three_pts}
    for _ in range(3):
        for n in three_pts:
            _, perf_out = _run(
                [
                    "taskset",
                    "-c",
                    str(core),
                    perf_path,
                    "stat",
                    "-x,",
                    "-e",
                    "cycles,instructions,branches,branch-misses",
                    "--",
                    driver_bin(),
                    "tma-point",
                    "--iters",
                    n,
                ],
                timeout=120,
            )
            samples_by_n[n].append(_parse_perf_stat(perf_out))

    pmu_points = []
    mid_counters = None
    for idx, n in enumerate(three_pts):
        # Cycle contention from IRQs/SMT bursts is strictly positive; pick the lowest-cycle run.
        counters = min(samples_by_n[n], key=lambda item: item["cycles"])
        pmu_points.append((n, counters["cycles"], counters["branch-misses"]))
        if idx == 1:
            mid_counters = counters

    linearity_pct = _three_point_linearity_pct([(n, c) for n, c, _ in pmu_points])
    n1, _, bm1 = pmu_points[0]
    n3, _, bm3 = pmu_points[2]
    cycles = mid_counters["cycles"]
    instructions = mid_counters["instructions"]

    metrics = {
        "operations": micro["operations"],
        "hotpath_allocs": micro["hotpath_allocs"],
        "query_table_ns_per_op": micro["query_table_ns_per_op"],
        "record_extract_ns_per_op": micro["record_extract_ns_per_op"],
        "flush_unchanged_ns_per_op": micro["flush_unchanged_ns_per_op"],
        "three_point_linearity_pct": linearity_pct,
        "pmu_cycles": cycles,
        "pmu_instructions": instructions,
        "ipc": round(instructions / max(1, cycles), 4),
        "branch_misses_per_op": round(max(0, bm3 - bm1) / max(1, n3 - n1), 6),
        "pinned_core": core,
    }

    uprof_path, _ = prepare_host.find_tool("AMDuProfPcm", r"AMDuProfPcm Version 5\.")
    csv_out = ctx.out_dir / "uprof_pcm.csv"
    csv_out.unlink(missing_ok=True)
    three_pts = ctx.parameters["tma_three_points"]
    uprof_rc, uprof_out = _run(
        [
            uprof_path,
            "-m",
            "ipc,pipeline_util,l1,l2,dc",
            "-c",
            f"core={core}",
            "-C",
            "-o",
            str(csv_out),
            "--",
            "taskset",
            "-c",
            str(core),
            driver_bin(),
            "tma-point",
            "--iters",
            three_pts[1],
        ],
        timeout=120,
        allow_nonzero=not ctx.strict_tools,
    )
    csv_size = csv_out.stat().st_size if csv_out.is_file() else 0
    if ctx.strict_tools and (uprof_rc != 0 or csv_size == 0):
        raise RuntimeError(f"AMDuProfPcm failed (rc={uprof_rc}, csv_bytes={csv_size}): {uprof_out[-600:]}")
    if csv_size > 0:
        metrics["uprof_pcm_csv"] = str(csv_out)
        metrics["uprof_pcm_bytes"] = csv_size
    return metrics


def _run_e2e(ctx, mode_arg, responder_mode, samples, target_qps):
    with dns_peers.fast_dns_responder(responder_bin(), mode=responder_mode, work_dir=ctx.out_dir) as port:
        _, out = _run(
            [
                driver_bin(),
                "e2e",
                "--mode",
                mode_arg,
                "--port",
                port,
                "--samples",
                samples,
                "--target-qps",
                target_qps,
            ],
            timeout=300,
        )
    data = json.loads(out.strip().splitlines()[-1])
    if not (data["p50_us"] <= data["p99_us"] <= data["p999_us"]):
        raise ValueError(f"non-monotonic latency percentiles: {data}")
    return data


def e2e_udp_event_driven(ctx):
    return _run_e2e(
        ctx,
        "event",
        "normal",
        ctx.parameters["e2e_samples"][ctx.mode],
        ctx.parameters["e2e_target_qps"][ctx.mode],
    )


def e2e_udp_sqpoll(ctx):
    return _run_e2e(
        ctx,
        "sqpoll",
        "normal",
        ctx.parameters["e2e_samples"][ctx.mode],
        ctx.parameters["e2e_target_qps"][ctx.mode],
    )


def e2e_tcp_fallback(ctx):
    return _run_e2e(
        ctx,
        "tcp",
        "tc-fallback",
        ctx.parameters["tcp_samples"][ctx.mode],
        ctx.parameters["tcp_target_qps"][ctx.mode],
    )


def mixed_soak(ctx):
    seconds = ctx.parameters["soak_seconds"][ctx.mode]
    with (
        dns_peers.fast_dns_responder(responder_bin(), mode="normal", work_dir=ctx.out_dir) as udp_port,
        dns_peers.fast_dns_responder(responder_bin(), mode="tc-fallback", work_dir=ctx.out_dir) as tcp_port,
    ):
        _, out = _run(
            [driver_bin(), "soak", "--port", udp_port, "--tcp-port", tcp_port, "--seconds", seconds],
            timeout=seconds + 60,
        )
    return json.loads(out.strip().splitlines()[-1])


def golden_corpus_parity(_ctx):
    build()
    return run_dns_wire_conformance.evaluate_golden_corpus(neg_ignore_tc=False)


def neg_hotpath_alloc_or_regression_injected(_ctx):
    rc_base, base_out = _run([driver_bin(), "micro", "--iters", 10000], timeout=60)
    rc_mut, mut_out = _run([driver_bin(), "micro", "--iters", 10000, "--neg-alloc"], timeout=60, allow_nonzero=True)
    base = json.loads(base_out.strip().splitlines()[-1])
    mut = json.loads(mut_out.strip().splitlines()[-1])
    if rc_base != 0 or base.get("hotpath_allocs") != 0:
        raise ValueError(f"baseline hotpath allocated memory: rc={rc_base} {base}")
    if rc_mut == 0 or mut.get("hotpath_allocs", 0) < 2:
        raise ValueError(f"injected C+C++ hotpath allocations were not caught: rc={rc_mut} {mut}")
    return {"baseline_accepted": 1, "mutants_rejected": 1, "violation": "hotpath_allocation_detected"}


CASES = {
    f"{SUITE}.micro_hotpath_tma": micro_hotpath_tma,
    f"{SUITE}.e2e_udp_event_driven": e2e_udp_event_driven,
    f"{SUITE}.e2e_udp_sqpoll": e2e_udp_sqpoll,
    f"{SUITE}.e2e_tcp_fallback": e2e_tcp_fallback,
    f"{SUITE}.mixed_soak": mixed_soak,
    f"{SUITE}.golden_corpus_parity": golden_corpus_parity,
    f"{SUITE}.neg_hotpath_alloc_or_regression_injected": neg_hotpath_alloc_or_regression_injected,
}

if __name__ == "__main__":
    sys.exit(ledger.suite_main(SUITE, CASES))
