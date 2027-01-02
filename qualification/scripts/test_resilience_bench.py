"""Offline unit tests for Pillar 5 (resilience), Pillar 6 (bench/soak/TMA/parity), and compare_cross_lang.py."""
import contextlib
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compare_cross_lang as cmp
import dns_peers
import ledger
import prepare_host
import run_bench_soak_tma_parity as bench
import run_dns_wire_conformance as wire
import run_resilience_failover_cache as resil

CORPUS_SHA = "89890358a37e5e6a7f86955ee9adf6bce69d4b7cd7240b89a7f88e591a79d8f5"


def _ctx(suite, tmp_path, mode="quick"):
    spec = ledger.check_specs()[suite]
    return ledger.RunContext(mode, tmp_path, True, spec["parameters"])


def test_resilience_failover_cache_cases_and_neg(tmp_path, monkeypatch):
    ctx = _ctx("resilience_failover_cache", tmp_path)
    monkeypatch.setattr(resil, "responder_bin", lambda: Path("/bin/true"))
    monkeypatch.setattr(dns_peers, "fast_dns_responder", lambda _b, mode="normal", work_dir=None: contextlib.nullcontext(15500))

    hit_overrides = {
        ("v4_servfail_v6_ok", "partial-sf.res.test", 1): 2,
        ("v4_nxdomain_v6_ok", "partial-nx.res.test", 1): 1,
        ("v4_nxdomain_v6_ok", "partial-nx.res.test", 28): 1,
    }

    class FakePeer:
        def __init__(self, profile):
            self.profile = profile
            self.port = 15510

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return False

        def query_count(self, qname, qtype):
            return hit_overrides.get((self.profile, qname.lower().rstrip("."), qtype), 0)

    monkeypatch.setattr(dns_peers, "AdversarialDnsServer", FakePeer)

    def fake_driver(args, *, timeout=90, allow_nonzero=False):
        cmd = args[0]
        if cmd == "failover":
            return 0, {"failover_successes": 4, "blackhole_bypassed": 1, "refused_bypassed": 1, "servfail_bypassed": 1, "failures": 0}
        if cmd == "cache-contract":
            if "--neg-cache-servfail" in args:
                return 12, {
                    "ttl_clamps_verified": 3,
                    "zero_ttl_uncached": 1,
                    "evictions_verified": 1,
                    "servfail_uncached": 0,
                    "static_fastpath_allocs": 0,
                    "failures": 1,
                }
            return 0, {
                "ttl_clamps_verified": 3,
                "zero_ttl_uncached": 1,
                "evictions_verified": 1,
                "servfail_uncached": 1,
                "static_fastpath_allocs": 0,
                "failures": 0,
            }
        if cmd == "dual-stack-storm":
            return 0, {"partial_dual_stack_ok": 2, "storm_submits": 128, "post_storm_healthy": 1, "fd_delta": 0, "failures": 0}
        raise AssertionError(args)

    monkeypatch.setattr(resil, "_run_driver", fake_driver)
    assert resil.multi_upstream_failover(ctx)["failover_successes"] == 4
    assert resil.cache_ttl_and_neg_contract(ctx)["static_fastpath_allocs"] == 0
    storm = resil.dual_stack_and_cancel_storm(ctx)
    assert storm["storm_submits"] == 128
    assert storm["sf_wire_v4_hits"] == 2 and storm["nx_wire_v4_hits"] == 1 and storm["nx_wire_v6_hits"] == 1
    neg = resil.neg_cache_servfail_or_slot_exhaustion(ctx)
    assert neg == {"baseline_accepted": 1, "mutants_rejected": 1, "violation": "servfail_cached_or_slot_leak"}

    # Wire-count failure branches for dual-stack cache admission invariants.
    hit_overrides[("v4_servfail_v6_ok", "partial-sf.res.test", 1)] = 1
    with pytest.raises(ValueError, match="unexpectedly cached"):
        resil.dual_stack_and_cancel_storm(ctx)
    hit_overrides[("v4_servfail_v6_ok", "partial-sf.res.test", 1)] = 2
    hit_overrides[("v4_nxdomain_v6_ok", "partial-nx.res.test", 1)] = 2
    with pytest.raises(ValueError, match="did not hit DnsCache"):
        resil.dual_stack_and_cancel_storm(ctx)
    hit_overrides[("v4_nxdomain_v6_ok", "partial-nx.res.test", 1)] = 1

    # Failure branch: mutant exits 0 without being caught.
    monkeypatch.setattr(resil, "_run_driver", lambda args, **kw: (0, {"servfail_uncached": 1, "failures": 0}))
    with pytest.raises(ValueError, match="not caught"):
        resil.neg_cache_servfail_or_slot_exhaustion(ctx)


def test_bench_soak_tma_and_neg_alloc(tmp_path, monkeypatch):
    ctx = _ctx("bench_soak_tma_parity", tmp_path)
    monkeypatch.setattr(bench, "build", lambda: tmp_path)
    monkeypatch.setattr(bench, "responder_bin", lambda: Path("/bin/true"))
    monkeypatch.setattr(bench, "driver_bin", lambda: Path("/bin/true"))
    monkeypatch.setattr(dns_peers, "fast_dns_responder", lambda _b, mode="normal", work_dir=None: contextlib.nullcontext(15600))
    monkeypatch.setattr(prepare_host, "find_tool", lambda name, pat: (Path(f"/usr/bin/{name}"), "perf version 6.8"))

    def fake_run(cmd, *, timeout=600, allow_nonzero=False):
        parts = [str(p) for p in cmd]
        if any(p.endswith("perf") for p in parts[:4]):
            n = int(parts[parts.index("--iters") + 1])
            cyc = 2_000_000 + n * 40
            ins = 6_000_000 + n * 120
            br = 1_000_000 + n * 20
            # Include large constant startup branch-misses offset to prove 3-point differential cancels startup noise.
            bm = 50_000 + (n // 1000)
            return 0, f"{cyc},,cycles,1000,100.00,,\n{ins},,instructions,1000,100.00,,\n{br},,branches,1000,100.00,,\n{bm},,branch-misses,1000,100.00,,\n"
        if parts[0].endswith("AMDuProfPcm"):
            assert "profile" not in parts and "-C" in parts and "ipc,pipeline_util,l1,l2,dc" in parts
            out_csv = Path(parts[parts.index("-o") + 1])
            out_csv.write_text("core,ipc\n2,4.1\n", encoding="utf-8")
            return 0, "ok\n"
        if "micro" in parts:
            if "--neg-alloc" in parts:
                return 12, json.dumps({"operations": 10000, "hotpath_allocs": 2, "query_table_ns_per_op": 6.5, "record_extract_ns_per_op": 12.3, "flush_unchanged_ns_per_op": 9.1, "checksum": 42})
            return 0, json.dumps({"operations": 200000, "hotpath_allocs": 0, "query_table_ns_per_op": 6.5, "record_extract_ns_per_op": 12.3, "flush_unchanged_ns_per_op": 9.1, "checksum": 42})
        if "e2e" in parts:
            return 0, json.dumps({"samples": 4000, "throughput_qps": 4000.0, "p50_us": 45.0, "p99_us": 120.0, "p999_us": 250.0, "errors": 0})
        if "soak" in parts:
            return 0, json.dumps({"seconds": 15, "operations": 50000, "throughput_qps": 3333.3, "p50_us": 40.0, "p99_us": 180.0, "rss_delta_mib": 0.5, "fd_delta": 0, "errors": 0})
        raise AssertionError(parts)

    monkeypatch.setattr(bench, "_run", fake_run)
    monkeypatch.setattr(wire, "evaluate_golden_corpus", lambda **_kw: {
        "corpus_sha256": CORPUS_SHA,
        "cares_version": "1.34.9",
        "cares_track": "c-ares-1.34.x",
        "cases_total": 17,
        "valid_parsed": 13,
        "upstream_134_delta": 1,
        "malformed_rejected": 3,
        "mismatches": 0,
        "semantic_summary": {},
    })

    tma = bench.micro_hotpath_tma(ctx)
    assert tma["hotpath_allocs"] == 0 and tma["three_point_linearity_pct"] == 0.0 and tma["ipc"] == 3.0
    assert tma["branch_misses_per_op"] == pytest.approx(0.001, abs=1e-6)
    assert tma["uprof_pcm_bytes"] > 0 and tma["uprof_pcm_csv"].endswith("uprof_pcm.csv")
    assert bench.e2e_udp_event_driven(ctx)["throughput_qps"] == 4000.0
    assert bench.e2e_udp_sqpoll(ctx)["errors"] == 0
    assert bench.e2e_tcp_fallback(ctx)["p99_us"] == 120.0
    soak = bench.mixed_soak(ctx)
    assert soak["fd_delta"] == 0 and soak["throughput_qps"] > 200.0
    assert bench.golden_corpus_parity(ctx)["mismatches"] == 0
    neg = bench.neg_hotpath_alloc_or_regression_injected(ctx)
    assert neg == {"baseline_accepted": 1, "mutants_rejected": 1, "violation": "hotpath_allocation_detected"}

    # Under strict_tools=True, missing/empty AMDuProfPcm CSV must fail loudly.
    def fake_run_empty_uprof(cmd, *, timeout=600, allow_nonzero=False):
        parts = [str(p) for p in cmd]
        if parts[0].endswith("AMDuProfPcm"):
            return 0, "no csv produced\n"
        return fake_run(cmd, timeout=timeout, allow_nonzero=allow_nonzero)

    monkeypatch.setattr(bench, "_run", fake_run_empty_uprof)
    with pytest.raises(RuntimeError, match="AMDuProfPcm failed"):
        bench.micro_hotpath_tma(ctx)

    # Failure branch: uncaught hotpath allocation mutant exits 0 with 0 allocs.
    monkeypatch.setattr(bench, "_run", lambda cmd, **kw: (0, json.dumps({"hotpath_allocs": 0})))
    with pytest.raises(ValueError, match="not caught"):
        bench.neg_hotpath_alloc_or_regression_injected(ctx)


def _canonical_summary(track="c-ares-1.34.x"):
    corpus = json.loads((ledger.ROOT / "spec/dns_golden_corpus.json").read_text(encoding="utf-8"))
    summary = {}
    for case in corpus["cases"]:
        cid = case["id"]
        if case["kind"] == "malformed":
            summary[cid] = {"kind": "malformed", "parsed": False, "ares_status": "ARES_EBADRESP"}
        elif cid == "caa_empty_value_rfc8659" and track == "c-ares-1.34.x":
            summary[cid] = {"kind": "valid", "parsed": False, "ares_status": "ARES_EBADRESP"}
        else:
            summary[cid] = {
                "kind": "valid",
                "parsed": True,
                "ares_status": "ARES_SUCCESS",
                "rcode": case["rcode"],
                "truncated": False,
                "has_dnssec": False,
                **case["expected"],
            }
    return summary


def _make_parity_ledger(path, repo, *, mode="quick", track="c-ares-1.34.x", qps_scale=1.0, lat_scale=1.0,
                        summary=None, sha=CORPUS_SHA, include_other_suite=False):
    rows = []
    if include_other_suite:
        rows.append({
            "schema_version": 1,
            "repo": repo,
            "suite": "dns_wire_conformance",
            "case_id": "dns_wire_conformance.golden_corpus_wire",
            "mode": mode,
            "status": "PASS",
            "duration_ms": 5.0,
            "metrics": {"cases_total": 17},
            "error": None,
        })
    rows.append({
        "schema_version": 1,
        "repo": repo,
        "suite": "bench_soak_tma_parity",
        "case_id": "bench_soak_tma_parity.micro_hotpath_tma",
        "mode": mode,
        "status": "PASS",
        "duration_ms": 50.0,
        "metrics": {
            "operations": 200000,
            "hotpath_allocs": 0,
            "query_table_ns_per_op": 10.0 * lat_scale,
            "record_extract_ns_per_op": 20.0 * lat_scale,
            "flush_unchanged_ns_per_op": 15.0 * lat_scale,
        },
        "error": None,
    })
    for case in ("e2e_udp_event_driven", "e2e_udp_sqpoll", "e2e_tcp_fallback"):
        rows.append({
            "schema_version": 1,
            "repo": repo,
            "suite": "bench_soak_tma_parity",
            "case_id": f"bench_soak_tma_parity.{case}",
            "mode": mode,
            "status": "PASS",
            "duration_ms": 100.0,
            "metrics": {
                "samples": 4000,
                "throughput_qps": 4000.0 * qps_scale,
                "p50_us": 50.0 * lat_scale,
                "p99_us": 100.0 * lat_scale,
                "p999_us": 200.0 * lat_scale,
                "errors": 0,
            },
            "error": None,
        })
    rows.append({
        "schema_version": 1,
        "repo": repo,
        "suite": "bench_soak_tma_parity",
        "case_id": "bench_soak_tma_parity.golden_corpus_parity",
        "mode": mode,
        "status": "PASS",
        "duration_ms": 5.0,
        "metrics": {
            "corpus_sha256": sha,
            "cares_track": track,
            "cases_total": 17,
            "valid_parsed": 13 if track == "c-ares-1.34.x" else 14,
            "upstream_134_delta": 1 if track == "c-ares-1.34.x" else 0,
            "malformed_rejected": 3,
            "mismatches": 0,
            "semantic_summary": summary if summary is not None else _canonical_summary(track),
        },
        "error": None,
    })
    ledger.write_ledger(path, rows)


def test_compare_cross_lang_multisite_tracks_and_mismatch(tmp_path):
    cpp_path = tmp_path / "top_cpp.jsonl"
    rust_path = tmp_path / "top_rust.jsonl"
    _make_parity_ledger(cpp_path, "cares", track="c-ares-1.34.x", qps_scale=1.5, lat_scale=0.5, include_other_suite=True)
    _make_parity_ledger(rust_path, "cares-rs", track="c-ares-main", qps_scale=1.0, lat_scale=1.0, include_other_suite=True)

    out_json = tmp_path / "report.json"
    out_md = tmp_path / "report.md"
    assert cmp.main(["--cpp-ledger", str(cpp_path), "--rust-ledger", str(rust_path), "--out-json", str(out_json), "--out-md", str(out_md)]) == 0

    report = json.loads(out_json.read_text(encoding="utf-8"))
    assert report["golden_corpus_parity"]["equal"] is True
    assert report["golden_corpus_parity"]["cases_compared"] == 17
    assert report["golden_corpus_parity"]["documented_upstream_deltas"] == 1
    assert report["micro_hotpath_tma"]["query_table_ns_per_op"]["speedup"] == pytest.approx(2.0)
    assert report["cases"]["e2e_udp_event_driven"]["throughput_qps"]["speedup"] == pytest.approx(1.5)
    assert "Documented upstream 1.34.x deltas: 1" in out_md.read_text(encoding="utf-8")

    # Unauthorized divergence on a non-compat case must fail.
    bad_summary = _canonical_summary("c-ares-main")
    bad_summary["a_single"]["a_addrs"] = ["192.0.2.99"]
    bad_rust = tmp_path / "rust_bad.jsonl"
    _make_parity_ledger(bad_rust, "cares-rs", track="c-ares-main", summary=bad_summary)
    with pytest.raises(ValueError, match="semantic mismatch"):
        cmp.compare(cpp_path, bad_rust)

    # Mode mismatch must fail.
    full_rust = tmp_path / "rust_full.jsonl"
    _make_parity_ledger(full_rust, "cares-rs", mode="full", track="c-ares-main")
    with pytest.raises(ValueError, match="mode mismatch"):
        cmp.compare(cpp_path, full_rust)


def test_compare_cross_lang_interleaved_abba(tmp_path, monkeypatch):
    monkeypatch.setattr(cmp, "_select_least_busy_core", lambda sample_sec=0.05: 3)
    monkeypatch.setattr(ledger, "heavy_lock", lambda: contextlib.nullcontext())
    monkeypatch.setattr(ledger, "unwind_on_termination", lambda: contextlib.nullcontext())
    responder_starts = []

    @contextlib.contextmanager
    def fake_responder(_bin, mode="normal", port=0, work_dir=None):
        responder_starts.append(mode)
        yield 16000 + len(responder_starts)

    monkeypatch.setattr(dns_peers, "fast_dns_responder", fake_responder)
    call_log = []
    mode_norm = {"e2e-udp": "event", "e2e-sqpoll": "sqpoll", "e2e-tcp": "tcp"}

    def fake_driver_json(cmd, timeout=300):
        parts = [str(p) for p in cmd]
        is_cpp = any("cpp_drv" in p for p in parts)
        side = "cpp" if is_cpp else "rust"
        if "micro" in parts:
            assert parts[:3] == ["taskset", "-c", "3"]
            call_log.append(("micro", side))
            idx = sum(1 for k, s in call_log if k == "micro" and s == side)
            scale = 1.0 if idx == 1 else 1.02
            base = 10.0 if is_cpp else 20.0
            return {
                "operations": 200000,
                "hotpath_allocs": 0,
                "query_table_ns_per_op": base * scale,
                "record_extract_ns_per_op": base * 2.0 * scale,
                "flush_unchanged_ns_per_op": base * 0.5 * scale,
            }
        raw_mode = parts[parts.index("--mode") + 1]
        mode = mode_norm.get(raw_mode, raw_mode)
        port = int(parts[parts.index("--port") + 1])
        call_log.append((mode, side, port))
        qps = 4000.0 if is_cpp else 3200.0
        lat = 40.0 if is_cpp else 50.0
        return {"samples": 4000, "throughput_qps": qps, "p50_us": lat, "p99_us": lat * 2.0, "p999_us": lat * 4.0, "errors": 0}

    monkeypatch.setattr(cmp, "_run_driver_json", fake_driver_json)
    out_json = tmp_path / "abba.json"
    out_md = tmp_path / "abba.md"
    rc = cmp.main([
        "--interleaved-abba",
        "--cpp-driver", "/bin/cpp_drv",
        "--rust-driver", "/bin/rust_drv",
        "--responder", "/bin/fast_dns_responder",
        "--mode", "quick",
        "--out-json", str(out_json),
        "--out-md", str(out_md),
    ])
    assert rc == 0
    assert responder_starts == ["normal", "tc-fallback"]
    assert [c[1] for c in call_log if c[0] == "micro"] == ["cpp", "rust", "rust", "cpp"]
    for m in ("event", "sqpoll", "tcp"):
        seq = [c for c in call_log if c[0] == m]
        assert [c[1] for c in seq] == ["cpp", "rust", "rust", "cpp"]
        assert len({c[2] for c in seq}) == 1
    rep = json.loads(out_json.read_text(encoding="utf-8"))
    assert rep["protocol"] == "interleaved_abba" and rep["pinned_core"] == 3
    assert rep["micro_hotpath_tma"]["query_table_ns_per_op"]["speedup"] == pytest.approx(2.0)
    assert rep["micro_hotpath_tma"]["query_table_ns_per_op"]["cpp_drift_pct"] > 0.0
    assert rep["cases"]["e2e_udp_event_driven"]["throughput_qps"]["speedup"] == pytest.approx(1.25)
    assert "Interleaved A-B-B-A Cross-Language Benchmark" in out_md.read_text(encoding="utf-8")
