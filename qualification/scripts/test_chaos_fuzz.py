"""Offline unit tests for Pillar 3 (proactor_fd_timer_chaos) and Pillar 4 (fuzz_san_miri_oom)."""
import contextlib
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import dns_peers
import ledger
import run_fuzz_san_miri_oom as fuzz_san
import run_proactor_fd_timer_chaos as chaos


def _ctx(suite, tmp_path, mode="quick"):
    spec = ledger.check_specs()[suite]
    return ledger.RunContext(mode, tmp_path, True, spec["parameters"])


def test_proactor_chaos_cases_and_negative_controls(tmp_path, monkeypatch):
    ctx = _ctx("proactor_fd_timer_chaos", tmp_path)
    monkeypatch.setattr(chaos, "responder_bin", lambda: Path("/bin/true"))
    monkeypatch.setattr(dns_peers, "fast_dns_responder", lambda _b, mode="normal", work_dir=None: contextlib.nullcontext(15400))

    def fake_driver(args, *, timeout=90, allow_nonzero=False):
        cmd = args[0]
        if cmd == "ring-modes":
            return 0, json.dumps({"event_driven_queries": 16, "sqpoll_queries": 16, "fd_delta": 0, "failures": 0})
        if cmd == "fd-high-aba":
            if "--neg-fd-leak" in args:
                return 22, json.dumps({"high_fd_verified": 1, "aba_cycles": 16, "quarantine_holds": 1, "fd_delta": 1, "failures": 0})
            if "--neg-stale-cqe" in args:
                return 22, json.dumps({"high_fd_verified": 1, "aba_cycles": 0, "quarantine_holds": 1, "fd_delta": 0, "failures": 17})
            return 0, json.dumps({"high_fd_verified": 1, "aba_cycles": 64, "quarantine_holds": 1, "fd_delta": 0, "failures": 0})
        if cmd == "timer-backpressure":
            return 0, json.dumps({"non_thrash_steps": 16, "blackhole_timeouts": 1, "backpressure_recoveries": 1, "fd_delta": 0, "failures": 0})
        if cmd == "shared-reentrancy":
            if "--neg-reentrant-accept" in args:
                return 22, json.dumps({"sibling_resolvers": 2, "foreign_deliveries": 4, "reentrant_ops": 0, "fd_delta": 0, "failures": 4})
            return 0, json.dumps({"sibling_resolvers": 2, "foreign_deliveries": 4, "reentrant_ops": 16, "fd_delta": 0, "failures": 0})
        raise AssertionError(args)

    monkeypatch.setattr(chaos, "_run_driver", fake_driver)
    assert chaos.ring_modes_event_and_sqpoll(ctx)["fd_delta"] == 0
    assert chaos.fd_high_aba_and_quarantine(ctx)["aba_cycles"] == 64
    assert chaos.timer_reconcile_and_backpressure(ctx)["backpressure_recoveries"] == 1
    assert chaos.shared_proactor_and_reentrancy(ctx)["sibling_resolvers"] == 2

    neg_fd = chaos.neg_fd_or_timer_leak_injected(ctx)
    assert neg_fd == {"baseline_accepted": 1, "mutants_rejected": 1, "violation": "fd_or_timer_leak_detected"}
    neg_cqe = chaos.neg_stale_cqe_or_reentrant_drive_accepted(ctx)
    assert neg_cqe == {"baseline_accepted": 1, "mutants_rejected": 2, "violation": "stale_cqe_or_reentrant_accepted"}

    # Failure branches for BOTH Pillar 3 negative controls when mutants are uncaught.
    monkeypatch.setattr(
        chaos,
        "_run_driver",
        lambda args, **kw: (0, json.dumps({"aba_cycles": 16, "reentrant_ops": 4, "fd_delta": 0, "failures": 0})),
    )
    with pytest.raises(ValueError, match="not caught"):
        chaos.neg_fd_or_timer_leak_injected(ctx)
    with pytest.raises(ValueError, match="stale-cqe mutant was not caught"):
        chaos.neg_stale_cqe_or_reentrant_drive_accepted(ctx)

    # Failure branch: stale-cqe caught, but reentrant-drive mutant uncaught.
    def only_stale_caught(args, **_kw):
        if args[0] == "fd-high-aba" and "--neg-stale-cqe" in args:
            return 22, json.dumps({"aba_cycles": 0, "failures": 17})
        return 0, json.dumps({"aba_cycles": 16, "reentrant_ops": 4, "failures": 0})

    monkeypatch.setattr(chaos, "_run_driver", only_stale_caught)
    with pytest.raises(ValueError, match="reentrant-drive mutant was not caught"):
        chaos.neg_stale_cqe_or_reentrant_drive_accepted(ctx)


def test_fuzz_san_oom_cases_and_targeted_ctest(tmp_path, monkeypatch):
    ctx = _ctx("fuzz_san_miri_oom", tmp_path)
    monkeypatch.setattr(fuzz_san, "build_fuzz", lambda _targets: tmp_path / "fuzz")
    monkeypatch.setattr(fuzz_san, "build_asan_driver", lambda: tmp_path / "asan")
    monkeypatch.setattr(fuzz_san, "build_tsan_driver", lambda: tmp_path / "tsan")

    seen_cmds = []

    def fake_run_status(cmd, *, cwd=None, env=None, timeout=600):
        parts = [str(p) for p in cmd]
        seen_cmds.append(parts)
        if any("-print_final_stats=1" in p for p in parts):
            assert any(p.startswith(f"-artifact_prefix={tmp_path}/artifacts/") for p in parts)
            return 0, "stat::number_of_executed_units: 25000\n"
        if parts[0] == "ctest":
            assert "-R" in parts and "--no-tests=error" in parts
            return 0, "\n".join(f"Test #{i+1}: t_{i} ... Passed" for i in range(8))
        if len(parts) > 1 and parts[1] == "tsan-stress":
            return 0, json.dumps({"threads": 8, "rounds": 200, "data_races": 0, "failed": 0})
        if len(parts) > 1 and parts[1] == "oom-sweep":
            return 0, json.dumps({"ordinals_tested": 96, "injected_failures": 48, "leaks": 0, "crashes": 0})
        if len(parts) > 1 and parts[1] == "neg-corrupt":
            return 0, json.dumps({"baseline_accepted": 1, "mutants_rejected": 2})
        if len(parts) > 1 and parts[1] == "neg-asan-mutant":
            return 1, "==1234==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000018\n"
        return 0, "ok\n"

    monkeypatch.setattr(fuzz_san, "_run_status", fake_run_status)
    for target in ctx.parameters["fuzz_targets"]:
        res = fuzz_san._run_fuzzer(ctx, target)
        assert res == {"runs": 25000, "seconds": 8, "crashes": 0}

    assert fuzz_san.asan_ubsan_lsan_suite(ctx) == {"tests_passed": 8, "sanitizer_errors": 0}
    assert fuzz_san.tsan_multithread_lifecycle(ctx) == {"threads": 8, "rounds": 200, "data_races": 0}
    assert fuzz_san.oom_alloc_fault_injection(ctx)["leaks"] == 0
    neg = fuzz_san.neg_corrupted_rr_or_ub_injected(ctx)
    assert neg == {
        "baseline_accepted": 1,
        "mutants_rejected": 3,
        "sanitizer_mutant_caught": 1,
        "violation": "corrupted_rr_or_ub_caught",
    }

    # Failure branch: corrupted RR not rejected.
    monkeypatch.setattr(fuzz_san, "_run_status", lambda cmd, **kw: (0, json.dumps({"baseline_accepted": 1, "mutants_rejected": 0})))
    with pytest.raises(ValueError, match="negative control failed"):
        fuzz_san.neg_corrupted_rr_or_ub_injected(ctx)

    # Failure branch: ASan mutant exits 0 without triggering sanitizer.
    monkeypatch.setattr(
        fuzz_san,
        "_run_status",
        lambda cmd, **kw: (0, json.dumps({"baseline_accepted": 1, "mutants_rejected": 2}))
        if len(cmd) > 1 and str(cmd[1]) == "neg-corrupt"
        else (0, "no error"),
    )
    with pytest.raises(ValueError, match="ASan/UBSan runtime mutant"):
        fuzz_san.neg_corrupted_rr_or_ub_injected(ctx)

    cmake_builds = [c for c in seen_cmds if c[:2] == ["cmake", "--build"]]
    assert cmake_builds and all("--target" in c and "all" not in c for c in cmake_builds)
