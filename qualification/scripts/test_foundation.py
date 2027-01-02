"""Offline unit tests for frozen specs, ledger reconciliation, locks, host guards, prepare_host, and run.py."""
import os
import signal
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ledger
import prepare_host
import run as qual_run


def _valid_row(suite, case_id, mode, spec):
    control = spec["negative_controls"].get(case_id)
    if control is not None:
        metrics = {"violation": control["violation"]}
        for k, rule in control["metrics"].items():
            r = ledger.rule_for(rule, mode)
            metrics[k] = r["min"] if isinstance(r, dict) and "min" in r else (r["max"] if isinstance(r, dict) else r)
        return ledger.record(case_id, mode, "NEG_CAUGHT", 12.5, metrics)
    metrics = {}
    for k, rule in spec["cases"][case_id].items():
        r = ledger.rule_for(rule, mode)
        metrics[k] = r["min"] if isinstance(r, dict) and "min" in r else (r["max"] if isinstance(r, dict) else r)
    return ledger.record(case_id, mode, "PASS", 25.0, metrics)


def test_frozen_specs_and_sha256sums():
    specs = ledger.check_specs()
    assert list(specs.keys()) == list(ledger.SUITES.keys())
    total_controls = sum(len(s["negative_controls"]) for s in specs.values())
    assert total_controls == 8
    for suite, spec in specs.items():
        assert len(spec["negative_controls"]) == ledger.SUITES[suite]


def test_tampered_spec_raises_spec_error(tmp_path, monkeypatch):
    spec_copy = tmp_path / "spec"
    spec_copy.mkdir()
    for p in (ledger.ROOT / "spec").iterdir():
        (spec_copy / p.name).write_bytes(p.read_bytes())
    monkeypatch.setattr(ledger, "ROOT", tmp_path)
    assert ledger.check_specs()
    target = spec_copy / "wire_abi_matrix.json"
    target.write_text(target.read_text(encoding="utf-8") + " ", encoding="utf-8")
    with pytest.raises(ledger.SpecError, match="checksum mismatch"):
        ledger.check_specs()


def test_record_validation_and_ledger_io(tmp_path):
    row = ledger.record("dns_wire_conformance.golden_corpus_wire", "quick", "PASS", 10.0, {"mismatches": 0})
    path = tmp_path / "results.jsonl"
    ledger.write_ledger(path, [row])
    loaded = ledger.read_ledger(path)
    assert loaded == [row]

    with pytest.raises(ValueError):
        ledger.validate_record({**row, "repo": "wrong"})
    with pytest.raises(ValueError):
        ledger.validate_record({**row, "status": "SKIP"})
    with pytest.raises(ValueError):
        ledger.validate_record({**row, "duration_ms": float("nan")})
    empty_path = tmp_path / "empty.jsonl"
    empty_path.write_text("", encoding="utf-8")
    with pytest.raises(ValueError, match="empty ledger"):
        ledger.read_ledger(empty_path)


def test_reconcile_ledger_pass_and_failure_modes():
    specs = ledger.check_specs()
    suite = "dns_wire_conformance"
    spec = specs[suite]
    all_cases = [*spec["cases"], *spec["negative_controls"]]
    rows = [_valid_row(suite, c, "quick", spec) for c in all_cases]
    assert ledger.reconcile_ledger(rows, suite, "quick", spec) == []
    assert any("missing" in p for p in ledger.reconcile_ledger(rows[:-1], suite, "quick", spec))
    assert any("repeated" in p for p in ledger.reconcile_ledger([*rows, rows[0]], suite, "quick", spec))
    bad_ctrl = dict(rows[-1], metrics={**rows[-1]["metrics"], "violation": "wrong_violation"})
    assert any("expected violation" in p for p in ledger.reconcile_ledger([*rows[:-1], bad_ctrl], suite, "quick", spec))
    wrong_status = dict(rows[-1], status="PASS")
    assert any("expected NEG_CAUGHT" in p for p in ledger.reconcile_ledger([*rows[:-1], wrong_status], suite, "quick", spec))


def test_nested_heavy_lock_reentrancy(tmp_path, monkeypatch):
    monkeypatch.setattr(ledger, "LOCK_PATH", tmp_path / "nested.lock")
    monkeypatch.delenv("QUAL_LOCK_HELD", raising=False)
    with ledger.heavy_lock():
        assert os.environ.get("QUAL_LOCK_HELD") == "1"
        with ledger.heavy_lock():
            assert os.environ.get("QUAL_LOCK_HELD") == "1"
        assert os.environ.get("QUAL_LOCK_HELD") == "1"
    assert "QUAL_LOCK_HELD" not in os.environ


def test_clean_env_and_build_guard(monkeypatch):
    monkeypatch.setenv("LD_PRELOAD", "/tmp/evil.so")
    env = ledger.clean_env({"EXTRA_FLAG": "1"})
    assert "LD_PRELOAD" not in env
    assert env["CMAKE_BUILD_PARALLEL_LEVEL"] == "3"
    assert env["VCPKG_MAX_CONCURRENCY"] == "3"
    assert env["EXTRA_FLAG"] == "1"
    with pytest.raises(ValueError):
        ledger.build("clang-release")
    with pytest.raises(ValueError):
        ledger.build("clang-release", "all")


def test_unwind_on_termination_raises_and_respects_sig_ign():
    with ledger.unwind_on_termination():
        with pytest.raises(SystemExit) as exc:
            os.kill(os.getpid(), signal.SIGTERM)
        assert exc.value.code == 128 + signal.SIGTERM

    old = signal.getsignal(signal.SIGHUP)
    try:
        signal.signal(signal.SIGHUP, signal.SIG_IGN)
        with ledger.unwind_on_termination():
            assert signal.getsignal(signal.SIGHUP) == signal.SIG_IGN
    finally:
        signal.signal(signal.SIGHUP, old)


def test_host_net_guard_ignores_docker_and_catches_real_drift(monkeypatch):
    state = {"routes": [{"dst": "default", "dev": "eth0", "flags": []}, {"dst": "172.17.0.0/16", "dev": "docker0"}]}

    def fake_ip(*args):
        if args == ("addr", "show", "lo"):
            return [{"addr_info": [{"local": "127.0.0.1"}]}]
        if args == ("route", "show"):
            return list(state["routes"])
        return []

    monkeypatch.setattr(ledger, "_ip", fake_ip)
    with ledger.HostNetGuard():
        state["routes"].append({"dst": "172.18.0.0/16", "dev": "br-0123456789ab", "expires": 120})
        state["routes"].append({"dst": "10.0.0.0/24", "dev": "vethabcdef1", "flags": ["linkdown"]})

    with pytest.raises(ledger.HostNetworkError, match="IPv4 routes"):
        with ledger.HostNetGuard():
            state["routes"].append({"dst": "192.0.2.0/24", "dev": "eth0"})


def test_prepare_host_strict_vs_relaxed(monkeypatch):
    monkeypatch.setattr(prepare_host, "find_tool", lambda name, pat: (Path(f"/bin/{name}"), "ok 1.0"))
    monkeypatch.setattr(prepare_host, "find_runtime", lambda name: Path(f"/lib/{name}"))
    monkeypatch.setattr(prepare_host, "find_image", lambda name, dig: {"id": dig, "digest": dig})
    monkeypatch.setattr(prepare_host, "check_io_uring_sqpoll", lambda: {"supported": True, "features": "0x3ffff"})

    ok = prepare_host.inspect(tuple(ledger.SUITES), strict_tools=True)
    assert ok["ready"] is True and ok["errors"] == []
    assert len(ok["git_head_sha"]) == 40 and len(ok["git_tree_sha"]) == 40
    assert ok["git_head_sha"] != ok["git_tree_sha"]

    def bad_ver(name, pat):
        if name == "dnsmasq":
            raise prepare_host.WrongVersion("version mismatch")
        return Path(f"/bin/{name}"), "ok"

    monkeypatch.setattr(prepare_host, "find_tool", bad_ver)
    assert prepare_host.inspect(("dns_wire_conformance",), strict_tools=False)["ready"] is True
    assert prepare_host.inspect(("dns_wire_conformance",), strict_tools=True)["ready"] is False


def test_orchestrator_exit_codes(tmp_path, monkeypatch):
    specs = ledger.check_specs()
    monkeypatch.setattr(ledger, "LOCK_PATH", tmp_path / "qual.lock")
    monkeypatch.setattr(ledger.HostNetGuard, "snapshot", staticmethod(lambda: {"ok": True}))

    monkeypatch.setattr(prepare_host, "inspect", lambda suites, strict_tools=False: {"ready": False, "errors": ["missing"], "warnings": []})
    rc2 = qual_run.main(["--suite", "dns_wire_conformance", "--mode", "quick", "--strict-tools", "--out-dir", str(tmp_path / "r2")])
    assert rc2 == 2 and (tmp_path / "r2/host.json").is_file()

    monkeypatch.setattr(prepare_host, "inspect", lambda suites, strict_tools=False: {"ready": True, "errors": [], "warnings": []})
    spec = specs["dns_wire_conformance"]
    valid = [_valid_row("dns_wire_conformance", c, "quick", spec) for c in (*spec["cases"], *spec["negative_controls"])]
    monkeypatch.setattr(qual_run, "_run_suite", lambda suite, args, out: (valid, []))
    rc0 = qual_run.main(["--suite", "dns_wire_conformance", "--mode", "quick", "--out-dir", str(tmp_path / "r0")])
    assert rc0 == 0 and len(ledger.read_ledger(tmp_path / "r0/results.jsonl")) == len(valid)

    monkeypatch.setattr(qual_run, "_run_suite", lambda suite, args, out: (valid[:-1], ["missing"]))
    assert qual_run.main(["--suite", "dns_wire_conformance", "--mode", "quick", "--out-dir", str(tmp_path / "r1")]) == 1
