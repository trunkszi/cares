"""Offline unit tests for Pillar 1 (dns_wire_conformance), dns_peers, and Pillar 2 (compile_abi_dualtrack)."""
import contextlib
import json
import socket
import struct
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import diff_fuzz_corpus as diff_fuzz
import dns_peers
import ledger
import run_compile_abi_dualtrack as abi
import run_dns_wire_conformance as wire


def _ctx(suite, tmp_path, mode="quick"):
    spec = ledger.check_specs()[suite]
    return ledger.RunContext(mode, tmp_path, True, spec["parameters"])


def test_wire_conformance_golden_and_neg_controls(tmp_path, monkeypatch):
    corpus = json.loads((ledger.ROOT / "spec/dns_golden_corpus.json").read_text(encoding="utf-8"))

    seen_dnsmasq_args = []

    def fake_run(args, *, stdin_text=None, timeout=60, allow_nonzero=False):
        if args[0] == "golden-batch":
            ignore_tc = "--neg-ignore-tc" in args
            lines = []
            for case in corpus["cases"]:
                if case["kind"] == "malformed":
                    summary = {"kind": "malformed", "parsed": False, "ares_status": "ARES_EBADRESP"}
                elif case["id"] == "caa_empty_value_rfc8659":
                    summary = {"kind": "valid", "parsed": False, "ares_status": "ARES_EBADRESP"}
                else:
                    summary = {
                        "kind": "valid",
                        "parsed": True,
                        "ares_status": "ARES_SUCCESS",
                        "rcode": case["rcode"],
                        "truncated": False,
                        "has_dnssec": False,
                        **case["expected"],
                    }
                    if ignore_tc and case["id"] == "tc_truncated_flag":
                        summary["truncated"] = False
                lines.append(json.dumps({"cares_version": "1.34.9", "id": case["id"], "summary": summary}))
            return 0, "\n".join(lines) + "\n"
        if args[0] == "adversarial":
            return 0, json.dumps({"scenarios": 9, "spoofs_rejected": 2, "tcp_fragment_passed": 1, "malformed_rejected": 1, "failures": 0})
        if args[0] == "neg-spoof":
            return 0, json.dumps({
                "resolver_timed_out": 1,
                "baseline_accepted": 1,
                "txid_mismatch_caught": 1,
                "qname_mismatch_caught": 1,
                "mutants_rejected": 2,
                "failures": 0,
            })
        if args[0] == "live-dnsmasq":
            seen_dnsmasq_args.append(list(args))
            return 0, json.dumps({"queries": 8, "ipv4_passed": 4, "ipv6_passed": 3, "tcp_passed": 1, "failures": 0})
        if args[0] == "live-coredns":
            return 0, json.dumps({"queries": 14, "rr_types_verified": 8, "tc_fallback_passed": 1, "stayopen_reused": 5, "failures": 0})
        raise AssertionError(args)

    monkeypatch.setattr(wire, "_run_driver", fake_run)
    monkeypatch.setattr(dns_peers, "dnsmasq_server", lambda _d: contextlib.nullcontext(15353))
    monkeypatch.setattr(dns_peers, "coredns_server", lambda _d, **_kw: contextlib.nullcontext(15354))
    monkeypatch.setattr(dns_peers, "has_ipv6_loopback", lambda: False)

    ctx = _ctx("dns_wire_conformance", tmp_path)
    g = wire.golden_corpus_wire(ctx)
    assert g["cases_total"] == 17 and g["valid_parsed"] == 13 and g["upstream_134_delta"] == 1
    assert g["malformed_rejected"] == 3 and g["mismatches"] == 0 and g["cares_track"] == "c-ares-1.34.x"
    assert wire.live_dnsmasq_interop(ctx)["failures"] == 0
    assert "--server-ipv4-only" in seen_dnsmasq_args[-1]
    monkeypatch.setattr(dns_peers, "has_ipv6_loopback", lambda: True)
    assert wire.live_dnsmasq_interop(ctx)["failures"] == 0
    assert "--server-ipv4-only" not in seen_dnsmasq_args[-1]
    assert wire.live_coredns_interop(ctx)["rr_types_verified"] == 8
    assert wire.adversarial_wire_and_tcp_framing(ctx)["scenarios"] == 9

    c1 = wire.neg_txid_or_qname_spoof_accepted(ctx)
    assert c1 == {"baseline_accepted": 1, "mutants_rejected": 2, "violation": "spoofed_reply_accepted"}
    c2 = wire.neg_dnssec_mixed_or_truncated_ignored(ctx)
    assert c2 == {"baseline_accepted": 1, "mutants_rejected": 1, "violation": "truncated_or_dnssec_mismatch"}

    # Failure branches for both Pillar 1 negative controls when mutants are uncaught.
    monkeypatch.setattr(
        wire,
        "_run_driver",
        lambda args, **_kw: (
            (0, json.dumps({"scenarios": 9, "spoofs_rejected": 2, "failures": 0}))
            if args[0] == "adversarial"
            else (0, json.dumps({"resolver_timed_out": 1, "baseline_accepted": 1, "txid_mismatch_caught": 0, "qname_mismatch_caught": 1, "mutants_rejected": 1, "failures": 1}))
        ),
    )
    with pytest.raises(ValueError, match="not caught"):
        wire.neg_txid_or_qname_spoof_accepted(ctx)

    monkeypatch.setattr(wire, "evaluate_golden_corpus", lambda **_kw: {"mismatches": 0})
    with pytest.raises(ValueError, match="mutant>=1"):
        wire.neg_dnssec_mixed_or_truncated_ignored(ctx)


def test_adversarial_server_loopback_packets():
    with dns_peers.AdversarialDnsServer("adversarial") as server:
        # TXID spoof sends wrong-txid first, then matching-txid second.
        txid = 0x1357
        q = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + dns_peers._encode_qname("txid-spoof.adv.test") + struct.pack("!HH", 1, 1)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(1.0)
            s.sendto(q, ("127.0.0.1", server.port))
            r1, _ = s.recvfrom(2048)
            r2, _ = s.recvfrom(2048)
        assert struct.unpack("!H", r1[:2])[0] != txid
        assert struct.unpack("!H", r2[:2])[0] == txid

        # Compression loop points strictly to its own RR offset (self-referential).
        qname_loop = dns_peers._encode_qname("comploop.adv.test")
        q_loop = struct.pack("!HHHHHH", 0x3333, 0x0100, 1, 0, 0, 0) + qname_loop + struct.pack("!HH", 1, 1)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(1.0)
            s.sendto(q_loop, ("127.0.0.1", server.port))
            r_loop, _ = s.recvfrom(2048)
        ans_off = 12 + len(qname_loop) + 4
        assert struct.unpack("!H", r_loop[ans_off : ans_off + 2])[0] == (0xC000 | ans_off)

        # 0x20 case preservation accepts exact case and rejects lowered case with FORMERR (rcode=1).
        q_good = struct.pack("!HHHHHH", 0x2468, 0x0100, 1, 0, 0, 0) + dns_peers._encode_qname("MiXeD.AdV.TeSt") + struct.pack("!HH", 1, 1)
        q_bad = struct.pack("!HHHHHH", 0x2469, 0x0100, 1, 0, 0, 0) + dns_peers._encode_qname("mixed.adv.test") + struct.pack("!HH", 1, 1)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(1.0)
            s.sendto(q_good, ("127.0.0.1", server.port))
            rgood, _ = s.recvfrom(2048)
            s.sendto(q_bad, ("127.0.0.1", server.port))
            rbad, _ = s.recvfrom(2048)
        assert b"MiXeD" in rgood and (rgood[3] & 0x0F) == 0
        assert (rbad[3] & 0x0F) == 1
        assert server.query_count("txid-spoof.adv.test", 1) == 1
        assert server.query_count("MiXeD.AdV.TeSt", 1) == 2
        assert dns_peers.reserve_udp_tcp_port(ipv6=True) > 0

        # spoof-only.adv.test emits ONLY wrong-TXID and wrong-QNAME packets (no valid reply).
        so_txid = 0x4242
        q_so = struct.pack("!HHHHHH", so_txid, 0x0100, 1, 0, 0, 0) + dns_peers._encode_qname("spoof-only.adv.test") + struct.pack("!HH", 1, 1)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(1.0)
            s.sendto(q_so, ("127.0.0.1", server.port))
            p1, _ = s.recvfrom(2048)
            p2, _ = s.recvfrom(2048)
        assert struct.unpack("!H", p1[:2])[0] != so_txid
        assert struct.unpack("!H", p2[:2])[0] == so_txid and b"evil" in p2


def test_compile_abi_dualtrack_pass_and_neg_control(tmp_path, monkeypatch):
    ctx = _ctx("compile_abi_dualtrack", tmp_path)

    fake_vcpkg = tmp_path / "vcpkg"
    (fake_vcpkg / "lib").mkdir(parents=True)
    (fake_vcpkg / "lib/libcares.a").write_bytes(b"!<arch>\n")
    monkeypatch.setattr(abi, "_vcpkg_prefix", lambda tc: fake_vcpkg)

    def fake_run(cmd, *, cwd=None, env=None, timeout=600, allow_fail=False):
        parts = [str(p) for p in cmd]
        if parts[0].endswith("nm"):
            return 0, "U malloc\nU free\n"
        if "show-only=json-v1" in " ".join(parts):
            return 0, json.dumps({"tests": [{"name": f"cf_{i}"} for i in range(10)]})
        if parts[0] == "ctest":
            if "-L" in parts:
                return 0, "\n".join(f"Test #{i+1}: cf_{i} ... Passed" for i in range(10))
            return 0, "\n".join(f"Test #{i+1}: ce_{i} ... Passed" for i in range(6))
        if len(parts) > 2 and parts[1] == "verify" and parts[2] == "tier1":
            assert env is not None and env.get("COLUMNS") == "240" and env.get("TERM") == "xterm-256color"
            # Duplicate lines verify deduplication counts unique probes only (including alphanumeric names).
            return 0, "\n".join(f"cares_probe_{k}" for k in ("a1", "a1", "b2", "c", "d", "e", "f"))
        if parts[0].endswith("external_consumer"):
            return 0, "consumer_ok threadless=1\n"
        if allow_fail:
            return 1, "error: static assertion failed: field key does not belong to the record type\n"
        return 0, "ok\n"

    monkeypatch.setattr(abi, "_run", fake_run)
    audit = abi.static_threadless_audit(ctx)
    assert audit == {"archives_checked": 2, "threadless_verified": 2, "forbidden_symbols": 0}
    assert abi.dual_toolchain_consumer(ctx) == {"toolchains": 2, "consumers_passed": 2, "failures": 0}
    mat = abi.consteval_and_compile_fail_matrix(ctx)
    assert mat == {"consteval_passed": 6, "compile_fail_passed": 10, "unexpected_results": 0}
    t1 = abi.tier1_probe_codegen(ctx)
    assert t1 == {"presets_verified": 2, "probes_verified": 12, "violations": 0}
    neg = abi.neg_threaded_cares_or_abi_escape(ctx)
    assert neg == {"baseline_accepted": 1, "mutants_rejected": 2, "violation": "abi_or_threading_escape_caught"}

    # Failure branch: uncaught ABI escape (mutant compiles cleanly).
    monkeypatch.setattr(abi, "_build_external_consumer", lambda _c, _tc, neg_escape=False: (0, "consumer_ok threadless=1"))
    with pytest.raises(ValueError, match="compile-fail ABI rejection"):
        abi.neg_threaded_cares_or_abi_escape(ctx)

    # Failure branch: symbol audit helper misses threaded symbol.
    monkeypatch.setattr(abi, "_find_forbidden_symbols", lambda _text: [])
    with pytest.raises(ValueError, match="threaded symbol mutant"):
        abi.neg_threaded_cares_or_abi_escape(ctx)

    # Forbidden thread mutex symbol must be flagged.
    monkeypatch.undo()
    monkeypatch.setattr(abi, "_vcpkg_prefix", lambda tc: fake_vcpkg)
    monkeypatch.setattr(
        abi,
        "_run",
        lambda cmd, **kw: (0, "consumer_ok threadless=1\n") if str(cmd[0]).endswith("external_consumer") else (0, "U pthread_mutex_lock\n"),
    )
    assert abi.static_threadless_audit(ctx)["forbidden_symbols"] == 2


def test_diff_fuzz_corpus_dedup_delta_and_mismatch(tmp_path, monkeypatch):
    d1 = tmp_path / "cpp_corpus"
    d2 = tmp_path / "rust_corpus"
    d1.mkdir()
    d2.mkdir()
    pkt_ok = b"\x00\x01\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00"
    pkt_bad = b"\xff\xfe"
    pkt_caa = b"\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00caa"
    (d1 / "ok.bin").write_bytes(pkt_ok)
    (d1 / "bad.bin").write_bytes(pkt_bad)
    (d2 / "ok_dup.bin").write_bytes(pkt_ok)
    (d2 / "caa_empty.bin").write_bytes(pkt_caa)

    def fake_batch(cmd, stdin_text, timeout=180):
        is_cpp = "golden-batch" in [str(c) for c in cmd]
        out = {}
        for line in stdin_text.splitlines():
            pid, kind, hx = line.split("\t")
            assert kind == "fuzz"
            raw = bytes.fromhex(hx)
            if raw == pkt_bad:
                out[pid] = {"kind": "fuzz", "parsed": False, "ares_status": "ARES_EBADRESP"}
            elif raw == pkt_caa:
                if is_cpp:
                    out[pid] = {"kind": "fuzz", "parsed": False, "ares_status": "ARES_EBADRESP"}
                else:
                    out[pid] = {
                        "kind": "fuzz",
                        "parsed": True,
                        "ares_status": "ARES_SUCCESS",
                        "rcode": 0,
                        "answer_count": 1,
                        "authority_count": 0,
                        "additional_count": 0,
                        "truncated": False,
                        "has_dnssec": False,
                        "caa_tag": "issue",
                        "caa_value_len": 0,
                    }
            else:
                out[pid] = {
                    "kind": "fuzz",
                    "parsed": True,
                    "ares_status": "ARES_SUCCESS",
                    "rcode": 0,
                    "answer_count": 1,
                    "authority_count": 0,
                    "additional_count": 0,
                    "truncated": False,
                    "has_dnssec": False,
                }
        return ("1.34.9", "c-ares-1.34.x", out) if is_cpp else ("1.35.0-dev", "c-ares-main", out)

    monkeypatch.setattr(diff_fuzz, "_run_batch", fake_batch)
    out_json = tmp_path / "diff.json"
    out_md = tmp_path / "diff.md"
    rc = diff_fuzz.main([
        "--cpp-driver", "/bin/cpp", "--rust-driver", "/bin/rust",
        "--cpp-corpus-dir", str(d1), "--rust-corpus-dir", str(d2),
        "--out-json", str(out_json), "--out-md", str(out_md),
    ])
    assert rc == 0
    rep = json.loads(out_json.read_text(encoding="utf-8"))
    assert rep["total_files"] == 4 and rep["unique_packets"] == 3
    assert rep["both_parsed"] == 1 and rep["both_rejected"] == 1
    assert rep["documented_upstream_deltas"] == 1 and rep["mismatch_count"] == 0 and rep["equal"] is True
    assert "Documented upstream c-ares 1.34.x vs main deltas | 1" in out_md.read_text(encoding="utf-8")

    # Unexplained canonical field mismatch must return exit code 1.
    def fake_mismatch(cmd, stdin_text, timeout=180):
        ver, trk, out = fake_batch(cmd, stdin_text, timeout=timeout)
        if "golden-batch" not in [str(c) for c in cmd]:
            for v in out.values():
                if v.get("parsed") and "caa_tag" not in v:
                    v["rcode"] = 3
        return ver, trk, out

    monkeypatch.setattr(diff_fuzz, "_run_batch", fake_mismatch)
    assert diff_fuzz.main([
        "--cpp-driver", "/bin/cpp", "--rust-driver", "/bin/rust",
        "--cpp-corpus-dir", str(d1), "--out-json", str(tmp_path / "bad.json"),
    ]) == 1
