"""Pillar 1: DNS wire conformance, live dnsmasq/CoreDNS interop, and adversarial wire framing."""
import functools
import hashlib
import json
import subprocess
import sys

import dns_peers
import ledger

SUITE = "dns_wire_conformance"


@functools.cache
def build():
    return ledger.build("clang-release", "wire_conformance_driver")


def driver():
    return build() / "bin/wire_conformance_driver"


def _run_driver(args, *, stdin_text=None, timeout=60, allow_nonzero=False):
    done = subprocess.run(
        [str(driver()), *map(str, args)],
        env=ledger.clean_env(),
        input=stdin_text,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=timeout,
        check=False,
    )
    if done.returncode != 0 and not allow_nonzero:
        raise RuntimeError(f"wire_conformance_driver {args} exited {done.returncode}: {done.stdout[-600:]}")
    return done.returncode, done.stdout


def _check_expected(case, summary, cares_track):
    """Return ('valid'|'malformed'|'upstream_134_delta'|'mismatch')."""
    if case["kind"] == "malformed":
        return "malformed" if summary.get("parsed") is False and summary.get("kind") == "malformed" else "mismatch"
    if summary.get("parsed") is False:
        compat = case.get("cares_track_compat") or {}
        if (
            cares_track == "c-ares-1.34.x"
            and summary.get("ares_status") == "ARES_EBADRESP"
            and compat.get("c-ares-1.34.x") == "ebadresp_upstream_bug"
        ):
            return "upstream_134_delta"
        return "mismatch"
    if summary.get("parsed") is not True or summary.get("rcode") != case["rcode"]:
        return "mismatch"
    for key, expected_val in case["expected"].items():
        if summary.get(key) != expected_val:
            return "mismatch"
    return "valid"


def evaluate_golden_corpus(*, neg_ignore_tc=False):
    """Evaluate all 17 frozen golden-corpus wire packets and return canonical parity metrics."""
    corpus_path = ledger.ROOT / "spec" / ledger.CORPUS
    raw_bytes = corpus_path.read_bytes()
    digest = hashlib.sha256(raw_bytes).hexdigest()
    corpus = json.loads(raw_bytes.decode("utf-8"))
    cases = corpus["cases"]

    stdin_lines = "\n".join(f"{c['id']}\t{c['kind']}\t{c['wire_hex']}" for c in cases) + "\n"
    args = ["golden-batch", *(["--neg-ignore-tc"] if neg_ignore_tc else [])]
    _, out = _run_driver(args, stdin_text=stdin_lines, timeout=30)

    cares_version = "unknown"
    by_id = {}
    for line in out.splitlines():
        if not line.strip():
            continue
        item = json.loads(line)
        if "cares_version" in item:
            cares_version = item["cares_version"]
        by_id[item["id"]] = item["summary"]

    caa_empty = by_id.get("caa_empty_value_rfc8659", {})
    if cares_version.startswith("1.34.") and caa_empty.get("parsed") is False and caa_empty.get("ares_status") == "ARES_EBADRESP":
        cares_track = "c-ares-1.34.x"
    else:
        cares_track = "c-ares-main"

    valid_parsed = 0
    upstream_134_delta = 0
    malformed_rejected = 0
    mismatches = 0
    semantic_summary = {}
    for case in cases:
        cid = case["id"]
        summary = by_id.get(cid)
        if summary is None:
            mismatches += 1
            continue
        semantic_summary[cid] = summary
        verdict = _check_expected(case, summary, cares_track)
        if verdict == "valid":
            valid_parsed += 1
        elif verdict == "upstream_134_delta":
            upstream_134_delta += 1
        elif verdict == "malformed":
            malformed_rejected += 1
        else:
            mismatches += 1

    return {
        "corpus_sha256": digest,
        "cares_version": cares_version,
        "cares_track": cares_track,
        "cases_total": len(cases),
        "valid_parsed": valid_parsed,
        "upstream_134_delta": upstream_134_delta,
        "malformed_rejected": malformed_rejected,
        "mismatches": mismatches,
        "semantic_summary": semantic_summary,
    }


def golden_corpus_wire(_ctx):
    res = evaluate_golden_corpus(neg_ignore_tc=False)
    return {
        k: res[k]
        for k in (
            "corpus_sha256",
            "cares_version",
            "cares_track",
            "cases_total",
            "valid_parsed",
            "upstream_134_delta",
            "malformed_rejected",
            "mismatches",
        )
    }


def live_dnsmasq_interop(ctx):
    queries = ctx.parameters["dnsmasq_min_queries"][ctx.mode]
    args = ["live-dnsmasq", "--port", None, "--queries", queries]
    if not dns_peers.has_ipv6_loopback():
        args.append("--server-ipv4-only")
    with dns_peers.dnsmasq_server(ctx.out_dir) as port:
        args[2] = port
        _, out = _run_driver(args, timeout=45)
    return json.loads(out.strip().splitlines()[-1])


def live_coredns_interop(ctx):
    queries = ctx.parameters["coredns_min_queries"][ctx.mode]
    image = ctx.parameters["coredns_image"]
    digest = ctx.parameters["coredns_digest"]
    with dns_peers.coredns_server(ctx.out_dir, image=image, digest=digest) as port:
        _, out = _run_driver(["live-coredns", "--port", port, "--queries", queries], timeout=60)
    return json.loads(out.strip().splitlines()[-1])


def adversarial_wire_and_tcp_framing(_ctx):
    with dns_peers.AdversarialDnsServer("adversarial") as server:
        _, out = _run_driver(["adversarial", "--port", server.port], timeout=45)
    return json.loads(out.strip().splitlines()[-1])


def neg_txid_or_qname_spoof_accepted(_ctx):
    with dns_peers.AdversarialDnsServer("adversarial") as server:
        rc_base, base_out = _run_driver(["adversarial", "--port", server.port], timeout=45)
        rc_neg, neg_out = _run_driver(["neg-spoof", "--port", server.port], timeout=45)
    base = json.loads(base_out.strip().splitlines()[-1])
    neg = json.loads(neg_out.strip().splitlines()[-1])
    if rc_base != 0 or base.get("spoofs_rejected", 0) < 2 or base.get("failures", 1) != 0:
        raise ValueError(f"baseline failed spoof rejection: rc={rc_base} {base}")
    if (
        rc_neg != 0
        or neg.get("resolver_timed_out") != 1
        or neg.get("baseline_accepted") != 1
        or neg.get("txid_mismatch_caught") != 1
        or neg.get("qname_mismatch_caught") != 1
        or neg.get("mutants_rejected", 0) < 2
        or neg.get("failures", 1) != 0
    ):
        raise ValueError(f"spoof negative control was not caught by verifier: rc={rc_neg} {neg}")
    return {"baseline_accepted": 1, "mutants_rejected": 2, "violation": "spoofed_reply_accepted"}


def neg_dnssec_mixed_or_truncated_ignored(_ctx):
    base = evaluate_golden_corpus(neg_ignore_tc=False)
    mut = evaluate_golden_corpus(neg_ignore_tc=True)
    if base["mismatches"] != 0 or mut["mismatches"] < 1:
        raise ValueError(f"expected baseline=0 mismatches and mutant>=1, got {base['mismatches']}/{mut['mismatches']}")
    return {"baseline_accepted": 1, "mutants_rejected": 1, "violation": "truncated_or_dnssec_mismatch"}


CASES = {
    f"{SUITE}.golden_corpus_wire": golden_corpus_wire,
    f"{SUITE}.live_dnsmasq_interop": live_dnsmasq_interop,
    f"{SUITE}.live_coredns_interop": live_coredns_interop,
    f"{SUITE}.adversarial_wire_and_tcp_framing": adversarial_wire_and_tcp_framing,
    f"{SUITE}.neg_txid_or_qname_spoof_accepted": neg_txid_or_qname_spoof_accepted,
    f"{SUITE}.neg_dnssec_mixed_or_truncated_ignored": neg_dnssec_mixed_or_truncated_ignored,
}

if __name__ == "__main__":
    sys.exit(ledger.suite_main(SUITE, CASES))
