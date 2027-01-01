"""Pillar 5: Multi-upstream failover, TTL/negative cache invariants, dual-stack partial failure, and cancel storm."""
import functools
import json
import subprocess
import sys

import dns_peers
import ledger

SUITE = "resilience_failover_cache"


@functools.cache
def build():
    return ledger.build("clang-release", "fast_dns_responder", "resilience_driver")


def responder_bin():
    return build() / "bin/fast_dns_responder"


def driver_bin():
    return build() / "bin/resilience_driver"


def _run_driver(args, *, timeout=90, allow_nonzero=False):
    done = subprocess.run(
        [str(driver_bin()), *map(str, args)],
        env=ledger.clean_env(),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=timeout,
        check=False,
    )
    if done.returncode != 0 and not allow_nonzero:
        raise RuntimeError(f"resilience_driver {args} exited {done.returncode}: {done.stdout[-600:]}")
    return done.returncode, json.loads(done.stdout.strip().splitlines()[-1])


def multi_upstream_failover(ctx):
    timeout_ms = ctx.parameters["failover_timeout_ms"]
    with (
        dns_peers.AdversarialDnsServer("blackhole") as bh,
        dns_peers.AdversarialDnsServer("refused") as ref,
        dns_peers.AdversarialDnsServer("servfail") as sf,
        dns_peers.fast_dns_responder(responder_bin(), mode="normal", work_dir=ctx.out_dir) as healthy,
    ):
        _, data = _run_driver([
            "failover",
            "--blackhole",
            bh.port,
            "--refused",
            ref.port,
            "--servfail",
            sf.port,
            "--healthy",
            healthy,
            "--timeout-ms",
            timeout_ms,
        ])
        return data


def cache_ttl_and_neg_contract(_ctx):
    with dns_peers.AdversarialDnsServer("servfail_then_ok") as sf:
        _, data = _run_driver(["cache-contract", "--servfail", sf.port])
        return data


def dual_stack_and_cancel_storm(ctx):
    submits = ctx.parameters["cancel_storm_submits"][ctx.mode]
    with (
        dns_peers.fast_dns_responder(responder_bin(), mode="normal", work_dir=ctx.out_dir) as healthy,
        dns_peers.AdversarialDnsServer("v4_servfail_v6_ok") as v4_sf,
        dns_peers.AdversarialDnsServer("v4_nxdomain_v6_ok") as v4_nx,
    ):
        _, data = _run_driver([
            "dual-stack-storm",
            "--healthy",
            healthy,
            "--v4-servfail",
            v4_sf.port,
            "--v4-nxdomain",
            v4_nx.port,
            "--submits",
            submits,
        ])
        sf_v4_hits = v4_sf.query_count("partial-sf.res.test", 1)
        nx_v4_hits = v4_nx.query_count("partial-nx.res.test", 1)
        nx_v6_hits = v4_nx.query_count("partial-nx.res.test", 28)
        if sf_v4_hits < 2:
            raise ValueError(f"partial-sf.res.test was unexpectedly cached in DnsCache (A wire hits={sf_v4_hits})")
        if nx_v4_hits != 1 or nx_v6_hits != 1:
            raise ValueError(
                f"partial-nx.res.test did not hit DnsCache on Call 2 (A hits={nx_v4_hits}, AAAA hits={nx_v6_hits})"
            )
        data["sf_wire_v4_hits"] = sf_v4_hits
        data["nx_wire_v4_hits"] = nx_v4_hits
        data["nx_wire_v6_hits"] = nx_v6_hits
        return data


def neg_cache_servfail_or_slot_exhaustion(_ctx):
    with dns_peers.AdversarialDnsServer("servfail_then_ok") as sf:
        rc_base, base = _run_driver(["cache-contract", "--servfail", sf.port])
    rc_mut, mut = _run_driver(["cache-contract", "--neg-cache-servfail"], allow_nonzero=True)
    if rc_base != 0 or base.get("servfail_uncached", 0) < 1 or base.get("failures", 1) != 0:
        raise ValueError(f"baseline cache contract failed: rc={rc_base} {base}")
    if rc_mut == 0 or mut.get("servfail_uncached", 1) != 0 or mut.get("failures", 0) < 1:
        raise ValueError(f"SERVFAIL negative cache mutant was not caught: rc={rc_mut} {mut}")
    return {"baseline_accepted": 1, "mutants_rejected": 1, "violation": "servfail_cached_or_slot_leak"}


CASES = {
    f"{SUITE}.multi_upstream_failover": multi_upstream_failover,
    f"{SUITE}.cache_ttl_and_neg_contract": cache_ttl_and_neg_contract,
    f"{SUITE}.dual_stack_and_cancel_storm": dual_stack_and_cancel_storm,
    f"{SUITE}.neg_cache_servfail_or_slot_exhaustion": neg_cache_servfail_or_slot_exhaustion,
}

if __name__ == "__main__":
    sys.exit(ledger.suite_main(SUITE, CASES))
