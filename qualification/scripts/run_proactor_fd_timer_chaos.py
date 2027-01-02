"""Pillar 3: io_uring EventDriven/SqPoll, high-FD ABA/quarantine, timer backpressure, and reentrancy chaos."""
import functools
import json
import subprocess
import sys

import dns_peers
import ledger

SUITE = "proactor_fd_timer_chaos"


@functools.cache
def build():
    return ledger.build("clang-release", "fast_dns_responder", "chaos_driver")


def responder_bin():
    return build() / "bin/fast_dns_responder"


def driver_bin():
    return build() / "bin/chaos_driver"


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
        raise RuntimeError(f"chaos_driver {args} exited {done.returncode}: {done.stdout[-600:]}")
    return done.returncode, done.stdout


def ring_modes_event_and_sqpoll(ctx):
    queries = 16 if ctx.mode == "quick" else 64
    with dns_peers.fast_dns_responder(responder_bin(), mode="normal", work_dir=ctx.out_dir) as port:
        _, out = _run_driver(["ring-modes", "--port", port, "--queries", queries])
    return json.loads(out.strip().splitlines()[-1])


def fd_high_aba_and_quarantine(ctx):
    cycles = ctx.parameters["aba_cycles"][ctx.mode]
    high_fd = ctx.parameters["high_fd_target"]
    with dns_peers.fast_dns_responder(responder_bin(), mode="normal", work_dir=ctx.out_dir) as port:
        _, out = _run_driver(["fd-high-aba", "--port", port, "--cycles", cycles, "--high-fd", high_fd])
    return json.loads(out.strip().splitlines()[-1])


def timer_reconcile_and_backpressure(ctx):
    timeout_ms = ctx.parameters["blackhole_timeout_ms"]
    with dns_peers.fast_dns_responder(responder_bin(), mode="normal", work_dir=ctx.out_dir) as port, dns_peers.AdversarialDnsServer(
        "blackhole"
    ) as drop:
        _, out = _run_driver(["timer-backpressure", "--port", port, "--drop-port", drop.port, "--timeout-ms", timeout_ms])
    return json.loads(out.strip().splitlines()[-1])


def shared_proactor_and_reentrancy(ctx):
    rounds = ctx.parameters["reentrancy_rounds"][ctx.mode]
    with dns_peers.fast_dns_responder(responder_bin(), mode="normal", work_dir=ctx.out_dir) as port:
        _, out = _run_driver(["shared-reentrancy", "--port", port, "--rounds", rounds])
    return json.loads(out.strip().splitlines()[-1])


def neg_fd_or_timer_leak_injected(ctx):
    high_fd = ctx.parameters["high_fd_target"]
    with dns_peers.fast_dns_responder(responder_bin(), mode="normal", work_dir=ctx.out_dir) as port:
        rc_base, base_out = _run_driver(["fd-high-aba", "--port", port, "--cycles", 16, "--high-fd", high_fd])
        rc_mut, mut_out = _run_driver(
            ["fd-high-aba", "--port", port, "--cycles", 16, "--high-fd", high_fd, "--neg-fd-leak"],
            allow_nonzero=True,
        )
    base = json.loads(base_out.strip().splitlines()[-1])
    mut = json.loads(mut_out.strip().splitlines()[-1])
    if rc_base != 0 or base.get("fd_delta") != 0:
        raise ValueError(f"baseline fd check failed: {base}")
    if rc_mut == 0 or mut.get("fd_delta", 0) <= 0:
        raise ValueError(f"injected fd leak was not caught: rc={rc_mut} {mut}")
    return {"baseline_accepted": 1, "mutants_rejected": 1, "violation": "fd_or_timer_leak_detected"}


def neg_stale_cqe_or_reentrant_drive_accepted(ctx):
    high_fd = ctx.parameters["high_fd_target"]
    with dns_peers.fast_dns_responder(responder_bin(), mode="normal", work_dir=ctx.out_dir) as port:
        rc_base, base_out = _run_driver(["fd-high-aba", "--port", port, "--cycles", 16, "--high-fd", high_fd])
        rc_mut, mut_out = _run_driver(
            ["fd-high-aba", "--port", port, "--cycles", 16, "--high-fd", high_fd, "--neg-stale-cqe"],
            allow_nonzero=True,
        )
        rc_rb, rb_out = _run_driver(["shared-reentrancy", "--port", port, "--rounds", 4])
        rc_rm, rm_out = _run_driver(
            ["shared-reentrancy", "--port", port, "--rounds", 4, "--neg-reentrant-accept"],
            allow_nonzero=True,
        )
    base = json.loads(base_out.strip().splitlines()[-1])
    mut = json.loads(mut_out.strip().splitlines()[-1])
    rbase = json.loads(rb_out.strip().splitlines()[-1])
    rmut = json.loads(rm_out.strip().splitlines()[-1])
    if rc_base != 0 or base.get("failures") != 0 or base.get("aba_cycles", 0) < 16:
        raise ValueError(f"baseline stale-cqe check failed: rc={rc_base} {base}")
    if rc_rb != 0 or rbase.get("failures") != 0 or rbase.get("reentrant_ops", 0) < 4:
        raise ValueError(f"baseline reentrancy check failed: rc={rc_rb} {rbase}")
    if rc_mut == 0 or mut.get("failures", 0) < 1 or mut.get("aba_cycles", 1) != 0:
        raise ValueError(f"stale-cqe mutant was not caught: rc={rc_mut} {mut}")
    if rc_rm == 0 or rmut.get("failures", 0) < 1 or rmut.get("reentrant_ops", 1) != 0:
        raise ValueError(f"reentrant-drive mutant was not caught: rc={rc_rm} {rmut}")
    return {"baseline_accepted": 1, "mutants_rejected": 2, "violation": "stale_cqe_or_reentrant_accepted"}


CASES = {
    f"{SUITE}.ring_modes_event_and_sqpoll": ring_modes_event_and_sqpoll,
    f"{SUITE}.fd_high_aba_and_quarantine": fd_high_aba_and_quarantine,
    f"{SUITE}.timer_reconcile_and_backpressure": timer_reconcile_and_backpressure,
    f"{SUITE}.shared_proactor_and_reentrancy": shared_proactor_and_reentrancy,
    f"{SUITE}.neg_fd_or_timer_leak_injected": neg_fd_or_timer_leak_injected,
    f"{SUITE}.neg_stale_cqe_or_reentrant_drive_accepted": neg_stale_cqe_or_reentrant_drive_accepted,
}

if __name__ == "__main__":
    sys.exit(ledger.suite_main(SUITE, CASES))
