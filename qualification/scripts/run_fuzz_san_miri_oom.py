"""Pillar 4: 5 libFuzzer targets, ASan+UBSan+LSan suite, TSan multithread stress, and OOM injection."""
import functools
import json
import re
import shutil
import subprocess
import sys

import ledger

SUITE = "fuzz_san_miri_oom"


@functools.cache
def build_fuzz(targets):
    return ledger.build("fuzz", *targets)


@functools.cache
def build_asan_driver():
    return ledger.build("clang-asan-ubsan", "oom_driver")


@functools.cache
def build_tsan_driver():
    return ledger.build("clang-tsan", "oom_driver")


def _run_status(cmd, *, cwd=ledger.REPOSITORY, env=None, timeout=600):
    done = subprocess.run(
        [str(part) for part in cmd],
        cwd=cwd,
        env=env or ledger.clean_env(),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=timeout,
        check=False,
    )
    return done.returncode, done.stdout


def _run(cmd, *, cwd=ledger.REPOSITORY, env=None, timeout=600):
    rc, out = _run_status(cmd, cwd=cwd, env=env, timeout=timeout)
    if rc != 0:
        raise RuntimeError(f"command {cmd[:3]} exited {rc}: {out[-1000:]}")
    return out


def _run_fuzzer(ctx, target):
    limits = ctx.parameters["fuzz_limits"]
    seconds = int(limits["seconds"][ctx.mode])
    rss_mb = int(limits["rss_limit_mb"])
    fuzz_dir = build_fuzz(tuple(ctx.parameters["fuzz_targets"]))
    binary = fuzz_dir / "bin" / target

    seed_src = ledger.ROOT / "fuzz/corpus" / target
    work_corpus = ctx.out_dir / "corpus" / target
    work_corpus.mkdir(parents=True, exist_ok=True)
    if seed_src.is_dir():
        for seed in seed_src.iterdir():
            if seed.is_file():
                shutil.copy2(seed, work_corpus / seed.name)

    art_dir = ctx.out_dir / "artifacts" / target
    art_dir.mkdir(parents=True, exist_ok=True)

    env = ledger.clean_env({
        "ASAN_OPTIONS": "detect_leaks=1:halt_on_error=1",
        "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=1",
    })
    out = _run(
        [
            binary,
            f"-max_total_time={seconds}",
            f"-rss_limit_mb={rss_mb}",
            f"-artifact_prefix={art_dir}/",
            "-print_final_stats=1",
            work_corpus,
        ],
        env=env,
        timeout=seconds + 60,
    )
    ledger.write_text(ctx.out_dir / f"{target}.log", out)
    match = re.search(r"stat::number_of_executed_units:\s*(\d+)", out)
    if not match:
        raise RuntimeError(f"missing libFuzzer execution count in {target} output")
    return {"runs": int(match.group(1)), "seconds": seconds, "crashes": 0}


def asan_ubsan_lsan_suite(ctx):
    build_dir = ledger.REPOSITORY / "build/clang-glibc-asan-ubsan"
    targets = ctx.parameters["asan_targets"]
    env = ledger.build_env(build_dir)
    env.update({
        "ASAN_OPTIONS": "detect_leaks=1:halt_on_error=1",
        "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=1",
    })
    if not (build_dir / "build.ninja").is_file():
        _run(["cmake", "--preset", "clang-glibc-asan-ubsan"], env=env, timeout=600)
    _run(["cmake", "--build", build_dir, "--parallel", ledger.BUILD_JOBS, "--target", *targets], env=env, timeout=600)
    regex = "^(" + "|".join(targets) + ")$"
    out = _run(
        ["ctest", "--test-dir", build_dir, "-R", regex, "--output-on-failure", "--no-tests=error", "-j", ledger.BUILD_JOBS],
        env=env,
        timeout=600,
    )
    passed = len(re.findall(r"Test +#\d+: \S+ .*Passed", out))
    return {"tests_passed": passed, "sanitizer_errors": 0 if passed == len(targets) else len(targets) - passed}


def tsan_multithread_lifecycle(ctx):
    driver = build_tsan_driver() / "bin/oom_driver"
    threads = ctx.parameters["tsan_threads"]
    rounds = ctx.parameters["tsan_rounds"][ctx.mode]
    env = ledger.clean_env({"TSAN_OPTIONS": "halt_on_error=1:second_deadlock_stack=1"})
    out = _run([driver, "tsan-stress", "--threads", threads, "--rounds", rounds], env=env, timeout=300)
    data = json.loads(out.strip().splitlines()[-1])
    if data.get("failed") != 0:
        raise RuntimeError(f"tsan stress reported failure: {data}")
    return {"threads": data["threads"], "rounds": data["rounds"], "data_races": data["data_races"]}


def oom_alloc_fault_injection(ctx):
    driver = build_asan_driver() / "bin/oom_driver"
    max_ord = ctx.parameters["oom_max_ordinal"][ctx.mode]
    env = ledger.clean_env({
        "ASAN_OPTIONS": "detect_leaks=1:halt_on_error=1:allocator_may_return_null=1",
        "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=1",
    })
    out = _run([driver, "oom-sweep", "--max-ordinal", max_ord], env=env, timeout=300)
    return json.loads(out.strip().splitlines()[-1])


def neg_corrupted_rr_or_ub_injected(_ctx):
    driver = build_asan_driver() / "bin/oom_driver"
    env = ledger.clean_env({
        "ASAN_OPTIONS": "detect_leaks=1:halt_on_error=1",
        "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=1",
    })
    out = _run([driver, "neg-corrupt"], env=env, timeout=60)
    data = json.loads(out.strip().splitlines()[-1])
    if data.get("baseline_accepted") != 1 or data.get("mutants_rejected", 0) < 1:
        raise ValueError(f"corrupted RR negative control failed: {data}")
    rc_san, san_out = _run_status([driver, "neg-asan-mutant"], env=env, timeout=60)
    if rc_san == 0 or not re.search(r"AddressSanitizer:|UndefinedBehaviorSanitizer:", san_out):
        raise ValueError(f"ASan/UBSan runtime mutant was not caught: rc={rc_san} {san_out[-400:]}")
    return {
        "baseline_accepted": data["baseline_accepted"],
        "mutants_rejected": data["mutants_rejected"] + 1,
        "sanitizer_mutant_caught": 1,
        "violation": "corrupted_rr_or_ub_caught",
    }


CASES = {
    f"{SUITE}.fuzz_wire_parse_roundtrip": functools.partial(_run_fuzzer, target="fuzz_wire_parse_roundtrip"),
    f"{SUITE}.fuzz_query_table_decode": functools.partial(_run_fuzzer, target="fuzz_query_table_decode"),
    f"{SUITE}.fuzz_hosts_and_endpoint_parse": functools.partial(_run_fuzzer, target="fuzz_hosts_and_endpoint_parse"),
    f"{SUITE}.fuzz_tcp_stream_framing": functools.partial(_run_fuzzer, target="fuzz_tcp_stream_framing"),
    f"{SUITE}.fuzz_state_machine_ops": functools.partial(_run_fuzzer, target="fuzz_state_machine_ops"),
    f"{SUITE}.asan_ubsan_lsan_suite": asan_ubsan_lsan_suite,
    f"{SUITE}.tsan_multithread_lifecycle": tsan_multithread_lifecycle,
    f"{SUITE}.oom_alloc_fault_injection": oom_alloc_fault_injection,
    f"{SUITE}.neg_corrupted_rr_or_ub_injected": neg_corrupted_rr_or_ub_injected,
}

if __name__ == "__main__":
    sys.exit(ledger.suite_main(SUITE, CASES))
