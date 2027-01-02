"""Pillar 2: Static threadless c-ares audit, dual-toolchain consumer, consteval/compile-fail, and Tier-1 probes."""
import json
import re
import subprocess
import sys

import ledger
import prepare_host

SUITE = "compile_abi_dualtrack"
FORBIDDEN_ARCHIVE_SYMBOLS = (
    "pthread_create",
    "pthread_join",
    "pthread_mutex_init",
    "pthread_mutex_lock",
    "pthread_cond_init",
    "pthread_rwlock_init",
    "__gxx_personality_v0",
    "__cxa_throw",
    "_ZTI",
)


def _run(cmd, *, cwd=ledger.REPOSITORY, env=None, timeout=600, allow_fail=False):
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
    if done.returncode != 0 and not allow_fail:
        raise RuntimeError(f"command {cmd[:4]} exited {done.returncode}: {done.stdout[-1200:]}")
    return done.returncode, done.stdout


def _vcpkg_prefix(toolchain):
    triplet = f"x64-linux-{toolchain}"
    for preset in (f"{toolchain}-release", f"{toolchain}-debug"):
        cand = ledger.REPOSITORY / "build" / preset / "vcpkg_installed" / triplet
        if (cand / "lib/libcares.a").is_file():
            return cand
    raise RuntimeError(f"missing prebuilt vcpkg prefix for {toolchain}")


def _build_external_consumer(ctx, toolchain, *, neg_escape=False):
    vcpkg = _vcpkg_prefix(toolchain)
    install_dir = ctx.out_dir / "install" / toolchain
    stage_build = ledger.ROOT / "build" / f"install-stage-{toolchain}"
    stage_build.mkdir(parents=True, exist_ok=True)
    env = ledger.build_env(stage_build)
    tc_file = ledger.REPOSITORY / "cmake/toolchain" / f"{toolchain}.cmake"
    wrapper_tc = stage_build / "toolchain_wrapper.cmake"
    ledger.write_text(
        wrapper_tc,
        f'include("{tc_file}")\n'
        f'list(APPEND CMAKE_FIND_ROOT_PATH "{vcpkg}")\n'
        f'list(PREPEND CMAKE_PREFIX_PATH "{vcpkg}")\n',
    )

    _run(
        [
            "cmake",
            "-S",
            ledger.REPOSITORY,
            "-B",
            stage_build,
            "-G",
            "Ninja",
            f"-DCMAKE_TOOLCHAIN_FILE={wrapper_tc}",
            f"-DCARES_TOOLCHAIN_NAME={toolchain}",
            "-DCMAKE_BUILD_TYPE=Release",
            "-DCARES_BUILD_TESTS=OFF",
            "-DCARES_BUILD_EXAMPLES=OFF",
            "-DCARES_BUILD_BENCHES=OFF",
            "-DCARES_BUILD_TOOLS=OFF",
            "-DCARES_INSTALL_PACKAGE=ON",
            f"-DCMAKE_INSTALL_PREFIX={install_dir}",
        ],
        env=env,
    )
    _run(["cmake", "--install", stage_build], env=env)

    suffix = "neg" if neg_escape else "ok"
    cons_build = ledger.ROOT / "build" / f"consumer-{toolchain}-{suffix}"
    cons_build.mkdir(parents=True, exist_ok=True)
    cons_env = ledger.build_env(cons_build)
    cons_tc = cons_build / "toolchain_wrapper.cmake"
    ledger.write_text(
        cons_tc,
        f'include("{tc_file}")\n'
        f'list(APPEND CMAKE_FIND_ROOT_PATH "{install_dir}" "{vcpkg}")\n'
        f'list(PREPEND CMAKE_PREFIX_PATH "{install_dir}" "{vcpkg}")\n',
    )
    cares_cfg_dir = install_dir / "lib/cmake/cares"
    _run(
        [
            "cmake",
            "-S",
            ledger.ROOT / "consumers/external_consumer",
            "-B",
            cons_build,
            "-G",
            "Ninja",
            f"-DCMAKE_TOOLCHAIN_FILE={cons_tc}",
            "-DCMAKE_BUILD_TYPE=Release",
            f"-DPACKAGE_PREFIX={install_dir}",
            f"-DVCPKG_PREFIX={vcpkg}",
            f"-Dcares_DIR={cares_cfg_dir}",
            f"-DCARES_CONSUMER_NEG_ESCAPE={'ON' if neg_escape else 'OFF'}",
        ],
        env=cons_env,
    )
    rc, out = _run(
        ["cmake", "--build", cons_build, "--parallel", ledger.BUILD_JOBS, "--target", "external_consumer"],
        env=cons_env,
        allow_fail=neg_escape,
    )
    if neg_escape:
        return rc, out
    _, run_out = _run([cons_build / "external_consumer"], env=cons_env, timeout=30)
    if "consumer_ok threadless=1" not in run_out:
        raise RuntimeError(f"external_consumer ({toolchain}) unexpected output: {run_out}")
    return 0, run_out


def _find_forbidden_symbols(nm_text):
    return [bad for bad in FORBIDDEN_ARCHIVE_SYMBOLS if re.search(rf"\b{re.escape(bad)}\b", nm_text)]


def static_threadless_audit(ctx):
    archives_checked = 0
    threadless_verified = 0
    forbidden_found = 0
    nm_tool = prepare_host._toolchain_root() / "clang-glibc/bin/llvm-nm"
    nm_cmd = str(nm_tool) if nm_tool.is_file() else "nm"

    for tc in ctx.parameters["consumer_toolchains"]:
        prefix = _vcpkg_prefix(tc)
        archive = prefix / "lib/libcares.a"
        _, out = _run([nm_cmd, archive], timeout=60)
        forbidden_found += len(_find_forbidden_symbols(out))
        archives_checked += 1
        # Verify runtime ares_threadsafety() == ARES_FALSE via compiled external consumer for this toolchain.
        rc, run_out = _build_external_consumer(ctx, tc, neg_escape=False)
        if rc == 0 and "threadless=1" in run_out:
            threadless_verified += 1

    return {
        "archives_checked": archives_checked,
        "threadless_verified": threadless_verified,
        "forbidden_symbols": forbidden_found,
    }


def dual_toolchain_consumer(ctx):
    toolchains = ctx.parameters["consumer_toolchains"]
    passed = 0
    for tc in toolchains:
        _build_external_consumer(ctx, tc, neg_escape=False)
        passed += 1
    return {"toolchains": len(toolchains), "consumers_passed": passed, "failures": len(toolchains) - passed}


def consteval_and_compile_fail_matrix(ctx):
    build_dir = ledger.REPOSITORY / "build/clang-glibc-debug"
    env = ledger.build_env(build_dir)
    if not (build_dir / "build.ninja").is_file():
        _run(["cmake", "--preset", "clang-glibc-debug"], env=env)
    consteval_targets = ctx.parameters["consteval_targets"]

    _run(
        ["cmake", "--build", build_dir, "--parallel", ledger.BUILD_JOBS, "--target", *consteval_targets],
        env=env,
    )
    regex = "^(" + "|".join(consteval_targets) + ")$"
    _, ctest_out = _run(
        ["ctest", "--test-dir", build_dir, "-R", regex, "--output-on-failure", "--no-tests=error", "-j", ledger.BUILD_JOBS],
        env=env,
    )
    consteval_passed = len(re.findall(r"Test +#\d+: \S+ .*Passed", ctest_out))

    _, list_out = _run(
        ["ctest", "--test-dir", build_dir, "-L", "^compile_fail$", "-R", "^.+$", "--show-only=json-v1"],
        env=env,
    )
    cf_names = [t["name"] for t in json.loads(list_out)["tests"]]
    if not cf_names:
        raise RuntimeError("no compile_fail tests discovered")
    cf_regex = "^(" + "|".join(cf_names) + ")$"
    _, cf_out = _run(
        ["ctest", "--test-dir", build_dir, "-L", "^compile_fail$", "-R", cf_regex, "--output-on-failure", "--no-tests=error"],
        env=env,
        timeout=900,
    )
    cf_passed = len(re.findall(r"Test +#\d+: \S+ .*Passed", cf_out))
    unexpected = (len(consteval_targets) - consteval_passed) + (len(cf_names) - cf_passed)
    return {
        "consteval_passed": consteval_passed,
        "compile_fail_passed": cf_passed,
        "unexpected_results": max(0, unexpected),
    }


def tier1_probe_codegen(ctx):
    presets = ctx.parameters["tier1_presets"]
    presets_ok = 0
    probes_total = 0
    for preset in presets:
        env = ledger.build_env(ledger.REPOSITORY / "build" / preset)
        env["COLUMNS"] = "240"
        env["TERM"] = "xterm-256color"
        env["NO_COLOR"] = "1"
        _, out = _run(
            [str(ledger.REPOSITORY / "do"), "verify", "tier1", "--preset", preset, "--all", "--parallel", ledger.BUILD_JOBS],
            env=env,
            timeout=600,
        )
        ledger.write_text(ctx.out_dir / f"tier1-{preset}.log", out)
        unique_probes = set(re.findall(r"cares_probe_[a-z0-9_]+", out))
        if len(unique_probes) < 6:
            raise RuntimeError(f"tier1 verify for {preset} reported too few unique probes ({len(unique_probes)})")
        presets_ok += 1
        probes_total += len(unique_probes)
    return {"presets_verified": presets_ok, "probes_verified": probes_total, "violations": 0}


def neg_threaded_cares_or_abi_escape(ctx):
    if _find_forbidden_symbols("U malloc\nU free\n"):
        raise ValueError("clean baseline symbol table unexpectedly flagged")
    caught_syms = _find_forbidden_symbols("U malloc\nU pthread_create\nU pthread_mutex_lock\n")
    if "pthread_create" not in caught_syms or "pthread_mutex_lock" not in caught_syms:
        raise ValueError(f"threaded symbol mutant was not caught: {caught_syms}")

    _build_external_consumer(ctx, "clang-glibc", neg_escape=False)
    rc, out = _build_external_consumer(ctx, "clang-glibc", neg_escape=True)
    if rc == 0 or "field key does not belong to the record type" not in out:
        raise ValueError(f"expected compile-fail ABI rejection, got rc={rc}: {out[-600:]}")
    return {"baseline_accepted": 1, "mutants_rejected": 2, "violation": "abi_or_threading_escape_caught"}


CASES = {
    f"{SUITE}.static_threadless_audit": static_threadless_audit,
    f"{SUITE}.dual_toolchain_consumer": dual_toolchain_consumer,
    f"{SUITE}.consteval_and_compile_fail_matrix": consteval_and_compile_fail_matrix,
    f"{SUITE}.tier1_probe_codegen": tier1_probe_codegen,
    f"{SUITE}.neg_threaded_cares_or_abi_escape": neg_threaded_cares_or_abi_escape,
}

if __name__ == "__main__":
    sys.exit(ledger.suite_main(SUITE, CASES))
