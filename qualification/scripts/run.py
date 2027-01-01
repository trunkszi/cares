"""Orchestrate all six cares qualification suites and reconcile ledgers against frozen specs.

Exit codes:
  0: every required case met its frozen specification (including all 8 NEG_CAUGHT controls)
  1: one or more cases failed or ledger reconciliation failed
  2: frozen specification error or missing required host tool under --strict-tools
"""
import argparse
import contextlib
import json
import os
import signal
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

import ledger
import prepare_host

SCRIPTS = Path(__file__).resolve().parent
TIMEOUT_SECONDS = {"quick": 2 * 3600, "full": 8 * 3600}
GRACE_SECONDS = 30


def _run_program(command, timeout):
    """Execute one suite runner in its own process group so child processes cannot outlive it."""
    with subprocess.Popen(
        command,
        env=ledger.clean_env({"PYTHONDONTWRITEBYTECODE": "1"}),
        stdin=subprocess.DEVNULL,
        start_new_session=True,
    ) as child:
        try:
            return child.wait(timeout)
        finally:
            child.terminate()
            with contextlib.suppress(subprocess.TimeoutExpired):
                child.wait(GRACE_SECONDS)
            with contextlib.suppress(ProcessLookupError):
                os.killpg(child.pid, signal.SIGKILL)


def _run_suite(suite, args, out):
    program = SCRIPTS / f"run_{suite}.py"
    if not program.is_file():
        reason = f"{program.name} does not exist"
        return ledger.failed_rows(suite, args.mode, reason), [f"{suite}: {reason}"]
    out.mkdir(parents=True, exist_ok=True)
    results = out / ledger.RESULTS
    results.unlink(missing_ok=True)
    command = [sys.executable, "-B", str(program), "--mode", args.mode, "--out-dir", str(out)]
    if args.strict_tools:
        command.append("--strict-tools")
    try:
        code = _run_program(command, TIMEOUT_SECONDS[args.mode])
        rows = ledger.read_ledger(results)
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        reason = f"{program.name} left no usable results: {error}"
        return ledger.failed_rows(suite, args.mode, reason), [f"{suite}: {reason}"]
    return rows, [f"{suite}: {program.name} exited with {code}"] if code else []


def execute(args):
    specs = ledger.check_specs()
    suites = tuple(ledger.SUITES) if args.suite == "all" else (args.suite,)
    out = (args.out_dir or (ledger.ROOT / "out" / time.strftime("%Y%m%dT%H%M%S"))).resolve()
    out.mkdir(parents=True, exist_ok=True)
    results = out / ledger.RESULTS
    results.unlink(missing_ok=True)

    records, problems = [], []
    with ledger.heavy_lock():
        report = prepare_host.inspect(suites, strict_tools=args.strict_tools)
        ledger.write_text(out / "host.json", json.dumps(report, indent=2, sort_keys=True) + "\n")
        for gap in (*report["errors"], *report["warnings"]):
            print(f"host: {gap}", file=sys.stderr)
        if args.strict_tools and not report["ready"]:
            return 2

        changed = None
        for suite in suites:
            try:
                if changed:
                    raise changed
                with ledger.HostNetGuard():
                    rows, found = _run_suite(suite, args, out / suite)
            except ledger.HostNetworkError as error:
                changed = error
                rows = ledger.failed_rows(suite, args.mode, str(error))
                found = [f"{suite}: {error}"]
            problems += found + ledger.reconcile_ledger(rows, suite, args.mode, specs[suite])
            records += rows
            ledger.write_ledger(results, records)
            counts = Counter(row["status"] for row in rows)
            summary = ", ".join(f"{count} {status}" for status, count in sorted(counts.items()))
            print(f"{suite}: {summary}", flush=True)

    for problem in problems:
        print(problem, file=sys.stderr)
    print(f"{'FAIL' if problems else 'PASS'}: {results}")
    return 1 if problems else 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--suite", choices=("all", *ledger.SUITES), default="all")
    parser.add_argument("--mode", choices=ledger.MODES, default="quick")
    parser.add_argument("--strict-tools", action="store_true", help="abort with exit code 2 on missing host tools")
    parser.add_argument("--out-dir", type=Path, help="output directory for ledgers and host.json")
    args = parser.parse_args(argv)
    try:
        with ledger.unwind_on_termination():
            return execute(args)
    except ledger.SpecError as error:
        print(f"specification: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
