"""Frozen specifications, ledger records, host guards, and build helpers for cares qualification."""
import argparse
import contextlib
import fcntl
import hashlib
import json
import math
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPOSITORY = ROOT.parent
LOCK_PATH = Path("/run/lock/cares-qual.lock")

# Six canonical qualification suites mapped to their mandatory negative-control counts (8 total).
SUITES = {
    "dns_wire_conformance": 2,
    "compile_abi_dualtrack": 1,
    "proactor_fd_timer_chaos": 2,
    "fuzz_san_miri_oom": 1,
    "resilience_failover_cache": 1,
    "bench_soak_tma_parity": 1,
}
MODES = ("quick", "full")
SCHEMA = "result_schema.json"
CORPUS = "dns_golden_corpus.json"
MATRICES = ("wire_abi_matrix.json", "chaos_fuzz_matrix.json", "resilience_perf_matrix.json")
RESULTS = "results.jsonl"
BUILD_JOBS = "3"
TERMINATION_SIGNALS = (signal.SIGTERM, signal.SIGHUP)

# Standalone build trees: (source_subdir, toolchain, build_type, extra_cmake_args).
BUILD_TREES = {
    "clang-release": (".", "clang-glibc", "Release", ()),
    "clang-asan-ubsan": (".", "clang-glibc", "RelWithDebInfo", ("-DCARES_ENABLE_SANITIZERS=ON",)),
    "clang-tsan": (".", "clang-glibc", "RelWithDebInfo", ("-DCARES_QUALIFICATION_ENABLE_TSAN=ON",)),
    "gcc-musl-release": (".", "gcc-musl", "Release", ()),
    "fuzz": ("fuzz", "clang-glibc", "RelWithDebInfo", ()),
}


class SpecError(ValueError):
    """A frozen specification is altered, incomplete, or inconsistent."""


class HostNetworkError(RuntimeError):
    """The host network is unusable or was mutated during a suite run."""


@dataclass(frozen=True)
class RunContext:
    """Immutable execution parameters handed to every qualification case."""

    mode: str
    out_dir: Path
    strict_tools: bool
    parameters: dict


def clean_env(extra=None):
    """Return child-process environment with bounded build concurrency and LD_PRELOAD stripped."""
    env = {
        **os.environ,
        **(extra or {}),
        "CMAKE_BUILD_PARALLEL_LEVEL": BUILD_JOBS,
        "VCPKG_MAX_CONCURRENCY": BUILD_JOBS,
    }
    env.pop("LD_PRELOAD", None)
    return env


def git_traceability():
    """Return HEAD commit SHA and HEAD^{tree} SHA for reproducible post-rebase traceability."""
    info = {}
    for key, rev in (("git_head_sha", "HEAD"), ("git_tree_sha", "HEAD^{tree}")):
        done = subprocess.run(
            ["git", "-C", str(REPOSITORY), "rev-parse", rev],
            env=clean_env({"LC_ALL": "C", "GIT_TERMINAL_PROMPT": "0"}),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=10,
            check=False,
        )
        info[key] = done.stdout.strip() if done.returncode == 0 else "unknown"
    return info


def _terminate(signum, _frame):
    for each in TERMINATION_SIGNALS:
        signal.signal(each, lambda *_: None)
    raise SystemExit(128 + signum)


@contextlib.contextmanager
def unwind_on_termination():
    """Convert SIGTERM and SIGHUP into SystemExit so locks, peers, and containers unwind cleanly."""
    previous = {signum: signal.getsignal(signum) for signum in TERMINATION_SIGNALS}
    try:
        for signum, handler in previous.items():
            if handler != signal.SIG_IGN:
                signal.signal(signum, _terminate)
        yield
    finally:
        for signum, handler in previous.items():
            signal.signal(signum, handler)


def _open_lock():
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
    while True:
        with contextlib.suppress(FileNotFoundError):
            return os.open(LOCK_PATH, flags)
        with contextlib.suppress(FileExistsError):
            return os.open(LOCK_PATH, flags | os.O_CREAT | os.O_EXCL, 0o644)


@contextlib.contextmanager
def heavy_lock():
    """Serialize heavy runs on this host while allowing child suites via QUAL_LOCK_HELD=1."""
    inherited = os.environ.get("QUAL_LOCK_HELD")
    descriptor = _open_lock()
    try:
        with contextlib.suppress(BlockingIOError):
            fcntl.flock(descriptor, fcntl.LOCK_EX | (fcntl.LOCK_NB if inherited == "1" else 0))
        os.environ["QUAL_LOCK_HELD"] = "1"
        try:
            yield
        finally:
            if inherited is None:
                os.environ.pop("QUAL_LOCK_HELD", None)
            else:
                os.environ["QUAL_LOCK_HELD"] = inherited
    finally:
        os.close(descriptor)


_TRANSIENT_IFACE = re.compile(r"docker\w*|br-[0-9a-f]+|veth\w+")


def _ip(*arguments):
    out = subprocess.run(
        ["ip", "-j", *arguments],
        env=clean_env(),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=10,
        check=True,
    ).stdout
    return json.loads(out or "[]")


def _routes(entries):
    routes = []
    for entry in entries:
        if not _TRANSIENT_IFACE.fullmatch(entry.get("dev", "")):
            stable = {k: v for k, v in entry.items() if k != "expires"}
            stable["flags"] = [f for f in entry.get("flags", []) if f not in ("linkdown", "dead")]
            routes.append(json.dumps(stable, sort_keys=True))
    return sorted(routes)


class HostNetGuard:
    """Fail any run that alters host loopback addresses, non-Docker routes, or routing rules."""

    @staticmethod
    def snapshot():
        try:
            loopback = _ip("addr", "show", "lo")
            if not any(addr.get("local") == "127.0.0.1" for link in loopback for addr in link.get("addr_info", [])):
                raise HostNetworkError("loopback interface is missing 127.0.0.1")
            return {
                "loopback interface": loopback,
                "IPv4 routes": _routes(_ip("route", "show")),
                "IPv6 routes": _routes(_ip("-6", "route", "show")),
                "IPv4 rules": _ip("rule", "show"),
                "IPv6 rules": _ip("-6", "rule", "show"),
            }
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            raise HostNetworkError(f"cannot read host network state: {error}") from error

    def __enter__(self):
        self.before = self.snapshot()
        return self

    def __exit__(self, kind, *_):
        if kind is not None:
            return
        after = self.snapshot()
        changed = [name for name, value in self.before.items() if after[name] != value]
        if changed:
            raise HostNetworkError(f"host network mutated: {', '.join(changed)}")


def _read_json(name):
    return json.loads((ROOT / "spec" / name).read_text(encoding="utf-8"))


def _check_sums():
    expected = {SCHEMA, CORPUS, *MATRICES}
    present = {path.name for path in (ROOT / "spec").glob("*.json")}
    listed = {}
    for line in (ROOT / "spec/SHA256SUMS").read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        digest, _, name = line.partition("  ")
        if not digest or not name or name in listed:
            raise SpecError(f"invalid or duplicate SHA256SUMS line for {name or line}")
        listed[name] = digest
    if not expected == present == listed.keys():
        raise SpecError("SHA256SUMS does not match the exact set of frozen spec JSON files")
    for name, digest in listed.items():
        actual = hashlib.sha256((ROOT / "spec" / name).read_bytes()).hexdigest()
        if actual != digest:
            raise SpecError(f"checksum mismatch for {name}")


def rule_for(rule, mode):
    return rule[mode] if isinstance(rule, dict) and rule.keys() == set(MODES) else rule


def _is_number(value):
    return type(value) in (int, float) and math.isfinite(value)


def _valid_rule(rule):
    if isinstance(rule, dict):
        return bool(rule) and rule.keys() <= {"min", "max"} and all(map(_is_number, rule.values()))
    return type(rule) is int


def _requires_work(rules):
    return any((rule.get("min", 0) if isinstance(rule, dict) else rule) > 0 for rule in rules)


def _check_requirements(suite, needs):
    if needs.keys() != {"commands", "compiler_runtime", "images", "corpora"}:
        raise SpecError(f"invalid requirements keys for {suite}")
    for pattern in needs["commands"].values():
        re.compile(pattern)
    if not isinstance(needs["compiler_runtime"], list):
        raise SpecError(f"compiler_runtime must be a list for {suite}")
    if not isinstance(needs["images"], dict):
        raise SpecError(f"images must map tag to pinned sha256 digest for {suite}")
    for tag, digest in needs["images"].items():
        if not tag or not re.fullmatch(r"sha256:[0-9a-f]{64}", str(digest)):
            raise SpecError(f"image {tag!r} in {suite} lacks a pinned sha256 digest")


def _check_suite(suite, spec):
    if spec.keys() != {"requirements", "parameters", "cases", "negative_controls"}:
        raise SpecError(f"unexpected sections for {suite}")
    _check_requirements(suite, spec["requirements"])
    controls = spec["negative_controls"]
    if not spec["cases"] or len(controls) != SUITES[suite] or spec["cases"].keys() & controls.keys():
        raise SpecError(f"invalid cases or negative control count for {suite}")
    if not all(ctrl.keys() == {"violation", "metrics"} and ctrl["violation"] for ctrl in controls.values()):
        raise SpecError(f"invalid negative controls for {suite}")
    metrics = {**spec["cases"], **{case: ctrl["metrics"] for case, ctrl in controls.items()}}
    for case, rules in metrics.items():
        if not re.fullmatch(rf"{suite}\.[a-z0-9_]+", case):
            raise SpecError(f"invalid case name {case}")
        for mode in MODES:
            selected = [rule_for(rule, mode) for rule in rules.values()]
            if not all(map(_valid_rule, selected)) or not _requires_work(selected):
                raise SpecError(f"invalid metrics for {case} in {mode} mode")


def check_specs():
    """Verify SHA256SUMS and schema consistency across all frozen specs, returning suite specs."""
    try:
        _check_sums()
        specs = {}
        for name in MATRICES:
            data = _read_json(name)
            if specs.keys() & data.keys():
                raise SpecError(f"{name} repeats a suite")
            specs.update(data)
        fields = _read_json(SCHEMA)["properties"]
        if (
            specs.keys() != SUITES.keys()
            or fields["suite"]["enum"] != list(SUITES)
            or fields["mode"]["enum"] != list(MODES)
            or fields["repo"]["const"] != "cares"
        ):
            raise SpecError("specifications do not match canonical suites or schema")
        for suite, spec in specs.items():
            _check_suite(suite, spec)
        return {suite: specs[suite] for suite in SUITES}
    except SpecError:
        raise
    except (OSError, ValueError, KeyError, TypeError, AttributeError, re.error) as error:
        raise SpecError(f"unreadable specification: {error!r}") from error


_JSON_TYPES = {
    "integer": lambda v: type(v) is int,
    "number": _is_number,
    "string": lambda v: isinstance(v, str),
    "object": lambda v: isinstance(v, dict),
    "null": lambda v: v is None,
}


def validate_record(row):
    """Raise ValueError unless row satisfies result_schema.json."""
    schema = _read_json(SCHEMA)
    if not isinstance(row, dict) or row.keys() != set(schema["required"]):
        raise ValueError("record must contain exactly the required schema fields")
    for name, rule in schema["properties"].items():
        value = row[name]
        types = [rule["type"]] if isinstance(rule["type"], str) else rule["type"]
        if (
            not any(_JSON_TYPES[kind](value) for kind in types)
            or value != rule.get("const", value)
            or value not in rule.get("enum", [value])
            or ("minLength" in rule and len(value) < rule["minLength"])
            or ("minimum" in rule and value < rule["minimum"])
        ):
            raise ValueError(f"invalid {name}: {value!r}")
    json.dumps(row, allow_nan=False)


def record(case_id, mode, status, duration_ms=0, metrics=None, error=None):
    row = {
        "schema_version": 1,
        "repo": "cares",
        "suite": case_id.partition(".")[0],
        "case_id": case_id,
        "mode": mode,
        "status": status,
        "duration_ms": duration_ms,
        "metrics": metrics or {},
        "error": error,
    }
    validate_record(row)
    return row


def failed_rows(suite, mode, reason):
    spec = check_specs()[suite]
    return [record(case, mode, "FAIL", error=reason) for case in (*spec["cases"], *spec["negative_controls"])]


def read_ledger(path):
    rows = []
    with Path(path).open(encoding="utf-8", newline="\n") as lines:
        for number, line in enumerate(lines, 1):
            try:
                row = json.loads(line)
                validate_record(row)
            except ValueError as error:
                raise ValueError(f"{path}:{number}: {error}") from error
            rows.append(row)
    if not rows:
        raise ValueError(f"{path}: empty ledger")
    return rows


def write_text(path, text):
    """Atomically write UTF-8 text to path."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", dir=path.parent, delete=False, encoding="utf-8") as stream:
        staged = Path(stream.name)
        try:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
            staged.chmod(0o644)
            staged.replace(path)
        finally:
            staged.unlink(missing_ok=True)


def write_ledger(path, rows):
    write_text(path, "".join(json.dumps(row, allow_nan=False) + "\n" for row in rows))


def _meets(value, rule):
    if not _is_number(value):
        return False
    if isinstance(rule, dict):
        return rule.get("min", value) <= value <= rule.get("max", value)
    return value == rule


def _case_problems(spec, case, mode, status, metrics):
    control = spec["negative_controls"].get(case)
    expected = "PASS" if control is None else "NEG_CAUGHT"
    if status != expected:
        return [f"expected {expected}, got {status}"]
    problems = []
    if control is not None and metrics.get("violation") != control["violation"]:
        problems.append(f"expected violation {control['violation']}, got {metrics.get('violation')}")
    rules = spec["cases"][case] if control is None else control["metrics"]
    for name, rule in rules.items():
        if not _meets(metrics.get(name), rule_for(rule, mode)):
            problems.append(f"metric {name} is {metrics.get(name)!r}, required {rule_for(rule, mode)}")
    return problems


def reconcile_ledger(rows, suite, mode, spec):
    """Validate suite rows against spec and return a list of failure descriptions."""
    required = [*spec["cases"], *spec["negative_controls"]]
    problems, seen = [], set()
    for row in rows:
        try:
            validate_record(row)
        except ValueError as error:
            problems.append(f"{suite}: invalid record: {error}")
            continue
        case = row["case_id"]
        if (row["suite"], row["mode"]) != (suite, mode) or case not in required:
            problems.append(f"{case}: not a {mode} case of {suite}")
            continue
        if case in seen:
            problems.append(f"{case}: repeated")
        seen.add(case)
        reported = f" ({row['error']})" if row["error"] else ""
        problems += [
            f"{case}: {problem}{reported}"
            for problem in _case_problems(spec, case, mode, row["status"], row["metrics"])
        ]
    problems += [f"{case}: missing" for case in required if case not in seen]
    return problems


reconcile = reconcile_ledger


def _run_case(ctx, spec, case, function):
    started = time.monotonic()
    metrics, error = {}, None
    status = "NEG_CAUGHT" if case in spec["negative_controls"] else "PASS"
    try:
        metrics = function(ctx)
        json.dumps(metrics, allow_nan=False)
        problems = _case_problems(spec, case, ctx.mode, status, metrics)
        error = "; ".join(problems) or None
    except Exception as failure:
        metrics, error = {}, f"case aborted: {failure!r}"
    duration = round((time.monotonic() - started) * 1000, 3)
    return record(case, ctx.mode, "FAIL" if error else status, duration, metrics, error)


def suite_main(suite, functions, argv=None):
    """Shared CLI entrypoint for run_<suite>.py runners."""
    parser = argparse.ArgumentParser(description=f"Run the {suite} qualification suite.")
    parser.add_argument("--mode", choices=MODES, default="quick")
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--strict-tools", action="store_true")
    args = parser.parse_args(argv)
    spec = check_specs()[suite]
    out = args.out_dir.resolve()
    out.mkdir(parents=True, exist_ok=True)
    (out / RESULTS).unlink(missing_ok=True)
    ctx = RunContext(args.mode, out, args.strict_tools, spec["parameters"])
    rows = []
    with unwind_on_termination(), heavy_lock():
        try:
            with HostNetGuard():
                for case, function in functions.items():
                    rows.append(_run_case(ctx, spec, case, function))
                    write_ledger(out / RESULTS, rows)
        except HostNetworkError as error:
            rows = failed_rows(suite, args.mode, str(error))
            write_ledger(out / RESULTS, rows)
    problems = reconcile_ledger(rows, suite, args.mode, spec)
    for problem in problems:
        print(problem, file=sys.stderr)
    return 1 if problems else 0


def build_env(directory):
    """Construct bounded build environment keeping temp files inside the build tree."""
    temporary = Path(directory) / "tmp"
    temporary.mkdir(parents=True, exist_ok=True)
    env = clean_env({
        **dict.fromkeys(("TMPDIR", "TMP", "TEMP"), str(temporary)),
        "VCPKG_FORCE_SYSTEM_BINARIES": "1",
        "CCACHE_BASEDIR": str(REPOSITORY.parent),
    })
    default_ccache = Path(env.get("CCACHE_DIR") or (Path.home() / ".cache/ccache"))
    if default_ccache.exists() and os.access(default_ccache, os.W_OK):
        env["CCACHE_DIR"] = str(default_ccache)
    else:
        local_ccache = ROOT / "build/.ccache"
        local_ccache.mkdir(parents=True, exist_ok=True)
        env["CCACHE_DIR"] = str(local_ccache)
    return env


def build(tree, *targets):
    """Configure and build explicitly named targets in a standalone qualification build tree."""
    if not targets or "all" in targets:
        raise ValueError("explicit target names are required; 'all' is forbidden")
    source, toolchain, build_type, options = BUILD_TREES[tree]
    directory = ROOT / "build" / tree
    configure = [
        "cmake",
        "-S",
        str(ROOT / source),
        "-B",
        str(directory),
        "-G",
        "Ninja",
        f"-DCARES_TOOLCHAIN_NAME={toolchain}",
        f"-DCMAKE_BUILD_TYPE={build_type}",
        *options,
    ]
    env = build_env(directory)
    for command in (configure, ["cmake", "--build", str(directory), "--parallel", BUILD_JOBS, "--target", *targets]):
        subprocess.run(command, cwd=REPOSITORY, env=env, stdin=subprocess.DEVNULL, check=True)
    return directory
