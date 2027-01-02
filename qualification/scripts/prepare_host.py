"""Inspect host toolchains, binaries, pinned Docker images, runtimes, and io_uring SQPOLL support."""
import argparse
import ctypes
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import ledger

sys.path.insert(0, str(ledger.REPOSITORY / "scripts"))
from cli.toolchains import COMPILERS

COMMON_COMMANDS = {
    "clang-glibc": r"^clang version 21\.",
    "gcc-glibc": r"\) 16\.",
    "gcc-musl": r"\) 16\.",
    "cmake": r"^cmake version ([4-9]|\d\d)\.",
    "ninja": r"^\d",
    "ccache": r"^ccache version",
    "mold": r"^mold",
    "ip": r"^ip utility",
    "pytest": r"^pytest \d",
    "rumdl": r"^rumdl \d",
}
VERSION_ARGUMENTS = {"ip": "-V"}
FALLBACKS = {
    "dnsmasq": ("usr/sbin/dnsmasq",),
    "perf": ("usr/lib/linux-tools-*/perf",),
    "AMDuProfCLI": ("usr/local/bin/AMDuProfCLI",),
    "AMDuProfPcm": ("usr/local/bin/AMDuProfPcm",),
    "llvm-mca": ("usr/bin/llvm-mca",),
}
HINTS = {
    "clang-glibc": "install clang-glibc (Clang 21 P2996) below $TOOLCHAIN_ROOT or ~/.local/toolchain",
    "gcc-glibc": "install gcc-glibc (GCC 16) below $TOOLCHAIN_ROOT or ~/.local/toolchain",
    "gcc-musl": "install gcc-musl (GCC 16) below $TOOLCHAIN_ROOT or ~/.local/toolchain",
    "dnsmasq": "install dnsmasq 2.91",
    "docker": "ensure docker daemon is running and accessible",
    "perf": "install linux-tools providing a working perf binary",
    "AMDuProfCLI": "install AMD uProf 5.x in /usr/local/bin",
    "AMDuProfPcm": "install AMD uProf 5.x in /usr/local/bin",
    "llvm-mca": "install LLVM 23 tools providing /usr/bin/llvm-mca",
}

SYS_IO_URING_SETUP_X86_64 = 425
IORING_SETUP_SQPOLL = 1 << 1


class Unavailable(Exception):
    """A host requirement is missing or unusable."""


class WrongVersion(Unavailable):
    """A tool runs, but its version does not match the frozen regex."""


def _run(*argv, timeout=30, accept=(0,)):
    extra = {"LC_ALL": "C", "GIT_TERMINAL_PROMPT": "0"}
    try:
        done = subprocess.run(
            [str(part) for part in argv],
            env=ledger.clean_env(extra),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise Unavailable(str(error)) from error
    if done.returncode not in accept:
        raise Unavailable(done.stdout.strip()[-300:] or f"{argv[0]} exited with {done.returncode}")
    return done.stdout.strip()


def _toolchain_root():
    return Path(os.environ.get("TOOLCHAIN_ROOT") or (Path.home() / ".local/toolchain"))


def _candidates(name, root):
    if name in COMPILERS:
        return [_toolchain_root() / name / COMPILERS[name]]
    seen = []
    which = shutil.which(name)
    if which:
        seen.append(Path(which))
    for pattern in FALLBACKS.get(name, ()):
        for match in sorted(Path(root).glob(pattern), reverse=True):
            if match not in seen:
                seen.append(match)
    return seen


def find_tool(name, pattern="", root="/"):
    """Return (path, matched_version_line) for the first candidate matching pattern."""
    reasons, runs = [], False
    for path in _candidates(name, root):
        if not path.is_file():
            continue
        try:
            text = _run(path, VERSION_ARGUMENTS.get(name, "--version"))
        except Unavailable as error:
            reasons.append(f"{path}: {error}")
            continue
        if match := re.search(pattern, text, re.MULTILINE):
            line_start = text.rfind("\n", 0, match.start()) + 1
            return path, text[line_start:].partition("\n")[0].strip()
        runs = True
        reasons.append(f"{path}: version does not match {pattern}")
    raise (WrongVersion if runs else Unavailable)("; ".join(reasons) or "not found")


def find_runtime(name):
    """Return the path of a clang-glibc compiler-rt static archive."""
    compiler = _toolchain_root() / "clang-glibc" / COMPILERS["clang-glibc"]
    path = Path(_run(compiler, "-print-resource-dir")) / "lib/linux" / name
    if not path.is_file():
        raise Unavailable(f"clang-glibc resource dir is missing {name}")
    return path


def find_image(name, expected_digest):
    """Verify a local Docker image exists and matches its frozen sha256 digest."""
    out = _run("docker", "image", "inspect", name, "--format", "{{.Id}} {{join .RepoDigests \",\"}}")
    image_id, _, digests_csv = out.partition(" ")
    repo_digests = [part.partition("@")[2] for part in digests_csv.split(",") if "@" in part]
    if image_id == expected_digest or expected_digest in repo_digests:
        return {"id": image_id, "digest": expected_digest}
    raise WrongVersion(f"digest mismatch for {name}: got id={image_id}, expected {expected_digest}")


class _IoUringParams(ctypes.Structure):
    _fields_ = [
        ("sq_entries", ctypes.c_uint32),
        ("cq_entries", ctypes.c_uint32),
        ("flags", ctypes.c_uint32),
        ("sq_thread_cpu", ctypes.c_uint32),
        ("sq_thread_idle", ctypes.c_uint32),
        ("features", ctypes.c_uint32),
        ("wq_fd", ctypes.c_uint32),
        ("resv", ctypes.c_uint32 * 3),
        ("sq_off", ctypes.c_uint32 * 10),
        ("cq_off", ctypes.c_uint32 * 10),
    ]


def check_io_uring_sqpoll():
    """Probe real kernel io_uring_setup(IORING_SETUP_SQPOLL) support."""
    libc = ctypes.CDLL(None, use_errno=True)
    params = _IoUringParams()
    params.flags = IORING_SETUP_SQPOLL
    params.sq_thread_idle = 100
    fd = libc.syscall(SYS_IO_URING_SETUP_X86_64, 8, ctypes.byref(params))
    err = ctypes.get_errno()
    if fd < 0:
        raise Unavailable(f"io_uring_setup(IORING_SETUP_SQPOLL) failed with errno {err} ({os.strerror(err)})")
    os.close(fd)
    return {"supported": True, "features": hex(params.features)}


def inspect(suites, *, strict_tools=False):
    """Probe every tool, compiler runtime, pinned image, and kernel capability."""
    specs = ledger.check_specs()
    needs = [specs[suite]["requirements"] for suite in suites]
    git_info = ledger.git_traceability()
    report = {
        "git_head_sha": git_info["git_head_sha"],
        "git_tree_sha": git_info["git_tree_sha"],
        "commands": {},
        "compiler_runtime": {},
        "images": {},
        "kernel": {},
        "errors": [],
        "warnings": [],
    }

    def probe(kind, name, fn, *args):
        try:
            report[kind][name] = fn(*args)
        except (Unavailable, OSError) as error:
            hint = HINTS.get(name, "")
            tolerated = isinstance(error, WrongVersion) and not strict_tools
            bucket = "warnings" if tolerated else "errors"
            report[bucket].append(f"{name}: {error}" + (f" ({hint})" if hint else ""))

    def check_cmd(name, pattern):
        path, version = find_tool(name, pattern)
        return {"path": str(path), "version": version}

    commands = dict(COMMON_COMMANDS)
    for need in needs:
        commands.update(need["commands"])
    for name, pattern in sorted(commands.items()):
        probe("commands", name, check_cmd, name, pattern)

    runtimes = sorted({name for need in needs for name in need["compiler_runtime"]})
    for name in runtimes:
        probe("compiler_runtime", name, lambda rt: str(find_runtime(rt)), name)

    images = {}
    for need in needs:
        images.update(need["images"])
    for name, digest in sorted(images.items()):
        probe("images", name, find_image, name, digest)

    probe("kernel", "io_uring_sqpoll", check_io_uring_sqpoll)
    report["ready"] = not report["errors"]
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="inspect host requirements (default)")
    parser.add_argument("--suite", choices=("all", *ledger.SUITES), default="all")
    parser.add_argument("--strict-tools", action="store_true", help="fail on version or digest mismatches")
    parser.add_argument("--out", type=Path, help="write host report JSON to this path")
    parser.add_argument("--json", action="store_true", help="print report JSON to stdout")
    args = parser.parse_args(argv)
    suites = tuple(ledger.SUITES) if args.suite == "all" else (args.suite,)
    try:
        report = inspect(suites, strict_tools=args.strict_tools)
    except ledger.SpecError as error:
        report = {"errors": [str(error)], "warnings": [], "ready": False}
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.out:
        ledger.write_text(args.out, text)
    if args.json:
        print(text, end="")
    else:
        gaps = [*report["errors"], *(f"warning: {w}" for w in report["warnings"])]
        print("\n".join(gaps) or "All host requirements verified.")
    return 0 if report["ready"] else 2


if __name__ == "__main__":
    sys.exit(main())
