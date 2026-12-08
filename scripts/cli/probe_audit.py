"""Audit native probe object files with LLVM binary utilities."""

import math
import re
import subprocess
from pathlib import Path

from .utils import _capture, find_clang_tool

FORBIDDEN_SYMBOL_PATTERNS = (
    "__asan",
    "__ubsan",
    "__cxa_throw",
    "__gxx_personality_v0",
    "_ZTI",
)
FORBIDDEN_SECTION_PATTERNS = (".gcc_except_table",)


def _resolve_llvm_tool(name: str) -> str:
    tool = find_clang_tool(name)
    if not tool:
        raise ValueError(f"Required LLVM utility is unavailable: {name}")
    return tool


def discover_probe_objects(build_dir: Path) -> list[Path]:
    build_dir = Path(build_dir)
    return sorted(
        path
        for path in build_dir.rglob("*.o")
        if path.is_file()
        and ("probe" in path.name or any("probe" in part for part in path.parts))
    )


# Register-only leaves: zero calls, zero stack traffic, no cold-path branch.
# Clang budget is 64 instructions. GCC budget is 80 so the runtime timeval
# conversion stays inside the leaf.
ABI_LEAF_PROBES = {
    "cares_probe_callback_int",
    "cares_probe_callback_result",
    "cares_probe_resolver_step",
    "cares_probe_timer_reconcile",
    "cares_probe_poll_flush",
    "cares_probe_record_view",
}
ABI_LEAF_MAX_INSNS = 64
ABI_LEAF_MAX_INSNS_GCC = 80
MCA_CPUS = ("znver5",)
MCA_RTHROUGHPUT_BUDGETS = {
    "cares_probe_callback_int": 16.0,
    "cares_probe_callback_result": 16.0,
    "cares_probe_resolver_step": 16.0,
    "cares_probe_timer_reconcile": 16.0,
    "cares_probe_poll_flush": 16.0,
    "cares_probe_record_view": 16.0,
}
MCA_DEFAULT_BUDGET = 16.0
STACK_USE = re.compile(
    r"\b(?:push|pop)\b|\b(?:sub|add|and|mov|lea)\s+(?:rsp|rbp)\b|\[[^\]]*\b(?:rsp|rbp)\b"
)


def parse_disassembly(disassembly: str) -> dict[str, list[str]]:
    functions: dict[str, list[str]] = {}
    current = None
    for line in disassembly.splitlines():
        symbol = re.match(r"^(?:[0-9a-fA-F]+ )?<([^>]+)>:$", line.strip())
        if symbol:
            current = functions.setdefault(symbol[1], [])
            continue
        relocation = re.search(r"R_X86_64_(?:PLT32|PC32)\s+(\S+)", line)
        if (
            relocation
            and current
            and current[-1].split()[0] in {"jmp", "call", "callq"}
        ):
            target = re.sub(r"[-+]0x[0-9a-fA-F]+$", "", relocation[1])
            current[-1] = current[-1].split()[0] + " " + target
            continue
        instruction = re.match(
            r"^\s*[0-9a-fA-F]+:\s+(?:[0-9a-fA-F]{2}\s+)*([a-zA-Z].*)$", line
        )
        if instruction is None:
            instruction = re.match(r"^\s+([a-z][a-z0-9]*(?:\s+.*)?)$", line)
        if current is not None and instruction:
            current.append(instruction[1].strip())
    if not functions or not any(functions.values()):
        raise RuntimeError("No instructions found in probe disassembly")
    return functions


def _indirect_call(instruction: str) -> bool:
    return bool(re.match(r"callq?\s+(?:r[a-z0-9]+\b|.*\[)", instruction))


def _contracted_probes() -> set[str]:
    return set(ABI_LEAF_PROBES)


def _cold_branch(instruction: str) -> bool:
    return "cold_path" in instruction or "unlikely" in instruction


def audit_abi(functions: dict[str, list[str]], out, obj: str, leaf_cap: int) -> None:
    rows = []
    for name, instructions in functions.items():
        if name in ABI_LEAF_PROBES:
            if len(instructions) > leaf_cap:
                raise RuntimeError(
                    f"Leaf probe {name} ({obj}) is {len(instructions)} instructions; limit is {leaf_cap}"
                )
            for instruction in instructions:
                if instruction.startswith("call"):
                    raise RuntimeError(
                        f"Call in leaf probe {name} ({obj}): {instruction}"
                    )
                if STACK_USE.search(instruction):
                    raise RuntimeError(
                        f"Stack use in leaf probe {name} ({obj}): {instruction}"
                    )
                if _cold_branch(instruction):
                    raise RuntimeError(
                        f"Cold-path branch in leaf probe {name} ({obj}): {instruction}"
                    )
            rows.append([obj, name, str(len(instructions)), "register-only"])
    out.table("ABI verification", ["Object", "Probe", "Instructions", "ABI"], rows)


def audit_instructions(functions: dict[str, list[str]], out, obj: str) -> None:
    total = branches = calls = syscalls = 0
    for name, instructions in functions.items():
        # Leaf entry points and static dispatch must never acquire an indirect-call dependency.
        leaf = name in ABI_LEAF_PROBES
        for instruction in instructions:
            mnemonic = instruction.split()[0]
            if mnemonic in {
                "div",
                "idiv",
                "divb",
                "divw",
                "divl",
                "divq",
                "idivb",
                "idivw",
                "idivl",
                "idivq",
            }:
                raise RuntimeError(
                    f"Hardware division in {name} ({obj}): {instruction}"
                )
            if leaf and instruction.startswith("call"):
                raise RuntimeError(f"Call in leaf probe {name} ({obj}): {instruction}")
            if leaf and STACK_USE.search(instruction):
                raise RuntimeError(
                    f"Stack use in leaf probe {name} ({obj}): {instruction}"
                )
            if leaf and _cold_branch(instruction):
                raise RuntimeError(
                    f"Cold-path branch in leaf probe {name} ({obj}): {instruction}"
                )
            if (leaf or "static_dispatch" in name) and _indirect_call(instruction):
                raise RuntimeError(f"Indirect call in {name} ({obj}): {instruction}")
            total += 1
            branches += mnemonic.startswith(("j", "loop"))
            calls += mnemonic.startswith("call")
            syscalls += mnemonic == "syscall"
    out.table(
        "Instruction audit",
        ["Object", "Instructions", "Branches", "Calls", "Syscalls"],
        [[obj, str(total), str(branches), str(calls), str(syscalls)]],
    )


def _mca_metrics(instructions: list[str], obj: str, cpu: str) -> tuple[list[str], str]:
    assembly = [".intel_syntax noprefix"]
    for instruction in instructions:
        instruction = re.sub(r"\s*<[^>]+>", "", instruction).split("#", 1)[0].strip()
        # llvm-mca models the instruction stream, not linked addresses or control flow.
        instruction = re.sub(
            r"^((?:j\w+|loop\w*|callq?)\s+)(?:0x)?[0-9a-fA-F]+$",
            r"\1.Lmca_target",
            instruction,
        )
        assembly.append(instruction)
    assembly.append(".Lmca_target:")
    try:
        result = subprocess.run(
            [_resolve_llvm_tool("llvm-mca"), f"--mcpu={cpu}"],
            input="\n".join(assembly) + "\n",
            text=True,
            capture_output=True,
            check=True,
        )
    except subprocess.CalledProcessError as error:
        if cpu != "native" and re.search(
            r"(?:unknown|unsupported|unrecognized).*?(?:mcpu|cpu)",
            error.stderr or "",
            re.IGNORECASE,
        ):
            return _mca_metrics(instructions, obj, "native")
        raise RuntimeError(
            f"llvm-mca rejected {obj} on {cpu}: {error.stderr}"
        ) from error
    if "not a recognized processor" in getattr(result, "stderr", ""):
        raise RuntimeError(f"llvm-mca does not support required CPU {cpu}")
    metrics = []
    for key in ("Instructions", "Total Cycles", "Total uOps", "Block RThroughput"):
        match = re.search(rf"^{key}:\s+([0-9.]+)\s*$", result.stdout, re.MULTILINE)
        if not match:
            raise RuntimeError(f"Missing llvm-mca metric '{key}' for {obj}")
        value = float(match[1])
        if not math.isfinite(value) or value <= 0:
            raise RuntimeError(
                f"Invalid llvm-mca throughput/metric '{key}' for {obj}: {value}"
            )
        metrics.append(match[1])
    return metrics, cpu


def audit_mca(functions: dict[str, list[str]], out, obj: str, selected) -> None:
    rows = []
    for name, instructions in selected.items():
        if not instructions:
            raise RuntimeError(f"Empty probe symbol {name} in {obj}")
        # Resolve local tail-call trampolines so the budget covers their implementation as well.
        modeled = list(instructions)
        seen = {name}
        target = instructions[-1].split() if len(instructions) == 1 else []
        while (
            len(target) == 2
            and target[0] == "jmp"
            and target[1] in functions
            and target[1] not in seen
        ):
            seen.add(target[1])
            body = functions[target[1]]
            modeled.extend(body)
            target = body[-1].split() if len(body) == 1 else []
        budget = MCA_RTHROUGHPUT_BUDGETS.get(name, MCA_DEFAULT_BUDGET)
        for cpu in MCA_CPUS:
            metrics, modeled_cpu = _mca_metrics(modeled, f"{obj}:{name}", cpu)
            if float(metrics[3]) > budget:
                raise RuntimeError(
                    f"MCA budget exceeded for {name} ({obj}) on {cpu}: {metrics[3]} > {budget}"
                )
            rows.append([obj, name, modeled_cpu, *metrics, str(budget)])
    out.table(
        "llvm-mca throughput (per symbol and target CPU, linear stream)",
        [
            "Object",
            "Symbol",
            "CPU",
            "Instructions",
            "Total Cycles",
            "Total uOps",
            "Block RThroughput",
            "Budget",
        ],
        rows,
    )


def audit_disassembly(
    functions: dict[str, list[str]],
    out,
    obj: str,
    gate: str,
    leaf_cap: int,
    probes: tuple[str, ...],
) -> None:
    selected = (
        {name: body for name, body in functions.items() if name in probes}
        if probes
        else functions
    )
    if not selected:
        return
    if gate in {"all", "abi-check"}:
        audit_abi(selected, out, obj, leaf_cap)
    if gate in {"all", "asm-check"}:
        audit_instructions(selected, out, obj)
    if gate in {"all", "mca-gate"}:
        audit_mca(functions, out, obj, selected)


def audit_probe_objects(
    build_dir: Path,
    out,
    *,
    gate: str = "all",
    leaf_cap: int = ABI_LEAF_MAX_INSNS,
    targets: tuple[str, ...] = (),
    probes: tuple[str, ...] = (),
) -> list[dict[str, str]]:
    objects = discover_probe_objects(build_dir)
    if targets:
        target_dirs = {f"{target}.dir" for target in targets}
        objects = [
            obj
            for obj in objects
            if target_dirs.intersection(obj.relative_to(build_dir).parts)
        ]
    if not objects:
        raise ValueError(f"No probe object files found under {build_dir}")
    llvm_nm = _resolve_llvm_tool("llvm-nm")
    llvm_readobj = _resolve_llvm_tool("llvm-readobj")
    llvm_objdump = _resolve_llvm_tool("llvm-objdump")
    llvm_size = _resolve_llvm_tool("llvm-size")

    rows: list[list[str]] = []
    summaries: list[dict[str, str]] = []
    found_abi = set()
    for obj in objects:
        header = obj.read_bytes()[:4]
        if header != b"\x7fELF":
            raise RuntimeError(f"Probe object is not native ELF: {obj}")

        nm_out = _capture([llvm_nm, "-S", "--format=posix", obj])
        readobj_out = _capture([llvm_readobj, "--sections", "--symbols", obj])
        objdump_out = _capture(
            [
                llvm_objdump,
                "-dr",
                "-M",
                "intel",
                "--no-show-raw-insn",
                "--no-leading-addr",
                obj,
            ]
        )
        size_out = _capture([llvm_size, obj])

        combined = f"{nm_out}\n{readobj_out}\n{objdump_out}"
        for forbidden in FORBIDDEN_SYMBOL_PATTERNS:
            if forbidden in combined:
                raise RuntimeError(f"Forbidden symbol '{forbidden}' detected in {obj}")
        for section in FORBIDDEN_SECTION_PATTERNS:
            if section in readobj_out:
                raise RuntimeError(
                    f"Forbidden exception section '{section}' detected in {obj}"
                )

        defined_symbols = []
        for line in nm_out.splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[1] in {"T", "t", "W", "w"}:
                defined_symbols.append(parts[0])
        if not defined_symbols:
            raise RuntimeError(f"No defined text symbols in probe object: {obj}")

        size_lines = [line.strip() for line in size_out.splitlines() if line.strip()]
        size_row = (
            size_lines[-1].split() if len(size_lines) >= 2 else ["0", "0", "0", "0"]
        )
        text_bytes, data_bytes, bss_bytes, total_bytes = (
            size_row + ["0", "0", "0", "0"]
        )[:4]
        rel_obj = (
            str(obj.relative_to(build_dir))
            if obj.is_relative_to(build_dir)
            else str(obj)
        )
        if probes or gate in {"all", "abi-check", "asm-check", "mca-gate"}:
            functions = parse_disassembly(objdump_out)
            found_abi.update(name for name in defined_symbols if functions.get(name))
            audit_disassembly(functions, out, rel_obj, gate, leaf_cap, probes)
        rows.append(
            [
                rel_obj,
                str(len(defined_symbols)),
                text_bytes,
                data_bytes,
                bss_bytes,
                total_bytes,
            ]
        )
        summaries.append(
            {
                "object": rel_obj,
                "symbols": str(len(defined_symbols)),
                "text": text_bytes,
                "data": data_bytes,
                "bss": bss_bytes,
                "total": total_bytes,
            }
        )

    required = (
        set(probes)
        if probes
        else _contracted_probes()
        if gate in {"all", "abi-check"}
        else set()
    )
    if missing := required - found_abi:
        raise RuntimeError(
            f"Missing contracted ABI probes: {', '.join(sorted(missing))}"
        )
    out.table(
        f"Native probe verification ({gate})",
        ["Object", "Symbols", "Text (B)", "Data (B)", "BSS (B)", "Total (B)"],
        rows,
    )
    out.info(
        f"Verified {len(objects)} native probe object(s) with zero sanitizer/exception/RTTI symbols"
    )
    return summaries
