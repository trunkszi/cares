"""Select native DNS resolver probes for the verification command."""

from .cmd_build import _build_targets
from .engine_contract import VerifyGateResult, VerifyRequest, load_repo_spec
from .probe_audit import (
    ABI_LEAF_MAX_INSNS,
    ABI_LEAF_MAX_INSNS_GCC,
    ABI_LEAF_PROBES,
    audit_probe_objects,
)

_PROBE_TARGETS = ("cares_probes", "cares_t1_probes")
_GATES = {"all", "lint", "abi-check", "asm-check", "mca-gate", "size-report"}
_ALIASES = {
    "tier1": "all",
    "abi": "abi-check",
    "asm": "asm-check",
    "mca": "mca-gate",
    "size": "size-report",
    "symbols": "size-report",
    "pmu": "pmu-gate",
    "tma": "pmu-gate",
    "gem5": "gem5-gate",
    "o3": "gem5-gate",
}


def cares_verify_hook(request: VerifyRequest) -> VerifyGateResult:
    gate = _ALIASES.get(request.gate, request.gate)
    if gate in {"pmu-gate", "gem5-gate"}:
        raise ValueError(f"{gate} requires a hardware PMU or gem5 harness")
    if gate not in _GATES:
        choices = ", ".join(sorted(_GATES | _ALIASES.keys()))
        raise ValueError(f"Unknown verification gate: {request.gate}; choose {choices}")
    if request.extra_args or request.suite:
        raise ValueError("Select native probes with -t, --probe, or --all")
    if unknown := set(request.targets) - set(_PROBE_TARGETS):
        raise ValueError(f"Unknown probe targets: {', '.join(sorted(unknown))}")
    if unknown := set(request.probes) - ABI_LEAF_PROBES:
        raise ValueError(f"Unknown ABI probes: {', '.join(sorted(unknown))}")
    if request.list_only:
        probes = sorted(ABI_LEAF_PROBES)
        request.out.table(
            "Native probe targets", ["Target"], [[target] for target in _PROBE_TARGETS]
        )
        request.out.table("ABI leaves", ["Symbol"], [[probe] for probe in probes])
        return VerifyGateResult(
            gate, request.preset, str(request.build_dir), summary={"probes": probes}
        )

    targets = request.targets or (
        _PROBE_TARGETS[:1] if request.probes else _PROBE_TARGETS
    )
    if not request.no_build:
        _build_targets(
            request.build_dir,
            request.out,
            load_repo_spec(),
            request.preset,
            targets,
            request.jobs,
            request.verbose,
        )
    leaf_cap = (
        ABI_LEAF_MAX_INSNS_GCC
        if request.preset.startswith("gcc-")
        else ABI_LEAF_MAX_INSNS
    )
    rows = audit_probe_objects(
        request.build_dir,
        request.out,
        gate=gate,
        leaf_cap=leaf_cap,
        targets=targets,
        probes=request.probes,
    )
    return VerifyGateResult(
        gate,
        request.preset,
        str(request.build_dir),
        artifacts=tuple(row["object"] for row in rows),
    )
