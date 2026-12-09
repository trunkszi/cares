import json
import os
from pathlib import Path
from unittest.mock import Mock

import pytest

from cli.engine_contract import VerifyRequest, load_repo_spec
from cli.preset import (
    COMPILER_ALIASES,
    get_preset_cache_variable,
    load_available_presets,
    resolve_preset,
)
from cli.toolchains import get_toolchain_root
from cli.utils import find_clang_tool

ROOT = Path(__file__).resolve().parents[3]
MODES = (
    (False, False, "release", "Release", False),
    (True, False, "debug", "Debug", False),
    (False, True, "asan-ubsan", "Debug", True),
)


def test_repo_policy(monkeypatch, tmp_path):
    for name in (
        "TOOLCHAIN_ROOT",
        "UARCH_TOOLCHAIN_ROOT",
        "CLANG_TIDY_BIN",
        "CLANG_FORMAT_BIN",
    ):
        monkeypatch.delenv(name, raising=False)
    spec = load_repo_spec()
    assert spec.name == "cares"
    assert spec.cmake_options == {
        "tests": "CARES_BUILD_TESTS",
        "bench": "CARES_BUILD_BENCHES",
        "tools": "CARES_BUILD_TOOLS",
    }
    assert spec.sanitizer_cache_var == "CARES_ENABLE_SANITIZERS"
    assert spec.toolchain_cache_var == "CARES_TOOLCHAIN_NAME"
    assert not spec.supports_relwithdebinfo
    monkeypatch.setenv("CARES_TOOLCHAIN_ROOT", str(tmp_path))
    assert get_toolchain_root(spec.tool_env_overrides["toolchain_root"]) == tmp_path
    for tool in ("clang-tidy", "clang-format"):
        variable = "CARES_" + tool.upper().replace("-", "_") + "_BIN"
        monkeypatch.setenv(variable, "bash")
        assert Path(find_clang_tool(tool, spec)).name == "bash"


def test_bench_enables_manifest_feature_before_project():
    cmake = (ROOT / "CMakeLists.txt").read_text()
    before_project = cmake.split("project(cares", 1)[0]
    assert "if(CARES_BUILD_BENCHES)" in before_project
    assert "list(APPEND VCPKG_MANIFEST_FEATURES benchmarks)" in before_project
    manifest = json.loads((ROOT / "vcpkg.json").read_text())
    assert "benchmark" in manifest["features"]["benchmarks"]["dependencies"]


def test_public_presets_cover_every_toolchain_mode():
    available = load_available_presets()
    for compiler in ("clang", "gcc", "musl-clang", "musl-gcc"):
        toolchain = COMPILER_ALIASES[compiler]
        assert all(f"{toolchain}-{suffix}" in available for _, _, suffix, _, _ in MODES)
        assert f"{toolchain}-base" not in available


@pytest.mark.parametrize("compiler", ["clang", "gcc", "musl-clang", "musl-gcc"])
@pytest.mark.parametrize(("debug", "dev", "suffix", "build_type", "sanitizers"), MODES)
def test_preset_resolution(compiler, debug, dev, suffix, build_type, sanitizers):
    toolchain = COMPILER_ALIASES[compiler]
    preset = resolve_preset(debug=debug, dev=dev, compiler=compiler)
    assert preset == f"{toolchain}-{suffix}"
    triplet = (
        f"{toolchain}-asan"
        if sanitizers and toolchain.endswith("-glibc")
        else toolchain
    )
    settings = {
        "CARES_TOOLCHAIN_NAME": toolchain,
        "CMAKE_BUILD_TYPE": build_type,
        "CARES_ENABLE_SANITIZERS": sanitizers,
        "VCPKG_CHAINLOAD_TOOLCHAIN_FILE": str(
            ROOT / f"cmake/toolchain/{toolchain}.cmake"
        ),
        "VCPKG_TARGET_TRIPLET": f"x64-linux-{triplet}",
        "VCPKG_HOST_TRIPLET": "x64-linux-gcc-glibc",
        "VCPKG_INSTALLED_DIR": str(
            ROOT / "build" / "${presetName}" / "vcpkg_installed"
        ),
        "VCPKG_INSTALL_OPTIONS": "--no-print-usage",
        "CMAKE_MAP_IMPORTED_CONFIG_DEBUG": "Release;None;"
        if build_type == "Debug"
        else None,
        "CMAKE_MAP_IMPORTED_CONFIG_RELWITHDEBINFO": "Release;None;"
        if build_type == "Debug"
        else None,
    }
    for key, value in settings.items():
        assert get_preset_cache_variable(preset, key) == value
    for key, path_suffix in {
        "CMAKE_TOOLCHAIN_FILE": "/.vcpkg/scripts/buildsystems/vcpkg.cmake",
        "VCPKG_OVERLAY_PORTS": "/.local/trunkszi-vcpkg",
        "VCPKG_OVERLAY_TRIPLETS": "/cmake/triplets",
    }.items():
        assert get_preset_cache_variable(preset, key).endswith(path_suffix)


def test_explicit_preset_and_conflicts():
    assert resolve_preset(preset="gcc-musl-release") == "gcc-musl-release"
    with pytest.raises(ValueError, match="Choose one build mode"):
        resolve_preset(debug=True, dev=True, compiler="clang")
    with pytest.raises(ValueError, match="Unknown preset"):
        resolve_preset(preset="gcc-glibc-relwithdebinfo")


@pytest.mark.parametrize(
    ("preset", "gate", "canonical", "limit"),
    [
        ("clang-glibc-debug", "tier1", "all", 64),
        ("gcc-musl-debug", "abi", "abi-check", 80),
        ("clang-glibc-debug", "asm", "asm-check", 64),
        ("clang-glibc-debug", "mca", "mca-gate", 64),
        ("clang-glibc-debug", "symbols", "size-report", 64),
        ("clang-glibc-debug", "size", "size-report", 64),
    ],
)
def test_audit_hook_forwards_gate_and_budget(
    monkeypatch, tmp_path, preset, gate, canonical, limit
):
    from cli import verify_hooks

    audit = Mock(return_value=[{"object": "cares_probes.cc.o"}])
    monkeypatch.setattr(verify_hooks, "audit_probe_objects", audit)
    out = Mock()
    request = VerifyRequest(
        ROOT, tmp_path, preset, gate, all_targets=True, no_build=True, out=out
    )
    result = load_repo_spec().verify_hook(request)
    assert result.gate == canonical
    assert result.artifacts == ("cares_probes.cc.o",)
    assert audit.call_args.kwargs["leaf_cap"] == limit
    assert audit.call_args.kwargs["gate"] == canonical
    out.run_command.assert_not_called()


def test_unknown_audit_gate_lists_choices(tmp_path):
    from cli.verify_hooks import cares_verify_hook

    request = VerifyRequest(ROOT, tmp_path, "clang-glibc-debug", "bogus")
    with pytest.raises(ValueError) as error:
        cares_verify_hook(request)
    assert str(error.value) == (
        "Unknown verification gate: bogus; choose "
        "abi, abi-check, all, asm, asm-check, gem5, lint, mca, mca-gate, "
        "o3, pmu, size, size-report, symbols, tier1, tma"
    )


def test_launcher_compatibility():
    assert os.access(ROOT / "do", os.X_OK)
    assert (ROOT / "cares").readlink() == Path("do")
