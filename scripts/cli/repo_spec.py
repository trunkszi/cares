"""Repository policy for the DNS resolver."""

from .engine_contract import RepoSpec
from .verify_hooks import cares_verify_hook

REPO_SPEC = RepoSpec(
    name="cares",
    description="C++26 asynchronous DNS resolver",
    cmake_options={
        "tests": "CARES_BUILD_TESTS",
        "bench": "CARES_BUILD_BENCHES",
        "tools": "CARES_BUILD_TOOLS",
    },
    sanitizer_cache_var="CARES_ENABLE_SANITIZERS",
    toolchain_cache_var="CARES_TOOLCHAIN_NAME",
    supports_relwithdebinfo=False,
    tool_env_overrides={
        "clang-tidy": ("CARES_CLANG_TIDY_BIN",),
        "clang-format": ("CARES_CLANG_FORMAT_BIN",),
        "toolchain_root": ("CARES_TOOLCHAIN_ROOT",),
    },
    format_roots=("include", "src", "tests", "benches", "examples"),
    doc_default_paths=("README.md", "README.zh-CN.md"),
    verify_hook=cares_verify_hook,
)
