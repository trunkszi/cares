#!/usr/bin/env bash
# Reference CI toolchain + isolated overlay port provisioner.
# NEVER mutates or deletes $HOME/.local/vcpkg, and NEVER overwrites existing <overlay>/<port> directories.
set -euo pipefail

DEFAULT_CLT_VCPKG_OVERLAY_REF="88af27a10f434f1092aefa0e19afc4816611962c"

detect_distro_tag() {
    local distro="ubuntu22"
    if [[ -r /etc/os-release ]]; then
        local id="" id_like=""
        id="$(awk -F= '$1=="ID"{gsub(/"/,"",$2); print $2}' /etc/os-release)"
        id_like="$(awk -F= '$1=="ID_LIKE"{gsub(/"/,"",$2); print $2}' /etc/os-release)"
        local identity=" ${id} ${id_like} "
        if [[ "$identity" == *" alinux "* ]]; then distro="alinux3"
        elif [[ "$identity" == *" amzn "* ]]; then distro="amazonlinux2"
        elif [[ "$identity" =~ [[:space:]](rhel|rocky|centos|almalinux|fedora)[[:space:]] ]]; then distro="centos7"
        fi
    fi
    printf '%s\n' "$distro"
}

fetch() {
    if [[ -s "$2" ]]; then return 0; fi
    curl --fail --location --retry 3 --connect-timeout 30 --output "$2" "$1"
}

install_one_toolchain() {
    local tc="$1"
    local tc_root="${TOOLCHAIN_ROOT:-$HOME/.local/toolchain}"
    local root="${tc_root}/$tc"
    local cache_dir="${CLT_CI_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/clt-ci}/toolchains"
    local compiler_name="" compiler_repo="" target_triple=""
    case "$tc" in
        gcc-glibc) compiler_name=x86_64-unknown-linux-gnu-g++; compiler_repo=gcc-cross; target_triple=x86_64-unknown-linux-gnu ;;
        clang-glibc) compiler_name=clang++; compiler_repo=clang-cross; target_triple=x86_64-unknown-linux-gnu ;;
        gcc-musl) compiler_name=x86_64-unknown-linux-musl-g++; compiler_repo=gcc-cross; target_triple=x86_64-unknown-linux-musl ;;
        clang-musl) compiler_name=x86_64-unknown-linux-musl-clang++; compiler_repo=clang-cross; target_triple=x86_64-unknown-linux-musl ;;
        *) echo "Unsupported toolchain: $tc" >&2; return 2 ;;
    esac
    mkdir -p "$tc_root" "$cache_dir"
    (
        exec 8>"${tc_root}/.toolchain-${tc}.lock"
        flock 8
        if [[ ! -x "$root/bin/$compiler_name" ]]; then
            local distro_tag asset url unpack executable stage
            distro_tag="${TOOLCHAIN_DISTRO:-$(detect_distro_tag)}"
            asset="${target_triple}-${distro_tag}.tar.xz"
            url="https://github.com/trunkszi/${compiler_repo}/releases/download/v0.0.1/${asset}"
            fetch "$url" "$cache_dir/${tc}-${asset}"
            fetch "${url}.sha256" "$cache_dir/${tc}-${asset}.sha256"
            printf '%s  %s\n' "$(awk '{print $1}' "$cache_dir/${tc}-${asset}.sha256")" "$cache_dir/${tc}-${asset}" | sha256sum --check
            unpack="$(mktemp -d "$cache_dir/unpack.XXXXXX")"
            tar -xJf "$cache_dir/${tc}-${asset}" -C "$unpack"
            chmod -R u+w "$unpack"
            executable="$(find "$unpack" -path "*/bin/$compiler_name" -print -quit)"
            stage="$(mktemp -d "${tc_root}/.${tc}.stage.XXXXXX")"
            cp -a "${executable%/bin/*}/." "$stage/"
            chmod -R u+w "$stage"
            rm -rf "$root"
            mv "$stage" "$root"
            rm -rf "$unpack"
        fi
        if [[ "$tc" == clang-glibc ]]; then
            local sysroot="$root/x86_64-unknown-linux-gnu/sysroot"
            if [[ ! -e "$root/bin/clang.cfg" && ! -L "$root/bin/clang.cfg" ]]; then
                (set -o noclobber; printf '%s\n' "--sysroot=$sysroot" "--gcc-toolchain=$root" > "$root/bin/clang.cfg")
            fi
            if [[ ! -e "$root/bin/clang++.cfg" && ! -L "$root/bin/clang++.cfg" ]]; then
                (set -o noclobber; printf '%s\n' "--sysroot=$sysroot" "--gcc-toolchain=$root" '-stdlib=libc++' \
                    "-Wl,-rpath,$sysroot/usr/lib" "-Wl,-rpath,$root/lib/x86_64-unknown-linux-gnu" \
                    > "$root/bin/clang++.cfg")
            fi
        fi
    )
    "$root/bin/$compiler_name" --version | head -n 1
}

materialize_overlay_port() {
    local overlay="$1" port="$2"
    [[ -n "$(ls -A "$overlay/$port" 2>/dev/null)" ]] && return 0
    local ports_dir
    ports_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../ci-ports" && pwd)"
    mkdir -p "$overlay/$port"
    cp -a "$ports_dir/$port/." "$overlay/$port/"
}

ensure_uarch_port() {
    materialize_overlay_port "$1" uarch
}

ensure_uring_port() {
    materialize_overlay_port "$1" uring
}

ensure_c_ares_single_thread_port() {
    local overlay="$1"
    [[ -n "$(ls -A "$overlay/c-ares" 2>/dev/null)" ]] && return 0
    local vcpkg_root="${VCPKG_ROOT:-$HOME/.vcpkg}"
    if [[ -d "$vcpkg_root/ports/c-ares" ]]; then
        cp -a "$vcpkg_root/ports/c-ares" "$overlay/c-ares"
        python3 - "$overlay/c-ares/portfile.cmake" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
t = p.read_text()
if "-DCARES_THREADS=" not in t:
    t = t.replace("-DCARES_BUILD_TESTS=OFF", "-DCARES_THREADS=OFF\n        -DCARES_BUILD_TESTS=OFF", 1)
    p.write_text(t)
PY
    fi
}

hash_directory() {
    local dir="$1"
    (
        cd "$dir"
        find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | awk '{print $1}'
    )
}

resolve_overlay_ports() {
    local cache_root="${CLT_CI_CACHE_DIR:-$HOME/.cache/clt-ci}"
    local mirror_dir="${CLT_VCPKG_OVERLAY_DIR:-$HOME/.local/vcpkg}"
    local overlay_ref="${CLT_VCPKG_OVERLAY_REF:-$DEFAULT_CLT_VCPKG_OVERLAY_REF}"
    local overlay_url="${CLT_VCPKG_OVERLAY_URL:-https://github.com/Central-Limit-Trading/vcpkg.git}"
    local ports_dir
    ports_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../ci-ports" && pwd)"
    mkdir -p "$cache_root"
    (
        exec 9>"${cache_root}/vcpkg-overlay.lock"
        flock 9

        if [[ -n "$overlay_ref" ]]; then
            local snap="${cache_root}/vcpkg/${overlay_ref}"
            if [[ -d "$snap/.git" ]] && [[ "$(git -C "$snap" rev-parse --verify HEAD 2>/dev/null || true)" == "$overlay_ref" ]]; then
                printf '%s\n' "$snap"
                exit 0
            fi
            if [[ -e "$mirror_dir/.git" ]]; then
                if ! git -C "$mirror_dir" cat-file -e "${overlay_ref}^{commit}" 2>/dev/null; then
                    if [[ -n "${CI_PAT:-}" ]]; then
                        git -C "$mirror_dir" \
                            -c "http.https://github.com/.extraheader=AUTHORIZATION: basic $(printf 'x-access-token:%s' "$CI_PAT" | base64 -w0)" \
                            fetch --quiet origin '+refs/heads/*:refs/remotes/origin/*' 2>/dev/null || true
                    else
                        GIT_TERMINAL_PROMPT=0 git -C "$mirror_dir" fetch --quiet origin '+refs/heads/*:refs/remotes/origin/*' 2>/dev/null || true
                    fi
                fi
            elif [[ ! -e "$mirror_dir" && ! -L "$mirror_dir" && -n "${CI_PAT:-}" ]]; then
                mkdir -p "$(dirname "$mirror_dir")"
                local tmp_mirror
                tmp_mirror="$(mktemp -d "$(dirname "$mirror_dir")/.vcpkg-mirror.XXXXXX")"
                if git -c "http.https://github.com/.extraheader=AUTHORIZATION: basic $(printf 'x-access-token:%s' "$CI_PAT" | base64 -w0)" \
                        clone --quiet "$overlay_url" "$tmp_mirror" 2>/dev/null; then
                    mv -T --no-clobber "$tmp_mirror" "$mirror_dir" 2>/dev/null || rm -rf "$tmp_mirror"
                else
                    rm -rf "$tmp_mirror"
                fi
            fi
            if [[ -e "$mirror_dir/.git" ]] && git -C "$mirror_dir" cat-file -e "${overlay_ref}^{commit}" 2>/dev/null; then
                mkdir -p "$(dirname "$snap")"
                local tmp_snap
                tmp_snap="$(mktemp -d "$(dirname "$snap")/.snap-${overlay_ref:0:12}.XXXXXX")"
                git clone --quiet --no-checkout "$mirror_dir" "$tmp_snap"
                git -C "$tmp_snap" checkout --quiet --detach "$overlay_ref"
                rm -rf "$snap"
                mv "$tmp_snap" "$snap"
                printf '%s\n' "$snap"
                exit 0
            fi
        fi

        local ports_hash dest tmp_dest
        ports_hash="$(hash_directory "$ports_dir")"
        dest="${cache_root}/ci-ports/cares-${ports_hash:0:16}"
        if [[ ! -f "${dest}/.complete" ]]; then
            mkdir -p "$(dirname "$dest")"
            tmp_dest="$(mktemp -d "$(dirname "$dest")/.cares-ports.XXXXXX")"
            ensure_uarch_port "$tmp_dest"
            ensure_uring_port "$tmp_dest"
            ensure_c_ares_single_thread_port "$tmp_dest"
            touch "${tmp_dest}/.complete"
            rm -rf "$dest"
            mv "$tmp_dest" "$dest"
        fi
        printf '%s\n' "$dest"
    )
}

main() {
    local cache_root="${CLT_CI_CACHE_DIR:-$HOME/.cache/clt-ci}"
    local vcpkg_archives="${VCPKG_DEFAULT_BINARY_CACHE:-$HOME/.cache/vcpkg/archives}"
    local vcpkg_downloads="${VCPKG_DOWNLOADS:-$HOME/.vcpkg/downloads}"
    local ccache_dir="${CCACHE_DIR:-$HOME/.cache/ccache}"
    local toolchain_root="${TOOLCHAIN_ROOT:-$HOME/.local/toolchain}"
    mkdir -p "$cache_root" "$vcpkg_archives" "$vcpkg_downloads" "$ccache_dir" "$toolchain_root"

    local toolchain="${GRPCXX_TOOLCHAIN:-gcc-glibc}"
    case "$toolchain" in
        gcc-glibc|clang-glibc|gcc-musl|clang-musl) ;;
        *) echo "Unsupported toolchain: $toolchain" >&2; return 2 ;;
    esac
    install_one_toolchain "$toolchain"
    if [[ "$toolchain" != gcc-glibc ]]; then
        install_one_toolchain gcc-glibc
    fi

    local resolved_overlay
    resolved_overlay="$(resolve_overlay_ports)"
    echo "Resolved vcpkg overlay ports: ${resolved_overlay}"
    if [[ -n "${GITHUB_ENV:-}" ]]; then
        {
            echo "CLT_CI_CACHE_DIR=$cache_root"
            echo "CCACHE_DIR=$ccache_dir"
            echo "CCACHE_NOHASHDIR=${CCACHE_NOHASHDIR:-1}"
            echo "TOOLCHAIN_ROOT=$toolchain_root"
            echo "VCPKG_DEFAULT_BINARY_CACHE=$vcpkg_archives"
            echo "VCPKG_BINARY_SOURCES=${VCPKG_BINARY_SOURCES:-clear;files,${vcpkg_archives},readwrite}"
            echo "VCPKG_DOWNLOADS=$vcpkg_downloads"
            echo "VCPKG_OVERLAY_PORTS=$resolved_overlay"
        } >> "$GITHUB_ENV"
    fi
    if [[ -n "${VCPKG_OVERLAY_PORTS_FILE:-}" ]]; then
        printf '%s\n' "$resolved_overlay" > "$VCPKG_OVERLAY_PORTS_FILE"
    fi
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
