#!/usr/bin/env bash
# Provision the CI toolchain and a pinned public overlay snapshot.
set -euo pipefail

DEFAULT_TRUNKSZI_VCPKG_OVERLAY_REF="b8cfd4b96924dab2cfd8844246d87daa967da383"
TRUNKSZI_VCPKG_OVERLAY_URL="https://github.com/trunkszi/vcpkg.git"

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
    local cache_dir="${TRUNKSZI_CI_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/trunkszi-ci}/toolchains"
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

resolve_overlay_ports() (
    local cache_root="${TRUNKSZI_CI_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/trunkszi-ci}"
    local overlay_ref="${TRUNKSZI_VCPKG_OVERLAY_REF:-$DEFAULT_TRUNKSZI_VCPKG_OVERLAY_REF}"
    if [[ ! "$overlay_ref" =~ ^[0-9a-f]{40}$ ]]; then
        printf 'Error: TRUNKSZI_VCPKG_OVERLAY_REF must be a full commit SHA\n' >&2
        exit 1
    fi

    mkdir -p "$cache_root/vcpkg" || exit 1
    exec 9>"$cache_root/vcpkg-overlay.lock"
    flock 9 || exit 1
    local snap="$cache_root/vcpkg/$overlay_ref"
    if [[ -e "$snap" || -L "$snap" ]]; then
        local cached_head cached_changes
        if [[ -d "$snap/.git" ]] &&
            cached_head="$(git -C "$snap" rev-parse --verify HEAD)" && [[ "$cached_head" == "$overlay_ref" ]] &&
            cached_changes="$(git -C "$snap" status --porcelain)" && [[ -z "$cached_changes" ]]; then
            printf '%s\n' "$snap"
            exit 0
        fi
        printf 'Error: invalid vcpkg overlay snapshot at %s\n' "$snap" >&2
        exit 1
    fi

    local stage fetch_url="$TRUNKSZI_VCPKG_OVERLAY_URL"
    stage="$(mktemp -d "$cache_root/vcpkg/.snap-${overlay_ref:0:12}.XXXXXXXX")" || exit 1
    trap 'rm -rf -- "$stage"' EXIT
    git -C "$stage" init --quiet || exit 1
    local -a git_env=(GIT_TERMINAL_PROMPT=0)
    if [[ -n "${VCPKG_DEPLOY_KEY:-}" ]]; then
        (umask 077; mkdir -p "$HOME/.ssh")
        local key_path="$HOME/.ssh/id_ci_vcpkg"
        (umask 077; printf '%s\n' "${VCPKG_DEPLOY_KEY%$'\n'}" > "$key_path")
        if [[ ! -s "$HOME/.ssh/known_hosts" ]] || ! grep -q "github.com" "$HOME/.ssh/known_hosts" 2>/dev/null; then
            ssh-keyscan -t ed25519,rsa github.com >> "$HOME/.ssh/known_hosts" 2>/dev/null || true
        fi
        chmod 600 "$HOME/.ssh/known_hosts" 2>/dev/null || true
        touch "$HOME/.ssh/config"
        chmod 600 "$HOME/.ssh/config"
        if ! grep -q "^Host github-ci-vcpkg$" "$HOME/.ssh/config" 2>/dev/null; then
            cat >> "$HOME/.ssh/config" <<EOF

Host github-ci-vcpkg
  HostName github.com
  User git
  IdentityFile ${key_path}
  IdentitiesOnly yes
  StrictHostKeyChecking accept-new
EOF
        fi
        git_env+=("GIT_SSH_COMMAND=ssh -F $HOME/.ssh/config -o UserKnownHostsFile=$HOME/.ssh/known_hosts -o BatchMode=yes -o ConnectTimeout=15")
        fetch_url="git@github-ci-vcpkg:trunkszi/vcpkg.git"
    fi
    if ! env "${git_env[@]}" git -C "$stage" fetch --quiet --depth=1 \
        "$fetch_url" "$overlay_ref" ||
        ! git -C "$stage" checkout --quiet --detach FETCH_HEAD ||
        [[ "$(git -C "$stage" rev-parse --verify HEAD)" != "$overlay_ref" ]]; then
        printf 'Error: could not check out trunkszi/vcpkg at %s\n' "$overlay_ref" >&2
        exit 1
    fi
    mv -T "$stage" "$snap" || exit 1
    printf '%s\n' "$snap"
)

main() {
    local cache_root="${TRUNKSZI_CI_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/trunkszi-ci}"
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
            echo "TRUNKSZI_CI_CACHE_DIR=$cache_root"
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
