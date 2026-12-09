import os
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[3] / ".github" / "scripts" / "setup-ci-deps.sh"
OVERLAY_URL = "https://github.com/trunkszi/vcpkg.git"


@pytest.fixture
def overlay_repo(tmp_path):
    repo = tmp_path / "overlay"
    repo.mkdir()
    subprocess.run(["git", "init", "--quiet", str(repo)], check=True)
    (repo / "portfile.cmake").write_text("# port contents\n")
    subprocess.run(["git", "-C", str(repo), "add", "portfile.cmake"], check=True)
    subprocess.run(
        [
            "git", "-C", str(repo), "-c", "user.name=Fixture",
            "-c", "user.email=fixture@example.test", "commit", "--quiet", "-m", "Add fixture port",
        ],
        check=True,
    )
    sha = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
    return repo, sha


def resolve_overlay(cache, repo, sha):
    return subprocess.run(
        ["bash", "-c", 'source "$1"; resolve_overlay_ports', "bash", str(SCRIPT)],
        env={
            **os.environ,
            "TRUNKSZI_CI_CACHE_DIR": str(cache),
            "TRUNKSZI_VCPKG_OVERLAY_REF": sha,
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": f"url.{repo.as_uri()}.insteadOf",
            "GIT_CONFIG_VALUE_0": OVERLAY_URL,
        },
        check=False,
        capture_output=True,
        text=True,
    )


def test_pinned_snapshot_is_reused(tmp_path, overlay_repo):
    repo, sha = overlay_repo
    cache = tmp_path / "cache"
    first = resolve_overlay(cache, repo, sha)
    assert first.returncode == 0, first.stderr
    snapshot = cache / "vcpkg" / sha
    assert first.stdout.strip() == str(snapshot)
    assert (snapshot / "portfile.cmake").read_text() == "# port contents\n"
    assert subprocess.check_output(
        ["git", "-C", str(snapshot), "rev-parse", "HEAD"], text=True
    ).strip() == sha
    repo.rename(tmp_path / "offline")
    cached = resolve_overlay(cache, repo, sha)
    assert cached.returncode == 0, cached.stderr
    assert cached.stdout == first.stdout


def test_modified_snapshot_is_preserved(tmp_path, overlay_repo):
    repo, sha = overlay_repo
    cache = tmp_path / "cache"
    first = resolve_overlay(cache, repo, sha)
    assert first.returncode == 0, first.stderr
    port = Path(first.stdout.strip()) / "portfile.cmake"
    port.write_text("# local edit\n")
    rejected = resolve_overlay(cache, repo, sha)
    assert rejected.returncode == 1
    assert not rejected.stdout
    assert "invalid vcpkg overlay snapshot" in rejected.stderr
    assert port.read_text() == "# local edit\n"


@pytest.mark.parametrize(
    ("sha", "message"),
    [
        ("invalid", "must be a full commit SHA"),
        ("0" * 39 + "1", "could not check out trunkszi/vcpkg"),
    ],
)
def test_invalid_pin_fails_closed(tmp_path, overlay_repo, sha, message):
    repo, _ = overlay_repo
    cache = tmp_path / "cache"
    result = resolve_overlay(cache, repo, sha)
    assert result.returncode == 1
    assert not result.stdout
    assert message in result.stderr
    assert not list((cache / "vcpkg").glob("*"))
