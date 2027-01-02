"""Cross-language differential fuzz-corpus replay between cares (C++26) and cares-rs (Rust 2024)."""
import argparse
import hashlib
import json
import subprocess
from pathlib import Path

import ledger

CANONICAL_FIELDS = (
    "parsed",
    "rcode",
    "answer_count",
    "authority_count",
    "additional_count",
    "truncated",
    "has_dnssec",
)
SKIP_NAMES = {".gitignore", ".DS_Store"}


def collect_corpus(dirs):
    """Collect and SHA-256 deduplicate all seed/corpus files across the given directories."""
    unique = {}
    total_files = 0
    for root in dirs:
        base = Path(root)
        if not base.exists():
            raise FileNotFoundError(f"corpus directory does not exist: {base}")
        files = [base] if base.is_file() else sorted(p for p in base.rglob("*") if p.is_file())
        for path in files:
            if path.name in SKIP_NAMES:
                continue
            raw = path.read_bytes()
            total_files += 1
            digest = hashlib.sha256(raw).hexdigest()
            if digest not in unique:
                unique[digest] = (raw, str(path))
    if not unique:
        raise ValueError("no corpus files discovered across provided directories")

    digests = sorted(unique)
    id_len = 12
    while len({d[:id_len] for d in digests}) != len(digests) and id_len < 64:
        id_len += 4
    entries = [(d[:id_len], d, unique[d][0], unique[d][1]) for d in digests]
    return total_files, entries


def _run_batch(cmd, stdin_text, timeout=180):
    done = subprocess.run(
        [str(part) for part in cmd],
        env=ledger.clean_env(),
        input=stdin_text,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=timeout,
        check=False,
    )
    if done.returncode != 0:
        raise RuntimeError(f"batch driver {cmd[:3]} exited {done.returncode}: {done.stdout[-600:]}")
    version = "unknown"
    track = None
    by_id = {}
    for line in done.stdout.splitlines():
        if not line.strip():
            continue
        item = json.loads(line)
        if "cares_version" in item:
            version = str(item["cares_version"])
        if "cares_track" in item:
            track = str(item["cares_track"])
        by_id[str(item["id"])] = item["summary"]
    if track is None:
        track = "c-ares-1.34.x" if version.startswith("1.34.") else "c-ares-main"
    return version, track, by_id


def _is_documented_empty_caa_delta(cpp_track, rust_track, cpp_sum, rust_sum):
    if cpp_track == rust_track:
        return False
    by_track = {cpp_track: cpp_sum, rust_track: rust_sum}
    s134 = by_track.get("c-ares-1.34.x")
    smain = by_track.get("c-ares-main")
    if s134 is None or smain is None:
        return False
    return (
        s134.get("parsed") is False
        and s134.get("ares_status") == "ARES_EBADRESP"
        and smain.get("parsed") is True
        and bool(smain.get("caa_tag"))
        and smain.get("caa_value_len") == 0
    )


def _is_documented_opt_section_delta(cpp_track, rust_track, cpp_sum, rust_sum, diff_fields):
    if cpp_track == rust_track or set(diff_fields) != {"rcode"}:
        return False
    by_track = {cpp_track: cpp_sum, rust_track: rust_sum}
    s134 = by_track.get("c-ares-1.34.x")
    smain = by_track.get("c-ares-main")
    if s134 is None or smain is None:
        return False
    r134 = s134.get("rcode")
    rmain = smain.get("rcode")
    return (
        isinstance(r134, int)
        and isinstance(rmain, int)
        and r134 >= 16
        and (r134 & 0xF) == rmain
        and s134.get("additional_count") == 0
        and (s134.get("answer_count", 0) + s134.get("authority_count", 0)) > 0
    )


def _is_documented_dnssec_native_rr_delta(cpp_track, rust_track, cpp_sum, rust_sum):
    if cpp_track == rust_track:
        return False
    by_track = {cpp_track: cpp_sum, rust_track: rust_sum}
    s134 = by_track.get("c-ares-1.34.x")
    smain = by_track.get("c-ares-main")
    if s134 is None or smain is None:
        return False
    return (
        s134.get("parsed") is True
        and s134.get("has_dnssec") is True
        and smain.get("parsed") is False
        and smain.get("ares_status") in {"ARES_EBADNAME", "ARES_EBADRESP", "ARES_EFORMERR"}
    )


def diff_replay(cpp_driver, rust_driver, corpus_dirs):
    """Replay deduplicated corpus packets through C++ and Rust wire parsers and compare canonical fields."""
    total_files, entries = collect_corpus(corpus_dirs)
    stdin_text = "\n".join(f"{pid}\tfuzz\t{raw.hex()}" for pid, _sha, raw, _src in entries) + "\n"

    cpp_ver, cpp_track, cpp_map = _run_batch([cpp_driver, "golden-batch"], stdin_text)
    rust_ver, rust_track, rust_map = _run_batch([rust_driver, "--mode", "batch-stdin"], stdin_text)

    both_parsed = 0
    both_rejected = 0
    documented_deltas = []
    mismatches = []

    for pid, sha, raw, src in entries:
        c_sum = cpp_map.get(pid)
        r_sum = rust_map.get(pid)
        if c_sum is None or r_sum is None:
            mismatches.append({"id": pid, "sha256": sha, "source": src, "reason": "missing_output", "cpp": c_sum, "rust": r_sum})
            continue
        c_parsed = c_sum.get("parsed")
        r_parsed = r_sum.get("parsed")
        if c_parsed is False and r_parsed is False:
            both_rejected += 1
            continue
        if c_parsed != r_parsed:
            if _is_documented_empty_caa_delta(cpp_track, rust_track, c_sum, r_sum):
                documented_deltas.append(
                    {"id": pid, "sha256": sha, "source": src, "bytes": len(raw), "kind": "empty_caa_rfc8659"}
                )
                continue
            if _is_documented_dnssec_native_rr_delta(cpp_track, rust_track, c_sum, r_sum):
                documented_deltas.append(
                    {"id": pid, "sha256": sha, "source": src, "bytes": len(raw), "kind": "dnssec_native_rr_validation"}
                )
                continue
            mismatches.append({"id": pid, "sha256": sha, "source": src, "reason": "parse_disagreement", "cpp": c_sum, "rust": r_sum})
            continue
        diff_fields = {k: (c_sum.get(k), r_sum.get(k)) for k in CANONICAL_FIELDS if c_sum.get(k) != r_sum.get(k)}
        if diff_fields:
            if _is_documented_opt_section_delta(cpp_track, rust_track, c_sum, r_sum, diff_fields):
                documented_deltas.append(
                    {"id": pid, "sha256": sha, "source": src, "bytes": len(raw), "kind": "out_of_section_opt_ext_rcode"}
                )
                continue
            mismatches.append({"id": pid, "sha256": sha, "source": src, "reason": "field_mismatch", "fields": diff_fields})
            continue
        both_parsed += 1

    return {
        "schema_version": 1,
        "corpus_dirs": [str(Path(d)) for d in corpus_dirs],
        "cpp_version": cpp_ver,
        "cpp_track": cpp_track,
        "rust_version": rust_ver,
        "rust_track": rust_track,
        "total_files": total_files,
        "unique_packets": len(entries),
        "both_parsed": both_parsed,
        "both_rejected": both_rejected,
        "documented_upstream_deltas": len(documented_deltas),
        "documented_deltas": documented_deltas,
        "mismatch_count": len(mismatches),
        "mismatches": mismatches,
        "equal": len(mismatches) == 0,
    }


def markdown(report):
    lines = [
        "# Cross-Language Fuzz-Corpus Differential Replay Report",
        "",
        f"- cares: `{report['cpp_version']}` (`{report['cpp_track']}`)",
        f"- cares-rs: `{report['rust_version']}` (`{report['rust_track']}`)",
        f"- Total files scanned: {report['total_files']} ({report['unique_packets']} unique by SHA-256)",
        "",
        "| Outcome | Count |",
        "| :--- | ---: |",
        f"| Both parsed (canonical match) | {report['both_parsed']} |",
        f"| Both rejected | {report['both_rejected']} |",
        f"| Documented upstream c-ares 1.34.x vs main deltas | {report['documented_upstream_deltas']} |",
        f"| Unexplained mismatches | {report['mismatch_count']} |",
    ]
    if report["mismatches"]:
        lines.extend(["", "## Mismatches", ""])
        for item in report["mismatches"][:20]:
            lines.append(f"- `{item['id']}` (`{item['reason']}`): {item.get('fields') or item.get('source')}")
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cpp-driver", required=True, type=Path)
    parser.add_argument("--rust-driver", required=True, type=Path)
    parser.add_argument("--cpp-corpus-dir", type=Path)
    parser.add_argument("--rust-corpus-dir", type=Path)
    parser.add_argument("--extra-corpus-dir", action="append", default=[], type=Path)
    parser.add_argument("--out-json", type=Path)
    parser.add_argument("--out-md", type=Path)
    args = parser.parse_args(argv)
    dirs = [d for d in (args.cpp_corpus_dir, args.rust_corpus_dir, *args.extra_corpus_dir) if d is not None]
    if not dirs:
        parser.error("at least one of --cpp-corpus-dir, --rust-corpus-dir, or --extra-corpus-dir is required")
    try:
        report = diff_replay(args.cpp_driver, args.rust_driver, dirs)
        text = json.dumps(report, indent=2, allow_nan=False) + "\n"
        if args.out_json:
            ledger.write_text(args.out_json, text)
        if args.out_md:
            ledger.write_text(args.out_md, markdown(report))
        if not args.out_json and not args.out_md:
            print(text, end="")
        return 0 if report["equal"] else 1
    except (ValueError, OSError, RuntimeError, json.JSONDecodeError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    raise SystemExit(main())
