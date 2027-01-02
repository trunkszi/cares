# cares qualification results

Recorded quiet-host qualification evidence for `cares` (C++26) anchored to
verified `main` base commit `1224ac0f55bdb3987da143362e368c5438e91ec3`
(`git rev-parse HEAD^{tree}`: `d77e34254676b8f912328f9a44f054925876581b`).
All six suites passed in both `quick` and `full` modes under `--strict-tools`
with zero `FAIL` rows and all eight mandatory `NEG_CAUGHT` controls verified.

## Ledger, tree, and specification digests

- `final-quick/results.jsonl` SHA-256:
  `3710e71690462046e83612eff15ad168775bfa705faf874b73f03279402a6a40`
  (`29 PASS`, `8 NEG_CAUGHT`, `0 FAIL`, duration `2m08s`,
  `uprof_pcm.csv` `3331` bytes)
- `final-full/results.jsonl` SHA-256:
  `1b72ea81e32a854afc457a4bc4d4ef92f54ec479acfb96f7c83b17f8c9e0d8f3`
  (`29 PASS`, `8 NEG_CAUGHT`, `0 FAIL`, duration `10m41s`,
  `uprof_pcm.csv` `3330` bytes)
- Offline `pytest`: `20 passed` (`qualification/scripts/test_*.py`).

Verify the immutable tested subtrees directly on any commit or squash-merge
with `git rev-parse HEAD:<path>`:

| Tested subtree | Git tree SHA-1 |
| :--- | :--- |
| `include` | `47dea60dde990ae6ecde815a55a1a2c251ec3cda` |
| `src` | `067b1896785bdd256d2012690a779cb4018ace78` |
| `qualification/spec` | `b19b5f72581d3f360bd744d4ec4e34af8bf18c41` |
| `qualification/bins` | `cb52cf2c2660344e40025f52b259fd9830d3d412` |
| `qualification/scripts` | `4e92de44b8d9d4991f8bf2eec88963e37e89517c` |
| `qualification/fuzz` | `fae7c08dcfeb1708d88aac53c12c6e9186e077ba` |

Verify frozen specification digests with
`(cd qualification/spec && sha256sum -c SHA256SUMS)`:

| Spec file | SHA-256 |
| :--- | :--- |
| `result_schema.json` | `2957b8396372ce48d63ae202b2c8fd840a77d1399bdad3bd758ec09e090847de` |
| `dns_golden_corpus.json` | `89890358a37e5e6a7f86955ee9adf6bce69d4b7cd7240b89a7f88e591a79d8f5` |
| `wire_abi_matrix.json` | `dc5d7e27b58093ef3d64ffd7660ebcc1ef68f43b9161f3f2c0ba188ed54b9e3b` |
| `chaos_fuzz_matrix.json` | `79fe9b1e35359d1c57683deae4d7a1a847b95ac1e74ea259ae008fdc74558c5b` |
| `resilience_perf_matrix.json` | `a8af804f6b1f76656dc78ad9c7a5e47a1dbbba3d378bbf1778c14eb384dcf124` |

## Verified host toolchain

- C++ compilers: Clang 21.0.0 (Bloomberg clang-p2996), GCC 16.2.0 glibc, GCC
  16.2.0 musl.
- Build tools: CMake 4.4.5, Ninja 1.13.2, mold 3.0.0, ccache 4.9.1.
- DNS peers: `dnsmasq 2.91`, Docker 29.9.3 with pinned `coredns/coredns:1.12.0`
  (`sha256:40384aa1f5ea6bfdc77997d243aec73da05f27aed0c5e9d65bfa98933c519d97`).
- Hardware and analysis tools: `perf 6.8.12`, `AMDuProfPcm 5.3.521.0`
  (AMD Ryzen AI Max+ 395, Family `0x1a` Model `0x70`), `llvm-mca 23.0.0`,
  `pytest 9.1.0`, `rumdl 0.3.2`, Linux `io_uring` SQPOLL (`features=0x3ffff`).
- Linked `c-ares` release: `1.34.9` (`c-ares-1.34.x` via vcpkg).

## Suite summary (full mode)

| Suite | PASS | NEG_CAUGHT | FAIL | Key full-mode evidence |
| :--- | ---: | ---: | ---: | :--- |
| `dns_wire_conformance` | 4 | 2 | 0 | 17 corpus cases (`13` valid, `1` 1.34.x delta, `3` malformed), 18 dnsmasq, 20 CoreDNS (11 TCP `STAYOPEN`), 9 adversarial |
| `compile_abi_dualtrack` | 4 | 1 | 0 | 0 forbidden symbols, 2 consumers (Clang and GCC musl), 6 consteval + 10 compile-fail, 12 Tier-1 probes |
| `proactor_fd_timer_chaos` | 4 | 2 | 0 | 64+64 event and SQPOLL, 256 ABA cycles, backpressure, 2 sibling resolvers + foreign observer, 0 FD delta |
| `fuzz_san_miri_oom` | 8 | 1 | 0 | 79,004,846 libFuzzer runs (0 crashes), 8 ASan/UBSan tests, 8x1000 TSan (0 races), 256 OOM points (0 leaks) |
| `resilience_failover_cache` | 3 | 1 | 0 | 4 failover recoveries, 0 static fast-path allocs, 512 cancel storm (0 FD delta), verified cache wire hits |
| `bench_soak_tma_parity` | 6 | 1 | 0 | 0 hot-path allocs, IPC 4.29, 2.12% TMA linearity, `uprof_pcm.csv` 3330B, 26.4M 100%-wire soak ops (300s) |

## Negative controls verified (8 of 8)

1. `dns_wire_conformance.neg_txid_or_qname_spoof_accepted`: `NEG_CAUGHT`
   (`spoofed_reply_accepted`, `mutants_rejected=2`: live resolver timeout plus
   raw UDP capture checked by shared `ValidateDnsWireResponse` catching
   `txid_mismatch` and `qname_mismatch`).
2. `dns_wire_conformance.neg_dnssec_mixed_or_truncated_ignored`: `NEG_CAUGHT`
   (`truncated_or_dnssec_mismatch`, dropped `TC` flag caught).
3. `compile_abi_dualtrack.neg_threaded_cares_or_abi_escape`: `NEG_CAUGHT`
   (`abi_or_threading_escape_caught`, `mutants_rejected=2`: mutated
   `pthread_create` and `pthread_mutex_lock` symbol table caught by shared
   `_find_forbidden_symbols` plus P2996 `-DCARES_CONSUMER_NEG_ESCAPE=ON`
   compile-fail).
4. `proactor_fd_timer_chaos.neg_fd_or_timer_leak_injected`: `NEG_CAUGHT`
   (`fd_or_timer_leak_detected`, injected FD caught with `fd_delta=1`).
5. `proactor_fd_timer_chaos.neg_stale_cqe_or_reentrant_drive_accepted`:
   `NEG_CAUGHT` (`stale_cqe_or_reentrant_accepted`, `mutants_rejected=2`:
   unguarded `DecodeWithoutGenCheck` on stale `old_gen` plus
   `--neg-reentrant-accept` caught).
6. `fuzz_san_miri_oom.neg_corrupted_rr_or_ub_injected`: `NEG_CAUGHT`
   (`corrupted_rr_or_ub_caught`, `mutants_rejected=3`,
   `sanitizer_mutant_caught=1`: malformed wire and RR mutations plus live ASan
   `neg-asan-mutant` heap-buffer-overflow).
7. `resilience_failover_cache.neg_cache_servfail_or_slot_exhaustion`:
   `NEG_CAUGHT` (`servfail_cached_or_slot_leak`, injected SERVFAIL caught).
8. `bench_soak_tma_parity.neg_hotpath_alloc_or_regression_injected`:
   `NEG_CAUGHT` (`hotpath_allocation_detected`, C `malloc` + C++ `new` caught).

## Pillar 4 fuzzing breakdown (full mode, 60s each)

| Target | Executions | Crashes |
| :--- | ---: | ---: |
| `fuzz_wire_parse_roundtrip` | 8,022,437 | 0 |
| `fuzz_query_table_decode` | 52,651,620 | 0 |
| `fuzz_hosts_and_endpoint_parse` | 5,812,093 | 0 |
| `fuzz_tcp_stream_framing` | 9,939,067 | 0 |
| `fuzz_state_machine_ops` | 2,579,629 | 0 |

Total: `79,004,846` executions with `0` crashes.

## Pillar 6 performance and cross-language parity

### Micro-hotpath TMA and 300s 100%-wire soak (full mode)

- `micro_hotpath_tma` (1,000,000 ops, pinned core `0`): `hotpath_allocs=0`,
  `query_table_ns_per_op=17.377`, `record_extract_ns_per_op=10.753`,
  `flush_unchanged_ns_per_op=1.842`, `pmu_cycles=217,726,192`,
  `pmu_instructions=933,737,380`, `ipc=4.2886`,
  `three_point_linearity_pct=2.121`, `branch_misses_per_op=0.002434`,
  `uprof_pcm.csv` `3330` bytes.
- `mixed_soak` (300s, cache disabled, responder `TTL=0`, 100% real loopback
  UDP and TCP wire traffic): `26,425,423` operations (`88,084.74 QPS`),
  `p50_us=9.5`, `p99_us=18.5`, `rss_delta_mib=1.879`, `fd_delta=0`,
  `errors=0`. (Rust `cares-rs` full 300s soak on the identical 100%-wire
  workload: `29,573,631` queries, `98,578.56 QPS`, `p50_us=8.959`,
  `p99_us=18.447`, `fd_delta=0`, `errors=0`.)

### Same-session interleaved A-B-B-A benchmark (`full` scale)

Measured in a single quiet-host session using `compare_cross_lang.py
--interleaved-abba --mode full` in `cpp -> rust -> rust -> cpp` order, pinned
to physical core `1` for micro workloads and sharing one `fast_dns_responder`
(`TTL=0` to prevent `c-ares` internal qcache bypass) per E2E mode. Speedup
above `1.0x` favors C++ (lower latency or higher QPS).

| Case | Metric | cares avg (drift) | cares-rs avg (drift) | Speedup |
| :--- | :--- | ---: | ---: | ---: |
| `micro_hotpath_tma` | `query_table_ns_per_op` | 17.207 (1.08%) | 24.603 (14.02%) | 1.430x |
| `micro_hotpath_tma` | `record_extract_ns_per_op` | 10.566 (0.80%) | 6.313 (0.40%) | 0.597x |
| `micro_hotpath_tma` | `flush_unchanged_ns_per_op` | 1.797 (5.12%) | 12.503 (0.04%) | 6.958x |
| `e2e_udp_event_driven` | `throughput_qps` | 8000.335 (0.00%) | 8000.364 (0.00%) | 1.000x |
| `e2e_udp_event_driven` | `p50_us` | 12.351 (0.29%) | 8.450 (2.38%) | 0.684x |
| `e2e_udp_event_driven` | `p99_us` | 30.500 (7.71%) | 25.806 (0.46%) | 0.846x |
| `e2e_udp_event_driven` | `p999_us` | 60.120 (18.38%) | 33.773 (14.06%) | 0.562x |
| `e2e_udp_sqpoll` | `throughput_qps` | 8000.370 (0.00%) | 8000.361 (0.00%) | 1.000x |
| `e2e_udp_sqpoll` | `p50_us` | 8.604 (0.82%) | 9.405 (1.24%) | 1.093x |
| `e2e_udp_sqpoll` | `p99_us` | 16.486 (54.28%) | 18.893 (76.28%) | 1.146x |
| `e2e_udp_sqpoll` | `p999_us` | 32.871 (12.58%) | 32.312 (26.22%) | 0.983x |
| `e2e_tcp_fallback` | `throughput_qps` | 1500.355 (0.00%) | 1500.359 (0.00%) | 1.000x |
| `e2e_tcp_fallback` | `p50_us` | 28.152 (27.60%) | 30.745 (1.29%) | 1.092x |
| `e2e_tcp_fallback` | `p99_us` | 63.051 (10.83%) | 60.331 (9.81%) | 0.957x |
| `e2e_tcp_fallback` | `p999_us` | 121.835 (16.55%) | 161.921 (65.27%) | 1.329x |

### Golden corpus and fuzz-corpus differential wire parity

1. Frozen 17-case `dns_golden_corpus.json`
   (`89890358a37e5e6a7f86955ee9adf6bce69d4b7cd7240b89a7f88e591a79d8f5`): `16 / 17`
   exact canonical matches, `1` documented `c-ares 1.34.9` vs `c-ares-main`
   empty-CAA delta (`caa_empty_value_rfc8659`), and `0` mismatches.
2. Live fuzz-corpus differential replay (`diff_fuzz_corpus.py` across tracked
   seeds plus both `final-full` `fuzz_wire_parse_roundtrip` corpora, `393`
   scanned files, `358` unique SHA-256 packets):

| Outcome | Unique packets |
| :--- | ---: |
| Both parsed (exact canonical match) | 332 |
| Both rejected identically | 13 |
| Documented upstream `c-ares 1.34.9` vs `c-ares-main` deltas | 13 |
| Unexplained mismatches | 0 |

The `13` upstream parser deltas break down into `4` `empty_caa_rfc8659`
packets, `3` `out_of_section_opt_ext_rcode` packets (OPT in Answer or
Authority), and `6` `dnssec_native_rr_validation` packets (malformed `RRSIG`
and `NSEC` RDATA rejected by `c-ares-main` native DNSSEC parsers vs opaque
`RAW_RR` in `c-ares 1.34.9`).
