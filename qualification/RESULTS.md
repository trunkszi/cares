# cares qualification results

Recorded quiet-host qualification evidence for `cares` (C++26) anchored to base
commit `9272d6634a9fe6fc62aa356d19315cf237ae2f88`. All six suites passed in
both `quick` and `full` modes under `--strict-tools` with zero `FAIL` rows and
all eight mandatory `NEG_CAUGHT` controls verified.

## Ledger and specification digests

- `final-quick/results.jsonl` SHA-256:
  `5ad689a6590cd66c04d5a73e06ddc6190f3867f67a7f68398cf4b617a3ccc99c`
  (`29 PASS`, `8 NEG_CAUGHT`, `0 FAIL`, duration `1m30s`)
- `final-full/results.jsonl` SHA-256:
  `01f6c73f1ffb493988274b76dd4ae99df398dd9ec9056d616f9978c0e9a6a0a1`
  (`29 PASS`, `8 NEG_CAUGHT`, `0 FAIL`, duration `10m40s`)
- Offline `pytest`: `18 passed` (`qualification/scripts/test_*.py`).

| Spec file | SHA-256 |
| :--- | :--- |
| `result_schema.json` | `2957b8396372ce48d63ae202b2c8fd840a77d1399bdad3bd758ec09e090847de` |
| `dns_golden_corpus.json` | `89890358a37e5e6a7f86955ee9adf6bce69d4b7cd7240b89a7f88e591a79d8f5` |
| `wire_abi_matrix.json` | `0a416924115f4a4fbb655e8687dc063aec9ad608e8c1b7c8d453e52e378b88dd` |
| `chaos_fuzz_matrix.json` | `79fe9b1e35359d1c57683deae4d7a1a847b95ac1e74ea259ae008fdc74558c5b` |
| `resilience_perf_matrix.json` | `215b09e0e56047ac243cebddd57e584b3eede1771aa463cf3817945e4c4e3ff5` |

## Verified host toolchain

- C++ compilers: Clang 21.0.0 (Bloomberg clang-p2996), GCC 16.2.0 glibc, GCC
  16.2.0 musl.
- Build tools: CMake 4.4.5, Ninja 1.13.2, mold 3.0.0, ccache 4.9.1.
- DNS peers: `dnsmasq 2.91`, Docker 29.9.3 with pinned `coredns/coredns:1.12.0`
  (`sha256:40384aa1f5ea6bfdc77997d243aec73da05f27aed0c5e9d65bfa98933c519d97`).
- Hardware and analysis tools: `perf 6.8.12`, `AMDuProfPcm 5.3.521.0`,
  `llvm-mca 23.0.0`, `pytest 9.1.0`, `rumdl 0.3.2`, Linux `io_uring` SQPOLL
  (`features=0x3ffff`).
- Linked `c-ares` release: `1.34.9` (`c-ares-1.34.x` via vcpkg).

## Suite summary (full mode)

| Suite | PASS | NEG_CAUGHT | FAIL | Key full-mode evidence |
| :--- | ---: | ---: | ---: | :--- |
| `dns_wire_conformance` | 4 | 2 | 0 | 17 corpus cases (`13` valid, `1` 1.34.x delta, `3` malformed), 18 dnsmasq, 20 CoreDNS, 9 adversarial |
| `compile_abi_dualtrack` | 4 | 1 | 0 | 0 forbidden symbols, 2 consumers (Clang+GCC musl), 6 consteval + 10 compile-fail, 12 Tier-1 probes |
| `proactor_fd_timer_chaos` | 4 | 2 | 0 | 64+64 event/SQPOLL, 256 ABA cycles, backpressure, 2 sibling resolvers + foreign observer, 0 FD delta |
| `fuzz_san_miri_oom` | 8 | 1 | 0 | 83,124,777 libFuzzer runs (0 crashes), 8 ASan/UBSan tests, 8x1000 TSan (0 races), 256 OOM points (0 leaks) |
| `resilience_failover_cache` | 3 | 1 | 0 | 4 failover recoveries, 0 static fast-path allocs, 512 cancel storm (0 FD delta), verified cache wire hits |
| `bench_soak_tma_parity` | 6 | 1 | 0 | 0 hot-path allocs, IPC 4.35, 3.77% TMA linearity, 202.1M soak ops (300s, 0 errors, 0 FD delta) |

## Negative controls verified (8 of 8)

1. `dns_wire_conformance.neg_txid_or_qname_spoof_accepted`: `NEG_CAUGHT`
   (`spoofed_reply_accepted`, mutant rejected with exit 31).
2. `dns_wire_conformance.neg_dnssec_mixed_or_truncated_ignored`: `NEG_CAUGHT`
   (`truncated_or_dnssec_mismatch`, dropped `TC` flag caught).
3. `compile_abi_dualtrack.neg_threaded_cares_or_abi_escape`: `NEG_CAUGHT`
   (`abi_or_threading_escape_caught`, P2996 compile-fail rejected).
4. `proactor_fd_timer_chaos.neg_fd_or_timer_leak_injected`: `NEG_CAUGHT`
   (`fd_or_timer_leak_detected`, injected FD caught with `fd_delta=1`).
5. `proactor_fd_timer_chaos.neg_stale_cqe_or_reentrant_drive_accepted`:
   `NEG_CAUGHT` (`stale_cqe_or_reentrant_accepted`, generation mutant caught).
6. `fuzz_san_miri_oom.neg_corrupted_rr_or_ub_injected`: `NEG_CAUGHT`
   (`corrupted_rr_or_ub_caught`, 2 mutants rejected under ASan/UBSan).
7. `resilience_failover_cache.neg_cache_servfail_or_slot_exhaustion`:
   `NEG_CAUGHT` (`servfail_cached_or_slot_leak`, injected SERVFAIL caught).
8. `bench_soak_tma_parity.neg_hotpath_alloc_or_regression_injected`:
   `NEG_CAUGHT` (`hotpath_allocation_detected`, C `malloc` + C++ `new` caught).

## Pillar 4 fuzzing breakdown (full mode, 60s each)

| Target | Executions | Crashes |
| :--- | ---: | ---: |
| `fuzz_wire_parse_roundtrip` | 9,358,905 | 0 |
| `fuzz_query_table_decode` | 56,833,111 | 0 |
| `fuzz_hosts_and_endpoint_parse` | 6,124,090 | 0 |
| `fuzz_tcp_stream_framing` | 8,073,094 | 0 |
| `fuzz_state_machine_ops` | 2,735,577 | 0 |

Total: `83,124,777` executions with `0` crashes.

## Pillar 6 performance and cross-language parity (full mode)

### Micro-hotpath TMA and 300s soak

- `micro_hotpath_tma` (1,000,000 ops, pinned core 0): `hotpath_allocs=0`,
  `query_table_ns_per_op=16.580`, `record_extract_ns_per_op=10.549`,
  `flush_unchanged_ns_per_op=68.815`, `pmu_cycles=214,849,321`,
  `pmu_instructions=933,756,880`, `ipc=4.3461`,
  `three_point_linearity_pct=3.773`, `branch_misses_per_op=0.002877`.
- `mixed_soak` (300s): `202,149,321` operations, `rss_delta_mib=1.805`,
  `fd_delta=0`, `errors=0`.

### Bidirectional parity vs `cares-rs`

Both repositories verified the identical 17-case `dns_golden_corpus.json`
(`89890358a37e5e6a7f86955ee9adf6bce69d4b7cd7240b89a7f88e591a79d8f5`):

- Exact field-by-field semantic matches: `16 / 17` (`0` unexpected mismatches).
- Documented upstream `c-ares` delta (`1 / 17`): `caa_empty_value_rfc8659`
  (`0 issue ""`, RDLENGTH 7). Upstream `c-ares 1.34.9` (linked by `cares` via
  vcpkg) rejects zero-length CAA values with `ARES_EBADRESP`, while
  `c-ares-main` (linked by `cares-rs` `pre-release`) parses and round-trips it.
  Both repositories parse RFC 8659 Sec 4.2 `caa_prohibition_semicolon`
  (`0 issue ";"`) identically.

| Case | Metric | cares (C++26) | cares-rs (Rust) | Speedup |
| :--- | :--- | ---: | ---: | ---: |
| `micro_hotpath_tma` | `query_table_ns_per_op` | 16.580 | 26.806 | 1.617x |
| `micro_hotpath_tma` | `record_extract_ns_per_op` | 10.549 | 14.197 | 1.346x |
| `e2e_udp_event_driven` | `throughput_qps` | 8000.390 | 8000.370 | 1.000x |
| `e2e_udp_event_driven` | `p50_us` | 3.548 | 8.000 | 2.255x |
| `e2e_udp_event_driven` | `p99_us` | 20.681 | 25.000 | 1.209x |
| `e2e_udp_event_driven` | `p999_us` | 32.436 | 51.000 | 1.572x |
| `e2e_udp_sqpoll` | `throughput_qps` | 8000.390 | 8000.370 | 1.000x |
| `e2e_udp_sqpoll` | `p50_us` | 2.031 | 9.000 | 4.431x |
| `e2e_udp_sqpoll` | `p99_us` | 2.475 | 12.000 | 4.848x |
| `e2e_udp_sqpoll` | `p999_us` | 4.351 | 35.000 | 8.044x |
| `e2e_tcp_fallback` | `throughput_qps` | 1500.370 | 1500.360 | 1.000x |
| `e2e_tcp_fallback` | `p50_us` | 3.936 | 19.000 | 4.827x |
| `e2e_tcp_fallback` | `p99_us` | 21.702 | 51.000 | 2.350x |
| `e2e_tcp_fallback` | `p999_us` | 37.447 | 85.000 | 2.270x |
