# Full CRS latency on upstream zentinel-modsec

The Rust backend now builds on upstream zentinel-modsec and follows ModSecurity v3 semantics, so it no longer aims for identical decisions with Go. All correctness probes returned the same action, status, rule ID, anomaly score and rule count on both backends. The only differences were matched field names, which Rust reports as v3 does (`ARGS:label` instead of `ARGS_POST:label`). [Raw timings, probes, process memory and artifact hashes](fea5c8b.json)

| Workload | p50 µs Go / Rust | p95 µs Go / Rust | p99 µs Go / Rust | Process CPU µs Go / Rust | Paired p50 change |
|---|---:|---:|---:|---:|---:|
| GET | 649.68 / 141.03 | 835.72 / 161.84 | 1343.75 / 179.24 | 723.03 / 142.71 | -78.28% |
| Form POST | 686.77 / 151.12 | 893.52 / 170.38 | 1464.33 / 189.21 | 782.81 / 152.25 | -78.01% |
| JSON POST | 737.45 / 157.13 | 937.81 / 178.94 | 1578.73 / 207.56 | 834.43 / 158.39 | -78.63% |
| GET and correlated response | 810.71 / 219.93 | 1009.38 / 253.33 | 1629.98 / 283.21 | 908.35 / 218.88 | -72.82% |

Each workload used 12 alternating pairs of 300 transactions per backend after warmup, over a persistent Unix socket to the release SPOA hub v0.13.0. Both libraries loaded OWASP CRS 4.25.0 on an AMD Ryzen 7 5700X3D, with hub processes on CPUs 5 and 6 and the client on CPU 2. Absolute latencies for both backends are about half those of the [previous run](993a588.md), which shared the host with other test jobs. Values are medians of batch statistics. The paired p50 change compares adjacent batches. After the GET workload the Go hub peaked at 85 MiB resident memory and the Rust hub at 42 MiB.

Both release libraries were built from plugin commit `fea5c8b601249460cd95bdd0a6f46cddc0e19518`. Go used Coraza v3.8.1 with multiphase evaluation enabled, built with Go 1.26.10. Rust used upstream zentinel-modsec `a861ca09b03583bd17491a9c343e26277337be71`. The hub binary is the release asset with its ELF interpreter rewritten to run on NixOS; the release asset hash is `8654587cfc720a157cb419c588a9c192a9ea8a314763282405d7204b263821ae`. [Engine source](https://github.com/zentinelproxy/zentinel-modsec/tree/a861ca09b03583bd17491a9c343e26277337be71)
