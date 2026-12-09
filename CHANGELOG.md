# Changelog

## [Unreleased]

### Changed

- The Rust backend builds on upstream [zentinel-modsec](https://github.com/zentinelproxy/zentinel-modsec) and follows ModSecurity v3 semantics instead of matching Go Coraza. Each rule runs in its own phase, matched input fields are named as v3 names them (`ARGS:q` instead of `ARGS_GET:q`), XML bodies with unquoted attributes are parse errors, and a default action may carry transformations.
- With `SecAuditEngine RelevantOnly`, the Rust backend records every transaction with a rule message not marked `noauditlog`, whatever its status, as ModSecurity v3 does. A rule leaves a message unless the last of its `log`, `nolog`, `auditlog` and `noauditlog` is `nolog` or `noauditlog`, and a chained or multi-target rule leaves one message.
- The Rust backend rejects `@validateSchema` and `SecRequestBodyInMemoryLimit` at admission, as it cannot apply them; `request_body_in_memory_limit` applies to the Go backend only. The bundled `@coraza.conf-recommended` still loads.

## [0.12.0-rc.9] - 2026-11-27

### Changed

- Release builds train profile-guided optimization on SPOE requests for AMD64, ARM64 and ARMv7. Both WAF backends are trained, with a separate CPU profile for the Go engine.

## [0.12.0-rc.8] - 2026-11-20

- The Rust engine reuses bounded transformations across rules and reduces rule-ID and libinjection keyword lookup costs.

## [0.12.0-rc.7] - 2026-11-20

- The Rust engine reduces request-time allocation for macro expansion, TX and audit bookkeeping, and whitespace and comment transformations.

## [0.12.0-rc.6] - 2026-11-20

- The Rust WAF compiles macro operands once, uses faster keyed lookups, and avoids allocating rule IDs, ignored match names, and keyword lookup strings during request evaluation.

## [0.12.0-rc.5] - 2026-11-20

- The SPOE `rules_hit` count now follows the same CRS control-rule filter as `plugin_coraza_rule_hits_total` on both backends.

## [0.12.0-rc.4] - 2026-11-19

- The Rust backend matches Go Coraza's ASCII word boundaries, XML namespace attribute classification, and parse-error reporting for malformed XML and multipart request bodies.
- Repeated Rust policy validation reuses compiled regular expressions from the last successful validation.

## [0.12.0-rc.3] - 2026-11-19

- Both backends omit unscored OWASP CRS control matches from `plugin_coraza_rule_hits_total` by default. Set `include_crs_control_rule_hits = true` to restore those counters.

## [0.12.0-rc.2] - 2026-11-19

- Rust now honors `SecRxPreFilter`, resolves transaction time variables, and follows Go's request URI normalization, literal regex braces and custom policy admission for component signatures and default actions.

- The Rust backend supports serial JSON transaction auditing to stdout or a file with `SecAuditLogParts ABFHKZ`, including status filtering, per-rule audit controls, and phase-5 completion.

## [0.12.0-rc.1] - 2026-11-19

- Choose the WAF engine with the hub plugin's `library` setting. `libcoraza_plugin.so` runs Go Coraza and remains the default. `libcoraza_rust_plugin.so` runs the Rust engine with its Rust libinjection detector. Both libraries ship for Linux amd64, arm64 and armv7.
- Both engines agreed on all 99 hub replies across 35 policies. With OWASP CRS 4.25.0, the Rust backend reduced paired median latency by 73–78% across the tested workloads. [Policy comparison and benchmarks](https://github.com/haproxy-haptic/haproxy-spoa-hub-plugin-coraza/blob/v0.12.0-rc.1/benches/backend/results/993a588.md)

## [0.11.0] - 2026-11-17

### Added

- The `rule_ids` variable names the matched rules that carry a severity, most severe first and at most 10 (for example `930130,920420`). In CRS's anomaly mode `rule_id` is the scoring rule 949110 for every request over the threshold, so `rule_ids` is what tells which rules put it there. Rule IDs only, no request content, so it can be logged like `matched_var`.
- `default_waf = false` skips compiling and validating the default WAF when every request names an application. A request without one is then denied with status 503 instead of passing uninspected.

### Changed

- The per-rule hit list handed to the hub on every evaluation is encoded without `encoding/json`, which takes about a fifth of the CPU for the ~60 rules a clean request matches with the default CRS. The payload is byte-identical.
- Applications whose effective WAF configuration is equal now share one compiled WAF, as does the default WAF when it equals an application. Effective means the lines Coraza's parser evaluates: comments, blank lines and surrounding whitespace don't count, and `directives_file` and the body limits must match. Each application keeps its own name for selection, logs and metrics. Each extra compiled CRS rule set costs about 2.1 MiB of live Go heap, so N policies that differ only in a comment now cost one rule set instead of N + 1.
- Validation compiles each set of effective directives once and reuses a clean result; directives that produce diagnostics are still validated per application, so every application's errors are reported with its own line numbers.

## [0.10.1] - 2026-10-16

### Security

- Built against upstream Coraza v3.8.1. v0.10.0 shipped Coraza v3.7.0, and the v3.8.1 bump on main was overridden by a `replace` onto a v3.7.0-based fork, so neither carried the v3.8.0/v3.8.1 fixes (GHSA-6gcq-wc29-5xf2 and GHSA-6r3q-mjv7-xr8m, both High; GHSA-5gj4-9gm7-2fx2, GHSA-g4qm-m288-5cp9, GHSA-w253-m66g-rx24, GHSA-3wr7-993q-jrff, GHSA-pc5q-qfxp-ggqv, GHSA-r3rm-qphw-hh76, GHSA-x26q-wvhg-fh4m, GHSA-3c6w-j9xm-8h2h, GHSA-rp9v-7xv3-r6g3, GHSA-prpw-wwv7-xjjr).
- The build fails when `go/go.mod` contains a `replace` directive (`make no-replace`, run by `make lint` and every CI and release build).

### Changed

- Development and releases moved to GitHub (`https://github.com/haproxy-haptic/haproxy-spoa-hub-plugin-coraza`); GitLab is a read-only mirror.

### Fixed

- Retain only the latest validation cache, release superseded WAF resources, bound concurrent rule compilation, and reserve container memory for the native host.
- A rule set Coraza rejects is not compiled again while its directives and every file it read are unchanged; the remembered rejection is returned instead. Coraza does not release a rejected WAF's compiled patterns, so each retry of the same invalid config (every validation of it, or a rule-file rewrite with unchanged content) leaked them.

## [0.10.0] - 2026-08-02

### Added

- The plugin now recompiles its own WAF when the rule files its `Include` directives name change on disk, without a hub reload. This is what makes a fetched OWASP CRS release actually take effect: the hub reloads on its **config file** changing, and a rule set delivered as separate files never changes that file — an `Include` of a glob is the same string whatever the glob matches — so a refreshed rule set would otherwise sit on disk unused until some unrelated config change happened to reload the hub.

  The watch set is derived from the directives rather than configured separately, so it is by construction the files that were compiled — every application's own `Include`s included, and `directives_file`. `Include @…` targets are skipped: they live in the binary and cannot change without a new image.

  `rule_watch_interval_ms` (default 15000, `0` disables) sets the poll interval. Polling rather than inotify: a full inotify queue drops events, and a missed event here is permanent — the files then stay as they are, so nothing fires again and the old rules are served indefinitely. Polling also coalesces a multi-file batch for free and tolerates a directory that does not exist yet.

### Security

- A change must hold still for one poll interval before it is compiled. The rule set is delivered as one write per file, so a poll can land mid-batch — and a partial rule set compiles perfectly well, which would leave the WAF running short of rules while looking healthy.

- A rule set that fails to compile leaves the running one in place. The files are written by something else and can be observed mid-batch, so "does not compile right now" is an expected transient; serving the previous rules until the next poll is strictly better than a WAF with no rules. Failures are logged and counted (`plugin_coraza_rule_reloads_total{result="failed"}`).

### Notes

- The baseline fingerprint is taken by `init` **before** it compiles the rules, not by the watcher thread on its first run. A thread-taken baseline loses every write landing between the two, and because the fingerprint then already matches the new files, nothing fires again and the stale rules are served forever. `fires_for_a_change_that_lands_before_the_thread_starts` pins this.
- The swap reuses the generation lease the hub-reload path already relies on, so it is safe for response correlation: `process` holds the state read lock for the whole call, so a swap waits for in-flight requests, and `destroyWAF` retires a handle with cached response transactions instead of closing it, leaving the last transaction to close it. A request that starts before a reload finishes against the rules it started with.
- No plugin-API change, and no configuration change is required to adopt it: an existing config whose directives `Include` a path on disk starts watching it.

## [0.9.0] - 2026-08-02

### Added

- `validate()` now compiles directives against the **files the validator was handed**, not just the embedded CRS and the local filesystem. The hub's validator passes the request's data files under the `__staged_files` config key (haproxy-spoa-hub !220), and they are layered between the embedded CRS and the OS filesystem — so an `Include /etc/haproxy/general/crs/*.conf` resolves against the ruleset about to be deployed. The validator runs in the controller pod, where that path does not exist, so before this such a config could only be validated by not checking the ruleset at all.

  Staged files live entirely in memory (`testing/fstest.MapFS` behind a path-normalising wrapper). Nothing is written to disk, which keeps temp-dir cleanup, cross-request collisions and staging-root traversal out of a path that runs on every admission. Absolute paths work because the wrapper normalises to the unrooted form `io/fs` requires, while `Glob` answers in the caller's own spelling so Coraza's diagnostics name the paths the operator wrote.

### Security

- An `Include` that matches no files is now an **error** during `validate()`, where Coraza only warns. A ruleset that never reached the pod otherwise compiles to whatever the other includes contributed and validates clean — indistinguishable from one that arrived, with the WAF running silently short of rules. A rule-count check does not catch this: `@coraza.conf-recommended` contributes rules on its own, so the count stays non-zero with the entire ruleset absent.

  Validate-only, deliberately. Admission refuses a config whose files are not all present; the runtime path keeps Coraza's warning, so a fleet already running is not taken down by an upstream that disappeared after it was admitted.

### Notes

- No plugin-API version change: the files arrive in the existing `PluginContext.config` as a `ConfigValue::Table`. The key is absent at runtime, where the files are genuinely on disk and the OS filesystem layer serves them, so `process()` is untouched.
- `coraza_validate_directives` takes an additional `staged_files_json` parameter (NULL when the request carried no data files). This is the plugin's own Rust↔Go FFI, not the plugin API, so it affects nothing outside this repository.
- The empty-glob promotion is keyed on Coraza's message text, because Coraza attaches no structured field naming the pattern — only a line number. `TestPromoteEmptyGlobs_MatchesCorazaWording` fails if an upgrade changes the wording, since a silent no-op there would return the gate to fail-open.

## [0.8.0] - 2026-07-26

### Added

- New `matched_var` SPOE variable naming the request fields rules matched on, as a comma-separated list of `VARIABLE` or `VARIABLE:KEY` names — for example `REQUEST_FILENAME,ARGS_GET:id,REQUEST_LINE`. It answers "which field tripped this rule", which is what scoping a rule exclusion needs, and it carries **names only**: unlike `data` it never contains the matched value, so it needs no `expose_matched_data` gate and is safe in an access-log field.

  A list rather than a single name because there is no single right answer: a CRS block is usually anomaly-scored, so rules of several severities matched on different variables and the interrupting rule (949110) names none of them. The reported rule's own targets lead, then the rest most-severe-first; entries are deduplicated and capped at 5.

  Rules that declare no severity are ranked LAST, not first: Coraza reports unset severity as `-1`, which is numerically below every real severity including EMERGENCY, so ordering on the raw value would put CRS's administrative and reporting rules ahead of the actual attack rule and let them consume the entry cap.

  Only request-derived variables are reported, via an allowlist (`ARGS*`, `REQUEST_*`, `QUERY_STRING`, `PATH_INFO`, `FILES*`, `MULTIPART*`, `XML`, `JSON`). Without it the field reads `UNKNOWN` or `TX:inbound_anomaly_score_threshold`, because CRS's administrative and scoring rules match before the attack rule does — the allowlist also makes the field meaningful by construction, since everything it can name is a request input.

## [0.7.0] - 2026-07-19

### Added

- Per-matched-rule metrics: `rule_hits_total{phase, rule_id, severity, app}` counts every rule that fired on each evaluation — including rules on traffic that was ultimately allowed, which is the signal detect-mode tuning needs (`denials_total` only ever names the single interrupting rule). Severity is labeled with the standard ModSecurity names; rules that declare no severity (CRS administrative/reporting rules, reported as -1 by Coraza) are labeled `none`. The matched-rule list crosses the FFI as a compact JSON array in the new `coraza_result_t.matched_rules` field (heap-allocated, freed by the plugin alongside `data`). Series cardinality is bounded by (#distinct matched rules) x (#apps) x (2 phases) — severity is a dependent label of rule_id and does not multiply the product. A payload the plugin cannot decode increments `rule_hits_decode_errors_total{app}` so an FFI contract break is visible above debug logs.

## [0.6.0] - 2026-07-18

### Added

- Request messages support explicit `body-mode=none|buffered` and require
  `body-complete=true` for buffered inspection, preventing accidental WAF
  decisions over truncated request bodies.
- Bounded response-correlation storage through `max_cached_transactions`,
  with generation leases, synchronous expired-entry reclamation under
  pressure, and fail-closed admission when the cap is exhausted.
- Payload-safe observability controls: rule-match logging is disabled by
  default, matched data can be omitted, hashed, or sanitized and truncated,
  and HAProxy matched-data exposure is separately opt-in.

### Changed

- WAF generations are plugin-instance-owned, compiled completely before an
  atomic swap, and retired only after cached transactions from that generation
  finish. Failed or repeated reloads no longer leak handles or disturb the
  serving policy.
- Unknown application names now fail closed instead of falling back to the
  default WAF. Named applications inherit effective top-level body limits and
  directive files for fields they do not override.
- Response detect-only evaluation is synchronous inside the hub's bounded
  plugin execution permit; it no longer creates unbounded background
  goroutines.
- Transaction identifiers include a process-wide sequence, avoiding response
  cache collisions across SPOP connections and HAProxy processes.
- The standalone default enables `SecRxPreFilter` through the public runtime
  directive and places `SecRuleEngine On` after the recommended configuration
  so enforcement is not reset to detection-only.
- Development and release workflows are available through Make targets; Go
  tests run with the race detector and stable Coraza build tags.

### Fixed

- Coraza `drop` and unknown disruptive actions now fail closed even when no HTTP status is attached.
- Missing request `body-mode` defaults to header-only inspection, and request-triggerable parse failures stay at debug log level to prevent partial-body bypasses and log amplification.
- Request/response body processing errors and cache exhaustion fail closed with
  explicit engine status codes; detect-only cannot coerce engine failures into
  allows.
- Interior null bytes, oversized FFI lengths, malformed validator output, and
  partial application-generation failures are rejected without memory-unsafe
  fallback behavior.
- Request-derived matched data and panic payloads are no longer logged or
  returned by default.

## [0.5.0] - 2026-05-15

### Added

- **Prometheus metrics** via the `haproxy-spoa-hub` v0.6.0 plugin-API v2 vtable. The plugin emits counters / histograms through the hub's `/metrics` endpoint; all names appear under the `plugin_coraza_` prefix the hub adds. Requires hub v0.6.0+ for the dispatcher to install the recorder; the plugin loads on v0.5.x hubs too but emissions become silent no-ops.
- Metric set:

  | metric                         | kind      | labels                          |
  |--------------------------------|-----------|---------------------------------|
  | `evaluations_total`            | counter   | `phase`, `action`, `app`        |
  | `evaluation_duration_seconds`  | histogram | `phase`, `app`                  |
  | `denials_total`                | counter   | `phase`, `rule_id`, `app`       |

  `phase` ∈ `{request, response}`; `action` is whatever the Coraza WAF returned (`allow` / `deny` / `detect`, etc.); `app` is the per-application name from `app_name` arg (empty string on the response path where the FFI looks up app by tx_id). `denials_total` is emitted only when `action="deny"` — separate counter so "which rules are blocking traffic" is a single PromQL query without a join.

### Changed

- Plugin-API dep bumped `^0.5` → `^0.6` to pick up the `MetricRecorder` helper and `metrics_static` macro arm. Vtable change is append-only, so v0.5.0 .so files still load on v0.5.x hubs (metrics silent there); see hub v0.6.0 CHANGELOG.

## [0.4.2] - 2026-05-05

### Fixed

- `validate()` now uses `PluginConfig::from_context(context)` and
  iterates the typed `config.applications: Vec<AppConfig>` instead of
  walking the raw `PluginContext` with its own assumptions about shape.
  v0.4.1 had two parallel parsers: `init()` went through `from_context`
  (read `applications` as a TOML table keyed by app name), while
  `validate()` had its own helper `validate_applications` that read
  `applications` as a TOML array. This drift caused validator-sidecar
  passes to silently skip per-application directive validation in
  HAPTIC's chart rendering (where `applications` is rendered as a
  table), letting broken Coraza directives slip past admission and only
  fail at HAProxy reload time. Routing both code paths through
  `from_context` collapses the two schemas into one source of truth.

### Changed

- Plugin authors writing `validate()` overrides should no longer do
  structural validation of `PluginContext` fields against the schema
  declared by `config_schema()`. The hub
  (`haproxy-spoa-hub` v0.5.2+) now schema-checks the `PluginContext`
  centrally — at load time AND on every validator-socket dispatch —
  before calling `validate()`. Plugins can rely on `from_context()`
  succeeding and only need to do *semantic* validation (e.g. compiling
  SecLang directives). See the `define_plugin!` docstring in
  haproxy-spoa-hub-plugin-api for the full contract.

### Tests

- Existing `invalid_application_directives_yield_prefixed_error` was
  rewritten against the canonical table-keyed-by-name `applications`
  schema (the one `from_context` and `config_schema` agree on), to
  prevent regressing back to the array shape.
- New `multiple_applications_each_validated_with_own_name_prefix` pins
  per-app prefix isolation: with two apps each carrying broken
  directives, every diagnostic is prefixed with the right app name and
  no diagnostics leak between apps.

## [0.4.1] - 2026-05-05

### Fixed

- WAF handle and config now actually swap on every `init()`, not just the first. The plugin previously stored both in `OnceLock`, so the second `init()` (e.g. after a `haproxy-spoa-hub` SIGHUP / file-watch reload) silently dropped the new handle and kept serving requests against the first init's WAF — which the first `Drop` had already freed. Every post-reload request hit the Go-side WAF-engine-error path and came back as `action="deny", rule_id=0`, masquerading a default-deny as a rule decision. State now lives in a single `OnceLock<RwLock<State>>`; `init()` swaps both fields and frees the previous handle in one critical section, and `process()` holds the read lock across the FFI call so a parallel reload waits for in-flight requests to drain before swapping. Surfaced via downstream HAPTIC's per-Ingress `nginx.ingress.kubernetes.io/modsecurity-snippet` integration.

## [0.4.0] - 2026-05-04

### Changed

- **BREAKING**: Bumped `haproxy-spoa-hub-plugin-api` dependency to `0.5` (the hand-rolled `#[repr(C)]` vtable migration). This plugin's `.so` will only load on `haproxy-spoa-hub` v0.5.0 or newer. Older hubs reject the load with a "missing required symbol 'get_plugin_vtable'" error since the entry-symbol naming changed. Plugin source code is unchanged — the `define_plugin!` macro absorbed the FFI shape difference.
- Dropped the direct `abi_stable = "0.11"` dependency. Plugin-api re-exports the abi_stable types this crate uses (`RString`, `RVec`, `RHashMap`, etc.); no direct dep is required.

## [0.3.0] - 2026-05-03

### Added

- `validate()` override on the `SpoePlugin` trait (plugin-api v0.3+).
  The plugin now compiles the operator-supplied SecLang `directives`
  string (and every `applications[].directives` entry) via
  `coraza.NewWAF(WithDirectives(...))`, capturing the parser's
  structured `Warn()`/`Error()` events and returning them as
  `Vec<Diagnostic>` with the line numbers Coraza emits via
  `Int("line", N)`. Per-application diagnostics are prefixed with
  `application '<name>': ` so operators can identify which Ingress's
  modsecurity-snippet is broken when several apps load in the same
  plugin instance. Used by HAPTIC's validator-sidecar mode (hub's
  `--validate-socket`) to reject Ingress changes carrying broken
  Coraza directives at admission time, with line numbers highlighted
  in the webhook response. Spec at `specs/003-validate-override/`.
- One new exported FFI symbol `coraza_validate_directives` returning a
  JSON-encoded `[{severity,line,message},...]` slice. Caller MUST free
  via `coraza_free_string`. Internal to the crate's Rust+Go co-build.

### Changed

- Bumped `haproxy-spoa-hub-plugin-api` dependency from `0.2` to `0.3`
  (additive trait method `validate()` with default empty-vec impl;
  pre-v0.3 plugins continue to build).
- Added `serde` and `serde_json` as runtime dependencies (used by
  `validate()` to deserialise the JSON-encoded diagnostics returned
  from the Go side).

## [0.2.0] - 2026-05-03

### Added

- Per-message `detect-only` override on the request-side `check-request`
  message. When `detect-only=true` is set on the SPOE message, the WAF
  evaluates rules normally but coerces the verdict to `action=allow` while
  keeping `rule_id`, `anomaly_score`, `rules_hit`, and `data` populated;
  the metric increment is reclassified from `metricsBlocked` to
  `metricsAllowed`. Mirrors the existing response-side override of the
  same name. Spec at `specs/002-detect-only-request/`.

### Changed

- The C ABI of `coraza_process_request` gains one trailing `c_int
  detect_only` parameter. The FFI is private to this crate's build
  (Rust and Go are co-built) so this is not an externally observable ABI
  change.

### Fixed

- Metrics: CRS anomaly-scoring blocks (rules 949110/949111 inbound,
  959100/959101 outbound) are now correctly counted as `metricsBlocked`
  instead of `metricsAllowed`. The previous code keyed off the local
  `interrupted` boolean, which is set only by the Coraza interruption
  path; the CRS anomaly-scoring branch in `buildResult` populates the
  result with `actionDeny` and `status=403` without setting
  `interrupted`. The new condition uses `result.status != 0` as the
  canonical deny indicator, capturing both branches. Operators
  monitoring these counters will see `metricsBlocked` increase and
  `metricsAllowed` decrease for traffic that triggers CRS anomaly
  thresholds.
- Transaction cache: blocked requests (including the CRS anomaly path
  above) no longer cache the transaction for the response phase. Under
  the previous condition, CRS-anomaly-blocked transactions were cached
  even though the request was denied and no response phase would run,
  leaking the cached transaction until TTL eviction.

## [0.1.1] - 2026-04-28

### Added

- Release artifacts (plugin `.so` files) published to the GitLab Generic
  Package Registry under `packages/generic/coraza/<tag>/` with stable URLs
- Per-file `<artifact>.sha256` sidecars and a combined `SHA256SUMS` for
  batch verification with `sha256sum -c SHA256SUMS`
- Cosign keyless signatures (`<artifact>.cosign.bundle`) for every release
  artifact, signed via the GitLab OIDC id token (Sigstore Fulcio + Rekor)
- `make verify-release VERSION=vX.Y.Z` target plus `scripts/verify-release.sh`
  for end-to-end consumer verification (downloads `SHA256SUMS`, checks all
  hashes, runs `cosign verify-blob` against the project's tag identity)
- Unsigned SLSA v0.2 provenance metadata emitted next to build artifacts
  via `RUNNER_GENERATE_ARTIFACTS_METADATA` (free SLSA-L1)

### Changed

- Release builds now use `cargo auditable build --release`, embedding a
  compressed `Cargo.lock`-equivalent in every binary so SBOM tools can
  enumerate Rust dependencies without source access

## [0.1.0] - 2026-04-12

### Added

- Initial release of the Coraza WAF plugin for haproxy-spoa-hub
- HTTP request inspection against OWASP CRS v4 rulesets
- Response-phase inspection with detect-only async mode
- Embedded CRS v4 with filesystem override via mergefs
- Multi-application WAF configuration support
- Lightweight WAF metrics (blocked/allowed counts, rule matches, errors)
- CRS anomaly scoring detection (rules 949110/949111)
- Transaction caching with configurable TTL for request-response correlation
- Go c-archive statically linked into Rust cdylib
- Cross-compilation support for amd64, arm64, armv7
- E2E test suite with docker-compose
- Criterion benchmarks for request evaluation latency
