# Changelog

All notable changes to Crucible follow [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
Versions follow [Semantic Versioning](https://semver.org/).

---

## [Unreleased]

## [0.5.5] - 2026-12-30

### Fixed
- `--publish-cloud` was dead on arrival: `CrucibleCloudSink.publish` read
  `result.recovery_time_ms`, a field `AttackResult` never had, so every
  publish raised `AttributeError` — swallowed by the runner's per-attack
  guard, so scans "succeeded" while nothing uploaded. `AttackResult` now
  carries `recovery_time_ms` (defaults to `None`; no local agent measures it
  yet). `crucible attack --publish-cloud` also now exits non-zero and prints
  an error listing how many attack results failed to upload, instead of
  exiting 0 on total upload failure.
- `action.yml` bumped its pinned `crucible-gym` from `0.4.2` to `0.5.4`
  (current stable) — the Action was running a known-stale release with a
  full local adversarial engine long after 0.5.0 moved that engine to Cloud.
  The attack subprocess launch is now also given an allowlisted environment
  (`PATH`/`HOME`/`LANG`-family/`TMPDIR` plus the CI values crucible itself
  reads) instead of the step's full inherited environment, so other
  job-level secrets can't leak into it.

### Added
- **`crucible validate` is back** — `/v1/validate` now exists on Crucible
  Cloud, so `crucible validate threatmodel.json --engine cloud` runs the
  real `ThreatPlanner`/`ThreatValidator` engine when its operator enables it
  (Cloud-only, same
  explicit `--engine cloud` requirement as `attack`/`audit`/`compare`).
  The endpoint is disabled by default and is not a hosted public capability.

### Added
- Recursively inspect repository-local composite actions and reusable
  workflows for mutable third-party Action references.
- Bound workflow and nested-manifest size, nesting depth, file count, job
  count, and step count. Inspection errors and unsupported structures produce
  `UNSUPPORTED`, not a clean score.

### Fixed
- Treat malformed root workflow structures as unsupported instead of
  raising during local analysis.
- Validate QRA mutation paths before applying mutations.
- Make `crucible --version` report the installed package version.

### Scope
- This release is the local static reference-pin scanner only. It does not
  execute workflows, inspect remote Action implementations, provide runtime
  enforcement, or verify downstream release outcomes.

## [0.5.4] - 2026-09-23

## [0.5.3] — Machine-readable JSON output

### Fixed
- `crucible attack --json` now emits only JSON on stdout, allowing the Cloud
  uploader to consume the result reliably.

## [0.5.2] — Release metadata and documentation cleanup

### Changed
- Bumped the package version after the 0.5.1 PyPI release.
- Kept internal OSS/Cloud planning documentation in the private
  `crucible-cloud` repository.

## [0.5.1] — 0.5.0 launch polish

### Fixed
- `crucible attack` with no `--attacks` no longer runs the `supply_chain` and
  `supply_chain_basic` aliases twice in local mode.
- `crucible audit` help text and examples now match what the local basic
  engine actually does (supply-chain audit; dependency/env are cloud-only).

## [0.5.0] — OSS/Cloud engine split

`0.4.2` is the last release with a full adversarial engine running entirely
offline. From `0.5.0`, `crucible-gym` ships a thin client: a basic local
engine for zero-signup use, and a full engine reachable only through
Crucible Cloud. This is a deliberate architecture change, not a bug — see
the project's internal architecture records for the full rationale and migration plan.

### Changed — read this before upgrading from 0.4.x
- **Local mode is now basic, not full.** `crucible attack`/`crucible audit`
  without `--engine cloud` run one static check (unpinned GitHub Actions
  references) instead of the previous 6-agent engine. Scoring is a simple
  flat deduction, not the prior resilience formula — scores from 0.4.x and
  0.5.0 local mode are **not comparable**.
- **`--engine cloud` unlocks the full engine** (all 6 attack types, real
  resilience scoring) on `attack`, `audit`, `compare`, and `badge`.
  Requires `CRUCIBLE_CLOUD_URL` and `CRUCIBLE_API_KEY` — Crucible Cloud is
  not yet deployed anywhere public, so this currently means self-hosting
  `crucible-cloud`.
- `crucible attack`'s per-attack cloud-ingestion flag is renamed
  `--publish-cloud` (`--cloud` still works as a deprecated alias). This is
  a different feature from `--engine cloud`: `--publish-cloud` decides
  whether results are *also* streamed to Cloud's ingest API for historical
  tracking, regardless of which engine ran the attack.

### Removed
- **`crucible validate`** — its threat-planning/validation engine
  (`ThreatPlanner`/`ThreatValidator`) moved to Cloud, which does not yet
  expose an endpoint for it. Returned in `[Unreleased]` above once
  `/v1/validate` was built.
- **`crucible trend`, `replay`, `patterns`, `evolution`, `serve`** — all
  depended on trace persistence and evolutionary scoring
  (`memory.trace_memory`, `scoring.darwin_scorer`) that moved to Cloud with
  no CLI-callable equivalent yet. Shipping subcommands that always fail
  was worse than removing them; they return once Cloud exposes the
  matching endpoints.

### Fixed
- `action.yml` (the published GitHub Action) pinned `pip install
  crucible-gym --quiet` unpinned. Every repo using
  `uses: rudranpatra/crucible@...` would have silently downgraded to
  0.5.0's basic local engine on next run, with `fail-below` gates
  evaluated against a completely different scoring formula with no
  warning. Pinned to `crucible-gym==0.4.2` until the Action is deliberately
  upgraded with its own version bump and changelog note.

### Migration notes
- If you depend on the full local engine or any of the removed commands,
  **stay on `0.4.2`** (`pip install crucible-gym==0.4.2`) until Cloud
  ships the missing endpoints, or self-host `crucible-cloud` and use
  `--engine cloud`.
- `threats/schema.py`, `threats/importer.py`, all `integrations/*`
  parsers, and `dashboard/terminal.py` are unchanged and still fully
  local/offline.

## [0.4.2] — 2026-08-15

### Added
- `crucible compare --github-comment` — posts a PR comment that leads with
  whether the change made the pipeline *weaker*, not just the absolute
  score: "🔥 Security Regression Detected" / "✅ Security Improved" / "🛡️
  Security Check Passed", with specific `CRU0XX`-tagged checks that
  regressed or were verified fixed
- `GitHubCommenter.post_compare_comment()` — reuses the same comment marker
  as `post_pr_comment()` so a PR gets one canonical Crucible comment
  regardless of which command posted it

### Fixed
- Both PR comment footers linked to the wrong repo (`crucible-ci/crucible`
  instead of `rudranpatra/crucible`)

---

## [0.4.1] — 2026-08-12

### Fixed
- `crucible.__version__` was stuck at `0.1.0` while `pyproject.toml` had advanced to `0.4.0` — the published `0.4.0` PyPI package carries this stale value, so it can't be corrected in place; this release supersedes it

### Added
- `crucible_version` stamped on every `crucible attack` result dict / `--json` output — lets any downstream consumer (e.g. a regression-tracking service) tell an engine upgrade apart from an actual pipeline regression

---

## [0.3.0] — 2026-06-25

### Added
- **GitLab CI parser** (`crucible/integrations/gitlab/parser.py`) — parses `.gitlab-ci.yml` files into the same target format as the GitHub Actions parser; all 6 agents work against GitLab pipelines unchanged
  - Extracts jobs, scripts, global/job-level variables, dependency file references, network calls
  - Detects supply chain risks: untagged/floating Docker images, missing global variables block
  - `crucible audit .` now auto-discovers `.gitlab-ci.yml` alongside GitHub Actions workflows
- **SARIF export** (`crucible/integrations/github/sarif.py`) — converts Crucible findings to SARIF 2.1.0 format for GitHub Code Scanning
  - `crucible attack --sarif results.sarif` and `crucible audit --sarif results.sarif`
  - Maps attack types to SARIF rule IDs (CRU001–CRU050), severity levels, and rule metadata
  - Compatible with `github/codeql-action/upload-sarif` — findings appear in GitHub Security tab
- **GitHub Action** (`action.yml`) — `uses: rudranpatra/crucible@v0.3.0`
  - Inputs: `target`, `attacks`, `sarif-output`, `github-comment`, `fail-below` (quality gate)
  - Outputs: `resilience-score`, `grade`, `trace-id`, `regression`
  - Auto-uploads SARIF to GitHub Security tab via `codeql-action/upload-sarif`
- `SupplyChainAgent` now handles `unpinned_image` finding type (from GitLab CI parser)
- `runner.py` returns `failure_points` in result dict (was only stored in trace)
- `runner.py` auto-detects `.gitlab-ci.yml` files in `_parse_target`
- 21 new tests (124 total, was 103): GitLab parser (9), SARIF export (10), agent-GitLab compatibility (3), SupplyChainAgent `null` source_file guard (1)

### Fixed
- `SupplyChainAgent` crashed with `TypeError` when `source_file` is `None` (GitLab demo targets)

---

## [0.2.0] — 2026-06-25

### Added
- **Real subprocess execution for all 5 non-static agents** — no more arithmetic or probability; every agent runs actual OS processes:
  - `TimingAgent`: `sleep {delay_s} && ({run_cmd})` via `asyncio.create_subprocess_shell`
  - `EnvCorruptionAgent`: Python probe script written to tempfile, executed with corrupted `os.environ`
  - `StepReorderAgent`: step commands executed in mutated order in `tempfile.TemporaryDirectory`; file-dependency failures are real
  - `NetworkChaosAgent`: real `curl` probes — 1ms timeout (latency spike), NXDOMAIN hostname (DNS flap), port 65535 (connection reset), `--range 0-50` (truncated response)
  - `DependencyDriftAgent`: `pip3 install --dry-run --no-cache-dir` on mutated `requirements.txt`; nonexistent versions fail at the resolver
- `BaseAdversarialAgent._run_command(cmd, env, cwd, timeout)` — shared async subprocess executor; returns `(returncode, stdout, stderr)`; `rc=-1` = timeout, `rc=-2` = launch error
- `AttackResult.raw_output` — actual stdout+stderr from subprocess (was `None` for all agents in v0.1)
- `AttackResult.mutation_applied['mode']` — `'real'` (from parsed workflow `run:` block) or `'demo'` (canonical fallback)
- `AttackResult.mutation_applied['exit_code']` — integer returncode from subprocess
- `crucible audit .` — new focused supply-chain + dependency + env audit; auto-discovers workflow files; recommended first command
- `crucible compare <ref1> <ref2>` — resilience regression between two git refs; uses `git show ref:path` (no working-tree mutation); diffs scores and failure points
- `crucible trend` — score history from stored traces with ASCII bar chart and overall direction
- `core/file_lock.py` — `FileLock` extracted from duplicate `_FileLock` in `trace_memory.py` and `darwin_scorer.py`
- 7 new tests (102 total, was 95): real-workflow execution for all 6 agents, `attack_type` stamp assertion, full 6-agent run against parsed YAML

### Changed
- All agents now stamp `attack_type` on every `AttackResult` (was missing on some paths)
- `ShadowAgent.winning_perturbation_configs` changed from `List + [-5:]` slice to `deque(maxlen=5)`
- `SupplyChainAgent` reads the source YAML file once per attack cycle (was re-reading per mutation)
- `pyproject.toml` build backend fixed: `setuptools.backends.legacy:build` → `setuptools.build_meta` (required for setuptools 68.x)
- `pyproject.toml` readme now points to `crucible/README.md` (full reference docs on PyPI)
- README rewritten: leads with `pip install crucible-gym && crucible audit .`; all commands use `crucible` binary; "not a scanner" framing; 6-agent table with "how it's real" column

### Removed
- Probabilistic simulation in TimingAgent, EnvCorruptionAgent, StepReorderAgent, NetworkChaosAgent, DependencyDriftAgent — replaced with real subprocess execution

### Fixed
- `pip install crucible-gym` was broken on setuptools 68.x (`ModuleNotFoundError: No module named 'setuptools.backends'`)

---

## [0.1.0] — 2026-05-01

### Added
- Parallel agent execution via `asyncio.gather` — all attack types run concurrently
- Per-agent timeout enforcement (default 30 s, configurable via `agent_timeout=`)
- Structured logging throughout (`logging` module, replaces bare `print()` in engine/runner/server)
- API key authentication for the web dashboard (`CRUCIBLE_API_KEY` env var)
- `pip-audit` job in CI — automated CVE scanning on every push
- Blocking `mypy` type-check job in CI
- CONTRIBUTING.md, CODE_OF_CONDUCT.md, GitHub issue/PR templates

### Added
- Initial release: adversarial CI/CD pipeline testing engine
- Six attack types: `timing`, `env`, `reorder`, `network`, `dependency`, `supply_chain`
- Resilience scoring (0–100, grades A–F) with four weighted components
- Evolutionary mechanics: fitness tracking, shadow agents, species extinction
- Replayable trace files (`.crucible` JSON format)
- GitHub Actions integration: PR comments, SVG badge generation
- Playwright test file parser
- Rich terminal UI and FastAPI web dashboard
- `--seed` flag for deterministic replay
- 93 passing tests across all modules
- Apache 2.0 license
