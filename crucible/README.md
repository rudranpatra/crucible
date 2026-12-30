# Crucible OSS Scanner

Crucible OSS is a local, offline static check for mutable third-party GitHub
Actions references. The scoped release does not claim complete workflow
security, runtime enforcement, or verification of a downstream release effect.

## Install

```sh
python -m pip install crucible-gym==0.5.5
crucible --version
```

Python support in this release is CPython 3.12 only. The package metadata
rejects other versions until they are tested for this release.

## Scan

```sh
crucible attack --target .github/workflows/ci.yml
crucible audit .
crucible attack --target .github/workflows/ci.yml --json
crucible attack --target .github/workflows/ci.yml --sarif results.sarif
```

The scanner checks GitHub Actions `uses` references in the workflow, local
composite actions, and local reusable workflows. An external action or
reusable-workflow reference is considered pinned only when its ref is a full
40-character commit SHA. Local references are resolved from the repository
root. `crucible --help` lists the CLI; `crucible --version` reports the
installed package version.

## Result semantics

- Mutable external refs are reported as findings.
- If relevant input cannot be inspected, the result is `UNSUPPORTED`, has no
  clean numeric score, and must not be treated as passing.
- A supported scan exits 0 even when it reports mutable-ref findings;
  findings are informational unless the caller applies its own policy.
- Unsupported input exits 2. Operational/argument failures exit 1.
- Malformed YAML/workflow structures, missing or escaping local references,
  cycles, unsupported remote reusable-workflow bodies, and exceeded inspection
  limits produce unsupported results.
- Limits: root workflow 2 MiB; each nested manifest 1 MiB; 512 nested files;
  depth 20; 1,000 jobs; 5,000 steps per job.
- A successful result means only that inspected references satisfy this
  pinning rule. It is not a security certification.

## Not in scope

This package does not fetch remote action or reusable-workflow source, inspect
pinned action implementation, run workflow steps, resolve dependencies, test
runtime behavior, enforce policy at GitHub, or independently observe release
or business outcomes. It does not provide a hosted Cloud service, production
Cloud, full MCP support, or agent/model security.

The private Cloud API is separate. Its current run endpoint accepts only a
built-in demo; arbitrary target paths are rejected. Cloud validation is
operator-disabled by default. Neither is part of this OSS release claim.

## License

Apache-2.0. See [LICENSE](../LICENSE).
