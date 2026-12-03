# Changelog

## Unreleased

### Phase 1.1 candidate policy shadowing

- Added owner-controlled candidate shadowing with audited deterministic
  evaluations alongside the effective policy.
- Added bounded shadow reports by policy, tool, or agent, with JSON and CSV
  exports and operator access checks.
- Added reviewed promotion with an audit reason for previously shadowed
  policy digests, with additive SQLite migration `0003`.
- Documented the [operator workflow, API and recovery](docs/shadow-policy.md).

### Phase 1.0 storage foundations

- Added transaction-scoped SQLite repositories and a fixed, server-owned
  default tenant. Domain primary, unique and foreign keys carry tenant scope.
- Added atomic migrations `0001` and `0002` with row and checksum
  verification, historical audit continuity, and verified backup recovery.
- Added a sensitive column registry and tests for duplicate retries,
  budget races, commit faults, lease rollover and upgraded backup restores.
- Added same-runner gateway p95 regression checks and strict nightly and
  pre-release benchmarks using the candidate container image.
- Documented the [upgrade and recovery procedure](docs/storage-migrations.md).
