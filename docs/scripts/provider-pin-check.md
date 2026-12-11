# Provider Pin Check Script

This document describes the script that enforces the provider pin policy of the Terraform modules monorepo: providers are pinned to versions published before 2026-12-05 until the owner lifts the pin (HashiCorp advisory HCSEC-2026-64, owner decision of 2026-12-11).

## Overview

The `provider-pin-check` script (`scripts/provider-pin-check`) reads the `.tf` files and `.terraform.lock.hcl` files of the repository and compares them with `scripts/provider-pin-check/provider-checksums.json`, a committed table of the registry publish time and the official `SHA256SUMS` entries of every pinned provider version. The check runs offline.

## Rules

- An example directory (`<module>/examples/<name>`) is a root. Every provider it uses is declared in `required_providers` with an exact `= X.Y.Z` constraint, and the directory has a `.terraform.lock.hcl`.
- A lock file records the pinned version, a version published before the cutoff in the table, only `zh:` hashes that appear in the official checksums for that version, a `zh:` hash for `linux_amd64`, `linux_arm64`, `darwin_arm64` and `darwin_amd64`, and at least four `h1:` hashes (the `h1:` values are counted, not verified).
- A module (any other directory with `.tf` files) keeps its range and has an upper bound `<= X.Y.Z` that does not exceed the highest pin of the examples of that module (a nested module uses the examples of its nearest ancestor module).
- A provider that a resource, data source or provider block uses must be declared; `.tf.json` files are an error because the guard reads HCL only; a scan that finds no example roots is an error.
- `tests/opa/test-fixture` is not scanned: it holds deliberately non-compliant modules that the OPA tests read as text.

## Usage

```bash
make provider-pin-check     # offline check
make provider-pin-refresh   # online: rebuild provider-checksums.json from the lock files (the cutoff is read from the existing table)
```

The tests (`scripts/provider-pin-check/main_test.go`) run in `make go-unit-test` through a coverage group in `monorepo-config.json`, including a test that holds the real repository to the policy.

## Command Line Options

- `-root`: repository root to scan (default `.`)
- `-table`: checksum table, relative to `-root` unless absolute
- `-refresh`: rebuild the checksum table from the lock files (online, HTTPS only)
- `-timeout`: per-request timeout for `-refresh`

Exit status: `0` when the policy holds or the table was refreshed, `1` on a violation or an error, `2` on a command-line syntax error.
