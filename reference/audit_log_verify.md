# Verify Cryptographic Integrity and Zero-PII Invariants of an Audit Log

Recomputes the SHA-256 hash chain from `GENESIS` through the final entry
in a JSONL audit log, verifying sequence continuity (`1..n`),
`prev_hash` links, exact `entry_hash` digests, and absence of forbidden
raw-text keys. Detects field edits, deletions, insertions, line
reordering, and truncation.

## Usage

``` r
audit_log_verify(path, strict = TRUE)
```

## Arguments

- path:

  Character scalar path to the JSONL audit log file.

- strict:

  Logical scalar; if `TRUE` (default), also verifies that all top-level
  fields belong to the strict v1.0 audit schema allowlist.

## Value

An S3 object of class `"airgap_audit_verification"` with elements
`valid`, `n_entries`, `first_invalid_seq`, `chain_head_hash`, `issues`,
and `verified_at`.

## Examples

``` r
tmp_log <- tempfile(fileext = ".jsonl")
pf <- preflight_isolation_check(endpoint = "http://127.0.0.1:11434")
audit_log_append(tmp_log, pf)
#> <airgap_audit_entry> #1 [preflight_check]
#>   Run ID:       preflight_20261218T163649Z_5e508673
#>   Timestamp:    2026-12-18T16:36:49Z
#>   Isolation:    PASS
#>   PII policy:   NA
#>   Prev hash:    GENESIS
#>   Entry hash:   sha256:70ab88a7c096cf1e00f2914e033d8ea4f81ee040fbc5b1154dcd4aaf852cc6c5
audit_log_verify(tmp_log)
#> <airgap_audit_verification> [VALID]
#>   Entries verified: 1
#>   Chain head hash:  sha256:70ab88a7c096cf1e00f2914e033d8ea4f81ee040fbc5b1154dcd4aaf852cc6c5
unlink(tmp_log)
```
