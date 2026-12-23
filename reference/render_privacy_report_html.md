# Render a Self-Contained Zero-CDN HTML Privacy & Compliance Audit Report

Generates a standalone, offline-ready HTML5 privacy and compliance
summary with embedded CSS (zero external CDN requests, fonts, or
scripts) suitable for IRB/HIPAA review packets, institutional
data-governance records, or Shiny report downloads. Displays aggregate
PII entity counts, optional \$k\$-anonymity / \$l\$-diversity /
\$t\$-closeness pass/fail gates, optional SHA-256 hash-chain audit log
verification status, and strictly redacted summaries without ever
exposing raw participant text or raw PHI.

## Usage

``` r
render_privacy_report_html(
  report,
  output_file = NULL,
  title = "airgapllm Privacy & Compliance Audit",
  reid_risk = NULL,
  t_closeness = NULL,
  audit_verification = NULL
)
```

## Arguments

- report:

  An `airgap_privacy_report`, `airgap_pii_audit`, `airgap_extraction`,
  `airgap_consensus`, `airgap_redaction_diff`, or a named list
  containing any combination of `privacy_report`, `reid_risk`,
  `t_closeness`, `audit_verification`, `manifest`, and
  `masked_previews`.

- output_file:

  Optional character scalar file path to write the standalone HTML
  report (verified via symlink-safe write confinement).

- title:

  Character scalar report heading (default
  `"airgapllm Privacy & Compliance Audit"`).

- reid_risk:

  Optional `airgap_reid_risk` object from
  [`assess_reidentification_risk()`](https://marcusharrisphd.com/airgapllm/reference/assess_reidentification_risk.md).

- t_closeness:

  Optional `airgap_t_closeness` object from
  [`assess_t_closeness()`](https://marcusharrisphd.com/airgapllm/reference/assess_t_closeness.md).

- audit_verification:

  Optional `airgap_audit_verification` object from
  [`audit_log_verify()`](https://marcusharrisphd.com/airgapllm/reference/audit_log_verify.md).

## Value

A character scalar HTML5 string of class
`c("airgap_privacy_html", "character")` (returned invisibly when
`output_file` is provided, with `attr(res, "output_file")` set to the
canonical written path).

## Examples

``` r
data("synthetic_notes", package = "airgapllm")
aud <- pii_audit_dataframe(synthetic_notes, "note_text", id_col = "note_id")
html <- render_privacy_report_html(aud)
grepl("<!DOCTYPE html>", html, fixed = TRUE)
#> [1] TRUE
```
