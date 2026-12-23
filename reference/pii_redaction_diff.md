# Build Visual Span-Level PII Redaction Diff with HTML-Escaped Highlights

Compares original input text against deterministic pre-inference
redaction or keyed pseudonymization, returning structured span-level
replacements together with strictly HTML-escaped highlighted markup
(`original_html` and `redacted_html`) suitable for interactive audit
review in Shiny or Quarto dashboards. Every untrusted character in the
source text and replacement tokens is HTML-entity escaped (`&`, `<`,
`>`, `"`, `'`) prior to tag wrapping, eliminating cross-site scripting
(XSS) injection risks.

## Usage

``` r
pii_redaction_diff(
  text,
  config = pii_config(),
  policy = c("redact", "pseudonymize"),
  key = NULL
)
```

## Arguments

- text:

  Character vector of input documents.

- config:

  An
  [`pii_config()`](https://marcusharrisphd.com/airgapllm/reference/pii_config.md)
  configuration object.

- policy:

  Character scalar privacy mode: `"redact"` (default) or
  `"pseudonymize"`.

- key:

  Optional secret key for `policy = "pseudonymize"`. When `NULL` under
  `"pseudonymize"`, an ephemeral session key is generated via
  [`pii_vault_key()`](https://marcusharrisphd.com/airgapllm/reference/pii_vault_key.md).

## Value

An S3 object of class `"airgap_redaction_diff"` containing:

- `policy`, `n_documents`, `total_spans`

- `documents`: tibble with `doc_id`, `n_spans`, `redacted_text`,
  `original_html`, and `redacted_html`

- `spans`: tibble with `doc_id`, `entity_type`, `start`, `end`,
  `original`, and `replacement`

- `report`: aggregate-only `airgap_privacy_report` (zero raw PII)

- `vault`: `airgap_pii_vault` when `policy = "pseudonymize"`, else
  `NULL`

## Examples

``` r
diff_obj <- pii_redaction_diff(
  "Dr. Jane Doe emailed jane@clinic.org about SSN 123-45-6789."
)
diff_obj
#> <airgap_redaction_diff> [policy=redact; aggregate summary, zero raw PII printed]
#>   Documents:   1
#>   Total spans: 3
#>     - email: 1
#>     - person_name: 1
#>     - ssn: 1
diff_obj$documents$redacted_text
#> [1] "[REDACTED_PERSON_NAME] emailed [REDACTED_EMAIL] about SSN [REDACTED_SSN]."
```
