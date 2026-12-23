# Build the Interactive Air-Gap Privacy & IRB Studio Shiny Application

Constructs a `shiny.appobj` providing an interactive `bslib` workbench
for exploring live PII scanning and redaction diffs, auditing cohort
\$k\$-anonymity / \$l\$-diversity / \$t\$-closeness gates, sizing local
GPU VRAM and hardened air-gapped Docker / Apptainer container recipes,
and executing offline mock extractions with hash-chained audit
verification and HTML/IRB report downloads. Requires the optional
suggested packages `shiny` and `bslib`.

## Usage

``` r
airgapllm_app()
```

## Value

A `"shiny.appobj"` object suitable for
[`shiny::runApp()`](https://rdrr.io/pkg/shiny/man/runApp.html) or
programmatic inspection without blocking.

## Examples

``` r
if (requireNamespace("shiny", quietly = TRUE) &&
    requireNamespace("bslib", quietly = TRUE)) {
  app <- airgapllm_app()
  inherits(app, "shiny.appobj")
}
#> [1] TRUE
```
