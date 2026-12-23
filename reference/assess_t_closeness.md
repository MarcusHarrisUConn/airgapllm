# Assess t-Closeness Distributional Privacy Risk (Earth Mover's Distance)

Completes the classical \$k\$-anonymity / \$l\$-diversity /
\$t\$-closeness privacy triad by measuring the distributional distance
between a sensitive outcome attribute inside each quasi-identifier
equivalence class and the global cohort distribution. Uses exact
range-normalized 1-Wasserstein Earth Mover's Distance for
numeric/integer sensitive attributes and exact Total Variation Distance
(`0.5 * sum(|P - Q|)`) for categorical/logical sensitive attributes.
Equivalence class diagnostics use opaque integer class IDs and summary
statistics only, never exposing raw participant values.

## Usage

``` r
assess_t_closeness(
  data,
  quasi_identifiers,
  sensitive_col,
  t_threshold = 0.2,
  include_na = TRUE
)
```

## Arguments

- data:

  A data frame or tibble to audit.

- quasi_identifiers:

  Character vector of one or more quasi-identifier column names in
  `data`.

- sensitive_col:

  Character scalar name of the sensitive attribute column in `data`
  (must not overlap with `quasi_identifiers`).

- t_threshold:

  Finite numeric scalar maximum allowable Earth Mover's Distance in
  `(0, 1]` (default `0.2`).

- include_na:

  Logical scalar; if `TRUE` (default), `NA` values in
  `quasi_identifiers` form their own equivalence category. If `FALSE`,
  rows with `NA` in any quasi-identifier are excluded from grouping and
  conservatively flagged as violating (fail-closed).

## Value

An S3 object of class `"airgap_t_closeness"` containing:

- `n_rows`, `n_rows_evaluated`, `n_rows_excluded_na`, `n_classes`

- `quasi_identifiers`, `sensitive_col`, `sensitive_type`, `metric`

- `t_threshold`, `max_distance`, `mean_distance`, `median_distance`

- `n_violating_classes`, `n_violating_rows`, `pct_violating_rows`,
  `violating_classes`

- `passed` (logical scalar)

- `equivalence_classes`: privacy-safe tibble with `class_id`,
  `class_size`, `n_sensitive_non_na`, `distance`, and `violates`

- `row_distance`, `row_violates`, and `assessed_at`

## Examples

``` r
df <- tibble::tibble(
  site = c(rep("North", 6), rep("South", 6)),
  age_band = c(rep("30-39", 6), rep("50-59", 6)),
  phq9 = c(4, 6, 8, 10, 12, 14, 5, 7, 9, 11, 13, 15)
)
assess_t_closeness(df, quasi_identifiers = c("site", "age_band"),
                   sensitive_col = "phq9", t_threshold = 0.2)
#> <airgap_t_closeness> [t-closeness (t<=0.2): PASS]
#>   Quasi-identifiers:   site, age_band
#>   Sensitive column:    phq9 (numeric; normalized_1_wasserstein)
#>   Rows evaluated:      12 / 12 across 2 equivalence class(es)
#>   EMD (max / med / mn): 0.0455 / 0.0455 / 0.0455
#>   Violating classes:   0 (0 rows, 0%)
```
