# Launch the Interactive Air-Gap Privacy & IRB Studio

Launches (or returns without blocking when `launch = FALSE`) the
interactive `bslib` / `shiny` Air-Gap Privacy & IRB Studio built by
[`airgapllm_app()`](https://marcusharrisphd.com/airgapllm/reference/airgapllm_app.md).
Requires the optional suggested packages `shiny` and `bslib`.

## Usage

``` r
run_airgapllm_app(
  launch.browser = interactive(),
  port = NULL,
  launch = TRUE,
  ...
)
```

## Arguments

- launch.browser:

  Logical or function passed to
  [`shiny::runApp()`](https://rdrr.io/pkg/shiny/man/runApp.html)
  controlling whether to open the studio in a web browser (default
  [`interactive()`](https://rdrr.io/r/base/interactive.html)).

- port:

  Optional integer TCP port for
  [`shiny::runApp()`](https://rdrr.io/pkg/shiny/man/runApp.html).

- launch:

  Logical scalar; if `TRUE` (default), launches the application via
  [`shiny::runApp()`](https://rdrr.io/pkg/shiny/man/runApp.html). If
  `FALSE`, constructs and returns the `"shiny.appobj"` without blocking
  (ideal for automated tests and programmatic deployment).

- ...:

  Additional arguments forwarded to
  [`shiny::runApp()`](https://rdrr.io/pkg/shiny/man/runApp.html) when
  `launch = TRUE`.

## Value

A `"shiny.appobj"` when `launch = FALSE`, or the return value of
[`shiny::runApp()`](https://rdrr.io/pkg/shiny/man/runApp.html) when
`launch = TRUE`.

## Examples

``` r
if (requireNamespace("shiny", quietly = TRUE) &&
    requireNamespace("bslib", quietly = TRUE)) {
  app <- run_airgapllm_app(launch = FALSE)
  inherits(app, "shiny.appobj")
}
#> [1] TRUE
```
