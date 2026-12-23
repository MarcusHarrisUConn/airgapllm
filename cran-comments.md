## R CMD check results

Checked locally on macOS (`aarch64-apple-darwin23`, R 4.6.1) and across 5-platform GitHub Actions (`windows-latest`, `macos-latest`, and `ubuntu-latest` on R `devel`, `release`, and `oldrel-1`):

- `rcmdcheck::rcmdcheck()` (full check including TinyTeX `pdflatex` PDF manual and all 5 vignettes): **0 errors | 0 warnings | 0 notes**
- `rcmdcheck::rcmdcheck(args = c("--no-manual", "--as-cran"), env = c("_R_CHECK_CRAN_INCOMING_REMOTE_" = "true", "_R_CHECK_LIMIT_CORES_" = "true", "_R_CHECK_FORCE_SUGGESTS_" = "false"))`: **0 errors | 0 warnings | 1 note** (`New submission` only; zero CRAN incoming spelling, URL, Suggests, Rd, example, test, or vignette notes)
- 5-platform GitHub Actions (`R-CMD-check.yaml`: `windows-latest`, `macos-latest`, `ubuntu-latest` devel/release/oldrel-1): **PASS**
- `devtools::test()`: **1185 passed | 0 failed | 0 warnings | 0 skipped** across 11 test files (including permanent peer red-team, cross-platform Windows, privacy triad, XSS/symlink security, and live `shiny::testServer()` studio suites)
- `covr::percent_coverage(covr::package_coverage())`: **94.36%**
- `spelling::spell_check_package()`: **0 misspellings**
- `urlchecker::url_check()`: **0 issues** (13/13 URLs verified)
- Source tarball size: **340.2 KB (0.332 MB)**

## CRAN Submission Notes

* This is the first CRAN submission of `airgapllm` (v0.7.0).
* Optional interactive Shiny studio dependencies (`shiny`, `bslib`) are listed strictly in `Suggests:` and guarded via `rlang::check_installed()` and `skip_if_not_installed()` so checks pass cleanly under `_R_CHECK_FORCE_SUGGESTS_=false`.
* All examples, unit tests, and 5 vignettes execute 100% offline using the built-in deterministic `runtime_mock()`, perform zero outbound network calls, write exclusively to `tempdir()` with explicit cleanup, respect `<= 2` CPU cores, and leave global state (`options()`, `par()`, `Sys.setenv()`, `.Random.seed`) unchanged.
* Bundled dataset `synthetic_notes` is 100% fictional and contains zero real personal or protected health information.
