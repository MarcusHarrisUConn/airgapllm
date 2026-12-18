## R CMD check results

Checked locally on macOS (`aarch64-apple-darwin23`, R 4.6.1) with `pandoc` enabled and across 5-platform GitHub Actions (`windows-latest`, `macos-latest`, and `ubuntu-latest` on R `devel`, `release`, and `oldrel-1`):

- `_R_CHECK_FORCE_SUGGESTS_=false _R_CHECK_CRAN_INCOMING_=true _R_CHECK_CRAN_INCOMING_REMOTE_=true _R_CHECK_LIMIT_CORES_=true R CMD check --as-cran` (including PDF manual, `README.md` / `NEWS.md` top-level checks, and all 5 vignettes): **0 errors | 0 warnings | 1 package note** (`New submission` only; plus local macOS system `tidy` notice; zero CRAN incoming spelling, URL, Rd, example, test, or vignette notes)
- 5-platform GitHub Actions (`R-CMD-check.yaml`: `windows-latest`, `macos-latest`, `ubuntu-latest` devel/release/oldrel-1): **PASS**
- `testthat::test_local()`: **1038 passed | 0 failed | 0 warnings | 0 skipped** across 10 test files (including permanent peer red-team and cross-platform Windows regression suite `test-peer-redteam.R`, with all `Suggests` package usages guarded)
- `spelling::spell_check_package()`: **0 misspellings**
- `urlchecker::url_check()`: **0 issues** (13/13 URLs verified)
- `pkgdown::check_pkgdown()`: **0 issues**
- Source tarball size: **309 KB (0.30 MB)**

## CRAN Submission Notes

* This is the first CRAN submission of `airgapllm` (v0.6.0).
* All examples, unit tests, and 5 vignettes execute 100% offline using the built-in deterministic `runtime_mock()`, perform zero outbound network calls, write exclusively to `tempdir()` with explicit cleanup, respect `<= 2` CPU cores, and leave global state (`options()`, `par()`, `Sys.setenv()`, `.Random.seed`) unchanged.
* Bundled dataset `synthetic_notes` is 100% fictional and contains zero real personal or protected health information.
* There is no dedicated methodological paper required as a citation for this package; `airgapllm` is an offline workflow and compliance workbench combining local container hardening, cryptographic hashing and authenticated encryption, structured schema extraction, and standard re-identification risk audits.
