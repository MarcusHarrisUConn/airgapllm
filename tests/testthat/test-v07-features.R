# v0.7.0 Feature-Complete Tests:
# 1. assess_t_closeness() (Numeric 1-Wasserstein EMD + Categorical TVD + privacy invariants)
# 2. pii_redaction_diff() (span diffs + adversarial XSS prevention)
# 3. render_privacy_report_html() (zero-CDN standalone HTML + zero-PHI + symlink guard)
# 4. read_local_corpus() (txt/csv/tsv/jsonl + UTF-8 + size cap + symlink escape rejection)
# 5. airgapllm_app() & run_airgapllm_app(launch = FALSE) + live shiny::testServer() across all 4 tabs

# ==============================================================================
# 1. t-Closeness Privacy Triad Completion (R/anonymity.R)
# ==============================================================================

test_that("assess_t_closeness computes exact normalized 1-Wasserstein EMD for numeric attributes", {
  # Exact hand-verifiable case:
  # Global: 50% at 0, 50% at 10 (range = 10)
  # Class A: 100% at 0 -> F_P(0)=1, F_Q(0)=0.5 -> W1 = |1 - 0.5| * 10 = 5 -> normalized EMD = 0.5
  # Class B: 100% at 10 -> F_P(0)=0, F_Q(0)=0.5 -> W1 = |0 - 0.5| * 10 = 5 -> normalized EMD = 0.5
  df_exact <- tibble::tibble(
    site = c(rep("North", 4), rep("South", 4)),
    score = c(0, 0, 0, 0, 10, 10, 10, 10)
  )
  tc_fail <- assess_t_closeness(df_exact, "site", "score", t_threshold = 0.2)
  expect_s3_class(tc_fail, "airgap_t_closeness")
  expect_equal(tc_fail$sensitive_type, "numeric")
  expect_equal(tc_fail$metric, "normalized_1_wasserstein")
  expect_equal(tc_fail$n_classes, 2L)
  expect_equal(tc_fail$max_distance, 0.5, tolerance = 1e-6)
  expect_equal(tc_fail$mean_distance, 0.5, tolerance = 1e-6)
  expect_equal(tc_fail$median_distance, 0.5, tolerance = 1e-6)
  expect_equal(tc_fail$n_violating_classes, 2L)
  expect_equal(tc_fail$n_violating_rows, 8L)
  expect_equal(tc_fail$pct_violating_rows, 100)
  expect_equal(tc_fail$violating_classes, c(1L, 2L))
  expect_false(tc_fail$passed)
  expect_output(print(tc_fail), "airgap_t_closeness")

  # Boundary equality: t_threshold = 0.5 passes cleanly (floating-point safe)
  tc_eq <- assess_t_closeness(df_exact, "site", "score", t_threshold = 0.5)
  expect_true(tc_eq$passed)
  expect_equal(tc_eq$n_violating_classes, 0L)

  # Identical class distributions -> EMD = 0.0 -> PASS
  df_bal <- tibble::tibble(
    site = c(rep("North", 4), rep("South", 4)),
    age = c(rep("30-39", 4), rep("40-49", 4)),
    phq9 = c(2, 6, 10, 14, 2, 6, 10, 14)
  )
  tc_bal <- assess_t_closeness(df_bal, c("site", "age"), "phq9", t_threshold = 0.05)
  expect_true(tc_bal$passed)
  expect_equal(tc_bal$max_distance, 0)

  # Constant numeric sensitive column (zero range) -> EMD = 0
  df_const <- tibble::tibble(site = c("A", "A", "B", "B"), score = c(5, 5, 5, 5))
  tc_const <- assess_t_closeness(df_const, "site", "score", t_threshold = 0.1)
  expect_true(tc_const$passed)
  expect_equal(tc_const$max_distance, 0)

  # Class with all-NA sensitive values conservatively gets distance = 1.0
  df_na_cls <- tibble::tibble(
    site = c("A", "A", "B", "B"),
    score = c(1, 9, NA_real_, NA_real_)
  )
  tc_na_cls <- assess_t_closeness(df_na_cls, "site", "score", t_threshold = 0.2)
  expect_false(tc_na_cls$passed)
  expect_equal(tc_na_cls$max_distance, 1)

  # Verify zero raw quasi-identifier or sensitive values appear in print output
  out_txt <- paste(capture.output(print(tc_fail)), collapse = "\n")
  expect_false(grepl("North", out_txt, fixed = TRUE))
  expect_false(grepl("South", out_txt, fixed = TRUE))
})

test_that("assess_t_closeness computes exact Total Variation Distance for categorical attributes & edge cases", {
  # Global: 50% A, 50% B
  # Class 1: 100% A -> TVD = 0.5 * (|1 - 0.5| + |0 - 0.5|) = 0.5
  # Class 2: 50% A, 50% B -> TVD = 0
  # Class 3: 0% A, 100% B -> TVD = 0.5
  df_cat <- tibble::tibble(
    site = c("C1", "C1", "C2", "C2", "C3", "C3"),
    diag = c("A", "A", "A", "B", "B", "B")
  )
  tc_cat <- assess_t_closeness(df_cat, "site", "diag", t_threshold = 0.25)
  expect_equal(tc_cat$sensitive_type, "categorical")
  expect_equal(tc_cat$metric, "total_variation")
  expect_equal(tc_cat$max_distance, 0.5, tolerance = 1e-6)
  expect_equal(tc_cat$n_violating_classes, 2L)
  expect_equal(tc_cat$n_violating_rows, 4L)
  expect_false(tc_cat$passed)

  # Single-level categorical sensitive column -> TVD = 0
  df_single <- tibble::tibble(site = c("A", "A", "B", "B"), diag = c("X", "X", "X", "X"))
  tc_single <- assess_t_closeness(df_single, "site", "diag", t_threshold = 0.1)
  expect_true(tc_single$passed)
  expect_equal(tc_single$max_distance, 0)

  # All-NA sensitive column globally -> distance = 0
  df_all_na_s <- tibble::tibble(site = c("A", "A", "B", "B"), diag = rep(NA_character_, 4))
  tc_all_na_s <- assess_t_closeness(df_all_na_s, "site", "diag", t_threshold = 0.1)
  expect_true(tc_all_na_s$passed)
  expect_equal(tc_all_na_s$max_distance, 0)

  # Empty 0-row data frame passes cleanly
  empty_df <- tibble::tibble(site = character(), diag = character())
  tc_empty <- assess_t_closeness(empty_df, "site", "diag", t_threshold = 0.2)
  expect_true(tc_empty$passed)
  expect_equal(tc_empty$n_rows_evaluated, 0L)

  # Fail-closed include_na = FALSE when all or some QI rows have NA
  df_qi_na <- tibble::tibble(site = c("A", "A", NA_character_), diag = c("X", "Y", "X"))
  tc_qi_na <- assess_t_closeness(df_qi_na, "site", "diag", t_threshold = 0.5, include_na = FALSE)
  expect_false(tc_qi_na$passed)
  expect_true(tc_qi_na$row_violates[3L])

  df_all_qi_na <- tibble::tibble(site = c(NA_character_, NA_character_), diag = c("X", "Y"))
  tc_all_qi_na <- assess_t_closeness(df_all_qi_na, "site", "diag", t_threshold = 0.5, include_na = FALSE)
  expect_false(tc_all_qi_na$passed)
  expect_equal(tc_all_qi_na$max_distance, 1)

  # Input validation errors
  expect_error(assess_t_closeness("bad", "site", "diag"), class = "airgap_validation_error")
  expect_error(assess_t_closeness(df_cat, character(), "diag"), class = "airgap_validation_error")
  expect_error(assess_t_closeness(df_cat, "missing", "diag"), class = "airgap_validation_error")
  expect_error(assess_t_closeness(df_cat, "site", "missing"), class = "airgap_validation_error")
  expect_error(assess_t_closeness(df_cat, "site", "site"), class = "airgap_validation_error")
  expect_error(assess_t_closeness(df_cat, "site", "diag", t_threshold = 0), class = "airgap_validation_error")
  expect_error(assess_t_closeness(df_cat, "site", "diag", t_threshold = 1.5), class = "airgap_validation_error")
  expect_error(assess_t_closeness(df_cat, "site", "diag", t_threshold = Inf), class = "airgap_validation_error")
  expect_error(
    assess_t_closeness(tibble::tibble(site = c("A", "B"), s = c(1, Inf)), "site", "s"),
    class = "airgap_validation_error"
  )
})

# ==============================================================================
# 2. Visual Redaction Diff & Adversarial XSS Defense (R/privacy_html.R)
# ==============================================================================

test_that("pii_redaction_diff builds span diffs for redact/pseudonymize and defeats XSS payloads", {
  # Standard redact mode with NA, empty, clean, and PII-bearing rows
  texts <- c(
    "Dr. Jane Doe emailed jane@clinic.org regarding SSN 123-45-6789.",
    "Clean clinical observation with zero identifiers.",
    "",
    NA_character_
  )
  d_red <- pii_redaction_diff(texts, policy = "redact")
  expect_s3_class(d_red, "airgap_redaction_diff")
  expect_equal(d_red$policy, "redact")
  expect_equal(d_red$n_documents, 4L)
  expect_gte(d_red$total_spans, 3L)
  expect_null(d_red$vault)
  expect_match(d_red$documents$redacted_text[1L], "[REDACTED_EMAIL]", fixed = TRUE)
  expect_match(d_red$documents$redacted_text[1L], "[REDACTED_SSN]", fixed = TRUE)
  expect_match(d_red$documents$original_html[1L], "<mark class=\"airgap-pii-mark", fixed = TRUE)
  expect_match(d_red$documents$redacted_html[1L], "<span class=\"airgap-pii-repl", fixed = TRUE)
  expect_true(is.na(d_red$documents$redacted_text[4L]))

  # Console print NEVER leaks raw PII
  p_txt <- paste(capture.output(print(d_red)), collapse = "\n")
  expect_match(p_txt, "airgap_redaction_diff", fixed = TRUE)
  expect_false(grepl("jane@clinic.org", p_txt, fixed = TRUE))
  expect_false(grepl("123-45-6789", p_txt, fixed = TRUE))

  # Pseudonymize mode generates vault and escapes <<TYPE_HASH>> brackets cleanly in HTML
  d_pse <- pii_redaction_diff(texts[1L], policy = "pseudonymize")
  expect_s3_class(d_pse$vault, "airgap_pii_vault")
  expect_match(d_pse$documents$redacted_text[1L], "<<EMAIL_", fixed = TRUE)
  expect_match(d_pse$documents$redacted_html[1L], "&lt;&lt;EMAIL_", fixed = TRUE)

  # Adversarial XSS injection inside plain text AND inside matched PII/custom patterns
  xss_payloads <- c(
    "<script>alert('xss')</script> Contact jane@clinic.org <img src=x onerror=\"alert(1)\">",
    "\"><svg/onload=alert(1)> SSN 123-45-6789 'single-quote'"
  )
  cfg_xss <- pii_config(custom_patterns = c("evil\"<tag>" = "XSS_TOKEN_[0-9]+"))
  d_xss <- pii_redaction_diff(c(xss_payloads, "Match XSS_TOKEN_42 <script>pwn()</script>"), config = cfg_xss)

  all_html <- paste(c(d_xss$documents$original_html, d_xss$documents$redacted_html), collapse = "\n")
  expect_false(grepl("<script>", all_html, ignore.case = TRUE, fixed = FALSE))
  expect_false(grepl("<img", all_html, ignore.case = TRUE, fixed = FALSE))
  expect_false(grepl("<svg", all_html, ignore.case = TRUE, fixed = FALSE))
  expect_false(grepl("onerror=\"", all_html, fixed = TRUE))
  expect_match(all_html, "&lt;script&gt;", fixed = TRUE)
  expect_match(all_html, "&lt;img src=x onerror=&quot;alert(1)&quot;&gt;", fixed = TRUE)
  expect_match(all_html, "&#39;single-quote&#39;", fixed = TRUE)

  # Validation errors
  expect_error(pii_redaction_diff(123), class = "airgap_validation_error")
  expect_error(pii_redaction_diff("ok", config = list()), class = "airgap_validation_error")
})

# ==============================================================================
# 3. Standalone Zero-CDN HTML Privacy Report (R/privacy_html.R)
# ==============================================================================

test_that("render_privacy_report_html builds zero-CDN, XSS-safe, zero-PHI HTML reports across all input types", {
  skip_if_not_installed("withr")
  d <- withr::local_tempdir()

  data("synthetic_notes", package = "airgapllm")
  aud <- pii_audit_dataframe(synthetic_notes[1:4, ], "note_text", id_col = "note_id")

  cohort <- tibble::tibble(
    site = c(rep("North", 5), rep("South", 5)),
    diag = c("A", "B", "A", "B", "A", "B", "A", "B", "A", "B")
  )
  rk <- assess_reidentification_risk(cohort, "site", k_min = 5L, sensitive_col = "diag", l_min = 2L)
  tc <- assess_t_closeness(cohort, "site", "diag", t_threshold = 0.25)

  sc <- extraction_schema(mood = schema_field("enum", values = c("calm", "anxious")))
  aud_log <- file.path(d, "audit.jsonl")
  ext <- airgap_extract(
    synthetic_notes[1:3, ], "note_text", sc, runtime_mock(seed = 7L),
    id_col = "note_id", audit_log_path = aud_log
  )
  ver <- audit_log_verify(aud_log, strict = TRUE)

  # Render from airgap_pii_audit + triad + audit verification to file
  out_html <- file.path(d, "privacy_report.html")
  html_res <- render_privacy_report_html(
    report = aud,
    output_file = out_html,
    title = "IRB Study <script>alert(1)</script> Audit",
    reid_risk = rk,
    t_closeness = tc,
    audit_verification = ver
  )
  expect_s3_class(html_res, "airgap_privacy_html")
  expect_true(file.exists(out_html))
  expect_output(print(html_res), "airgap_privacy_html")

  blob <- paste(readLines(out_html, warn = FALSE, encoding = "UTF-8"), collapse = "\n")
  expect_match(blob, "<!DOCTYPE html>", fixed = TRUE)
  expect_match(blob, "k-Anonymity", fixed = TRUE)
  expect_match(blob, "l-Diversity", fixed = TRUE)
  expect_match(blob, "t-Closeness", fixed = TRUE)
  expect_match(blob, "VALID CHAIN", fixed = TRUE)

  # Zero external CDN links or scripts, zero XSS, zero raw PHI
  expect_false(grepl("https?://", blob, perl = TRUE))
  expect_false(grepl("<script>", blob, fixed = TRUE))
  expect_match(blob, "&lt;script&gt;alert(1)&lt;/script&gt;", fixed = TRUE)
  expect_false(grepl("jordan.ellis@example.org", blob, fixed = TRUE))

  # Also works directly on airgap_extraction, airgap_privacy_report, airgap_redaction_diff, and named list
  expect_s3_class(render_privacy_report_html(ext, audit_verification = ver), "airgap_privacy_html")
  expect_s3_class(render_privacy_report_html(extraction_privacy_report(ext)), "airgap_privacy_html")
  expect_s3_class(render_privacy_report_html(pii_redaction_diff("Dr. Jane Doe visited.")), "airgap_privacy_html")
  expect_s3_class(
    render_privacy_report_html(list(privacy_report = aud$report, reid_risk = rk, t_closeness = tc)),
    "airgap_privacy_html"
  )

  # Validation errors
  expect_error(render_privacy_report_html("bad"), class = "airgap_validation_error")
  expect_error(render_privacy_report_html(aud, reid_risk = list()), class = "airgap_validation_error")
  expect_error(render_privacy_report_html(aud, t_closeness = list()), class = "airgap_validation_error")
  expect_error(render_privacy_report_html(aud, audit_verification = list()), class = "airgap_validation_error")
})

# ==============================================================================
# 4. Hardened Local Corpus Ingestion (R/corpus.R)
# ==============================================================================

test_that("read_local_corpus ingests txt/csv/tsv/jsonl with UTF-8 normalization, SHA-256 metadata, size caps, and symlink defense", {
  skip_if_not_installed("withr")
  d <- withr::local_tempdir()
  cdir <- file.path(d, "corpus")
  sub_d <- file.path(cdir, "nested")
  dir.create(sub_d, recursive = TRUE)

  # 1. TXT with Windows-1252 / Latin-1 bytes
  cp1252_raw <- c(charToRaw("Jos"), as.raw(0xe9), charToRaw(" felt "), as.raw(0x93), charToRaw("calm"), as.raw(0x94))
  writeBin(cp1252_raw, file.path(cdir, "a_note.txt"))

  # 2. CSV with custom columns
  writeLines(c("note_id,note_text", "C1,\"Mild anxiety today.\"", "C2,\"Sleep improved.\""), file.path(cdir, "b_notes.csv"))

  # 3. TSV
  writeLines(c("id\ttext", "T1\tCoping skills used."), file.path(cdir, "c_notes.tsv"))

  # 4. JSONL
  writeLines(
    c('{"doc_id":"J1","content":"Follow-up positive."}', '{"doc_id":"J2","content":"No acute distress."}'),
    file.path(cdir, "d_notes.jsonl")
  )

  # 5. Nested TXT for recursive test
  writeLines("Nested therapy note.", file.path(sub_d, "e_nested.txt"))

  # Non-recursive directory ingestion
  corp <- read_local_corpus(cdir, recursive = FALSE)
  expect_s3_class(corp, "airgap_corpus")
  expect_s3_class(corp, "tbl_df")
  expect_equal(nrow(corp), 6L)
  expect_true(all(validUTF8(corp$text)))
  expect_true(all(grepl("^sha256:[0-9a-f]{64}$", corp$source_sha256)))
  meta <- attr(corp, "corpus_metadata")
  expect_equal(meta$n_files, 4L)
  expect_equal(meta$n_docs, 6L)
  expect_match(meta$corpus_digest, "^sha256:[0-9a-f]{64}$")
  expect_output(print(corp), "airgap_corpus")

  # Recursive ingestion picks up nested file too
  corp_rec <- read_local_corpus(cdir, recursive = TRUE)
  expect_equal(nrow(corp_rec), 7L)
  expect_equal(attr(corp_rec, "corpus_metadata")$n_files, 5L)

  # Single-file ingestion with explicit text_col / id_col
  corp_single <- read_local_corpus(file.path(cdir, "b_notes.csv"), text_col = "note_text", id_col = "note_id")
  expect_equal(nrow(corp_single), 2L)
  expect_equal(corp_single$doc_id, c("C1", "C2"))

  # Empty matching folder returns clean 0-row corpus
  empty_dir <- file.path(d, "empty_dir")
  dir.create(empty_dir)
  corp_empty <- read_local_corpus(empty_dir)
  expect_equal(nrow(corp_empty), 0L)
  expect_equal(attr(corp_empty, "corpus_metadata")$n_files, 0L)

  # File size cap enforcement (max_file_mb)
  big_f <- file.path(d, "too_big.txt")
  writeLines(strrep("A", 4096L), big_f)
  expect_error(read_local_corpus(big_f, max_file_mb = 0.001), class = "airgap_security_error")

  # NUL-byte binary rejection
  nul_f <- file.path(d, "binary.txt")
  writeBin(as.raw(c(0x41, 0x00, 0x42)), nul_f)
  expect_error(read_local_corpus(nul_f), class = "airgap_validation_error")

  # Validation errors
  expect_error(read_local_corpus(file.path(d, "missing_path")), class = "airgap_validation_error")
  expect_error(read_local_corpus(cdir, pattern = "["), class = "airgap_validation_error")
  expect_error(read_local_corpus(cdir, max_file_mb = -1), class = "airgap_validation_error")
  expect_error(read_local_corpus(file.path(cdir, "b_notes.csv"), text_col = "no_such_col"), class = "airgap_validation_error")

  # Symlink escape rejection inside corpus directory
  outside <- file.path(d, "outside_secret.txt")
  writeLines("TOP SECRET", outside)
  sym_dir <- file.path(d, "sym_corpus")
  dir.create(sym_dir)
  sym_link <- file.path(sym_dir, "escape.txt")
  if (isTRUE(suppressWarnings(file.symlink(outside, sym_link)))) {
    expect_error(read_local_corpus(sym_dir), class = "airgap_security_error")
    expect_error(read_local_corpus(sym_link), class = "airgap_security_error")
  }
})

# ==============================================================================
# 5. Interactive bslib / Shiny Air-Gap Privacy & IRB Studio (R/shiny_app.R)
# ==============================================================================

test_that("airgapllm_app and run_airgapllm_app(launch = FALSE) construct cleanly and all 4 tabs work live", {
  skip_if_not_installed("shiny")
  skip_if_not_installed("bslib")

  app1 <- airgapllm_app()
  expect_s3_class(app1, "shiny.appobj")

  app2 <- run_airgapllm_app(launch = FALSE)
  expect_s3_class(app2, "shiny.appobj")

  expect_error(run_airgapllm_app(launch = "yes"), class = "airgap_validation_error")

  # Exercise all 4 interactive tabs live via shiny::testServer() without blocking
  shiny::testServer(app1, {
    # Tab 1: Live PII Scanner & Redactor
    session$setInputs(
      pii_preset = 1L,
      pii_text = "Dr. Jane Doe <script>alert(1)</script> emailed jane@clinic.org SSN 123-45-6789.",
      pii_policy = "redact",
      pii_unlabeled_names = TRUE,
      pii_entities = pii_default_entities()
    )
    d1 <- pii_diff_res()
    expect_gte(d1$total_spans, 3L)
    expect_false(grepl("<script>", d1$documents$original_html[1L], fixed = TRUE))
    expect_match(d1$documents$redacted_text[1L], "[REDACTED_EMAIL]", fixed = TRUE)
    expect_true(!is.null(output$pii_kpis))
    expect_true(!is.null(output$pii_orig_html))
    expect_true(!is.null(output$pii_red_html))
    expect_true(!is.null(output$pii_entity_tbl))

    # Switch to pseudonymize mode + empty entities edge case
    session$setInputs(pii_policy = "pseudonymize")
    expect_s3_class(pii_diff_res()$vault, "airgap_pii_vault")
    session$setInputs(pii_entities = character())
    expect_equal(pii_diff_res()$total_spans, 0L)

    # Tab 2: k-Anonymity / l-Diversity / t-Closeness Audit
    session$setInputs(
      triad_qis = c("site", "age_band"),
      triad_sens = "diagnosis",
      triad_k = 5L,
      triad_l = 2L,
      triad_t = 0.25,
      triad_strategy = "suppress_rows"
    )
    tr <- triad_res()
    expect_s3_class(tr$rk, "airgap_reid_risk")
    expect_s3_class(tr$tc, "airgap_t_closeness")
    expect_true(tr$ak$risk_after$passes_k_anonymity)
    expect_true(!is.null(output$triad_gates_ui))
    expect_true(!is.null(output$triad_classes_tbl))
    expect_true(!is.null(output$triad_tclose_tbl))

    # Numeric sensitive column switch (phq9_score -> normalized 1-Wasserstein)
    session$setInputs(triad_sens = "phq9_score")
    expect_equal(triad_res()$tc$sensitive_type, "numeric")

    # Tab 3: Local GPU VRAM & Container Builder
    session$setInputs(
      hw_params = "14",
      hw_quant = "Q4_K_M",
      hw_ctx = "8192",
      hw_batch = 2L,
      hw_backend = "llama.cpp",
      hw_gpu = "nvidia",
      hw_vram = 24,
      hw_ram = 64
    )
    hw <- hw_res()
    expect_s3_class(hw$est, "airgap_vram_estimate")
    expect_match(hw$docker_run, "--network none", fixed = TRUE)
    expect_match(hw$apptainer_def, "Bootstrap: docker", fixed = TRUE)
    expect_true(!is.null(output$hw_kpis))
    expect_true(!is.null(output$hw_docker_run))
    expect_true(!is.null(output$hw_docker_compose))
    expect_true(!is.null(output$hw_apptainer))

    # Tab 4: Offline Extraction, Hash-Chained Audit Trail & Downloads
    session$setInputs(
      irb_title = "Studio Verification Study",
      irb_proto = "IRB-2026-0700",
      irb_inst = "University Research Center",
      irb_pi = "Dr. Elena Vance",
      irb_policy = "redact",
      irb_nrows = 3L,
      irb_run_btn = 1L
    )
    st <- irb_state()
    expect_true(isTRUE(st$ver$valid))
    expect_equal(nrow(st$res), 3L)
    expect_true(!is.null(output$irb_status_ui))
    expect_true(!is.null(output$irb_extract_tbl))
    expect_true(!is.null(output$irb_narrative_ui))
  })
})
