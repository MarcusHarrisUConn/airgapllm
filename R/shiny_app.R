# Pillar 11 (v0.7.0): Interactive bslib / Shiny Air-Gap Privacy & IRB Studio

#' Load bundled synthetic_notes safely without touching .GlobalEnv
#' @noRd
load_bundled_synthetic_notes <- function() {
  env <- new.env(parent = emptyenv())
  ok <- tryCatch({
    utils::data("synthetic_notes", package = "airgapllm", envir = env)
    exists("synthetic_notes", envir = env, inherits = FALSE)
  }, error = function(e) FALSE)
  if (isTRUE(ok)) {
    return(get("synthetic_notes", envir = env, inherits = FALSE))
  }
  tibble::tibble(
    note_id = c("SYN_01", "SYN_02"),
    domain = c("clinical_therapy", "ema_journal"),
    note_text = c(
      "Patient: Jordan Ellis (MRN: 000101, DOB: 1984-05-12) emailed jordan.ellis@example.org about SSN 123-45-6789.",
      "Follow-up with Dr. Hannah Park at (555) 234-5678; participant resides in ZIP 03601, age 92."
    )
  )
}

#' Build a 100% fictional clinical cohort table for privacy triad demonstrations
#' @noRd
build_demo_privacy_cohort <- function() {
  tibble::tibble(
    site = c(
      rep("Clinic_North", 8),
      rep("Clinic_South", 6),
      rep("Clinic_West", 6),
      rep("Clinic_East", 3),
      "Clinic_Rural"
    ),
    age_band = c(
      rep("30-39", 8),
      rep("40-49", 6),
      rep("50-59", 6),
      rep("60-69", 3),
      "70-79"
    ),
    zip3 = c(
      rep("061", 8),
      rep("062", 6),
      rep("065", 6),
      rep("068", 3),
      "036"
    ),
    diagnosis = c(
      "anxiety", "depression", "anxiety", "ptsd", "depression", "anxiety", "bipolar", "depression",
      "anxiety", "depression", "ptsd", "anxiety", "bipolar", "depression",
      "depression", "anxiety", "ptsd", "depression", "anxiety", "bipolar",
      "ptsd", "ptsd", "ptsd",
      "bipolar"
    ),
    phq9_score = c(
      6L, 12L, 8L, 15L, 11L, 7L, 14L, 10L,
      7L, 13L, 16L, 9L, 15L, 11L,
      12L, 8L, 17L, 10L, 9L, 14L,
      21L, 22L, 23L,
      24L
    )
  )
}

#' Custom CSS for the Air-Gap Privacy & IRB Studio (Light and Dark modes)
#' @noRd
airgap_studio_css <- function() {
  paste(
    ".airgap-hero {",
    "  background: linear-gradient(120deg, #064e3b 0%, #059669 52%, #06b6d4 100%);",
    "  color: #ffffff;",
    "  padding: 1.5rem 1.85rem;",
    "  border-radius: 14px;",
    "  margin-bottom: 1.25rem;",
    "  box-shadow: 0 10px 28px rgba(6, 78, 59, 0.22);",
    "}",
    ".airgap-hero h1 { margin: 0 0 0.35rem 0; font-size: 1.55rem; font-weight: 700; color: #ffffff; }",
    ".airgap-hero p { margin: 0; font-size: 0.95rem; opacity: 0.94; color: #ecfdf5; }",
    ".airgap-pill { display: inline-block; padding: 0.18rem 0.65rem; border-radius: 999px; font-size: 0.78rem; font-weight: 700; letter-spacing: 0.03em; }",
    ".airgap-pill-pass { background: #dcfce7; color: #166534; }",
    ".airgap-pill-fail { background: #fee2e2; color: #991b1b; }",
    ".airgap-pill-info { background: #cffafe; color: #155e75; }",
    "[data-bs-theme='dark'] .airgap-pill-pass { background: rgba(16, 185, 129, 0.22); color: #6ee7b7; }",
    "[data-bs-theme='dark'] .airgap-pill-fail { background: rgba(239, 68, 68, 0.24); color: #fca5a5; }",
    "[data-bs-theme='dark'] .airgap-pill-info { background: rgba(6, 182, 212, 0.22); color: #67e8f9; }",
    ".airgap-diff-box {",
    "  padding: 1rem 1.15rem;",
    "  border-radius: 10px;",
    "  border: 1px solid var(--bs-border-color);",
    "  background: var(--bs-tertiary-bg);",
    "  color: var(--bs-body-color);",
    "  white-space: pre-wrap;",
    "  line-height: 1.7;",
    "  font-size: 0.94rem;",
    "  min-height: 120px;",
    "}",
    ".airgap-pii-mark, .airgap-pii-repl {",
    "  padding: 0.1rem 0.36rem;",
    "  border-radius: 5px;",
    "  font-weight: 600;",
    "  border: 1px solid transparent;",
    "}",
    ".airgap-pii-person_name { background: #fde68a; color: #78350f; border-color: #f59e0b; }",
    ".airgap-pii-ssn { background: #fecaca; color: #7f1d1d; border-color: #ef4444; }",
    ".airgap-pii-email { background: #bae6fd; color: #0c4a6e; border-color: #0284c7; }",
    ".airgap-pii-phone { background: #ddd6fe; color: #4c1d95; border-color: #8b5cf6; }",
    ".airgap-pii-date { background: #fed7aa; color: #7c2d12; border-color: #f97316; }",
    ".airgap-pii-mrn_id { background: #fbcfe8; color: #831843; border-color: #ec4899; }",
    ".airgap-pii-zip_code, .airgap-pii-street_address { background: #a7f3d0; color: #064e3b; border-color: #10b981; }",
    ".airgap-pii-age_over_89, .airgap-pii-ip_address { background: #c7d2fe; color: #312e81; border-color: #6366f1; }",
    "[data-bs-theme='dark'] .airgap-pii-person_name { background: rgba(245, 158, 11, 0.28); color: #fde68a; }",
    "[data-bs-theme='dark'] .airgap-pii-ssn { background: rgba(239, 68, 68, 0.30); color: #fecaca; }",
    "[data-bs-theme='dark'] .airgap-pii-email { background: rgba(14, 165, 233, 0.28); color: #bae6fd; }",
    "[data-bs-theme='dark'] .airgap-pii-phone { background: rgba(139, 92, 246, 0.30); color: #ddd6fe; }",
    "[data-bs-theme='dark'] .airgap-pii-date { background: rgba(249, 115, 22, 0.28); color: #fed7aa; }",
    "[data-bs-theme='dark'] .airgap-pii-mrn_id { background: rgba(236, 72, 153, 0.28); color: #fbcfe8; }",
    "[data-bs-theme='dark'] .airgap-pii-zip_code, [data-bs-theme='dark'] .airgap-pii-street_address { background: rgba(16, 185, 129, 0.26); color: #a7f3d0; }",
    "[data-bs-theme='dark'] .airgap-pii-age_over_89, [data-bs-theme='dark'] .airgap-pii-ip_address { background: rgba(99, 102, 241, 0.30); color: #c7d2fe; }",
    ".airgap-code-pre {",
    "  background: var(--bs-tertiary-bg);",
    "  color: var(--bs-body-color);",
    "  border: 1px solid var(--bs-border-color);",
    "  border-radius: 10px;",
    "  padding: 0.9rem 1rem;",
    "  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;",
    "  font-size: 0.84rem;",
    "  overflow-x: auto;",
    "  max-height: 360px;",
    "}",
    ".airgap-kpi-row { display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); gap: 0.85rem; margin-bottom: 1rem; }",
    ".airgap-kpi-tile {",
    "  background: var(--bs-card-bg, var(--bs-body-bg));",
    "  border: 1px solid var(--bs-border-color);",
    "  border-radius: 10px;",
    "  padding: 0.85rem 1rem;",
    "}",
    ".airgap-kpi-lbl { font-size: 0.76rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--bs-secondary-color); }",
    ".airgap-kpi-val { font-size: 1.38rem; font-weight: 700; margin-top: 0.2rem; color: var(--bs-body-color); }",
    sep = "\n"
  )
}

#' Build the Interactive Air-Gap Privacy & IRB Studio Shiny Application
#'
#' Constructs a `shiny.appobj` providing an interactive `bslib` workbench for
#' exploring live PII scanning and redaction diffs, auditing cohort
#' $k$-anonymity / $l$-diversity / $t$-closeness gates, sizing local GPU VRAM
#' and hardened air-gapped Docker / Apptainer container recipes, and executing
#' offline mock extractions with hash-chained audit verification and HTML/IRB
#' report downloads. Requires the optional suggested packages `shiny` and
#' `bslib`.
#'
#' @return A `"shiny.appobj"` object suitable for [shiny::runApp()] or
#'   programmatic inspection without blocking.
#'
#' @export
#' @examples
#' if (requireNamespace("shiny", quietly = TRUE) &&
#'     requireNamespace("bslib", quietly = TRUE)) {
#'   app <- airgapllm_app()
#'   inherits(app, "shiny.appobj")
#' }
airgapllm_app <- function() {
  rlang::check_installed(
    c("shiny", "bslib"),
    reason = "to launch the interactive airgapllm Privacy & IRB Studio."
  )

  notes_df <- load_bundled_synthetic_notes()
  note_choices <- stats::setNames(
    seq_len(nrow(notes_df)),
    paste0(notes_df$note_id, " (", notes_df$domain, ")")
  )
  demo_cohort <- build_demo_privacy_cohort()
  all_entities <- pii_default_entities()

  studio_theme <- bslib::bs_theme(
    version = 5,
    preset = "zephyr",
    primary = "#059669",
    secondary = "#06b6d4",
    success = "#10b981",
    info = "#0891b2",
    warning = "#d97706",
    danger = "#dc2626"
  )

  ui <- bslib::page_navbar(
    title = shiny::tags$span(
      shiny::tags$strong("airgapllm"),
      " Privacy & IRB Studio"
    ),
    theme = studio_theme,
    fillable = FALSE,
    header = shiny::tags$head(
      shiny::tags$style(shiny::HTML(airgap_studio_css()))
    ),

    # ---- Tab 1: Live PII Scanner & Redactor ----
    bslib::nav_panel(
      title = "Live PII Scanner",
      shiny::div(
        class = "airgap-hero",
        shiny::tags$h1("Air-Gapped Pre-Inference PII Scanner & Redactor"),
        shiny::tags$p(
          "100% local, deterministic pure-R HIPAA Safe Harbor scanning with XSS-safe span highlighting and keyed HMAC-SHA256 pseudonymization."
        )
      ),
      bslib::layout_columns(
        col_widths = c(4, 8),
        fill = FALSE,
        bslib::card(
          fill = FALSE,
          bslib::card_header("Input & Privacy Policy"),
          bslib::card_body(
            fill = FALSE,
            shiny::selectInput(
              "pii_preset",
              "Load Synthetic Clinical Note:",
              choices = note_choices,
              selected = 1L
            ),
            shiny::textAreaInput(
              "pii_text",
              "Clinical / Research Text (Editable):",
              value = notes_df$note_text[1L],
              rows = 6L,
              width = "100%"
            ),
            shiny::radioButtons(
              "pii_policy",
              "De-Identification Policy:",
              choices = c("Redact ([REDACTED_TYPE])" = "redact", "Pseudonymize (<<TYPE_HASH>>)" = "pseudonymize"),
              selected = "redact",
              inline = TRUE
            ),
            shiny::checkboxInput("pii_unlabeled_names", "Detect unlabeled capitalized names", value = TRUE),
            shiny::checkboxGroupInput(
              "pii_entities",
              "Active Entity Classes:",
              choices = all_entities,
              selected = all_entities,
              inline = TRUE
            )
          )
        ),
        bslib::card(
          fill = FALSE,
          bslib::card_header("Live Highlighted Diff & Entity Breakdown"),
          bslib::card_body(
            fill = FALSE,
            shiny::uiOutput("pii_kpis"),
            bslib::layout_columns(
              col_widths = c(6, 6),
              fill = FALSE,
              shiny::div(
                shiny::tags$h6("Original Text (Highlighted PII Spans)"),
                shiny::uiOutput("pii_orig_html")
              ),
              shiny::div(
                shiny::tags$h6("Sanitized Output Sent to Local LLM"),
                shiny::uiOutput("pii_red_html")
              )
            ),
            shiny::tags$hr(),
            shiny::tags$h6("Detected Entity Counts (Zero Raw PHI)"),
            shiny::tableOutput("pii_entity_tbl")
          )
        )
      )
    ),

    # ---- Tab 2: k-Anonymity / l-Diversity / t-Closeness Audit ----
    bslib::nav_panel(
      title = "Privacy Triad Audit",
      shiny::div(
        class = "airgap-hero",
        shiny::tags$h1("k-Anonymity, l-Diversity & t-Closeness Cohort Auditor"),
        shiny::tags$p(
          "Interactively audit indirect quasi-identifiers and Earth Mover's Distance distributional closeness before exporting research tables."
        )
      ),
      bslib::layout_columns(
        col_widths = c(4, 8),
        fill = FALSE,
        bslib::card(
          fill = FALSE,
          bslib::card_header("Threshold & Enforcement Controls"),
          bslib::card_body(
            fill = FALSE,
            shiny::checkboxGroupInput(
              "triad_qis",
              "Quasi-Identifiers:",
              choices = c("site", "age_band", "zip3"),
              selected = c("site", "age_band")
            ),
            shiny::selectInput(
              "triad_sens",
              "Sensitive Outcome Column:",
              choices = c("diagnosis (Categorical TVD)" = "diagnosis", "phq9_score (Numeric 1-Wasserstein)" = "phq9_score"),
              selected = "diagnosis"
            ),
            shiny::sliderInput("triad_k", "Minimum k (k-Anonymity):", min = 2L, max = 10L, value = 5L, step = 1L),
            shiny::sliderInput("triad_l", "Minimum l (Distinct l-Diversity):", min = 2L, max = 4L, value = 2L, step = 1L),
            shiny::sliderInput("triad_t", "Max EMD t (t-Closeness):", min = 0.05, max = 0.60, value = 0.25, step = 0.05),
            shiny::radioButtons(
              "triad_strategy",
              "De-Identification Strategy:",
              choices = c("Suppress violating rows" = "suppress_rows", "Mask rare classes" = "mask_rare"),
              selected = "suppress_rows"
            )
          )
        ),
        bslib::card(
          fill = FALSE,
          bslib::card_header("Live Privacy Triad Gates & Opaque Class Diagnostics"),
          bslib::card_body(
            fill = FALSE,
            shiny::uiOutput("triad_gates_ui"),
            shiny::tags$h6("Pre-Enforcement Equivalence Class Risk (Opaque Class IDs Only)"),
            shiny::tableOutput("triad_classes_tbl"),
            shiny::tags$h6("t-Closeness Per-Class Earth Mover's Distance"),
            shiny::tableOutput("triad_tclose_tbl")
          )
        )
      )
    ),

    # ---- Tab 3: Local GPU VRAM & Container Builder ----
    bslib::nav_panel(
      title = "VRAM & Container Builder",
      shiny::div(
        class = "airgap-hero",
        shiny::tags$h1("Local GPU VRAM Sizer & Hardened Air-Gapped Container Builder"),
        shiny::tags$p(
          "Right-size open-weights models for lab workstations or HPC Slurm nodes and generate digest-pinned Docker and Apptainer isolation configs."
        )
      ),
      bslib::layout_columns(
        col_widths = c(4, 8),
        fill = FALSE,
        bslib::card(
          fill = FALSE,
          bslib::card_header("Model, Hardware & Runtime Spec"),
          bslib::card_body(
            fill = FALSE,
            shiny::selectInput(
              "hw_params",
              "Model Parameter Tier:",
              choices = c("7B / 8B Class (7B)" = "7", "14B Class (14B)" = "14", "27B Class (27B)" = "27", "70B Class (70B)" = "70"),
              selected = "14"
            ),
            shiny::selectInput(
              "hw_quant",
              "Weight Quantization:",
              choices = c("Q4_K_M", "Q6_K", "Q8_0", "FP16"),
              selected = "Q4_K_M"
            ),
            shiny::selectInput(
              "hw_ctx",
              "Context Window (tokens):",
              choices = c("2048", "4096", "8192", "16384", "32768"),
              selected = "8192"
            ),
            shiny::sliderInput("hw_batch", "Concurrent Batch Size:", min = 1L, max = 8L, value = 2L, step = 1L),
            shiny::selectInput(
              "hw_backend",
              "Local Container Runtime:",
              choices = c("Ollama" = "ollama", "llama.cpp" = "llama.cpp", "vLLM" = "vllm"),
              selected = "ollama"
            ),
            shiny::selectInput(
              "hw_gpu",
              "GPU Passthrough:",
              choices = c("NVIDIA CUDA" = "nvidia", "AMD ROCm" = "rocm", "CPU-Only" = "none"),
              selected = "nvidia"
            ),
            shiny::numericInput("hw_vram", "Host GPU VRAM per GPU (GB):", value = 24, min = 0, max = 256, step = 4),
            shiny::numericInput("hw_ram", "Host System RAM (GB):", value = 64, min = 4, max = 1024, step = 8)
          )
        ),
        bslib::card(
          fill = FALSE,
          bslib::card_header("VRAM Budget & Hardened Air-Gapped Recipes"),
          bslib::card_body(
            fill = FALSE,
            shiny::uiOutput("hw_kpis"),
            bslib::navset_card_underline(
              bslib::nav_panel("docker run", shiny::uiOutput("hw_docker_run")),
              bslib::nav_panel("docker-compose.yml", shiny::uiOutput("hw_docker_compose")),
              bslib::nav_panel("Apptainer .def", shiny::uiOutput("hw_apptainer"))
            )
          )
        )
      )
    ),

    # ---- Tab 4: IRB / HIPAA Packet & Audit Trail ----
    bslib::nav_panel(
      title = "IRB Packet & Audit Trail",
      shiny::div(
        class = "airgap-hero",
        shiny::tags$h1("Offline Extraction, Hash-Chained Audit Trail & IRB Report Export"),
        shiny::tags$p(
          "Execute a deterministic offline mock extraction, verify the SHA-256 hash-chained audit ledger, and download zero-PHI compliance artifacts."
        )
      ),
      bslib::layout_columns(
        col_widths = c(4, 8),
        fill = FALSE,
        bslib::card(
          fill = FALSE,
          bslib::card_header("Protocol Metadata & Run Controls"),
          bslib::card_body(
            fill = FALSE,
            shiny::textInput("irb_title", "Study Title:", value = "Offline Clinical Note Coding Pilot"),
            shiny::textInput("irb_proto", "Protocol ID:", value = "IRB-2026-0700"),
            shiny::textInput("irb_inst", "Institution:", value = "University Research Center"),
            shiny::textInput("irb_pi", "Principal Investigator:", value = "Dr. Elena Vance"),
            shiny::selectInput(
              "irb_policy",
              "Pre-Inference PII Policy:",
              choices = c("Redact" = "redact", "Pseudonymize" = "pseudonymize"),
              selected = "redact"
            ),
            shiny::sliderInput(
              "irb_nrows",
              "Synthetic Notes to Process:",
              min = 2L,
              max = nrow(notes_df),
              value = min(6L, nrow(notes_df)),
              step = 1L
            ),
            shiny::actionButton(
              "irb_run_btn",
              "Run Offline Extraction & Verify Audit Chain",
              class = "btn-primary w-100 mb-3"
            ),
            shiny::tags$div(
              class = "d-grid gap-2",
              shiny::downloadButton("dl_html_report", "Download HTML Privacy Report", class = "btn-outline-success"),
              shiny::downloadButton("dl_irb_md", "Download IRB Narrative (.md)", class = "btn-outline-info")
            )
          )
        ),
        bslib::card(
          fill = FALSE,
          bslib::card_header("Verified Audit Ledger & Protocol Preview"),
          bslib::card_body(
            fill = FALSE,
            shiny::uiOutput("irb_status_ui"),
            bslib::navset_card_underline(
              bslib::nav_panel("Extracted Output", shiny::tableOutput("irb_extract_tbl")),
              bslib::nav_panel("IRB Narrative (Markdown)", shiny::uiOutput("irb_narrative_ui"))
            )
          )
        )
      )
    ),

    bslib::nav_spacer(),
    bslib::nav_item(
      bslib::input_dark_mode(id = "color_mode", mode = "light")
    )
  )

  server <- function(input, output, session) {
    session_dir <- tempfile("airgap_studio_")
    dir.create(session_dir, recursive = TRUE, showWarnings = FALSE)
    session$onSessionEnded(function() {
      unlink(session_dir, recursive = TRUE, force = TRUE)
    })

    # ---- Tab 1 Server ----
    shiny::observeEvent(input$pii_preset, {
      idx <- suppressWarnings(as.integer(input$pii_preset))
      if (!is.na(idx) && idx >= 1L && idx <= nrow(notes_df)) {
        shiny::updateTextAreaInput(session, "pii_text", value = notes_df$note_text[idx])
      }
    }, ignoreInit = TRUE)

    pii_diff_res <- shiny::reactive({
      ents <- input$pii_entities
      if (length(ents) == 0L) {
        cfg <- pii_config(entities = character(), detect_unlabeled_names = FALSE)
      } else {
        cfg <- pii_config(
          entities = ents,
          detect_unlabeled_names = isTRUE(input$pii_unlabeled_names)
        )
      }
      txt <- input$pii_text %||% ""
      pii_redaction_diff(txt, config = cfg, policy = input$pii_policy %||% "redact")
    })

    output$pii_kpis <- shiny::renderUI({
      d <- pii_diff_res()
      n_types <- nrow(d$report$by_entity)
      status_pill <- if (d$total_spans > 0L) {
        shiny::tags$span(class = "airgap-pill airgap-pill-pass", "SCRUBBED")
      } else {
        shiny::tags$span(class = "airgap-pill airgap-pill-info", "NO PII FOUND")
      }
      shiny::div(
        class = "airgap-kpi-row",
        shiny::div(class = "airgap-kpi-tile", shiny::div(class = "airgap-kpi-lbl", "Detected Spans"), shiny::div(class = "airgap-kpi-val", d$total_spans)),
        shiny::div(class = "airgap-kpi-tile", shiny::div(class = "airgap-kpi-lbl", "Entity Classes"), shiny::div(class = "airgap-kpi-val", n_types)),
        shiny::div(class = "airgap-kpi-tile", shiny::div(class = "airgap-kpi-lbl", "Policy"), shiny::div(class = "airgap-kpi-val", toupper(d$policy))),
        shiny::div(class = "airgap-kpi-tile", shiny::div(class = "airgap-kpi-lbl", "Gate Status"), shiny::div(class = "airgap-kpi-val", status_pill))
      )
    })

    output$pii_orig_html <- shiny::renderUI({
      d <- pii_diff_res()
      shiny::div(class = "airgap-diff-box", shiny::HTML(d$documents$original_html[1L]))
    })

    output$pii_red_html <- shiny::renderUI({
      d <- pii_diff_res()
      shiny::div(class = "airgap-diff-box", shiny::HTML(d$documents$redacted_html[1L]))
    })

    output$pii_entity_tbl <- shiny::renderTable({
      d <- pii_diff_res()
      if (nrow(d$report$by_entity) == 0L) {
        return(tibble::tibble(entity_type = "(none)", count = 0L))
      }
      d$report$by_entity[, c("entity_type", "count"), drop = FALSE]
    }, striped = TRUE, hover = TRUE, width = "100%")

    # ---- Tab 2 Server ----
    triad_res <- shiny::reactive({
      qis <- input$triad_qis
      if (length(qis) == 0L) qis <- "site"
      sens <- input$triad_sens %||% "diagnosis"
      k_v <- as.integer(input$triad_k %||% 5L)
      l_v <- as.integer(input$triad_l %||% 2L)
      t_v <- as.numeric(input$triad_t %||% 0.25)

      rk <- assess_reidentification_risk(
        demo_cohort, quasi_ids = qis, k_min = k_v, sensitive_col = sens, l_min = l_v
      )
      tc <- assess_t_closeness(
        demo_cohort, quasi_identifiers = qis, sensitive_col = sens, t_threshold = t_v
      )
      ak <- suppressWarnings(apply_k_anonymity(
        demo_cohort, quasi_ids = qis, k_min = k_v,
        strategy = input$triad_strategy %||% "suppress_rows",
        sensitive_col = sens, l_min = l_v
      ))
      list(rk = rk, tc = tc, ak = ak)
    })

    output$triad_gates_ui <- shiny::renderUI({
      tr <- triad_res()
      pill <- function(ok) {
        if (isTRUE(ok)) {
          shiny::tags$span(class = "airgap-pill airgap-pill-pass", "PASS")
        } else {
          shiny::tags$span(class = "airgap-pill airgap-pill-fail", "FAIL")
        }
      }
      shiny::div(
        class = "airgap-kpi-row",
        shiny::div(
          class = "airgap-kpi-tile",
          shiny::div(class = "airgap-kpi-lbl", paste0("k-Anonymity (k >= ", tr$rk$k_min, ")")),
          shiny::div(class = "airgap-kpi-val", pill(tr$rk$passes_k_anonymity), paste0(" min k=", tr$rk$min_k))
        ),
        shiny::div(
          class = "airgap-kpi-tile",
          shiny::div(class = "airgap-kpi-lbl", paste0("l-Diversity (l >= ", tr$rk$l_min, ")")),
          shiny::div(class = "airgap-kpi-val", pill(tr$rk$passes_l_diversity), paste0(" min l=", tr$rk$min_l))
        ),
        shiny::div(
          class = "airgap-kpi-tile",
          shiny::div(class = "airgap-kpi-lbl", paste0("t-Closeness (t <= ", tr$tc$t_threshold, ")")),
          shiny::div(class = "airgap-kpi-val", pill(tr$tc$passed), sprintf(" EMD=%.3f", tr$tc$max_distance))
        ),
        shiny::div(
          class = "airgap-kpi-tile",
          shiny::div(class = "airgap-kpi-lbl", "After Enforcement"),
          shiny::div(
            class = "airgap-kpi-val",
            pill(tr$ak$risk_after$passes_k_anonymity),
            paste0(" ", tr$ak$n_rows_after, "/", tr$ak$n_rows_before, " rows")
          )
        )
      )
    })

    output$triad_classes_tbl <- shiny::renderTable({
      triad_res()$rk$equivalence_classes
    }, striped = TRUE, hover = TRUE, width = "100%")

    output$triad_tclose_tbl <- shiny::renderTable({
      triad_res()$tc$equivalence_classes
    }, striped = TRUE, hover = TRUE, width = "100%")

    # ---- Tab 3 Server ----
    hw_res <- shiny::reactive({
      pb <- as.numeric(input$hw_params %||% "14")
      q <- input$hw_quant %||% "Q4_K_M"
      ctx <- as.integer(input$hw_ctx %||% "8192")
      bs <- as.integer(input$hw_batch %||% 2L)
      be <- input$hw_backend %||% "ollama"
      gpu_m <- input$hw_gpu %||% "nvidia"
      vram_h <- max(0, as.numeric(input$hw_vram %||% 24))
      ram_h <- max(4, as.numeric(input$hw_ram %||% 64))

      est <- estimate_vram_requirements(
        params_b = pb, quantization = q, context_length = ctx, batch_size = bs
      )
      rec <- suppressWarnings(recommend_runtime_config(
        vram_gb = if (identical(gpu_m, "none")) 0 else vram_h,
        ram_gb = ram_h,
        backend = be
      ))
      spec <- airgap_container_spec(
        backend = be,
        image_digest = paste0("sha256:", strrep("a", 64)),
        model_dir = "/srv/models",
        model_file = if (identical(be, "llama.cpp")) paste0("model-", pb, "b-", tolower(q), ".gguf") else NULL,
        gpu = gpu_m,
        memory_limit = rec$recommended$container_memory_limit,
        shm_size = rec$recommended$container_shm_size
      )
      list(
        est = est,
        rec = rec,
        fits_host = if (identical(gpu_m, "none")) est$total_vram_gb <= ram_h * 0.7 else est$total_vram_gb <= vram_h * 0.9,
        docker_run = emit_docker_run(spec),
        docker_compose = emit_docker_compose(spec),
        apptainer_def = emit_apptainer_def(spec)
      )
    })

    output$hw_kpis <- shiny::renderUI({
      h <- hw_res()
      fit_pill <- if (isTRUE(h$fits_host)) {
        shiny::tags$span(class = "airgap-pill airgap-pill-pass", "FITS HOST")
      } else {
        shiny::tags$span(class = "airgap-pill airgap-pill-fail", "EXCEEDS HOST VRAM")
      }
      shiny::div(
        class = "airgap-kpi-row",
        shiny::div(class = "airgap-kpi-tile", shiny::div(class = "airgap-kpi-lbl", "Weights VRAM"), shiny::div(class = "airgap-kpi-val", sprintf("%.2f GB", h$est$weights_gb))),
        shiny::div(class = "airgap-kpi-tile", shiny::div(class = "airgap-kpi-lbl", "KV-Cache VRAM"), shiny::div(class = "airgap-kpi-val", sprintf("%.2f GB", h$est$kv_cache_gb))),
        shiny::div(class = "airgap-kpi-tile", shiny::div(class = "airgap-kpi-lbl", "Total Estimated"), shiny::div(class = "airgap-kpi-val", sprintf("%.2f GB", h$est$total_vram_gb))),
        shiny::div(class = "airgap-kpi-tile", shiny::div(class = "airgap-kpi-lbl", "Host Fit"), shiny::div(class = "airgap-kpi-val", fit_pill))
      )
    })

    output$hw_docker_run <- shiny::renderUI({
      shiny::tags$pre(class = "airgap-code-pre", hw_res()$docker_run)
    })
    output$hw_docker_compose <- shiny::renderUI({
      shiny::tags$pre(class = "airgap-code-pre", hw_res()$docker_compose)
    })
    output$hw_apptainer <- shiny::renderUI({
      shiny::tags$pre(class = "airgap-code-pre", hw_res()$apptainer_def)
    })

    # ---- Tab 4 Server ----
    run_irb_workflow <- function() {
      nr <- max(1L, min(nrow(notes_df), as.integer(input$irb_nrows %||% 6L)))
      pol <- input$irb_policy %||% "redact"
      rand_tag <- paste(as.character(openssl::rand_bytes(3L)), collapse = "")
      aud_path <- file.path(session_dir, paste0("audit_", format(Sys.time(), "%H%M%S"), "_", rand_tag, ".jsonl"))
      sc <- extraction_schema(
        sentiment = schema_field("enum", values = c("positive", "neutral", "negative")),
        severity = schema_field("integer", min = 0L, max = 10L),
        crisis_flag = schema_field("logical")
      )
      key <- if (identical(pol, "pseudonymize")) pii_vault_key() else NULL
      res <- airgap_extract(
        data = notes_df[seq_len(nr), , drop = FALSE],
        text_col = "note_text",
        schema = sc,
        runtime = runtime_mock(seed = 42L),
        id_col = "note_id",
        pii_policy = pol,
        pii_key = key,
        audit_log_path = aud_path,
        progress = FALSE
      )
      ver <- audit_log_verify(aud_path, strict = TRUE)
      narr <- generate_irb_narrative(
        source = aud_path,
        study_title = input$irb_title %||% "Offline Clinical Note Coding Pilot",
        protocol_id = input$irb_proto %||% "IRB-2026-0700",
        institution = input$irb_inst %||% "University Research Center",
        pi_name = input$irb_pi %||% "Dr. Elena Vance"
      )
      rk <- assess_reidentification_risk(demo_cohort, c("site", "age_band"), k_min = 5L, sensitive_col = "diagnosis", l_min = 2L)
      tc <- assess_t_closeness(demo_cohort, c("site", "age_band"), sensitive_col = "diagnosis", t_threshold = 0.25)
      html_rep <- render_privacy_report_html(
        report = res,
        title = paste0(input$irb_title %||% "airgapllm", " - Privacy & Compliance Audit"),
        reid_risk = rk,
        t_closeness = tc,
        audit_verification = ver
      )
      list(res = res, ver = ver, narr = narr, html_rep = html_rep)
    }

    irb_state <- shiny::reactiveVal(NULL)
    shiny::observe({
      if (is.null(irb_state())) {
        irb_state(run_irb_workflow())
      }
    })
    shiny::observeEvent(input$irb_run_btn, {
      irb_state(run_irb_workflow())
    })

    output$irb_status_ui <- shiny::renderUI({
      st <- irb_state()
      if (is.null(st)) return(NULL)
      tp <- extraction_throughput(st$res)
      pr <- extraction_privacy_report(st$res)
      pill <- if (isTRUE(st$ver$valid)) {
        shiny::tags$span(class = "airgap-pill airgap-pill-pass", "VALID SHA-256 CHAIN")
      } else {
        shiny::tags$span(class = "airgap-pill airgap-pill-fail", "INVALID")
      }
      shiny::div(
        class = "airgap-kpi-row",
        shiny::div(class = "airgap-kpi-tile", shiny::div(class = "airgap-kpi-lbl", "Audit Chain"), shiny::div(class = "airgap-kpi-val", pill)),
        shiny::div(class = "airgap-kpi-tile", shiny::div(class = "airgap-kpi-lbl", "Rows Extracted"), shiny::div(class = "airgap-kpi-val", paste0(tp$rows_succeeded, " / ", tp$rows_total))),
        shiny::div(class = "airgap-kpi-tile", shiny::div(class = "airgap-kpi-lbl", "PII Scrubbed"), shiny::div(class = "airgap-kpi-val", pr$total_entities)),
        shiny::div(class = "airgap-kpi-tile", shiny::div(class = "airgap-kpi-lbl", "Chain Head"), shiny::div(class = "airgap-kpi-val", style = "font-size:0.85rem;font-family:monospace;", substr(st$ver$chain_head_hash, 1L, 22L)))
      )
    })

    output$irb_extract_tbl <- shiny::renderTable({
      st <- irb_state()
      if (is.null(st)) return(NULL)
      st$res[, c("note_id", "sentiment", "severity", "crisis_flag", ".status", ".attempts"), drop = FALSE]
    }, striped = TRUE, hover = TRUE, width = "100%")

    output$irb_narrative_ui <- shiny::renderUI({
      st <- irb_state()
      if (is.null(st)) return(NULL)
      shiny::tags$pre(class = "airgap-code-pre", as.character(st$narr))
    })

    output$dl_html_report <- shiny::downloadHandler(
      filename = function() paste0("airgapllm-privacy-report-", format(Sys.Date(), "%Y%m%d"), ".html"),
      content = function(file) {
        st <- irb_state()
        writeLines(as.character(st$html_rep), con = file, useBytes = TRUE)
      }
    )

    output$dl_irb_md <- shiny::downloadHandler(
      filename = function() paste0("airgapllm-irb-narrative-", format(Sys.Date(), "%Y%m%d"), ".md"),
      content = function(file) {
        st <- irb_state()
        writeLines(as.character(st$narr), con = file, useBytes = TRUE)
      }
    )
  }

  shiny::shinyApp(ui = ui, server = server)
}

#' Launch the Interactive Air-Gap Privacy & IRB Studio
#'
#' Launches (or returns without blocking when `launch = FALSE`) the interactive
#' `bslib` / `shiny` Air-Gap Privacy & IRB Studio built by [airgapllm_app()].
#' Requires the optional suggested packages `shiny` and `bslib`.
#'
#' @param launch.browser Logical or function passed to [shiny::runApp()]
#'   controlling whether to open the studio in a web browser (default
#'   `interactive()`).
#' @param port Optional integer TCP port for [shiny::runApp()].
#' @param launch Logical scalar; if `TRUE` (default), launches the application
#'   via [shiny::runApp()]. If `FALSE`, constructs and returns the
#'   `"shiny.appobj"` without blocking (ideal for automated tests and
#'   programmatic deployment).
#' @param ... Additional arguments forwarded to [shiny::runApp()] when
#'   `launch = TRUE`.
#'
#' @return A `"shiny.appobj"` when `launch = FALSE`, or the return value of
#'   [shiny::runApp()] when `launch = TRUE`.
#'
#' @export
#' @examples
#' if (requireNamespace("shiny", quietly = TRUE) &&
#'     requireNamespace("bslib", quietly = TRUE)) {
#'   app <- run_airgapllm_app(launch = FALSE)
#'   inherits(app, "shiny.appobj")
#' }
run_airgapllm_app <- function(
  launch.browser = interactive(),
  port = NULL,
  launch = TRUE,
  ...
) {
  rlang::check_installed(
    c("shiny", "bslib"),
    reason = "to launch the interactive airgapllm Privacy & IRB Studio."
  )
  assert_scalar_logical(launch, "launch")
  app <- airgapllm_app()
  if (isFALSE(launch)) {
    return(app)
  }
  shiny::runApp(app, port = port, launch.browser = launch.browser, ...)
}
