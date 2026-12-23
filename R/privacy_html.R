# Pillar 10 (v0.7.0): Visual Redaction Diff & Standalone HTML Privacy Report

#' Strictly HTML-escape text to prevent XSS in inline diffs and HTML reports
#' @noRd
html_escape_strict <- function(x) {
  if (length(x) == 0L) return(character())
  s <- as.character(x)
  s[is.na(s)] <- ""
  s <- gsub("&", "&amp;", s, fixed = TRUE)
  s <- gsub("<", "&lt;", s, fixed = TRUE)
  s <- gsub(">", "&gt;", s, fixed = TRUE)
  s <- gsub("\"", "&quot;", s, fixed = TRUE)
  gsub("'", "&#39;", s, fixed = TRUE)
}

#' Sanitize an entity type identifier into a safe lowercase CSS class suffix
#' @noRd
sanitize_css_token <- function(x) {
  tok <- tolower(as.character(x)[1L])
  tok <- gsub("[^a-z0-9_-]", "-", tok, perl = TRUE)
  if (!nzchar(tok)) "custom" else tok
}

#' Build Visual Span-Level PII Redaction Diff with HTML-Escaped Highlights
#'
#' Compares original input text against deterministic pre-inference redaction or
#' keyed pseudonymization, returning structured span-level replacements together
#' with strictly HTML-escaped highlighted markup (`original_html` and
#' `redacted_html`) suitable for interactive audit review in Shiny or Quarto
#' dashboards. Every untrusted character in the source text and replacement
#' tokens is HTML-entity escaped (`&`, `<`, `>`, `"`, `'`) prior to tag wrapping,
#' eliminating cross-site scripting (XSS) injection risks.
#'
#' @param text Character vector of input documents.
#' @param config An [pii_config()] configuration object.
#' @param policy Character scalar privacy mode: `"redact"` (default) or
#'   `"pseudonymize"`.
#' @param key Optional secret key for `policy = "pseudonymize"`. When `NULL`
#'   under `"pseudonymize"`, an ephemeral session key is generated via
#'   [pii_vault_key()].
#'
#' @return An S3 object of class `"airgap_redaction_diff"` containing:
#'   - `policy`, `n_documents`, `total_spans`
#'   - `documents`: tibble with `doc_id`, `n_spans`, `redacted_text`,
#'     `original_html`, and `redacted_html`
#'   - `spans`: tibble with `doc_id`, `entity_type`, `start`, `end`,
#'     `original`, and `replacement`
#'   - `report`: aggregate-only `airgap_privacy_report` (zero raw PII)
#'   - `vault`: `airgap_pii_vault` when `policy = "pseudonymize"`, else `NULL`
#'
#' @export
#' @examples
#' diff_obj <- pii_redaction_diff(
#'   "Dr. Jane Doe emailed jane@clinic.org about SSN 123-45-6789."
#' )
#' diff_obj
#' diff_obj$documents$redacted_text
pii_redaction_diff <- function(
  text,
  config = pii_config(),
  policy = c("redact", "pseudonymize"),
  key = NULL
) {
  if (!is.character(text)) {
    cli::cli_abort("{.arg text} must be a character vector.", class = "airgap_validation_error")
  }
  if (!inherits(config, "airgap_pii_config")) {
    cli::cli_abort("{.arg config} must be an `airgap_pii_config` object.", class = "airgap_validation_error")
  }
  policy <- match.arg(policy)

  texts <- normalize_text_utf8(text)
  n <- length(texts)
  stopwords <- pii_name_stopwords()

  vault <- NULL
  subkeys <- NULL
  mappings <- list()
  if (identical(policy, "pseudonymize")) {
    eff_key <- key %||% pii_vault_key()
    subkeys <- derive_vault_subkeys(eff_key)
    vault <- new_pii_vault(key_fingerprint = subkeys$fingerprint)
  }

  doc_spans <- vector("list", n)
  doc_n_spans <- integer(n)
  redacted_vec <- character(n)
  orig_html_vec <- character(n)
  red_html_vec <- character(n)
  span_rows <- list()

  for (i in seq_len(n)) {
    txt <- texts[i]
    if (is.na(txt)) {
      doc_spans[[i]] <- list()
      doc_n_spans[i] <- 0L
      redacted_vec[i] <- NA_character_
      orig_html_vec[i] <- "<span class=\"airgap-na\">&lt;NA&gt;</span>"
      red_html_vec[i] <- "<span class=\"airgap-na\">&lt;NA&gt;</span>"
      next
    }
    if (!nzchar(txt)) {
      doc_spans[[i]] <- list()
      doc_n_spans[i] <- 0L
      redacted_vec[i] <- ""
      orig_html_vec[i] <- ""
      red_html_vec[i] <- ""
      next
    }

    spans <- detect_pii_single(txt, config = config, stopwords = stopwords)
    doc_spans[[i]] <- spans
    m <- length(spans)
    doc_n_spans[i] <- as.integer(m)

    if (m == 0L) {
      esc <- html_escape_strict(txt)
      redacted_vec[i] <- txt
      orig_html_vec[i] <- esc
      red_html_vec[i] <- esc
      next
    }

    repls <- character(m)
    orig_vals <- character(m)
    for (j in seq_len(m)) {
      sp <- spans[[j]]
      ov <- sp$text %||% substr(txt, sp$start, sp$end)
      orig_vals[j] <- ov
      if (identical(policy, "redact")) {
        repls[j] <- paste0("[REDACTED_", toupper(sp$entity_type), "]")
      } else {
        norm_val <- trimws(gsub("\\s+", " ", ov, perl = TRUE))
        digest_hex <- hash_to_hex(openssl::sha256(
          charToRaw(enc2utf8(paste0(sp$entity_type, ":", norm_val))),
          key = subkeys$pseudo_key
        ))
        tok <- paste0("<<", toupper(sp$entity_type), "_", substr(digest_hex, 1L, 10L), ">>")
        repls[j] <- tok
        if (is.null(mappings[[tok]])) {
          mappings[[tok]] <- list(entity_type = sp$entity_type, value = ov)
        }
      }
      span_rows[[length(span_rows) + 1L]] <- list(
        doc_id = as.integer(i),
        entity_type = sp$entity_type,
        start = as.integer(sp$start),
        end = as.integer(sp$end),
        original = ov,
        replacement = repls[j]
      )
    }

    redacted_vec[i] <- apply_span_replacements(txt, spans, repls)

    # Single-pass O(N + M) strictly HTML-escaped assembly
    txt_len <- nchar(txt, type = "chars")
    orig_parts <- character(2L * m + 1L)
    red_parts <- character(2L * m + 1L)
    cursor <- 1L
    out_k <- 1L

    for (j in seq_len(m)) {
      sp <- spans[[j]]
      if (sp$start > cursor) {
        plain <- html_escape_strict(substr(txt, cursor, sp$start - 1L))
        orig_parts[out_k] <- plain
        red_parts[out_k] <- plain
        out_k <- out_k + 1L
      }
      css_ent <- sanitize_css_token(sp$entity_type)
      lbl_esc <- html_escape_strict(toupper(sp$entity_type))
      orig_val_esc <- html_escape_strict(orig_vals[j])
      repl_val_esc <- html_escape_strict(repls[j])

      orig_parts[out_k] <- paste0(
        "<mark class=\"airgap-pii-mark airgap-pii-", css_ent,
        "\" data-entity=\"", css_ent,
        "\" title=\"", lbl_esc, "\">",
        orig_val_esc, "</mark>"
      )
      red_parts[out_k] <- paste0(
        "<span class=\"airgap-pii-repl airgap-pii-", css_ent,
        "\" data-entity=\"", css_ent,
        "\" title=\"", lbl_esc, "\">",
        repl_val_esc, "</span>"
      )
      out_k <- out_k + 1L
      cursor <- sp$end + 1L
    }
    if (cursor <= txt_len) {
      tail_plain <- html_escape_strict(substr(txt, cursor, txt_len))
      orig_parts[out_k] <- tail_plain
      red_parts[out_k] <- tail_plain
    }

    orig_html_vec[i] <- paste(orig_parts, collapse = "")
    red_html_vec[i] <- paste(red_parts, collapse = "")
  }

  if (!is.null(vault)) {
    vault$mappings <- mappings
  }

  spans_tbl <- if (length(span_rows) > 0L) {
    tibble::tibble(
      doc_id = vapply(span_rows, `[[`, integer(1L), "doc_id"),
      entity_type = vapply(span_rows, `[[`, character(1L), "entity_type"),
      start = vapply(span_rows, `[[`, integer(1L), "start"),
      end = vapply(span_rows, `[[`, integer(1L), "end"),
      original = vapply(span_rows, `[[`, character(1L), "original"),
      replacement = vapply(span_rows, `[[`, character(1L), "replacement")
    )
  } else {
    tibble::tibble(
      doc_id = integer(),
      entity_type = character(),
      start = integer(),
      end = integer(),
      original = character(),
      replacement = character()
    )
  }

  docs_tbl <- tibble::tibble(
    doc_id = seq_len(n),
    n_spans = doc_n_spans,
    redacted_text = redacted_vec,
    original_html = orig_html_vec,
    redacted_html = red_html_vec
  )

  report <- build_privacy_report_from_spans(n, doc_spans, config)

  structure(
    list(
      policy = policy,
      n_documents = as.integer(n),
      total_spans = as.integer(nrow(spans_tbl)),
      documents = docs_tbl,
      spans = spans_tbl,
      report = report,
      vault = vault
    ),
    class = "airgap_redaction_diff"
  )
}

#' @export
print.airgap_redaction_diff <- function(x, ...) {
  cat("<airgap_redaction_diff> [policy=", x$policy, "; aggregate summary, zero raw PII printed]\n", sep = "")
  cat("  Documents:   ", x$n_documents, "\n", sep = "")
  cat("  Total spans: ", x$total_spans, "\n", sep = "")
  if (nrow(x$report$by_entity) > 0L) {
    for (i in seq_len(nrow(x$report$by_entity))) {
      r <- x$report$by_entity[i, , drop = FALSE]
      cat("    - ", r$entity_type, ": ", r$count, "\n", sep = "")
    }
  }
  invisible(x)
}

#' Render a Self-Contained Zero-CDN HTML Privacy & Compliance Audit Report
#'
#' Generates a standalone, offline-ready HTML5 privacy and compliance summary
#' with embedded CSS (zero external CDN requests, fonts, or scripts) suitable
#' for IRB/HIPAA review packets, institutional data-governance records, or
#' Shiny report downloads. Displays aggregate PII entity counts, optional
#' $k$-anonymity / $l$-diversity / $t$-closeness pass/fail gates, optional
#' SHA-256 hash-chain audit log verification status, and strictly redacted
#' summaries without ever exposing raw participant text or raw PHI.
#'
#' @param report An `airgap_privacy_report`, `airgap_pii_audit`,
#'   `airgap_extraction`, `airgap_consensus`, `airgap_redaction_diff`, or a
#'   named list containing any combination of `privacy_report`, `reid_risk`,
#'   `t_closeness`, `audit_verification`, `manifest`, and `masked_previews`.
#' @param output_file Optional character scalar file path to write the
#'   standalone HTML report (verified via symlink-safe write confinement).
#' @param title Character scalar report heading (default
#'   `"airgapllm Privacy & Compliance Audit"`).
#' @param reid_risk Optional `airgap_reid_risk` object from
#'   [assess_reidentification_risk()].
#' @param t_closeness Optional `airgap_t_closeness` object from
#'   [assess_t_closeness()].
#' @param audit_verification Optional `airgap_audit_verification` object from
#'   [audit_log_verify()].
#'
#' @return A character scalar HTML5 string of class
#'   `c("airgap_privacy_html", "character")` (returned invisibly when
#'   `output_file` is provided, with `attr(res, "output_file")` set to the
#'   canonical written path).
#'
#' @export
#' @examples
#' data("synthetic_notes", package = "airgapllm")
#' aud <- pii_audit_dataframe(synthetic_notes, "note_text", id_col = "note_id")
#' html <- render_privacy_report_html(aud)
#' grepl("<!DOCTYPE html>", html, fixed = TRUE)
render_privacy_report_html <- function(
  report,
  output_file = NULL,
  title = "airgapllm Privacy & Compliance Audit",
  reid_risk = NULL,
  t_closeness = NULL,
  audit_verification = NULL
) {
  assert_scalar_string(title, "title")
  if (!is.null(output_file)) {
    assert_scalar_string(output_file, "output_file")
    assert_safe_write_target(output_file, arg = "output_file")
  }

  priv_rep <- NULL
  manifest <- NULL
  advisories <- character()
  redacted_previews <- NULL
  eff_reid <- reid_risk
  eff_tclose <- t_closeness
  eff_audit <- audit_verification

  if (inherits(report, "airgap_privacy_report")) {
    priv_rep <- report
  } else if (inherits(report, "airgap_pii_audit")) {
    priv_rep <- report$report
    advisories <- report$warnings %||% character()
    redacted_previews <- report$masked_previews
  } else if (inherits(report, c("airgap_extraction", "airgap_consensus"))) {
    priv_rep <- extraction_privacy_report(report)
    manifest <- extraction_manifest(report)
  } else if (inherits(report, "airgap_redaction_diff")) {
    priv_rep <- report$report
    if (nrow(report$documents) > 0L) {
      redacted_previews <- tibble::tibble(
        row_id = as.character(report$documents$doc_id),
        n_entities = as.integer(report$documents$n_spans),
        redacted_preview = substr(
          gsub("\\s+", " ", ifelse(is.na(report$documents$redacted_text), "<NA>", report$documents$redacted_text), perl = TRUE),
          1L, 140L
        )
      )
    }
  } else if (is.list(report) && !is.data.frame(report)) {
    priv_rep <- report$privacy_report %||% report$report
    manifest <- report$manifest
    advisories <- report$warnings %||% character()
    redacted_previews <- report$masked_previews
    eff_reid <- eff_reid %||% report$reid_risk
    eff_tclose <- eff_tclose %||% report$t_closeness
    eff_audit <- eff_audit %||% report$audit_verification
  } else {
    cli::cli_abort(
      "{.arg report} must be an `airgap_privacy_report`, `airgap_pii_audit`, `airgap_extraction`, `airgap_consensus`, `airgap_redaction_diff`, or named list.",
      class = "airgap_validation_error"
    )
  }

  if (!is.null(priv_rep) && !inherits(priv_rep, "airgap_privacy_report")) {
    cli::cli_abort("Resolved privacy report must be an `airgap_privacy_report` object.", class = "airgap_validation_error")
  }
  if (!is.null(eff_reid) && !inherits(eff_reid, "airgap_reid_risk")) {
    cli::cli_abort("{.arg reid_risk} must be an `airgap_reid_risk` object.", class = "airgap_validation_error")
  }
  if (!is.null(eff_tclose) && !inherits(eff_tclose, "airgap_t_closeness")) {
    cli::cli_abort("{.arg t_closeness} must be an `airgap_t_closeness` object.", class = "airgap_validation_error")
  }
  if (!is.null(eff_audit) && !inherits(eff_audit, "airgap_audit_verification")) {
    cli::cli_abort("{.arg audit_verification} must be an `airgap_audit_verification` object.", class = "airgap_validation_error")
  }

  badge_html <- function(ok, pass_label = "PASS", fail_label = "FAIL") {
    if (is.na(ok)) {
      return("<span class=\"badge badge-neutral\">N/A</span>")
    }
    if (isTRUE(ok)) {
      paste0("<span class=\"badge badge-pass\">", html_escape_strict(pass_label), "</span>")
    } else {
      paste0("<span class=\"badge badge-fail\">", html_escape_strict(fail_label), "</span>")
    }
  }

  # KPI summary cards
  n_docs <- if (!is.null(priv_rep)) priv_rep$n_documents else 0L
  n_with <- if (!is.null(priv_rep)) priv_rep$n_documents_with_pii else 0L
  pct_with <- if (!is.null(priv_rep)) priv_rep$pct_documents_with_pii else 0
  tot_spans <- if (!is.null(priv_rep)) priv_rep$total_entities else 0L
  out_leaks <- if (!is.null(manifest)) as.integer(manifest$output_pii_leaks %||% 0L) else 0L

  kpi_html <- paste0(
    "<div class=\"kpi-grid\">",
    "<div class=\"kpi-card\"><div class=\"kpi-label\">Documents Scanned</div><div class=\"kpi-val\">", n_docs, "</div></div>",
    "<div class=\"kpi-card\"><div class=\"kpi-label\">Documents with PII</div><div class=\"kpi-val\">", n_with,
    " <span class=\"kpi-sub\">(", pct_with, "%)</span></div></div>",
    "<div class=\"kpi-card\"><div class=\"kpi-label\">Total PII Spans Redacted</div><div class=\"kpi-val\">", tot_spans, "</div></div>",
    "<div class=\"kpi-card\"><div class=\"kpi-label\">Post-Inference Leaks</div><div class=\"kpi-val\">", out_leaks,
    " ", badge_html(out_leaks == 0L, "CLEAN", "FLAGGED"), "</div></div>",
    "</div>"
  )

  # Entity breakdown table
  ent_section <- ""
  if (!is.null(priv_rep)) {
    by_ent <- priv_rep$by_entity
    if (nrow(by_ent) > 0L) {
      max_cnt <- max(by_ent$count, 1L)
      rows_html <- vapply(seq_len(nrow(by_ent)), function(i) {
        r <- by_ent[i, , drop = FALSE]
        bar_w <- round(100 * r$count / max_cnt, 1)
        paste0(
          "<tr>",
          "<td><code>", html_escape_strict(r$entity_type), "</code></td>",
          "<td class=\"num\">", r$count, "</td>",
          "<td class=\"num\">", r$n_documents, " (", r$pct_documents, "%)</td>",
          "<td><div class=\"bar-track\"><div class=\"bar-fill\" style=\"width:", bar_w, "%;\"></div></div></td>",
          "</tr>"
        )
      }, character(1L))
      ent_body <- paste0(
        "<table><thead><tr><th>Entity Class</th><th class=\"num\">Spans</th><th class=\"num\">Documents</th><th>Relative Volume</th></tr></thead><tbody>",
        paste(rows_html, collapse = ""),
        "</tbody></table>"
      )
    } else {
      ent_body <- "<p class=\"muted\">Zero direct PII spans detected across scanned documents.</p>"
    }
    ent_section <- paste0(
      "<section class=\"card\"><h2>1. Pre-Inference PII Entity Breakdown</h2>",
      ent_body,
      "<p class=\"meta\">PII config digest: <code>", html_escape_strict(priv_rep$config_digest), "</code></p>",
      "</section>"
    )
  }

  # Privacy Triad section (k-anonymity, l-diversity, t-closeness)
  triad_cards <- character()
  if (!is.null(eff_reid)) {
    triad_cards <- c(
      triad_cards,
      paste0(
        "<div class=\"gate-card\">",
        "<div class=\"gate-hdr\"><strong>k-Anonymity (k &ge; ", eff_reid$k_min, ")</strong> ",
        badge_html(eff_reid$passes_k_anonymity), "</div>",
        "<p>Min k: <strong>", html_escape_strict(as.character(eff_reid$min_k %||% NA)), "</strong> | ",
        "Classes: <strong>", eff_reid$n_classes, "</strong> | ",
        "Violating rows: <strong>", eff_reid$n_violating_rows, "</strong> (", eff_reid$pct_violating_rows, "%)</p>",
        "<p class=\"meta\">Prosecutor max risk: ", sprintf("%.4f", eff_reid$prosecutor_risk_max),
        " | Journalist max risk: ", sprintf("%.4f", eff_reid$journalist_risk_max), "</p>",
        "</div>"
      )
    )
    if (!is.null(eff_reid$sensitive_col)) {
      triad_cards <- c(
        triad_cards,
        paste0(
          "<div class=\"gate-card\">",
          "<div class=\"gate-hdr\"><strong>l-Diversity (l &ge; ", eff_reid$l_min, ")</strong> ",
          badge_html(eff_reid$passes_l_diversity), "</div>",
          "<p>Sensitive column: <code>", html_escape_strict(eff_reid$sensitive_col), "</code> | ",
          "Min l: <strong>", html_escape_strict(as.character(eff_reid$min_l %||% NA)), "</strong> | ",
          "Violating rows: <strong>", eff_reid$n_l_violating_rows, "</strong> (", eff_reid$pct_l_violating_rows, "%)</p>",
          "</div>"
        )
      )
    }
  }
  if (!is.null(eff_tclose)) {
    triad_cards <- c(
      triad_cards,
      paste0(
        "<div class=\"gate-card\">",
        "<div class=\"gate-hdr\"><strong>t-Closeness (t &le; ", eff_tclose$t_threshold, ")</strong> ",
        badge_html(eff_tclose$passed), "</div>",
        "<p>Sensitive column: <code>", html_escape_strict(eff_tclose$sensitive_col), "</code> (",
        html_escape_strict(eff_tclose$metric), ")</p>",
        "<p class=\"meta\">Max EMD: <strong>", sprintf("%.4f", eff_tclose$max_distance),
        "</strong> | Median EMD: ", sprintf("%.4f", eff_tclose$median_distance),
        " | Violating classes: ", eff_tclose$n_violating_classes, " (", eff_tclose$pct_violating_rows, "% rows)</p>",
        "</div>"
      )
    )
  }
  triad_section <- if (length(triad_cards) > 0L) {
    paste0(
      "<section class=\"card\"><h2>2. Cohort Privacy Triad Gates (k-Anonymity / l-Diversity / t-Closeness)</h2>",
      "<div class=\"gate-grid\">", paste(triad_cards, collapse = ""), "</div></section>"
    )
  } else {
    ""
  }

  # Audit hash-chain verification & run provenance
  audit_parts <- character()
  if (!is.null(eff_audit)) {
    audit_parts <- c(
      audit_parts,
      paste0(
        "<div class=\"gate-card\">",
        "<div class=\"gate-hdr\"><strong>Cryptographic Hash-Chain Audit Log</strong> ",
        badge_html(eff_audit$valid, "VALID CHAIN", "TAMPERED"), "</div>",
        "<p>Entries verified: <strong>", eff_audit$n_entries, "</strong></p>",
        "<p class=\"meta\">Chain head SHA-256: <code>",
        html_escape_strict(eff_audit$chain_head_hash %||% "N/A"), "</code></p>",
        "</div>"
      )
    )
  }
  if (!is.null(manifest)) {
    audit_parts <- c(
      audit_parts,
      paste0(
        "<div class=\"gate-card\">",
        "<div class=\"gate-hdr\"><strong>Air-Gap Execution Provenance</strong> ",
        badge_html(identical(manifest$isolation_status, "PASS"), "ISOLATED", "CHECK"), "</div>",
        "<p>Run ID: <code>", html_escape_strict(manifest$run_id %||% "N/A"), "</code> | ",
        "Model: <code>", html_escape_strict(manifest$model_name %||% "N/A"), "</code> | ",
        "Policy: <code>", html_escape_strict(manifest$pii_policy %||% "N/A"), "</code></p>",
        "<p class=\"meta\">Preflight hash: <code>", html_escape_strict(manifest$preflight_hash %||% "N/A"), "</code></p>",
        "</div>"
      )
    )
  }
  audit_section <- if (length(audit_parts) > 0L) {
    paste0(
      "<section class=\"card\"><h2>3. Immutable Audit Trail &amp; Air-Gap Verification</h2>",
      "<div class=\"gate-grid\">", paste(audit_parts, collapse = ""), "</div></section>"
    )
  } else {
    ""
  }

  # Advisories & strictly redacted preview snippets (ZERO raw PHI)
  adv_section <- ""
  if (length(advisories) > 0L || (!is.null(redacted_previews) && nrow(redacted_previews) > 0L)) {
    adv_list <- if (length(advisories) > 0L) {
      paste0(
        "<ul>",
        paste(vapply(advisories, function(w) paste0("<li>", html_escape_strict(w), "</li>"), character(1L)), collapse = ""),
        "</ul>"
      )
    } else {
      ""
    }
    prev_tbl <- if (!is.null(redacted_previews) && nrow(redacted_previews) > 0L) {
      show_n <- min(nrow(redacted_previews), 10L)
      p_rows <- vapply(seq_len(show_n), function(i) {
        r <- redacted_previews[i, , drop = FALSE]
        paste0(
          "<tr><td><code>", html_escape_strict(r$row_id), "</code></td>",
          "<td class=\"num\">", r$n_entities, "</td>",
          "<td>", html_escape_strict(r$redacted_preview), "</td></tr>"
        )
      }, character(1L))
      paste0(
        "<h3>Redacted Preview Snippets (Zero Raw PHI)</h3>",
        "<table><thead><tr><th>Row ID</th><th class=\"num\">Spans</th><th>Redacted Text</th></tr></thead><tbody>",
        paste(p_rows, collapse = ""),
        "</tbody></table>"
      )
    } else {
      ""
    }
    adv_section <- paste0(
      "<section class=\"card\"><h2>4. Privacy Advisories &amp; Redacted Previews</h2>",
      adv_list, prev_tbl, "</section>"
    )
  }

  ts_now <- utc_timestamp()
  pkg_ver <- airgapllm_version()

  css <- paste(
    ":root{--bg:#f8fafc;--card:#ffffff;--ink:#0f172a;--muted:#475569;--border:#e2e8f0;--accent:#059669;--cyan:#06b6d4;--pass-bg:#dcfce7;--pass-ink:#166534;--fail-bg:#fee2e2;--fail-ink:#991b1b;}",
    "*{box-sizing:border-box;} body{margin:0;padding:24px;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:var(--bg);color:var(--ink);line-height:1.55;}",
    ".wrap{max-width:980px;margin:0 auto;}",
    ".hero{background:linear-gradient(120deg,#064e3b 0%,#059669 52%,#06b6d4 100%);color:#fff;padding:24px 28px;border-radius:14px;margin-bottom:20px;box-shadow:0 8px 24px rgba(6,78,59,.18);}",
    ".hero h1{margin:0 0 6px 0;font-size:1.6rem;font-weight:700;} .hero p{margin:0;opacity:.92;font-size:.92rem;}",
    ".kpi-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:14px;margin-bottom:18px;}",
    ".kpi-card{background:var(--card);border:1px solid var(--border);border-radius:10px;padding:14px 16px;}",
    ".kpi-label{font-size:.8rem;color:var(--muted);text-transform:uppercase;letter-spacing:.04em;} .kpi-val{font-size:1.5rem;font-weight:700;margin-top:4px;} .kpi-sub{font-size:.9rem;font-weight:500;color:var(--muted);}",
    ".card{background:var(--card);border:1px solid var(--border);border-radius:12px;padding:18px 22px;margin-bottom:16px;}",
    ".card h2{margin:0 0 12px 0;font-size:1.15rem;color:#064e3b;} .card h3{margin:14px 0 8px 0;font-size:.98rem;}",
    ".gate-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:12px;}",
    ".gate-card{border:1px solid var(--border);border-radius:10px;padding:14px;background:#f8fafc;}",
    ".gate-hdr{display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;}",
    "table{width:100%;border-collapse:collapse;font-size:.9rem;} th,td{padding:8px 10px;border-bottom:1px solid var(--border);text-align:left;} th{color:var(--muted);font-weight:600;} .num{text-align:right;white-space:nowrap;}",
    ".bar-track{width:100%;height:10px;background:#e2e8f0;border-radius:999px;overflow:hidden;} .bar-fill{height:100%;background:linear-gradient(90deg,var(--accent),var(--cyan));border-radius:999px;}",
    ".badge{display:inline-block;padding:2px 9px;border-radius:999px;font-size:.76rem;font-weight:700;letter-spacing:.03em;}",
    ".badge-pass{background:var(--pass-bg);color:var(--pass-ink);} .badge-fail{background:var(--fail-bg);color:var(--fail-ink);} .badge-neutral{background:#e2e8f0;color:#334155;}",
    "code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.86em;background:#f1f5f9;padding:1px 5px;border-radius:4px;word-break:break-all;}",
    ".meta,.muted{color:var(--muted);font-size:.85rem;} footer{text-align:center;color:var(--muted);font-size:.8rem;margin-top:20px;}",
    collapse = "\n"
  )

  html_str <- paste0(
    "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n",
    "<meta charset=\"UTF-8\">\n",
    "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n",
    "<title>", html_escape_strict(title), "</title>\n",
    "<style>\n", css, "\n</style>\n</head>\n<body>\n<div class=\"wrap\">\n",
    "<header class=\"hero\"><h1>", html_escape_strict(title), "</h1>",
    "<p>Offline Self-Contained Zero-PHI Compliance Summary | Generated ", html_escape_strict(ts_now),
    " | airgapllm v", html_escape_strict(pkg_ver), "</p></header>\n",
    kpi_html, "\n",
    ent_section, "\n",
    triad_section, "\n",
    audit_section, "\n",
    adv_section, "\n",
    "<footer>Generated 100% offline by airgapllm v", html_escape_strict(pkg_ver),
    " with zero external CDN assets and zero raw participant identifiers.</footer>\n",
    "</div>\n</body>\n</html>\n"
  )

  class(html_str) <- c("airgap_privacy_html", "character")

  if (!is.null(output_file)) {
    dir.create(dirname(output_file), recursive = TRUE, showWarnings = FALSE)
    tmp_path <- paste0(output_file, ".tmp.", Sys.getpid())
    assert_safe_write_target(tmp_path, arg = "tmp_path")
    on.exit(if (file.exists(tmp_path)) unlink(tmp_path), add = TRUE)
    writeLines(html_str, con = tmp_path, useBytes = TRUE)
    if (!isTRUE(suppressWarnings(file.rename(tmp_path, output_file)))) {
      file.copy(tmp_path, output_file, overwrite = TRUE)
      unlink(tmp_path)
    }
    attr(html_str, "output_file") <- normalizePath(output_file, winslash = "/", mustWork = TRUE)
    return(invisible(html_str))
  }

  html_str
}

#' @export
print.airgap_privacy_html <- function(x, ...) {
  out_f <- attr(x, "output_file")
  cat("<airgap_privacy_html> (", nchar(x, type = "bytes"), " bytes, zero-CDN standalone HTML5)\n", sep = "")
  if (!is.null(out_f)) {
    cat("  Saved to: ", out_f, "\n", sep = "")
  }
  invisible(x)
}
