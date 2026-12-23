# Pillar 6 (v0.4.0): Quasi-Identifier & k-Anonymity / l-Diversity Risk Auditor

#' Build composite equivalence class keys across quasi-identifier columns
#' @noRd
build_equivalence_keys <- function(data, quasi_ids, include_na = TRUE) {
  n <- nrow(data)
  if (n == 0L) {
    return(list(keys = character(), excluded = logical()))
  }

  cols_chr <- vector("list", length(quasi_ids))
  has_na <- rep(FALSE, n)
  for (j in seq_along(quasi_ids)) {
    v <- data[[quasi_ids[j]]]
    na_j <- is.na(v)
    has_na <- has_na | na_j
    s <- as.character(v)
    enc <- character(n)
    enc[na_j] <- "N:"
    non_na <- !na_j
    if (any(non_na)) {
      enc[non_na] <- paste0("V", nchar(s[non_na], type = "bytes"), ":", s[non_na])
    }
    cols_chr[[j]] <- enc
  }

  keys <- do.call(paste, c(cols_chr, list(sep = "|")))
  if (!isTRUE(include_na)) {
    keys[has_na] <- NA_character_
    return(list(keys = keys, excluded = has_na))
  }
  list(keys = keys, excluded = rep(FALSE, n))
}

#' Assess Quasi-Identifier Re-Identification Risk (k-Anonymity & l-Diversity)
#'
#' Audits an extracted or clinical data frame across user-specified
#' quasi-identifiers (for example `age_band`, `zip3`, `gender`, `site`) to
#' quantify $k$-anonymity compliance, prosecutor and journalist
#' re-identification risks, sample uniqueness, and optional distinct
#' $l$-diversity for a sensitive outcome column. Equivalence class diagnostics
#' use opaque integer class IDs and aggregate counts only, never logging raw
#' participant records.
#'
#' @param data A data frame or tibble to audit.
#' @param quasi_ids Character vector of one or more quasi-identifier column
#'   names present in `data`.
#' @param k_min Integer minimum required equivalence class size (must be
#'   `>= 2L`, default `5L`).
#' @param sensitive_col Optional character scalar name of a sensitive outcome
#'   column in `data` for distinct $l$-diversity auditing.
#' @param l_min Integer minimum required number of distinct non-NA values of
#'   `sensitive_col` within every equivalence class (must be `>= 2L`, default
#'   `2L`). Ignored when `sensitive_col = NULL`.
#' @param sampling_fraction Numeric population sampling fraction in `(0, 1]`
#'   used to compute conservative journalist re-identification risk upper
#'   bounds (`min(1, sampling_fraction / k)`). Defaults to `1` (conservative
#'   full-population / census upper bound equal to prosecutor risk).
#' @param include_na Logical scalar; if `TRUE` (default), `NA` values in
#'   `quasi_ids` form their own equivalence category (`"<NA>"`). If `FALSE`,
#'   rows containing `NA` in any quasi-identifier are excluded from equivalence
#'   class grouping and reported in `n_rows_excluded_na`.
#'
#' @return An S3 object of class `"airgap_reid_risk"` containing:
#'   - `n_rows`, `n_rows_evaluated`, `n_rows_excluded_na`, `n_classes`
#'   - `quasi_ids`, `k_min`, `min_k`, `median_k`
#'   - `n_unique_rows`, `pct_unique_rows`
#'   - `n_violating_classes`, `n_violating_rows`, `pct_violating_rows`
#'   - `passes_k_anonymity` (logical)
#'   - `prosecutor_risk_max`, `prosecutor_risk_mean`
#'   - `journalist_risk_max`, `journalist_risk_mean`, `sampling_fraction`
#'   - `sensitive_col`, `l_min`, `min_l`, `n_l_violating_classes`,
#'     `n_l_violating_rows`, `pct_l_violating_rows`, `passes_l_diversity`
#'   - `equivalence_classes`: privacy-safe tibble indexed by opaque `class_id`
#'   - `row_class_size`: integer vector of class sizes aligned to `data` rows
#'   - `row_violates`: logical vector flagging rows failing $k$-anonymity (or
#'     $l$-diversity when `sensitive_col` is supplied)
#'
#' @export
#' @examples
#' df <- tibble::tibble(
#'   site = c(rep("North", 6), rep("South", 2), rep("West", 5)),
#'   wave = c(rep(1L, 6), rep(2L, 2), rep(1L, 5)),
#'   diagnosis = c("A", "B", "A", "B", "C", "A", "A", "A", "B", "C", "B", "C", "A")
#' )
#' assess_reidentification_risk(df, quasi_ids = c("site", "wave"),
#'                              k_min = 5L, sensitive_col = "diagnosis", l_min = 2L)
assess_reidentification_risk <- function(
  data,
  quasi_ids,
  k_min = 5L,
  sensitive_col = NULL,
  l_min = 2L,
  sampling_fraction = 1,
  include_na = TRUE
) {
  if (!is.data.frame(data)) {
    cli::cli_abort("{.arg data} must be a data frame or tibble.", class = "airgap_validation_error")
  }
  if (!is.character(quasi_ids) || length(quasi_ids) == 0L || any(is.na(quasi_ids)) || any(!nzchar(trimws(quasi_ids)))) {
    cli::cli_abort("{.arg quasi_ids} must be a non-empty character vector of column names.", class = "airgap_validation_error")
  }
  quasi_ids <- unique(quasi_ids)
  missing_q <- setdiff(quasi_ids, names(data))
  if (length(missing_q) > 0L) {
    cli::cli_abort(
      "Quasi-identifier column(s) not found in {.arg data}: {paste(missing_q, collapse = ', ')}.",
      class = "airgap_validation_error"
    )
  }

  k_min <- assert_scalar_int(k_min, "k_min", min = 2L)

  if (!is.null(sensitive_col)) {
    assert_scalar_string(sensitive_col, "sensitive_col")
    if (!sensitive_col %in% names(data)) {
      cli::cli_abort("Column {.val {sensitive_col}} not found in {.arg data}.", class = "airgap_validation_error")
    }
    if (sensitive_col %in% quasi_ids) {
      cli::cli_abort("{.arg sensitive_col} must not overlap with {.arg quasi_ids}.", class = "airgap_validation_error")
    }
    l_min <- assert_scalar_int(l_min, "l_min", min = 2L)
  } else {
    l_min <- NA_integer_
  }

  if (!is.numeric(sampling_fraction) || length(sampling_fraction) != 1L ||
      is.na(sampling_fraction) || !is.finite(sampling_fraction) ||
      sampling_fraction <= 0 || sampling_fraction > 1) {
    cli::cli_abort("{.arg sampling_fraction} must be a finite number in (0, 1].", class = "airgap_validation_error")
  }
  assert_scalar_logical(include_na, "include_na")

  n_total <- nrow(data)
  eq <- build_equivalence_keys(data, quasi_ids, include_na = include_na)
  eval_idx <- which(!eq$excluded)
  n_eval <- length(eval_idx)
  n_excl <- as.integer(n_total - n_eval)

  if (n_eval == 0L) {
    empty_tbl <- tibble::tibble(
      class_id = integer(),
      class_size = integer(),
      k_violation = logical(),
      prosecutor_risk = numeric(),
      journalist_risk = numeric(),
      l_distinct = integer(),
      l_violation = logical()
    )
    # Genuinely empty 0-row table passes; non-empty table with all rows excluded due to NA QIs MUST FAIL
    all_excl_fail <- n_total > 0L
    return(structure(
      list(
        n_rows = as.integer(n_total),
        n_rows_evaluated = 0L,
        n_rows_excluded_na = n_excl,
        n_classes = 0L,
        quasi_ids = quasi_ids,
        k_min = k_min,
        min_k = NA_integer_,
        median_k = NA_real_,
        n_unique_rows = 0L,
        pct_unique_rows = 0,
        n_violating_classes = 0L,
        n_violating_rows = if (all_excl_fail) as.integer(n_total) else 0L,
        pct_violating_rows = if (all_excl_fail) 100 else 0,
        passes_k_anonymity = !all_excl_fail,
        prosecutor_risk_max = if (all_excl_fail) 1 else 0,
        prosecutor_risk_mean = if (all_excl_fail) 1 else 0,
        journalist_risk_max = if (all_excl_fail) sampling_fraction else 0,
        journalist_risk_mean = if (all_excl_fail) sampling_fraction else 0,
        sampling_fraction = sampling_fraction,
        sensitive_col = sensitive_col,
        l_min = l_min,
        min_l = NA_integer_,
        n_l_violating_classes = 0L,
        n_l_violating_rows = if (all_excl_fail && !is.null(sensitive_col)) as.integer(n_total) else 0L,
        pct_l_violating_rows = if (all_excl_fail && !is.null(sensitive_col)) 100 else 0,
        passes_l_diversity = if (is.null(sensitive_col)) NA else !all_excl_fail,
        equivalence_classes = empty_tbl,
        row_class_size = rep(NA_integer_, n_total),
        row_violates = rep(all_excl_fail, n_total),
        assessed_at = utc_timestamp()
      ),
      class = "airgap_reid_risk"
    ))
  }

  eval_keys <- eq$keys[eval_idx]
  uniq_keys <- unique(eval_keys)
  cls_idx <- match(eval_keys, uniq_keys)
  cls_sizes <- tabulate(cls_idx, nbins = length(uniq_keys))

  row_k_eval <- cls_sizes[cls_idx]
  row_k_all <- rep(NA_integer_, n_total)
  row_k_all[eval_idx] <- as.integer(row_k_eval)

  cls_k_viol <- cls_sizes < k_min
  row_k_viol_eval <- row_k_eval < k_min

  cls_pros_risk <- 1 / cls_sizes
  cls_jour_risk <- pmin(1, sampling_fraction / cls_sizes)

  # Optional distinct l-diversity
  if (!is.null(sensitive_col)) {
    sens_eval <- data[[sensitive_col]][eval_idx]
    cls_l <- vapply(seq_along(uniq_keys), function(cid) {
      vals <- sens_eval[cls_idx == cid]
      vals <- vals[!is.na(vals)]
      length(unique(vals))
    }, integer(1L))
    cls_l_viol <- cls_l < l_min
    row_l_viol_eval <- cls_l_viol[cls_idx]
    min_l <- min(cls_l)
    n_l_viol_cls <- sum(cls_l_viol)
    n_l_viol_rows <- sum(row_l_viol_eval)
    pct_l_viol_rows <- round(100 * n_l_viol_rows / n_eval, 2)
    passes_l <- n_l_viol_rows == 0L
  } else {
    cls_l <- rep(NA_integer_, length(uniq_keys))
    cls_l_viol <- rep(NA, length(uniq_keys))
    row_l_viol_eval <- rep(FALSE, n_eval)
    min_l <- NA_integer_
    n_l_viol_cls <- 0L
    n_l_viol_rows <- 0L
    pct_l_viol_rows <- 0
    passes_l <- NA
  }

  row_viol_all <- rep(FALSE, n_total)
  row_viol_all[eval_idx] <- row_k_viol_eval | row_l_viol_eval
  # Conservatively treat excluded NA-QI rows (include_na = FALSE) as unverified/violating
  # so unique non-NA quasi-identifiers on partially-NA rows cannot escape suppression/masking.
  if (n_excl > 0L) {
    row_viol_all[eq$excluded] <- TRUE
  }

  ord_cls <- order(cls_sizes, seq_along(cls_sizes))
  eq_tbl <- tibble::tibble(
    class_id = seq_along(ord_cls),
    class_size = as.integer(cls_sizes[ord_cls]),
    k_violation = cls_k_viol[ord_cls],
    prosecutor_risk = round(cls_pros_risk[ord_cls], 4),
    journalist_risk = round(cls_jour_risk[ord_cls], 4),
    l_distinct = as.integer(cls_l[ord_cls]),
    l_violation = as.logical(cls_l_viol[ord_cls])
  )

  n_unique <- sum(row_k_eval == 1L)
  n_viol_rows <- sum(row_k_viol_eval)

  structure(
    list(
      n_rows = as.integer(n_total),
      n_rows_evaluated = as.integer(n_eval),
      n_rows_excluded_na = n_excl,
      n_classes = as.integer(length(uniq_keys)),
      quasi_ids = quasi_ids,
      k_min = k_min,
      min_k = as.integer(min(cls_sizes)),
      median_k = as.numeric(stats::median(cls_sizes)),
      n_unique_rows = as.integer(n_unique),
      pct_unique_rows = round(100 * n_unique / n_eval, 2),
      n_violating_classes = as.integer(sum(cls_k_viol)),
      n_violating_rows = as.integer(n_viol_rows),
      pct_violating_rows = round(100 * n_viol_rows / n_eval, 2),
      passes_k_anonymity = (n_viol_rows == 0L) && (n_excl == 0L),
      prosecutor_risk_max = round(max(cls_pros_risk), 4),
      prosecutor_risk_mean = round(mean(1 / row_k_eval), 4),
      journalist_risk_max = round(max(cls_jour_risk), 4),
      journalist_risk_mean = round(mean(pmin(1, sampling_fraction / row_k_eval)), 4),
      sampling_fraction = sampling_fraction,
      sensitive_col = sensitive_col,
      l_min = l_min,
      min_l = as.integer(min_l),
      n_l_violating_classes = as.integer(n_l_viol_cls),
      n_l_violating_rows = as.integer(n_l_viol_rows),
      pct_l_violating_rows = pct_l_viol_rows,
      passes_l_diversity = if (is.null(sensitive_col)) NA else (isTRUE(passes_l) && n_excl == 0L),
      equivalence_classes = eq_tbl,
      row_class_size = row_k_all,
      row_violates = row_viol_all,
      assessed_at = utc_timestamp()
    ),
    class = "airgap_reid_risk"
  )
}

#' @export
print.airgap_reid_risk <- function(x, ...) {
  k_tag <- if (isTRUE(x$passes_k_anonymity)) "PASS" else "FAIL"
  cat("<airgap_reid_risk> [k-anonymity (k>=", x$k_min, "): ", k_tag, "]\n", sep = "")
  cat("  Quasi-identifiers:   ", paste(x$quasi_ids, collapse = ", "), "\n", sep = "")
  cat("  Rows evaluated:      ", x$n_rows_evaluated, " / ", x$n_rows,
      " across ", x$n_classes, " equivalence class(es)\n", sep = "")
  cat("  Min / Median k:      ", x$min_k, " / ", x$median_k, "\n", sep = "")
  cat("  Sample uniques (k=1):", x$n_unique_rows, " (", x$pct_unique_rows, "%)\n", sep = "")
  cat("  Rows with k < ", x$k_min, ":     ", x$n_violating_rows, " (",
      x$pct_violating_rows, "%)\n", sep = "")
  cat("  Prosecutor risk:     max=", sprintf("%.4f", x$prosecutor_risk_max),
      " | mean=", sprintf("%.4f", x$prosecutor_risk_mean), "\n", sep = "")
  cat("  Journalist risk:     max=", sprintf("%.4f", x$journalist_risk_max),
      " | mean=", sprintf("%.4f", x$journalist_risk_mean),
      " (f=", x$sampling_fraction, ")\n", sep = "")
  if (!is.null(x$sensitive_col)) {
    l_tag <- if (isTRUE(x$passes_l_diversity)) "PASS" else "FAIL"
    cat("  l-diversity ('", x$sensitive_col, "', l>=", x$l_min, "): ", l_tag,
        " (min_l=", x$min_l, ", violating rows=", x$n_l_violating_rows,
        " [", x$pct_l_violating_rows, "%])\n", sep = "")
  }
  invisible(x)
}

#' Enforce k-Anonymity (and Optional l-Diversity) on a Research Table
#'
#' Applies safe row suppression (`"suppress_rows"`) or rare-class masking
#' (`"mask_rare"`) to eliminate equivalence classes violating `k_min` (and
#' optionally `l_min` distinct values of `sensitive_col`). Under `"mask_rare"`,
#' if the masked fallback class itself has fewer than `k_min` rows, additional
#' smallest equivalence classes are progressively generalized into `mask_value`
#' until the masked class meets `k_min` (preventing residual sub-`k` leakage).
#' Returns the privacy-safe data frame together with a before/after risk
#' reduction summary without ever logging raw participant values.
#'
#' @param data A data frame or tibble.
#' @param quasi_ids Character vector of quasi-identifier column names.
#' @param k_min Integer minimum required equivalence class size (`>= 2L`,
#'   default `5L`).
#' @param strategy Character scalar de-identification strategy:
#'   `"suppress_rows"` (default, removes violating rows) or `"mask_rare"`
#'   (replaces quasi-identifiers of violating rows with `mask_value`).
#' @param mask_value Character scalar replacement value used when
#'   `strategy = "mask_rare"` (default `"[SUPPRESSED]"`).
#' @param sensitive_col Optional character scalar sensitive outcome column for
#'   $l$-diversity enforcement.
#' @param l_min Integer minimum required distinct values of `sensitive_col`
#'   per class (`>= 2L`, default `2L`).
#' @param include_na Logical scalar passed to [assess_reidentification_risk()].
#'   Defaults to `TRUE`.
#'
#' @return An S3 object of class `"airgap_k_anonymized"` containing `data`
#'   (privacy-safe tibble), `strategy`, `k_min`, `l_min`, `n_rows_before`,
#'   `n_rows_after`, `n_rows_suppressed`, `n_rows_masked`, `risk_before`, and
#'   `risk_after`.
#'
#' @export
#' @examples
#' df <- tibble::tibble(
#'   site = c(rep("North", 6), rep("South", 2), rep("West", 5)),
#'   wave = c(rep(1L, 6), rep(2L, 2), rep(1L, 5)),
#'   score = seq_len(13)
#' )
#' res <- apply_k_anonymity(df, quasi_ids = c("site", "wave"), k_min = 5L)
#' res
apply_k_anonymity <- function(
  data,
  quasi_ids,
  k_min = 5L,
  strategy = c("suppress_rows", "mask_rare"),
  mask_value = "[SUPPRESSED]",
  sensitive_col = NULL,
  l_min = 2L,
  include_na = TRUE
) {
  strategy <- match.arg(strategy)
  assert_scalar_logical(include_na, "include_na")
  if (length(mask_value) != 1L || (!is.character(mask_value) && !is.logical(mask_value))) {
    cli::cli_abort("{.arg mask_value} must be a non-empty character scalar or `NA_character_`.", class = "airgap_validation_error")
  }
  if (!is.na(mask_value)) {
    assert_scalar_string(mask_value, "mask_value")
  } else {
    if (!isTRUE(include_na)) {
      cli::cli_abort(
        "{.arg mask_value} cannot be `NA` when `include_na = FALSE` because masked rows would be excluded from post-mask k-anonymity evaluation.",
        class = "airgap_validation_error"
      )
    }
    mask_value <- NA_character_
  }

  risk_before <- assess_reidentification_risk(
    data = data,
    quasi_ids = quasi_ids,
    k_min = k_min,
    sensitive_col = sensitive_col,
    l_min = l_min,
    include_na = include_na
  )

  safe_df <- tibble::as_tibble(data)
  viol_mask <- risk_before$row_violates
  n_suppressed <- 0L
  n_masked <- 0L

  if (any(viol_mask)) {
    if (identical(strategy, "suppress_rows")) {
      keep <- !viol_mask
      n_suppressed <- as.integer(sum(viol_mask))
      safe_df <- safe_df[keep, , drop = FALSE]
    } else {
      # Strategy: mask_rare with iterative protection against sub-k masked residual class
      masked_rows <- viol_mask
      eq <- build_equivalence_keys(safe_df, quasi_ids, include_na = include_na)

      # If masked_rows alone forms a class smaller than k_min (and dataset has >= k_min rows),
      # progressively absorb the smallest remaining equivalence class(es) into the masked class
      # so the final masked class itself satisfies k >= k_min (and l >= l_min if requested).
      if (nrow(safe_df) >= k_min) {
        for (iter in seq_len(max(1L, risk_before$n_classes))) {
          cur_masked_n <- sum(masked_rows)
          l_ok <- TRUE
          if (!is.null(sensitive_col) && cur_masked_n > 0L) {
            vals <- safe_df[[sensitive_col]][masked_rows]
            vals <- vals[!is.na(vals)]
            l_ok <- length(unique(vals)) >= l_min
          }
          if (cur_masked_n >= k_min && l_ok) break

          rem_idx <- which(!masked_rows & !eq$excluded)
          if (length(rem_idx) == 0L) break
          rem_keys <- eq$keys[rem_idx]
          tbl_rem <- table(rem_keys)
          smallest_key <- names(tbl_rem)[which.min(tbl_rem)]
          masked_rows[which(eq$keys == smallest_key)] <- TRUE
        }
      } else {
        masked_rows <- rep(TRUE, nrow(safe_df))
      }

      for (q in quasi_ids) {
        safe_df[[q]] <- as.character(safe_df[[q]])
        safe_df[[q]][masked_rows] <- mask_value
      }
      n_masked <- as.integer(sum(masked_rows))
    }
  }

  risk_after <- assess_reidentification_risk(
    data = safe_df,
    quasi_ids = quasi_ids,
    k_min = k_min,
    sensitive_col = sensitive_col,
    l_min = l_min,
    include_na = include_na
  )

  if (!isTRUE(risk_after$passes_k_anonymity) ||
      (!is.null(sensitive_col) && !isTRUE(risk_after$passes_l_diversity))) {
    cli::cli_warn(
      c(
        "De-identified table still does not satisfy target anonymity thresholds after `strategy = '{strategy}'`.",
        "i" = "Post-anonymization status: k-anonymity (k >= {k_min}) = {risk_after$passes_k_anonymity}{if (!is.null(sensitive_col)) paste0(', l-diversity (l >= ', l_min, ') = ', risk_after$passes_l_diversity) else ''}.",
        "i" = "Consider `strategy = 'suppress_rows'`, coarser quasi-identifier generalization, or larger cohort size."
      ),
      class = "airgap_anonymity_warning"
    )
  }

  structure(
    list(
      data = safe_df,
      strategy = strategy,
      k_min = as.integer(k_min),
      l_min = if (is.null(sensitive_col)) NA_integer_ else as.integer(l_min),
      n_rows_before = as.integer(nrow(data)),
      n_rows_after = as.integer(nrow(safe_df)),
      n_rows_suppressed = n_suppressed,
      n_rows_masked = n_masked,
      risk_before = risk_before,
      risk_after = risk_after
    ),
    class = "airgap_k_anonymized"
  )
}

#' @export
print.airgap_k_anonymized <- function(x, ...) {
  cat("<airgap_k_anonymized> [strategy=", x$strategy, ", k_min=", x$k_min, "]\n", sep = "")
  cat("  Rows:            ", x$n_rows_before, " -> ", x$n_rows_after,
      " (suppressed=", x$n_rows_suppressed, ", masked=", x$n_rows_masked, ")\n", sep = "")
  cat("  k-anonymity:     ",
      if (isTRUE(x$risk_before$passes_k_anonymity)) "PASS" else "FAIL",
      " -> ",
      if (isTRUE(x$risk_after$passes_k_anonymity)) "PASS" else "FAIL",
      " (min_k: ", x$risk_before$min_k, " -> ", x$risk_after$min_k, ")\n", sep = "")
  cat("  Prosecutor max:  ",
      sprintf("%.4f -> %.4f", x$risk_before$prosecutor_risk_max, x$risk_after$prosecutor_risk_max),
      "\n", sep = "")
  invisible(x)
}

#' Compute exact range-normalized 1-Wasserstein Earth Mover's Distance on 1D numeric support
#' @noRd
emd_numeric_1d <- function(cls_vals, global_u, global_cdf, global_range) {
  m <- length(global_u)
  if (m <= 1L || !is.finite(global_range) || global_range <= 0) {
    return(0)
  }
  if (length(cls_vals) == 0L) {
    return(1)
  }
  cls_counts <- tabulate(match(cls_vals, global_u), nbins = m)
  cls_cdf <- cumsum(cls_counts) / length(cls_vals)
  emd <- sum(abs(cls_cdf[-m] - global_cdf[-m]) * diff(global_u)) / global_range
  min(1, max(0, emd))
}

#' Compute exact Total Variation Distance (equal-ground-distance EMD) for categorical attributes
#' @noRd
tvd_categorical <- function(cls_vals, global_levels, global_probs) {
  k <- length(global_levels)
  if (k <= 1L) {
    return(if (length(cls_vals) == 0L) 1 else 0)
  }
  if (length(cls_vals) == 0L) {
    return(1)
  }
  cls_counts <- tabulate(match(cls_vals, global_levels), nbins = k)
  cls_probs <- cls_counts / length(cls_vals)
  tvd <- 0.5 * sum(abs(cls_probs - global_probs))
  min(1, max(0, tvd))
}

#' Assess t-Closeness Distributional Privacy Risk (Earth Mover's Distance)
#'
#' Completes the classical $k$-anonymity / $l$-diversity / $t$-closeness
#' privacy triad by measuring the distributional distance between a sensitive
#' outcome attribute inside each quasi-identifier equivalence class and the
#' global cohort distribution. Uses exact range-normalized 1-Wasserstein Earth
#' Mover's Distance for numeric/integer sensitive attributes and exact Total
#' Variation Distance (`0.5 * sum(|P - Q|)`) for categorical/logical sensitive
#' attributes. Equivalence class diagnostics use opaque integer class IDs and
#' summary statistics only, never exposing raw participant values.
#'
#' @param data A data frame or tibble to audit.
#' @param quasi_identifiers Character vector of one or more quasi-identifier
#'   column names in `data`.
#' @param sensitive_col Character scalar name of the sensitive attribute column
#'   in `data` (must not overlap with `quasi_identifiers`).
#' @param t_threshold Finite numeric scalar maximum allowable Earth Mover's
#'   Distance in `(0, 1]` (default `0.2`).
#' @param include_na Logical scalar; if `TRUE` (default), `NA` values in
#'   `quasi_identifiers` form their own equivalence category. If `FALSE`, rows
#'   with `NA` in any quasi-identifier are excluded from grouping and
#'   conservatively flagged as violating (fail-closed).
#'
#' @return An S3 object of class `"airgap_t_closeness"` containing:
#'   - `n_rows`, `n_rows_evaluated`, `n_rows_excluded_na`, `n_classes`
#'   - `quasi_identifiers`, `sensitive_col`, `sensitive_type`, `metric`
#'   - `t_threshold`, `max_distance`, `mean_distance`, `median_distance`
#'   - `n_violating_classes`, `n_violating_rows`, `pct_violating_rows`,
#'     `violating_classes`
#'   - `passed` (logical scalar)
#'   - `equivalence_classes`: privacy-safe tibble with `class_id`,
#'     `class_size`, `n_sensitive_non_na`, `distance`, and `violates`
#'   - `row_distance`, `row_violates`, and `assessed_at`
#'
#' @export
#' @examples
#' df <- tibble::tibble(
#'   site = c(rep("North", 6), rep("South", 6)),
#'   age_band = c(rep("30-39", 6), rep("50-59", 6)),
#'   phq9 = c(4, 6, 8, 10, 12, 14, 5, 7, 9, 11, 13, 15)
#' )
#' assess_t_closeness(df, quasi_identifiers = c("site", "age_band"),
#'                    sensitive_col = "phq9", t_threshold = 0.2)
assess_t_closeness <- function(
  data,
  quasi_identifiers,
  sensitive_col,
  t_threshold = 0.2,
  include_na = TRUE
) {
  if (!is.data.frame(data)) {
    cli::cli_abort("{.arg data} must be a data frame or tibble.", class = "airgap_validation_error")
  }
  if (!is.character(quasi_identifiers) || length(quasi_identifiers) == 0L ||
      any(is.na(quasi_identifiers)) || any(!nzchar(trimws(quasi_identifiers)))) {
    cli::cli_abort("{.arg quasi_identifiers} must be a non-empty character vector of column names.", class = "airgap_validation_error")
  }
  quasi_identifiers <- unique(quasi_identifiers)
  missing_q <- setdiff(quasi_identifiers, names(data))
  if (length(missing_q) > 0L) {
    cli::cli_abort(
      "Quasi-identifier column(s) not found in {.arg data}: {paste(missing_q, collapse = ', ')}.",
      class = "airgap_validation_error"
    )
  }

  assert_scalar_string(sensitive_col, "sensitive_col")
  if (!sensitive_col %in% names(data)) {
    cli::cli_abort("Column {.val {sensitive_col}} not found in {.arg data}.", class = "airgap_validation_error")
  }
  if (sensitive_col %in% quasi_identifiers) {
    cli::cli_abort("{.arg sensitive_col} must not overlap with {.arg quasi_identifiers}.", class = "airgap_validation_error")
  }

  if (!is.numeric(t_threshold) || is.logical(t_threshold) || length(t_threshold) != 1L ||
      is.na(t_threshold) || !is.finite(t_threshold) || t_threshold <= 0 || t_threshold > 1) {
    cli::cli_abort("{.arg t_threshold} must be a finite number in (0, 1].", class = "airgap_validation_error")
  }
  t_threshold <- as.numeric(t_threshold)
  assert_scalar_logical(include_na, "include_na")

  sens_col_vec <- data[[sensitive_col]]
  is_num <- is.numeric(sens_col_vec) && !inherits(sens_col_vec, c("Date", "POSIXt"))
  if (is_num) {
    non_na_num <- sens_col_vec[!is.na(sens_col_vec)]
    if (any(!is.finite(non_na_num))) {
      cli::cli_abort(
        "Numeric {.arg sensitive_col} {.val {sensitive_col}} contains non-finite values (`Inf`/`-Inf`/`NaN`).",
        class = "airgap_validation_error"
      )
    }
  }
  sens_type <- if (is_num) "numeric" else "categorical"
  metric_name <- if (is_num) "normalized_1_wasserstein" else "total_variation"

  n_total <- nrow(data)
  eq <- build_equivalence_keys(data, quasi_identifiers, include_na = include_na)
  eval_idx <- which(!eq$excluded)
  n_eval <- length(eval_idx)
  n_excl <- as.integer(n_total - n_eval)

  if (n_eval == 0L) {
    empty_tbl <- tibble::tibble(
      class_id = integer(),
      class_size = integer(),
      n_sensitive_non_na = integer(),
      distance = numeric(),
      violates = logical()
    )
    all_excl_fail <- n_total > 0L
    return(structure(
      list(
        n_rows = as.integer(n_total),
        n_rows_evaluated = 0L,
        n_rows_excluded_na = n_excl,
        n_classes = 0L,
        quasi_identifiers = quasi_identifiers,
        sensitive_col = sensitive_col,
        sensitive_type = sens_type,
        metric = metric_name,
        t_threshold = t_threshold,
        max_distance = if (all_excl_fail) 1 else 0,
        mean_distance = if (all_excl_fail) 1 else 0,
        median_distance = if (all_excl_fail) 1 else 0,
        n_violating_classes = 0L,
        n_violating_rows = if (all_excl_fail) as.integer(n_total) else 0L,
        pct_violating_rows = if (all_excl_fail) 100 else 0,
        violating_classes = integer(),
        passed = !all_excl_fail,
        equivalence_classes = empty_tbl,
        row_distance = rep(if (all_excl_fail) 1 else NA_real_, n_total),
        row_violates = rep(all_excl_fail, n_total),
        assessed_at = utc_timestamp()
      ),
      class = "airgap_t_closeness"
    ))
  }

  eval_keys <- eq$keys[eval_idx]
  uniq_keys <- unique(eval_keys)
  n_cls <- length(uniq_keys)
  cls_idx <- match(eval_keys, uniq_keys)
  cls_sizes <- tabulate(cls_idx, nbins = n_cls)

  sens_eval <- sens_col_vec[eval_idx]
  non_na_mask <- !is.na(sens_eval)
  global_non_na <- sens_eval[non_na_mask]

  cls_dist <- numeric(n_cls)
  cls_non_na_n <- integer(n_cls)

  if (length(global_non_na) == 0L) {
    cls_dist[] <- 0
    cls_non_na_n[] <- 0L
  } else if (is_num) {
    g_num <- as.numeric(global_non_na)
    g_u <- sort(unique(g_num))
    g_range <- g_u[length(g_u)] - g_u[1L]
    g_counts <- tabulate(match(g_num, g_u), nbins = length(g_u))
    g_cdf <- cumsum(g_counts) / length(g_num)

    for (cid in seq_len(n_cls)) {
      vals <- as.numeric(sens_eval[cls_idx == cid])
      vals <- vals[!is.na(vals)]
      cls_non_na_n[cid] <- as.integer(length(vals))
      cls_dist[cid] <- emd_numeric_1d(vals, g_u, g_cdf, g_range)
    }
  } else {
    g_chr <- as.character(global_non_na)
    g_levels <- sort(unique(g_chr))
    g_counts <- tabulate(match(g_chr, g_levels), nbins = length(g_levels))
    g_probs <- g_counts / length(g_chr)

    for (cid in seq_len(n_cls)) {
      vals <- sens_eval[cls_idx == cid]
      vals <- as.character(vals[!is.na(vals)])
      cls_non_na_n[cid] <- as.integer(length(vals))
      cls_dist[cid] <- tvd_categorical(vals, g_levels, g_probs)
    }
  }

  cls_viol <- cls_dist > (t_threshold + 1e-12)

  # Order classes by descending distance (most risky first), tie-breaking by class size
  ord_cls <- order(-cls_dist, cls_sizes, seq_len(n_cls))
  eq_tbl <- tibble::tibble(
    class_id = seq_len(n_cls),
    class_size = as.integer(cls_sizes[ord_cls]),
    n_sensitive_non_na = as.integer(cls_non_na_n[ord_cls]),
    distance = round(cls_dist[ord_cls], 6),
    violates = as.logical(cls_viol[ord_cls])
  )

  row_dist_all <- rep(NA_real_, n_total)
  row_dist_all[eval_idx] <- round(cls_dist[cls_idx], 6)

  row_viol_all <- rep(FALSE, n_total)
  row_viol_all[eval_idx] <- cls_viol[cls_idx]
  if (n_excl > 0L) {
    row_viol_all[eq$excluded] <- TRUE
  }

  viol_cls_ids <- eq_tbl$class_id[eq_tbl$violates]
  n_viol_rows_eval <- sum(cls_viol[cls_idx])

  structure(
    list(
      n_rows = as.integer(n_total),
      n_rows_evaluated = as.integer(n_eval),
      n_rows_excluded_na = n_excl,
      n_classes = as.integer(n_cls),
      quasi_identifiers = quasi_identifiers,
      sensitive_col = sensitive_col,
      sensitive_type = sens_type,
      metric = metric_name,
      t_threshold = t_threshold,
      max_distance = round(max(cls_dist), 6),
      mean_distance = round(mean(cls_dist), 6),
      median_distance = round(stats::median(cls_dist), 6),
      n_violating_classes = as.integer(sum(cls_viol)),
      n_violating_rows = as.integer(n_viol_rows_eval),
      pct_violating_rows = round(100 * n_viol_rows_eval / n_eval, 2),
      violating_classes = as.integer(viol_cls_ids),
      passed = (sum(cls_viol) == 0L) && (n_excl == 0L),
      equivalence_classes = eq_tbl,
      row_distance = row_dist_all,
      row_violates = row_viol_all,
      assessed_at = utc_timestamp()
    ),
    class = "airgap_t_closeness"
  )
}

#' @export
print.airgap_t_closeness <- function(x, ...) {
  tag <- if (isTRUE(x$passed)) "PASS" else "FAIL"
  cat("<airgap_t_closeness> [t-closeness (t<=", x$t_threshold, "): ", tag, "]\n", sep = "")
  cat("  Quasi-identifiers:   ", paste(x$quasi_identifiers, collapse = ", "), "\n", sep = "")
  cat("  Sensitive column:    ", x$sensitive_col, " (", x$sensitive_type, "; ", x$metric, ")\n", sep = "")
  cat("  Rows evaluated:      ", x$n_rows_evaluated, " / ", x$n_rows,
      " across ", x$n_classes, " equivalence class(es)\n", sep = "")
  cat("  EMD (max / med / mn):", sprintf(" %.4f / %.4f / %.4f\n",
      x$max_distance, x$median_distance, x$mean_distance), sep = "")
  cat("  Violating classes:   ", x$n_violating_classes, " (", x$n_violating_rows,
      " rows, ", x$pct_violating_rows, "%)\n", sep = "")
  invisible(x)
}
