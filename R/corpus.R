# Pillar 9 (v0.7.0): Hardened Local Corpus Ingestion with Provenance Fingerprints

#' Extract lowercase file extension using base R (zero extra package dependencies)
#' @noRd
corpus_file_ext <- function(path) {
  bn <- basename(path)
  if (!grepl("\\.[^.]+$", bn)) return("")
  tolower(sub("^.*\\.", "", bn))
}

#' Extract filename stem without final extension using base R
#' @noRd
corpus_file_stem <- function(path) {
  sub("\\.[^.]+$", "", basename(path))
}

#' Read a local file safely as UTF-8 text lines with NUL-byte check
#' @noRd
read_file_utf8_safe <- function(path, size_bytes) {
  if (is.na(size_bytes) || size_bytes == 0) {
    return("")
  }
  con <- file(path, open = "rb")
  on.exit(try(close(con), silent = TRUE), add = TRUE)
  raw_bytes <- readBin(con, what = "raw", n = size_bytes)
  if (length(raw_bytes) == 0L) return("")
  if (any(raw_bytes == as.raw(0x00))) {
    cli::cli_abort(
      "Binary or NUL-byte content rejected during text corpus ingestion: {.path {basename(path)}}.",
      class = "airgap_validation_error"
    )
  }
  txt <- rawToChar(raw_bytes)
  normalize_text_utf8(txt)
}

#' Auto-detect or validate text/id column in tabular corpus records
#' @noRd
resolve_corpus_column <- function(col_names, requested, candidates, file_label, required = TRUE) {
  if (!is.null(requested)) {
    if (!requested %in% col_names) {
      cli::cli_abort(
        "Requested column {.val {requested}} not found in {.file {file_label}} (available: {paste(col_names, collapse = ', ')}).",
        class = "airgap_validation_error"
      )
    }
    return(requested)
  }
  low_names <- tolower(col_names)
  for (cand in candidates) {
    hit <- which(low_names == cand)
    if (length(hit) > 0L) return(col_names[hit[1L]])
  }
  if (isTRUE(required)) {
    cli::cli_abort(
      "Could not auto-detect text column in {.file {file_label}}; specify {.arg text_col} explicitly.",
      class = "airgap_validation_error"
    )
  }
  NULL
}

#' Safely Ingest a Local Clinical or Research Text Corpus
#'
#' Reads a single local file or directory of local `.txt`, `.csv`, `.tsv`, or
#' `.jsonl` documents into a standardized, UTF-8-normalized tibble ready for
#' [pii_audit_dataframe()], [chunk_clinical_texts()], or [airgap_extract()].
#' Enforces strict symlink-escape rejection (via `assert_path_confined()`),
#' per-file size limits (`max_file_mb`), NUL-byte rejection, and deterministic
#' ordering while attaching streaming SHA-256 fingerprints of every ingested
#' source file as `attr(x, "corpus_metadata")`.
#'
#' @param path Character scalar path to a local file or directory.
#' @param pattern Character scalar PCRE regular expression selecting filenames
#'   when `path` is a directory (default `"\\.(txt|csv|tsv|jsonl)$"`).
#' @param text_col Optional character scalar column/field name containing text
#'   for `.csv`, `.tsv`, or `.jsonl` inputs. When `NULL`, auto-detects common
#'   text column names (`text`, `note_text`, `note`, `content`, `document`,
#'   `body`, `transcript`, `narrative`). Ignored for `.txt` files.
#' @param id_col Optional character scalar column/field name supplying document
#'   IDs for `.csv`, `.tsv`, or `.jsonl` inputs. When `NULL`, auto-detects
#'   common ID columns (`doc_id`, `id`, `note_id`, `record_id`, `row_id`) or
#'   synthesizes deterministic IDs from filenames and row numbers.
#' @param max_file_mb Positive finite numeric scalar maximum allowable file size
#'   in megabytes (default `25`). Files exceeding this ceiling abort with an
#'   `airgap_security_error`.
#' @param recursive Logical scalar; when `path` is a directory, recurse into
#'   subdirectories while rejecting any symbolic link components (default
#'   `FALSE`).
#'
#' @return A tibble of class `c("airgap_corpus", "tbl_df", "tbl", "data.frame")`
#'   with columns `doc_id`, `text`, `source_file`, `source_sha256`, and
#'   `char_count`. Source file digests and corpus-level provenance are attached
#'   in `attr(result, "corpus_metadata")`.
#'
#' @export
#' @examples
#' d <- file.path(tempdir(), "airgap_corpus_demo")
#' dir.create(d, showWarnings = FALSE)
#' writeLines("Patient reported improved sleep hygiene.", file.path(d, "note_01.txt"))
#' writeLines("Mood steady; coping skills practiced.", file.path(d, "note_02.txt"))
#' corp <- read_local_corpus(d)
#' corp[, c("doc_id", "source_file", "char_count")]
#' attr(corp, "corpus_metadata")$corpus_digest
#' unlink(d, recursive = TRUE)
read_local_corpus <- function(
  path,
  pattern = "\\.(txt|csv|tsv|jsonl)$",
  text_col = NULL,
  id_col = NULL,
  max_file_mb = 25,
  recursive = FALSE
) {
  assert_scalar_string(path, "path")
  assert_no_control_chars(path, "path")
  assert_scalar_string(pattern, "pattern")
  assert_no_control_chars(pattern, "pattern")
  tryCatch(
    suppressWarnings(grepl(pattern, "", perl = TRUE)),
    error = function(e) {
      cli::cli_abort(
        c(
          "Invalid regular expression in {.arg pattern}.",
          "x" = "{conditionMessage(e)}"
        ),
        class = "airgap_validation_error"
      )
    }
  )

  if (!is.null(text_col)) assert_scalar_string(text_col, "text_col")
  if (!is.null(id_col)) assert_scalar_string(id_col, "id_col")
  if (!is.numeric(max_file_mb) || is.logical(max_file_mb) || length(max_file_mb) != 1L ||
      is.na(max_file_mb) || !is.finite(max_file_mb) || max_file_mb <= 0) {
    cli::cli_abort("{.arg max_file_mb} must be a positive finite number.", class = "airgap_validation_error")
  }
  max_file_mb <- as.numeric(max_file_mb)
  assert_scalar_logical(recursive, "recursive")

  if (!file.exists(path) && !dir.exists(path)) {
    cli::cli_abort("Corpus path does not exist: {.path {path}}.", class = "airgap_validation_error")
  }

  # Enforce strict symlink and traversal confinement on root path
  assert_path_confined(path, root_dir = NULL, allow_symlinks = FALSE)

  is_dir <- dir.exists(path)
  norm_root <- normalizePath(path, winslash = "/", mustWork = TRUE)
  max_bytes <- max_file_mb * 1024 * 1024

  if (is_dir) {
    # Inspect all entries (including hidden files/symlinks) to defeat symlink escapes
    all_entries <- list.files(path, recursive = recursive, full.names = TRUE, all.files = TRUE, no.. = TRUE)
    if (isTRUE(recursive)) {
      sub_dirs <- list.dirs(path, recursive = TRUE, full.names = TRUE)
      sub_dirs <- setdiff(sub_dirs, path)
      for (sd in sub_dirs) {
        assert_path_confined(sd, root_dir = path, allow_symlinks = FALSE)
      }
    }
    matched <- character()
    for (ent in all_entries) {
      if (dir.exists(ent)) {
        if (is_symlink_path(ent)) {
          cli::cli_abort(
            "Symbolic link directory rejected inside corpus folder: {.path {basename(ent)}}.",
            class = "airgap_security_error"
          )
        }
        next
      }
      if (grepl(pattern, basename(ent), ignore.case = TRUE, perl = TRUE)) {
        assert_path_confined(ent, root_dir = path, allow_symlinks = FALSE)
        matched <- c(matched, ent)
      }
    }
    # Deterministic relative-path ordering (pure prefix slicing; regex-free)
    if (length(matched) > 0L) {
      root_pfx <- if (endsWith(norm_root, "/")) norm_root else paste0(norm_root, "/")
      root_pfx_cmp <- if (identical(.Platform$OS.type, "windows")) tolower(root_pfx) else root_pfx
      rel_paths <- vapply(matched, function(f) {
        nf <- normalizePath(f, winslash = "/", mustWork = TRUE)
        nf_cmp <- if (identical(.Platform$OS.type, "windows")) tolower(nf) else nf
        if (startsWith(nf_cmp, root_pfx_cmp)) {
          substr(nf, nchar(root_pfx) + 1L, nchar(nf))
        } else {
          basename(nf)
        }
      }, character(1L), USE.NAMES = FALSE)
      ord <- order(rel_paths)
      files <- matched[ord]
      rel_labels <- rel_paths[ord]
    } else {
      files <- character()
      rel_labels <- character()
    }
  } else {
    files <- path
    rel_labels <- basename(norm_root)
  }

  text_candidates <- c("text", "note_text", "note", "content", "document", "body", "transcript", "narrative")
  id_candidates <- c("doc_id", "id", "note_id", "record_id", "row_id")

  doc_ids_all <- character()
  texts_all <- character()
  src_files_all <- character()
  src_sha_all <- character()

  file_meta_rows <- list()

  for (fi in seq_along(files)) {
    fpath <- files[fi]
    flabel <- rel_labels[fi]
    fsize <- as.numeric(file.info(fpath)$size)
    if (is.na(fsize) || fsize > max_bytes) {
      cli::cli_abort(
        "File {.file {flabel}} ({round(fsize / (1024^2), 2)} MB) exceeds `max_file_mb = {max_file_mb}` limit.",
        class = "airgap_security_error"
      )
    }

    fsha <- sha256_file_stream(fpath)
    ext <- corpus_file_ext(fpath)
    stem <- corpus_file_stem(flabel)

    f_ids <- character()
    f_texts <- character()

    if (ext %in% c("csv", "tsv")) {
      raw_txt <- read_file_utf8_safe(fpath, fsize)
      if (nzchar(trimws(raw_txt))) {
        tcon <- textConnection(raw_txt, open = "r", encoding = "UTF-8")
        on.exit(try(close(tcon), silent = TRUE), add = TRUE)
        tbl <- tryCatch(
          if (identical(ext, "csv")) {
            utils::read.csv(tcon, stringsAsFactors = FALSE, check.names = FALSE, na.strings = c("", "NA"))
          } else {
            utils::read.delim(tcon, stringsAsFactors = FALSE, check.names = FALSE, na.strings = c("", "NA"))
          },
          error = function(e) {
            cli::cli_abort(
              c(
                "Failed to parse {toupper(ext)} file {.file {flabel}}.",
                "x" = "{conditionMessage(e)}"
              ),
              class = "airgap_validation_error"
            )
          }
        )
        try(close(tcon), silent = TRUE)
        if (nrow(tbl) > 0L) {
          tc <- resolve_corpus_column(names(tbl), text_col, text_candidates, flabel, required = TRUE)
          ic <- resolve_corpus_column(names(tbl), id_col, id_candidates, flabel, required = FALSE)
          f_texts <- normalize_text_utf8(as.character(tbl[[tc]]))
          f_ids <- if (!is.null(ic)) {
            vals <- as.character(tbl[[ic]])
            bad <- is.na(vals) | !nzchar(trimws(vals))
            if (any(bad)) vals[bad] <- sprintf("%s_row_%04d", stem, which(bad))
            vals
          } else {
            sprintf("%s_row_%04d", stem, seq_len(nrow(tbl)))
          }
        }
      }
    } else if (identical(ext, "jsonl")) {
      raw_recs <- read_jsonl_raw_lines(fpath)
      if (length(raw_recs) > 0L) {
        parsed <- lapply(seq_along(raw_recs), function(li) {
          item <- raw_recs[[li]]
          if (isTRUE(item$has_nul) || !isTRUE(item$valid_utf8)) {
            cli::cli_abort(
              "Corrupted UTF-8 or NUL byte on line {li} of JSONL corpus file {.file {flabel}}.",
              class = "airgap_validation_error"
            )
          }
          obj <- tryCatch(
            jsonlite::fromJSON(item$text, simplifyVector = FALSE),
            error = function(e) {
              cli::cli_abort(
                c(
                  "Malformed JSON on line {li} of {.file {flabel}}.",
                  "x" = "{conditionMessage(e)}"
                ),
                class = "airgap_validation_error"
              )
            }
          )
          if (!is.list(obj) || is.null(names(obj))) {
            cli::cli_abort(
              "Line {li} of {.file {flabel}} must be a JSON object.",
              class = "airgap_validation_error"
            )
          }
          obj
        })
        all_keys <- unique(unlist(lapply(parsed, names), use.names = FALSE))
        tc <- resolve_corpus_column(all_keys, text_col, text_candidates, flabel, required = TRUE)
        ic <- resolve_corpus_column(all_keys, id_col, id_candidates, flabel, required = FALSE)
        f_texts <- vapply(parsed, function(o) {
          v <- o[[tc]]
          if (is.null(v)) NA_character_ else normalize_text_utf8(as.character(v)[1L])
        }, character(1L))
        f_ids <- vapply(seq_along(parsed), function(li) {
          v <- if (!is.null(ic)) parsed[[li]][[ic]] else NULL
          if (is.null(v) || is.na(v) || !nzchar(trimws(as.character(v)[1L]))) {
            sprintf("%s_row_%04d", stem, li)
          } else {
            as.character(v)[1L]
          }
        }, character(1L))
      }
    } else {
      # Plain text (.txt or custom pattern): whole file is one document
      txt <- read_file_utf8_safe(fpath, fsize)
      f_ids <- if (length(files) > 1L && anyDuplicated(corpus_file_stem(rel_labels))) {
        sub("\\.[^.]+$", "", flabel)
      } else {
        stem
      }
      f_texts <- txt
    }

    n_f <- length(f_texts)
    file_meta_rows[[length(file_meta_rows) + 1L]] <- list(
      file = flabel,
      size_bytes = fsize,
      sha256 = fsha,
      n_docs = as.integer(n_f)
    )
    if (n_f > 0L) {
      doc_ids_all <- c(doc_ids_all, f_ids)
      texts_all <- c(texts_all, f_texts)
      src_files_all <- c(src_files_all, rep(flabel, n_f))
      src_sha_all <- c(src_sha_all, rep(fsha, n_f))
    }
  }

  # Disambiguate any cross-file duplicate doc_ids deterministically
  if (length(doc_ids_all) > 0L && anyDuplicated(doc_ids_all)) {
    dup_vals <- unique(doc_ids_all[duplicated(doc_ids_all)])
    for (dv in dup_vals) {
      idx <- which(doc_ids_all == dv)
      doc_ids_all[idx] <- paste0(corpus_file_stem(src_files_all[idx]), "::", dv)
    }
    if (anyDuplicated(doc_ids_all)) {
      doc_ids_all <- make.unique(doc_ids_all, sep = "_")
    }
  }

  char_counts <- ifelse(is.na(texts_all), NA_integer_, as.integer(nchar(texts_all, type = "chars")))

  files_tbl <- if (length(file_meta_rows) > 0L) {
    tibble::tibble(
      file = vapply(file_meta_rows, `[[`, character(1L), "file"),
      size_bytes = vapply(file_meta_rows, `[[`, numeric(1L), "size_bytes"),
      sha256 = vapply(file_meta_rows, `[[`, character(1L), "sha256"),
      n_docs = vapply(file_meta_rows, `[[`, integer(1L), "n_docs")
    )
  } else {
    tibble::tibble(file = character(), size_bytes = numeric(), sha256 = character(), n_docs = integer())
  }

  corpus_digest <- sha256_object(lapply(seq_len(nrow(files_tbl)), function(i) {
    list(file = files_tbl$file[i], size_bytes = files_tbl$size_bytes[i], sha256 = files_tbl$sha256[i])
  }))

  out <- tibble::tibble(
    doc_id = as.character(doc_ids_all),
    text = as.character(texts_all),
    source_file = as.character(src_files_all),
    source_sha256 = as.character(src_sha_all),
    char_count = as.integer(char_counts)
  )

  attr(out, "corpus_metadata") <- list(
    source_path = norm_root,
    n_files = as.integer(nrow(files_tbl)),
    n_docs = as.integer(nrow(out)),
    files = files_tbl,
    corpus_digest = corpus_digest,
    ingested_at = utc_timestamp()
  )
  class(out) <- c("airgap_corpus", class(out))
  out
}

#' @export
print.airgap_corpus <- function(x, ...) {
  meta <- attr(x, "corpus_metadata")
  cat("<airgap_corpus> [", meta$n_docs, " doc(s) from ", meta$n_files, " file(s)]\n", sep = "")
  cat("  Corpus digest: ", meta$corpus_digest, "\n", sep = "")
  NextMethod()
}
