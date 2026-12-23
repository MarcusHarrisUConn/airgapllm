# Safely Ingest a Local Clinical or Research Text Corpus

Reads a single local file or directory of local `.txt`, `.csv`, `.tsv`,
or `.jsonl` documents into a standardized, UTF-8-normalized tibble ready
for
[`pii_audit_dataframe()`](https://marcusharrisphd.com/airgapllm/reference/pii_audit_dataframe.md),
[`chunk_clinical_texts()`](https://marcusharrisphd.com/airgapllm/reference/chunk_clinical_texts.md),
or
[`airgap_extract()`](https://marcusharrisphd.com/airgapllm/reference/airgap_extract.md).
Enforces strict symlink-escape rejection (via `assert_path_confined()`),
per-file size limits (`max_file_mb`), NUL-byte rejection, and
deterministic ordering while attaching streaming SHA-256 fingerprints of
every ingested source file as `attr(x, "corpus_metadata")`.

## Usage

``` r
read_local_corpus(
  path,
  pattern = "\\.(txt|csv|tsv|jsonl)$",
  text_col = NULL,
  id_col = NULL,
  max_file_mb = 25,
  recursive = FALSE
)
```

## Arguments

- path:

  Character scalar path to a local file or directory.

- pattern:

  Character scalar PCRE regular expression selecting filenames when
  `path` is a directory (default `"\\.(txt|csv|tsv|jsonl)$"`).

- text_col:

  Optional character scalar column/field name containing text for
  `.csv`, `.tsv`, or `.jsonl` inputs. When `NULL`, auto-detects common
  text column names (`text`, `note_text`, `note`, `content`, `document`,
  `body`, `transcript`, `narrative`). Ignored for `.txt` files.

- id_col:

  Optional character scalar column/field name supplying document IDs for
  `.csv`, `.tsv`, or `.jsonl` inputs. When `NULL`, auto-detects common
  ID columns (`doc_id`, `id`, `note_id`, `record_id`, `row_id`) or
  synthesizes deterministic IDs from filenames and row numbers.

- max_file_mb:

  Positive finite numeric scalar maximum allowable file size in
  megabytes (default `25`). Files exceeding this ceiling abort with an
  `airgap_security_error`.

- recursive:

  Logical scalar; when `path` is a directory, recurse into
  subdirectories while rejecting any symbolic link components (default
  `FALSE`).

## Value

A tibble of class `c("airgap_corpus", "tbl_df", "tbl", "data.frame")`
with columns `doc_id`, `text`, `source_file`, `source_sha256`, and
`char_count`. Source file digests and corpus-level provenance are
attached in `attr(result, "corpus_metadata")`.

## Examples

``` r
d <- file.path(tempdir(), "airgap_corpus_demo")
dir.create(d, showWarnings = FALSE)
writeLines("Patient reported improved sleep hygiene.", file.path(d, "note_01.txt"))
writeLines("Mood steady; coping skills practiced.", file.path(d, "note_02.txt"))
corp <- read_local_corpus(d)
corp[, c("doc_id", "source_file", "char_count")]
#> <airgap_corpus> [2 doc(s) from 2 file(s)]
#>   Corpus digest: sha256:e2190526fa300e7c7b9820860ee7516b8a6fb67f587f9ec14dfbc7171a8bf8a4
#> # A tibble: 2 × 3
#>   doc_id  source_file char_count
#>   <chr>   <chr>            <int>
#> 1 note_01 note_01.txt         41
#> 2 note_02 note_02.txt         38
attr(corp, "corpus_metadata")$corpus_digest
#> [1] "sha256:e2190526fa300e7c7b9820860ee7516b8a6fb67f587f9ec14dfbc7171a8bf8a4"
unlink(d, recursive = TRUE)
```
