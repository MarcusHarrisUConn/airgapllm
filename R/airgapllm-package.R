#' airgapllm: Verifiably Offline Local Large Language Model Workflows
#'
#' A privacy-first workbench for running reproducible, network-isolated local
#' open-weights large language models (`Ollama`, `llama.cpp`, `vLLM`) on
#' sensitive human-subjects research text governed by IRB, HIPAA, and FERPA
#' protocols.
#'
#' @section Core Architectural Pillars:
#' \describe{
#'   \item{Air-Gapped Container Lifecycle, Hardware Sizing & Benchmarking}{[airgap_container_spec()],
#'     [emit_docker_run()], [emit_docker_compose()], [emit_apptainer_def()],
#'     [verify_model_digest()], [is_loopback_endpoint()],
#'     [preflight_isolation_check()], [estimate_vram_requirements()],
#'     [recommend_runtime_config()], and [benchmark_local_runtime()].}
#'   \item{Pre-Inference Privacy, PII & Privacy Triad Engine}{[pii_default_entities()],
#'     [hipaa_restricted_zip3()], [pii_config()], [pii_detect()],
#'     [pii_redact()], [pii_redaction_diff()], [pii_privacy_report()],
#'     [pii_audit_dataframe()], [pii_vault_key()], [pii_pseudonymize()],
#'     [pii_reidentify()], [pii_vault_save()], [pii_vault_load()],
#'     [pii_vault_rotate_key()], [assess_reidentification_risk()],
#'     [apply_k_anonymity()], and [assess_t_closeness()].}
#'   \item{Corpus Ingestion, Resumable Extraction & Consensus}{[read_local_corpus()],
#'     [chunk_clinical_texts()],
#'     [schema_field()], [extraction_schema()], [as_json_schema()],
#'     [validate_extraction()], [build_repair_prompt()], [runtime_ollama()],
#'     [runtime_openai_local()], [runtime_mock()], [airgap_extract()],
#'     [airgap_extract_consensus()], [consensus_passes()],
#'     [consensus_diagnostics()], and [extraction_manifest()].}
#'   \item{Immutable Audit Trail, Reports & Interactive Studio}{[audit_log_append()],
#'     [audit_log_read()], [audit_log_verify()], [generate_irb_narrative()],
#'     [export_irb_compliance_packet()], [render_privacy_report_html()],
#'     [airgapllm_app()], and [run_airgapllm_app()].}
#' }
#'
#' @keywords internal
"_PACKAGE"

## usethis namespace: start
#' @importFrom rlang %||%
## usethis namespace: end
NULL
