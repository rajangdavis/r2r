mod common;

mod auth_e2e_tests;
mod auth_reader_tests;
mod axum_model_tests;
mod axum_tests;
mod axum_web_tests;
#[forbid(unsafe_code)]
mod bindings_v0_e2e_tests;
mod cp1_http_parity_tests;
mod cp2_axum_sql_tests;
mod cp3_views_assets_tests;
mod cp4_cable_crypto_tests;
#[forbid(unsafe_code)]
mod cp5a_storage_og_tests;
#[forbid(unsafe_code)]
mod cp5b1_jobs_udf_tests;
#[forbid(unsafe_code)]
mod cp5b2a_model_depth_tests;
#[forbid(unsafe_code)]
mod cp5b2b_behavior_tests;
#[forbid(unsafe_code)]
mod cp5c_parity_tests;
#[forbid(unsafe_code)]
mod cp6_controller_ergonomics_tests;
mod cp6b_unified_sql_web_tests;
#[forbid(unsafe_code)]
mod cp6pre_idiomatic_lift_tests;
#[forbid(unsafe_code)]
mod cp6pre_routes_builtins_tests;
#[forbid(unsafe_code)]
mod cp_parity4_http_media_tests;
#[forbid(unsafe_code)]
mod ct2_runtime_security_tests;
#[forbid(unsafe_code)]
mod ct3_binary_verify_tests;
#[forbid(unsafe_code)]
mod ct4_secret_types_tests;
#[forbid(unsafe_code)]
mod ct4c_secret_sinks_tests;
#[forbid(unsafe_code)]
mod digests_axum_tests;
#[path = "dx_duration_web_tests.rs"]
mod dx_duration_web_tests;
#[forbid(unsafe_code)]
mod ir_body_scan_e2e_tests;
mod legacy_session_tests;
mod lower_ir_tests;
#[forbid(unsafe_code)]
mod p3b_ergonomics_tests;
#[forbid(unsafe_code)]
mod password_guardrail_tests;
#[forbid(unsafe_code)]
mod perf_s3_tests;
mod parity_body_sql_tests;
mod port_tests;
mod propshaft_parity_tests;
#[forbid(unsafe_code)]
mod r1a_axum_validations_tests;
#[forbid(unsafe_code)]
mod r1b_callbacks_dirty_tests;
#[forbid(unsafe_code)]
mod r2a_axum_e2e_tests;
#[forbid(unsafe_code)]
mod r2b2_multidb_axum_tests;
#[forbid(unsafe_code)]
mod r2b_auth_encrypts_tests;
#[forbid(unsafe_code)]
mod r3a_view_integration_tests;
mod r3b_cable_connect_tests;
#[forbid(unsafe_code)]
mod r3b_controller_fresh_xml_tests;
mod r3b_routing_api_i18n_tests;
#[forbid(unsafe_code)]
mod r4a_jobs_mail_e2e_tests;
#[forbid(unsafe_code)]
mod r4b_storage_cache_e2e_tests;
#[forbid(unsafe_code)]
mod r5c1_later_i18n_and_law_tests;
mod rails_ctrl_ns_tests;
mod rails_sql_web_tests;
#[forbid(unsafe_code)]
mod response_cache_singleflight_tests;
mod t6_runtime_tests;
mod t7b_otel_tests;
#[forbid(unsafe_code)]
mod thruster_edge_e2e_tests;
