mod common;

mod cp2_schema_tx_tests;
mod cp2_sql_queries_tests;
mod cp5b1_sqlite_udf_tests;
#[forbid(unsafe_code)]
mod cp5b2a_model_depth_tests;
#[forbid(unsafe_code)]
mod cp5b2b_model_behavior_tests;
mod cp6pre_opt_scalar_tests;
mod cp6pre_record_hydration_tests;
mod digests_sql_tests;
mod existing_db_tests;
mod mysql_paginate_tests;
mod password_guardrail_sql_tests;
mod r1a_schema_types_tests;
mod r1a_validations_tests;
mod r1b_dirty_partial_update_tests;
mod r2a_sql_tests;
mod r2b2_multidb_sql_tests;
mod r2b_sql_tests;
mod sql_model_runtime_check;
mod sql_model_tests;
mod sql_runtime_check;
mod sql_tests;
mod sqlite_group_commit_tests;
mod sqlite_optimistic_batch_tests;
mod sqlite_perf_cache_tests;
