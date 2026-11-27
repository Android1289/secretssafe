# SecretsSafe - Test Results (T1–T6, T-final)

Generated 2026-11-30 17:16. Automated tests: **87/87 passed (100%)** - acceptance threshold is 80%.

| Case | Input | Expected result | Actual result | Evidence | Status |
|---|---|---|---|---|---|
| **T1** Seeded fake keys | 16 seeded FAKE credentials (one per rule) + combined file | Each key detected by its specific rule, decision BLOCK naming rule IDs | 17/17 tests passed, corpus recall 1.000 | `test_engine::test_T1_seeded_fake_keys_detected[SS001]`<br>`test_engine::test_T1_seeded_fake_keys_detected[SS002]`<br>`test_engine::test_T1_seeded_fake_keys_detected[SS003]`<br>`test_engine::test_T1_seeded_fake_keys_detected[SS004]`<br>`test_engine::test_T1_seeded_fake_keys_detected[SS005]`<br>`test_engine::test_T1_seeded_fake_keys_detected[SS006]`<br>`test_engine::test_T1_seeded_fake_keys_detected[SS007]`<br>`test_engine::test_T1_seeded_fake_keys_detected[SS008]`<br>`test_engine::test_T1_seeded_fake_keys_detected[SS009]`<br>`test_engine::test_T1_seeded_fake_keys_detected[SS010]`<br>`test_engine::test_T1_seeded_fake_keys_detected[SS011]`<br>`test_engine::test_T1_seeded_fake_keys_detected[SS012]`<br>`test_engine::test_T1_seeded_fake_keys_detected[SS013]`<br>`test_engine::test_T1_seeded_fake_keys_detected[SS014]`<br>`test_engine::test_T1_seeded_fake_keys_detected[SS015]`<br>`test_engine::test_T1_seeded_fake_keys_detected[SS100]`<br>`test_engine::test_T1_decision_block_names_indicators` | ✅ PASS |
| **T2** High-entropy benign values | UUIDs, git SHAs, SRI hashes, checksums, colours, CamelCase identifiers, URL paths, env lookups, placeholders, data URIs | No active finding, decision PASS | 17/17 tests passed, corpus FP rate 0.000 | `test_engine::test_T2_benign_high_entropy_not_active[benign00]`<br>`test_engine::test_T2_benign_high_entropy_not_active[benign01]`<br>`test_engine::test_T2_benign_high_entropy_not_active[benign02]`<br>`test_engine::test_T2_benign_high_entropy_not_active[benign03]`<br>`test_engine::test_T2_benign_high_entropy_not_active[benign04]`<br>`test_engine::test_T2_benign_high_entropy_not_active[benign05]`<br>`test_engine::test_T2_benign_high_entropy_not_active[benign06]`<br>`test_engine::test_T2_benign_high_entropy_not_active[benign07]`<br>`test_engine::test_T2_benign_high_entropy_not_active[benign08]`<br>`test_engine::test_T2_benign_high_entropy_not_active[benign09]`<br>`test_engine::test_T2_benign_high_entropy_not_active[benign10]`<br>`test_engine::test_T2_benign_high_entropy_not_active[benign11]`<br>`test_engine::test_T2_benign_high_entropy_not_active[benign12]`<br>`test_engine::test_T2_benign_high_entropy_not_active[benign13]`<br>`test_engine::test_T2_benign_high_entropy_not_active[benign14]`<br>`test_engine::test_T2_benign_high_entropy_not_active[benign15]`<br>`test_engine::test_T2_clean_file_passes` | ✅ PASS |
| **T3** History scan fixture | Git repo: commit 2 adds a fake GitHub token, commit 3 'removes' it | History scan finds SS003 at config.py:1 with the exact leaking commit SHA, HEAD scan passes | 1/1 tests passed | `test_git::test_T3_history_scan_finds_removed_secret` | ✅ PASS |
| **T4** Redaction | Leaky file scanned via dashboard + CLI ingest with tampered unredacted value/snippet | No raw secret in DB, API, CSV/JSON export or audit, tampered ingest rejected/withheld, viewer gets restricted view | 6/6 tests passed | `test_api::test_T4_no_raw_secret_in_db_api_export_or_audit`<br>`test_api::test_T4_viewer_sees_restricted_view`<br>`test_api::test_T4_ingest_rejects_unredacted_value`<br>`test_api::test_T4_ingest_withholds_unredacted_snippet`<br>`test_engine::test_T4_redaction_never_contains_secret`<br>`test_engine::test_T4_two_secrets_on_one_line_both_redacted` | ✅ PASS |
| **T5** Bypass authorization | Bypass requests/approvals by viewer, analyst, self-approving admin, wrong user, wrong findings, reuse, expired code | Only a different admin can approve, with confirmation, code is one-time, user- and finding-scoped, expiring, every denial is audited | 4/4 tests passed | `test_api::test_T5_viewer_cannot_request_and_analyst_cannot_approve`<br>`test_api::test_T5_self_approval_blocked`<br>`test_api::test_T5_approval_needs_confirmation_and_code_is_one_time_and_scoped`<br>`test_api::test_T5_expired_code_rejected` | ✅ PASS |
| **T6** Regression tests | Deterministic clean + leaky corpus compared with golden snapshot | Identical decisions/findings/fingerprints to tests/regression_expected.json, deterministic | 2/2 tests passed | `test_regression::test_T6_regression_matches_golden`<br>`test_regression::test_T6_regression_deterministic` | ✅ PASS |
| **T-final** Robustness | Malformed JSON, oversized body/upload, wrong file type, binary, traversal filename, SQLi strings, unauthorized request, repeated submission, DB failure, restart | Stable error codes, no stack traces, idempotent duplicates, rollback on failure, data + audit chain intact after restart | 8/8 tests passed | `test_api::test_Tfinal_rejects_bad_uploads[evil.exe-x=1-UNSUPPORTED_FILE_TYPE]`<br>`test_api::test_Tfinal_rejects_bad_uploads[a.py-\x00\x01binary-BINARY_CONTENT]`<br>`test_api::test_Tfinal_oversized_and_malformed`<br>`test_api::test_Tfinal_path_traversal_filename_sanitized`<br>`test_api::test_Tfinal_sql_injection_in_filters_is_inert`<br>`test_api::test_Tfinal_repeated_submission_is_idempotent`<br>`test_api::test_Tfinal_safe_failure_no_stack_trace`<br>`test_api::test_Tfinal_recovery_after_restart` | ✅ PASS |

## All automated tests

| Test | File | Time (s) | Result |
|---|---|---|---|
| test_T4_no_raw_secret_in_db_api_export_or_audit | tests.test_api | 2.030 | pass |
| test_T4_viewer_sees_restricted_view | tests.test_api | 1.726 | pass |
| test_T4_ingest_rejects_unredacted_value | tests.test_api | 1.147 | pass |
| test_T4_ingest_withholds_unredacted_snippet | tests.test_api | 1.384 | pass |
| test_audit_scrubs_secret_in_free_text | tests.test_api | 0.883 | pass |
| test_T5_viewer_cannot_request_and_analyst_cannot_approve | tests.test_api | 1.514 | pass |
| test_T5_self_approval_blocked | tests.test_api | 1.293 | pass |
| test_T5_approval_needs_confirmation_and_code_is_one_time_and_scoped | tests.test_api | 1.949 | pass |
| test_T5_expired_code_rejected | tests.test_api | 1.697 | pass |
| test_incident_workflow_and_recurrence | tests.test_api | 1.573 | pass |
| test_false_positive_admin_only_and_allowlists | tests.test_api | 1.860 | pass |
| test_config_change_is_versioned_audited_and_applied | tests.test_api | 1.721 | pass |
| test_client_side_allowlist_not_trusted | tests.test_api | 1.029 | pass |
| test_unauthenticated_and_csrf | tests.test_api | 1.186 | pass |
| test_login_lockout_and_generic_errors | tests.test_api | 2.356 | pass |
| test_session_idle_expiry | tests.test_api | 1.392 | pass |
| test_security_headers | tests.test_api | 1.115 | pass |
| test_rate_limit_on_scans | tests.test_api | 2.581 | pass |
| test_Tfinal_rejects_bad_uploads[evil.exe-x=1-UNSUPPORTED_FILE_TYPE] | tests.test_api | 1.291 | pass |
| test_Tfinal_rejects_bad_uploads[a.py-\x00\x01binary-BINARY_CONTENT] | tests.test_api | 1.318 | pass |
| test_Tfinal_oversized_and_malformed | tests.test_api | 1.254 | pass |
| test_Tfinal_path_traversal_filename_sanitized | tests.test_api | 1.365 | pass |
| test_Tfinal_sql_injection_in_filters_is_inert | tests.test_api | 1.528 | pass |
| test_Tfinal_repeated_submission_is_idempotent | tests.test_api | 1.020 | pass |
| test_Tfinal_safe_failure_no_stack_trace | tests.test_api | 1.363 | pass |
| test_Tfinal_recovery_after_restart | tests.test_api | 1.553 | pass |
| test_audit_is_append_only_and_chain_detects_tamper | tests.test_api | 1.289 | pass |
| test_csv_export_neutralises_formulas | tests.test_api | 1.476 | pass |
| test_T1_seeded_fake_keys_detected[SS001] | tests.test_engine | 0.003 | pass |
| test_T1_seeded_fake_keys_detected[SS002] | tests.test_engine | 0.003 | pass |
| test_T1_seeded_fake_keys_detected[SS003] | tests.test_engine | 0.003 | pass |
| test_T1_seeded_fake_keys_detected[SS004] | tests.test_engine | 0.003 | pass |
| test_T1_seeded_fake_keys_detected[SS005] | tests.test_engine | 0.003 | pass |
| test_T1_seeded_fake_keys_detected[SS006] | tests.test_engine | 0.003 | pass |
| test_T1_seeded_fake_keys_detected[SS007] | tests.test_engine | 0.003 | pass |
| test_T1_seeded_fake_keys_detected[SS008] | tests.test_engine | 0.003 | pass |
| test_T1_seeded_fake_keys_detected[SS009] | tests.test_engine | 0.003 | pass |
| test_T1_seeded_fake_keys_detected[SS010] | tests.test_engine | 0.003 | pass |
| test_T1_seeded_fake_keys_detected[SS011] | tests.test_engine | 0.003 | pass |
| test_T1_seeded_fake_keys_detected[SS012] | tests.test_engine | 0.003 | pass |
| test_T1_seeded_fake_keys_detected[SS013] | tests.test_engine | 0.003 | pass |
| test_T1_seeded_fake_keys_detected[SS014] | tests.test_engine | 0.003 | pass |
| test_T1_seeded_fake_keys_detected[SS015] | tests.test_engine | 0.003 | pass |
| test_T1_seeded_fake_keys_detected[SS100] | tests.test_engine | 0.003 | pass |
| test_T1_decision_block_names_indicators | tests.test_engine | 0.005 | pass |
| test_T2_benign_high_entropy_not_active[benign00] | tests.test_engine | 0.002 | pass |
| test_T2_benign_high_entropy_not_active[benign01] | tests.test_engine | 0.001 | pass |
| test_T2_benign_high_entropy_not_active[benign02] | tests.test_engine | 0.002 | pass |
| test_T2_benign_high_entropy_not_active[benign03] | tests.test_engine | 0.001 | pass |
| test_T2_benign_high_entropy_not_active[benign04] | tests.test_engine | 0.001 | pass |
| test_T2_benign_high_entropy_not_active[benign05] | tests.test_engine | 0.001 | pass |
| test_T2_benign_high_entropy_not_active[benign06] | tests.test_engine | 0.001 | pass |
| test_T2_benign_high_entropy_not_active[benign07] | tests.test_engine | 0.001 | pass |
| test_T2_benign_high_entropy_not_active[benign08] | tests.test_engine | 0.001 | pass |
| test_T2_benign_high_entropy_not_active[benign09] | tests.test_engine | 0.001 | pass |
| test_T2_benign_high_entropy_not_active[benign10] | tests.test_engine | 0.001 | pass |
| test_T2_benign_high_entropy_not_active[benign11] | tests.test_engine | 0.001 | pass |
| test_T2_benign_high_entropy_not_active[benign12] | tests.test_engine | 0.001 | pass |
| test_T2_benign_high_entropy_not_active[benign13] | tests.test_engine | 0.001 | pass |
| test_T2_benign_high_entropy_not_active[benign14] | tests.test_engine | 0.001 | pass |
| test_T2_benign_high_entropy_not_active[benign15] | tests.test_engine | 0.001 | pass |
| test_T2_clean_file_passes | tests.test_engine | 0.003 | pass |
| test_entropy_values | tests.test_engine | 0.001 | pass |
| test_threshold_change_changes_result | tests.test_engine | 0.002 | pass |
| test_T4_redaction_never_contains_secret | tests.test_engine | 0.014 | pass |
| test_T4_two_secrets_on_one_line_both_redacted | tests.test_engine | 0.002 | pass |
| test_redact_short_and_fingerprint_stable | tests.test_engine | 0.001 | pass |
| test_allowlist_fingerprint_path_pragma_and_expiry | tests.test_engine | 0.003 | pass |
| test_allowlist_validation_rejects[entry0] | tests.test_engine | 0.001 | pass |
| test_allowlist_validation_rejects[entry1] | tests.test_engine | 0.001 | pass |
| test_allowlist_validation_rejects[entry2] | tests.test_engine | 0.001 | pass |
| test_allowlist_validation_rejects[entry3] | tests.test_engine | 0.001 | pass |
| test_allowlist_validation_rejects[entry4] | tests.test_engine | 0.001 | pass |
| test_config_validation[bad0] | tests.test_engine | 0.001 | pass |
| test_config_validation[bad1] | tests.test_engine | 0.001 | pass |
| test_config_validation[bad2] | tests.test_engine | 0.001 | pass |
| test_config_validation[bad3] | tests.test_engine | 0.001 | pass |
| test_config_validation[bad4] | tests.test_engine | 0.001 | pass |
| test_disabled_rule_not_reported | tests.test_engine | 0.002 | pass |
| test_T3_history_scan_finds_removed_secret | tests.test_git | 2.327 | pass |
| test_staged_scan_only_added_lines_with_real_line_numbers | tests.test_git | 1.390 | pass |
| test_parse_diff_handles_deleted_files | tests.test_git | 0.001 | pass |
| test_hook_blocks_secret_commit_and_allows_clean_commit | tests.test_git | 5.139 | pass |
| test_cli_exit_codes_and_json | tests.test_git | 1.690 | pass |
| test_cli_skips_binary_and_oversized | tests.test_git | 0.372 | pass |
| test_T6_regression_matches_golden | tests.test_regression | 0.148 | pass |
| test_T6_regression_deterministic | tests.test_regression | 0.146 | pass |
