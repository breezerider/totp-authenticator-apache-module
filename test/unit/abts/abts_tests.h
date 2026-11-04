/* Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef APR_TEST_INCLUDES
#define APR_TEST_INCLUDES

#include "abts.h"
#include "testutil.h"

/* Green suites: current correct behavior. */
abts_suite *G1_is_digit_str(abts_suite *suite);
abts_suite *G2_is_alnum_str(abts_suite *suite);
abts_suite *G3_to_totp_timestamp(abts_suite *suite);
abts_suite *G4_hmac_sha1(abts_suite *suite);
abts_suite *G5_generate_totp_code(abts_suite *suite);
abts_suite *G6_generate_token_hash(abts_suite *suite);
abts_suite *G7_cb_check_code(abts_suite *suite);
abts_suite *G8_cb_verify_code(abts_suite *suite);
abts_suite *G9_cb_rate_limit(abts_suite *suite);
abts_suite *G10_config_parser_null_guard(abts_suite *suite);
abts_suite *G11_second_factor(abts_suite *suite);
abts_suite *G11_sf_field_routing(abts_suite *suite);
abts_suite *G11_sf_gate(abts_suite *suite);
abts_suite *G11_sf_resume(abts_suite *suite);
abts_suite *G12_user_filename_mode(abts_suite *suite);

/* Red suites: desired behavior against stubs (expected to fail). */
abts_suite *F1_lock_taken(abts_suite *suite);
abts_suite *F2_token_expired(abts_suite *suite);
abts_suite *F3_rating_limit_default(abts_suite *suite);
abts_suite *F4_scratch_consumed(abts_suite *suite);
abts_suite *F5_redact_secret(abts_suite *suite);
abts_suite *F6_session_id(abts_suite *suite);
abts_suite *F7_disallow_reuse_default(abts_suite *suite);
abts_suite *F8_ct_memcmp(abts_suite *suite);
abts_suite *F3_rating_limit_server(abts_suite *suite);
abts_suite *F3_rating_limit_clamp_faster(abts_suite *suite);
abts_suite *F3_rating_limit_clamp_strict(abts_suite *suite);
abts_suite *F3_rating_limit_clamp_no_overflow(abts_suite *suite);
abts_suite *F3_rating_limit_off_set(abts_suite *suite);
abts_suite *F3_rating_limit_off_cap(abts_suite *suite);
abts_suite *F3_rating_limit_off_none(abts_suite *suite);
abts_suite *F7_disallow_reuse_on(abts_suite *suite);
abts_suite *F7_disallow_reuse_off(abts_suite *suite);
abts_suite *F_tmp_collision_random_names(abts_suite *suite);
abts_suite *F_lock_acquire_fail_closed(abts_suite *suite);
abts_suite *F_state_dir_sweep_cold(abts_suite *suite);
abts_suite *F_state_dir_sweep_graceful(abts_suite *suite);
abts_suite *F_state_dir_registry_dedup(abts_suite *suite);
abts_suite *F_sweep_is_cold(abts_suite *suite);
abts_suite *F1_mode_registry(abts_suite *suite);

const struct testlist {
    abts_suite *(*func)(abts_suite *suite);
} alltests[] = {
    {G1_is_digit_str},
    {G2_is_alnum_str},
    {G3_to_totp_timestamp},
    {G4_hmac_sha1},
    {G5_generate_totp_code},
    {G6_generate_token_hash},
    {G7_cb_check_code},
    {G8_cb_verify_code},
    {G9_cb_rate_limit},
    {F1_lock_taken},
    {F2_token_expired},
    {F3_rating_limit_default},
    {F4_scratch_consumed},
    {F5_redact_secret},
    {F6_session_id},
    {F7_disallow_reuse_default},
    {F8_ct_memcmp},
    {F3_rating_limit_server},
    {F3_rating_limit_clamp_faster},
    {F3_rating_limit_clamp_strict},
    {F3_rating_limit_clamp_no_overflow},
    {F3_rating_limit_off_set},
    {F3_rating_limit_off_cap},
    {F3_rating_limit_off_none},
    {F7_disallow_reuse_on},
    {F7_disallow_reuse_off},
    {F_tmp_collision_random_names},
    {F_lock_acquire_fail_closed},
    {G10_config_parser_null_guard},
    {G11_second_factor},
    {G11_sf_field_routing},
    {G11_sf_gate},
    {G11_sf_resume},
    {F_state_dir_sweep_cold},
    {F_state_dir_sweep_graceful},
    {F_state_dir_registry_dedup},
    {F_sweep_is_cold},
    {F1_mode_registry},
    {G12_user_filename_mode}
};

#endif /* APR_TEST_INCLUDES */
