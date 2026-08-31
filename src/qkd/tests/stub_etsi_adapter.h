/* SPDX-License-Identifier: MIT */
/*
 * stub_etsi_adapter.h - test hooks for the in-memory ETSI adapter stand-in
 */

#ifndef QKD_STUB_ETSI_ADAPTER_H_
#define QKD_STUB_ETSI_ADAPTER_H_

#include "../qkd_etsi_adapter.h"

/**
 * Forget every handle-independent counter. Call it between test cases.
 */
void qkd_stub_reset(void);

/**
 * Build the key ID the fake KME would hand out for a given seed. Successive
 * seeds give different IDs, so a test can tell a re-sent ID from a fresh one.
 */
void qkd_stub_make_key_id(unsigned char out[QKD_KEY_ID_SIZE], unsigned seed);

/**
 * How many times a key was actually fetched from the fake KME. Used to check
 * that a repeated payload does not trigger a second retrieval.
 */
unsigned qkd_stub_get_key_calls(void);

/**
 * Make the next qkd_get_key() fail, as an unreachable KME would.
 */
void qkd_stub_fail_next_get_key(void);

#endif /* QKD_STUB_ETSI_ADAPTER_H_ */
