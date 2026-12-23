/* SPDX-License-Identifier: MIT */
/*
 * stub_etsi_adapter.c - in-memory stand-in for the ETSI adapter.
 *
 * qkd_kex.c reaches the QKD system only through the functions declared in
 * qkd_etsi_adapter.h, so linking it against this file instead of the real
 * adapter exercises the whole role/retry state machine with no KME, no network
 * and no wrapper library.
 *
 * The fake KME derives the key deterministically from the key ID, which is the
 * property the real one provides and the one the paired test relies on: two
 * peers that agree on the ID end up with the same key.
 *
 * It mirrors one detail of the real adapter that the state machine depends on:
 * under ETSI 014 a key ID arrives together with its key (GET_KEY returns both),
 * while under ETSI 004 the ID only reserves a stream and the key still has to
 * be fetched. qkd_kex.c sets key_retrieved accordingly, so getting this wrong
 * here would hide a real bug.
 */

#include "stub_etsi_adapter.h"

#include <stdlib.h>
#include <string.h>

struct qkd_handle_t {
    bool is_open;
    bool has_key_id;
    bool has_key;
    unsigned char key_id[QKD_KEY_ID_SIZE];
    unsigned char key[QKD_KEY_SIZE];
};

static unsigned next_seed;
static unsigned get_key_calls;
static bool fail_next_get_key;

void qkd_stub_reset(void) {
    next_seed = 0;
    get_key_calls = 0;
    fail_next_get_key = FALSE;
}

void qkd_stub_make_key_id(unsigned char out[QKD_KEY_ID_SIZE], unsigned seed) {
    size_t i;

    for (i = 0; i < QKD_KEY_ID_SIZE; i++) {
        out[i] = (unsigned char)(0xA0 + i * 3 + seed * 17);
    }
}

unsigned qkd_stub_get_key_calls(void) { return get_key_calls; }

void qkd_stub_fail_next_get_key(void) { fail_next_get_key = TRUE; }

/* The fake KME's key derivation: same ID on both peers, same key. */
static void derive_key(const unsigned char *key_id, unsigned char *key) {
    size_t i;

    for (i = 0; i < QKD_KEY_SIZE; i++) {
        key[i] = (unsigned char)(key_id[i % QKD_KEY_ID_SIZE] ^ (i * 7 + 0x5A));
    }
}

bool qkd_open(qkd_handle_t *handle) {
    if (!handle) {
        return FALSE;
    }
    *handle = calloc(1, sizeof(struct qkd_handle_t));
    if (!*handle) {
        return FALSE;
    }
    (*handle)->is_open = TRUE;
    return TRUE;
}

bool qkd_close(qkd_handle_t handle) {
    if (!handle) {
        return FALSE;
    }
    memset(handle, 0, sizeof(*handle));
    free(handle);
    return TRUE;
}

bool qkd_is_key_id_null(qkd_handle_t handle) {
    return !handle || !handle->has_key_id;
}

bool qkd_get_key_id(qkd_handle_t handle, chunk_t *key_id) {
    if (!handle || !handle->is_open || !key_id) {
        return FALSE;
    }

    qkd_stub_make_key_id(handle->key_id, next_seed++);
    handle->has_key_id = TRUE;

#ifndef ETSI_004_API
    /* ETSI 014: GET_KEY returns the key along with its ID. */
    derive_key(handle->key_id, handle->key);
    handle->has_key = TRUE;
    get_key_calls++;
#endif

    *key_id = chunk_clone(chunk_create(handle->key_id, QKD_KEY_ID_SIZE));
    return key_id->ptr != NULL;
}

bool qkd_set_key_id(qkd_handle_t handle, chunk_t key_id) {
    if (!handle || !handle->is_open || key_id.len != QKD_KEY_ID_SIZE) {
        return FALSE;
    }
    memcpy(handle->key_id, key_id.ptr, QKD_KEY_ID_SIZE);
    handle->has_key_id = TRUE;
    return TRUE;
}

bool qkd_get_stored_key_id(qkd_handle_t handle, chunk_t *key_id) {
    if (!handle || !handle->is_open || !key_id || !handle->has_key_id) {
        return FALSE;
    }
    *key_id = chunk_clone(chunk_create(handle->key_id, QKD_KEY_ID_SIZE));
    return key_id->ptr != NULL;
}

bool qkd_get_key(qkd_handle_t handle) {
    if (!handle || !handle->is_open || !handle->has_key_id) {
        return FALSE;
    }
    if (fail_next_get_key) {
        fail_next_get_key = FALSE;
        return FALSE;
    }
    derive_key(handle->key_id, handle->key);
    handle->has_key = TRUE;
    get_key_calls++;
    return TRUE;
}

bool qkd_get_shared_secret(qkd_handle_t handle, chunk_t *key) {
    if (!handle || !handle->is_open || !key || !handle->has_key) {
        return FALSE;
    }
    *key = chunk_clone(chunk_create(handle->key, QKD_KEY_SIZE));
    return key->ptr != NULL;
}
