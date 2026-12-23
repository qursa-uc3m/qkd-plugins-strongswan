/* SPDX-License-Identifier: MIT */
/*
 * Copyright (C) 2024-2025 Javier Blanco-Romero @fj-blanco (UC3M, QURSA project)
 */

/*
 * qkd_kex.c - Implements QKD-based key exchange using ETSI API
 */

#include "qkd_kex.h"
#include "qkd_etsi_adapter.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <utils/debug.h>

#ifdef QKD_ENABLE_TIMING_LOG
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#endif

typedef struct private_qkd_kex_t private_qkd_kex_t;

/**
 * IKE role of this key exchange object.
 *
 * strongSwan does not tell a key_exchange_t which side it is on, but the call
 * order is fixed by the IKEv2 exchange: the initiator builds its KE payload
 * first (get_public_key), the responder processes the peer's payload first
 * (set_public_key). Latching the role on the first call is therefore reliable,
 * and unlike the previous length-based logic it cannot be flipped by a peer
 * that sends an unexpected payload size.
 */
typedef enum {
    QKD_ROLE_UNKNOWN = 0,
    QKD_ROLE_INITIATOR,
    QKD_ROLE_RESPONDER,
} qkd_role_t;

struct private_qkd_kex_t {
    qkd_kex_t public;
    key_exchange_method_t method;
    qkd_handle_t handle;
    qkd_role_t role;
    bool key_retrieved;
#ifdef QKD_ENABLE_TIMING_LOG
    struct timeval create_time;
#endif
};

#ifdef QKD_ENABLE_TIMING_LOG

#ifndef QKD_TIMING_LOG
#define QKD_TIMING_LOG "/var/log/strongswan-qkd-timing.csv"
#endif

/**
 * Append one timing record.
 *
 * Opened with O_NOFOLLOW so a pre-planted symlink cannot redirect charon's
 * root-owned writes to an arbitrary file, and O_CLOEXEC so the descriptor does
 * not leak into child processes. Compiled out unless the build explicitly asks
 * for it (--enable-timing-log): this is benchmarking instrumentation, not
 * something an installed plugin should do by default.
 */
static void log_time(private_qkd_kex_t *this) {
    struct timeval destroy_time;
    int fd;
    FILE *fp;

    gettimeofday(&destroy_time, NULL);

    fd = open(QKD_TIMING_LOG,
              O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW | O_CLOEXEC,
              S_IRUSR | S_IWUSR);
    if (fd < 0) {
        DBG1(DBG_LIB, "QKD_plugin: could not open timing log file: %s",
             QKD_TIMING_LOG);
        return;
    }

    fp = fdopen(fd, "a");
    if (!fp) {
        close(fd);
        return;
    }

    fprintf(fp, "%d,%ld,%ld,%ld,%ld\n", this->method,
            (long)this->create_time.tv_sec, (long)this->create_time.tv_usec,
            (long)destroy_time.tv_sec, (long)destroy_time.tv_usec);

    fclose(fp);
}

#else /* !QKD_ENABLE_TIMING_LOG */

static inline void log_time(private_qkd_kex_t *this) { (void)this; }

#endif /* QKD_ENABLE_TIMING_LOG */

/**
 * Fetch the QKD key into the handle unless we already hold it.
 */
static bool ensure_key(private_qkd_kex_t *this) {
    if (this->key_retrieved) {
        return TRUE;
    }
    if (!qkd_get_key(this->handle)) {
        DBG1(DBG_LIB, "QKD_plugin: failed to fetch key from QKD system");
        return FALSE;
    }
    this->key_retrieved = TRUE;
    return TRUE;
}

/**
 * Generate a key ID (or return the one already generated) and hand out a copy.
 *
 * Returning the stored ID on repeated calls is what makes the exchange survive
 * an IKE retry: strongSwan reuses the same key_exchange_t after a COOKIE or an
 * INVALID_KE_PAYLOAD notify and calls get_public_key() a second time.
 */
static bool emit_key_id(private_qkd_kex_t *this, chunk_t *value) {
    chunk_t key_id;

    if (qkd_is_key_id_null(this->handle)) {
        if (!qkd_get_key_id(this->handle, &key_id)) {
            DBG1(DBG_LIB, "QKD_plugin: failed to obtain key ID");
            return FALSE;
        }
#ifdef ETSI_014_API
        /* ETSI 014 GET_KEY returns the key together with its ID. */
        this->key_retrieved = TRUE;
#endif
        *value = key_id;
        return TRUE;
    }

    if (!qkd_get_stored_key_id(this->handle, &key_id)) {
        DBG1(DBG_LIB, "QKD_plugin: failed to read back stored key ID");
        return FALSE;
    }
    DBG1(DBG_LIB, "QKD_plugin: resending stored key ID (IKE retry)");
    *value = key_id;
    return TRUE;
}

/**
 * Accept a key ID from the peer and retrieve the matching key.
 */
static bool accept_key_id(private_qkd_kex_t *this, chunk_t value) {
    if (value.len != QKD_KEY_ID_SIZE) {
        DBG1(DBG_LIB, "QKD_plugin: invalid key ID length received: %zu",
             value.len);
        return FALSE;
    }

    if (!qkd_is_key_id_null(this->handle)) {
        /* Repeated call: the peer must not change the ID mid-exchange. */
        chunk_t stored;
        bool same;

        if (!qkd_get_stored_key_id(this->handle, &stored)) {
            return FALSE;
        }
        same = chunk_equals_const(stored, value);
        chunk_clear(&stored);
        if (!same) {
            DBG1(DBG_LIB, "QKD_plugin: peer changed the key ID mid-exchange");
            return FALSE;
        }
        return ensure_key(this);
    }

    if (!qkd_set_key_id(this->handle, value)) {
        DBG1(DBG_LIB, "QKD_plugin: failed to store key ID");
        return FALSE;
    }
    return ensure_key(this);
}

#ifndef QKD_SERVER_INITIATED
/**
 * Check that what the peer sent back matches the key ID we sent it.
 *
 * The responder either echoes our key ID (ETSI 004) or sends nothing
 * (ETSI 014). Anything else means this is not the exchange we started, so
 * refuse instead of deriving a secret anyway.
 */
static bool verify_echo(private_qkd_kex_t *this, chunk_t value) {
    chunk_t stored;
    bool same;

    if (value.len == 0) {
        return TRUE;
    }
    if (value.len != QKD_KEY_ID_SIZE) {
        DBG1(DBG_LIB, "QKD_plugin: unexpected response length: %zu", value.len);
        return FALSE;
    }
    if (!qkd_get_stored_key_id(this->handle, &stored)) {
        return FALSE;
    }
    same = chunk_equals_const(stored, value);
    chunk_clear(&stored);
    if (!same) {
        DBG1(DBG_LIB, "QKD_plugin: responder echoed a different key ID than "
                      "the one we sent");
        return FALSE;
    }
    return TRUE;
}
#endif /* !QKD_SERVER_INITIATED */

METHOD(key_exchange_t, get_public_key, bool, private_qkd_kex_t *this,
       chunk_t *value) {
    if (!this || !this->handle || !value) {
        return FALSE;
    }

    if (this->role == QKD_ROLE_UNKNOWN) {
        this->role = QKD_ROLE_INITIATOR;
        DBG2(DBG_LIB, "QKD_plugin: acting as IKE initiator");
    }

#ifdef QKD_SERVER_INITIATED
    /* The responder picks the key; the initiator sends an empty payload. */
    if (this->role == QKD_ROLE_INITIATOR) {
        *value = chunk_empty;
        return TRUE;
    }
    return emit_key_id(this, value);
#elif defined(ETSI_004_API)
    /* ETSI 004: both sides send the key stream ID, the responder echoes it. */
    return emit_key_id(this, value);
#else
    /* Client-initiated ETSI 014: the initiator picks the key. */
    if (this->role == QKD_ROLE_INITIATOR) {
        return emit_key_id(this, value);
    }
    *value = chunk_empty;
    return TRUE;
#endif
}

METHOD(key_exchange_t, set_public_key, bool, private_qkd_kex_t *this,
       chunk_t value) {
    if (!this || !this->handle) {
        return FALSE;
    }

    if (this->role == QKD_ROLE_UNKNOWN) {
        this->role = QKD_ROLE_RESPONDER;
        DBG2(DBG_LIB, "QKD_plugin: acting as IKE responder");
    }

#ifdef QKD_SERVER_INITIATED
    if (this->role == QKD_ROLE_RESPONDER) {
        /* Initiator sent an empty payload; we generate the ID in build_r. */
        if (value.len != 0) {
            DBG1(DBG_LIB,
                 "QKD_plugin: expected an empty payload from the initiator, "
                 "got %zu bytes",
                 value.len);
            return FALSE;
        }
        return TRUE;
    }
    return accept_key_id(this, value);
#else
    if (this->role == QKD_ROLE_RESPONDER) {
        return accept_key_id(this, value);
    }
    /* Initiator: validate the response, then make sure we hold the key. */
    if (!verify_echo(this, value)) {
        return FALSE;
    }
    return ensure_key(this);
#endif
}

METHOD(key_exchange_t, get_shared_secret, bool, private_qkd_kex_t *this,
       chunk_t *secret) {
    chunk_t key;

    if (!this || !this->handle || !secret) {
        DBG1(DBG_LIB, "QKD_plugin: invalid parameters for get_shared_secret");
        return FALSE;
    }

    if (!this->key_retrieved) {
        DBG1(DBG_LIB, "QKD_plugin: no QKD key retrieved for this exchange");
        return FALSE;
    }

    if (!qkd_get_shared_secret(this->handle, &key)) {
        DBG1(DBG_LIB, "QKD_plugin: failed to get shared secret");
        return FALSE;
    }

    if (key.len != QKD_KEY_SIZE) {
        DBG1(DBG_LIB, "QKD_plugin: unexpected shared secret length: %zu",
             key.len);
        chunk_clear(&key);
        return FALSE;
    }

    *secret = key;
    return TRUE;
}

METHOD(key_exchange_t, destroy, void, private_qkd_kex_t *this) {
    if (!this) {
        return;
    }
    log_time(this);
    if (this->handle) {
        qkd_close(this->handle);
        this->handle = NULL;
    }
    free(this);
}

METHOD(key_exchange_t, get_method, key_exchange_method_t,
       private_qkd_kex_t *this) {
    return this->method;
}

#ifdef TESTABLE_KE
METHOD(key_exchange_t, set_seed, bool, private_qkd_kex_t *this, chunk_t value,
       drbg_t *drbg) {
    /* Key material comes from the QKD system, so it cannot be seeded. */
    return FALSE;
}
#endif

qkd_kex_t *qkd_kex_create(key_exchange_method_t method) {
    private_qkd_kex_t *this;

    DBG2(DBG_LIB, "QKD_plugin: qkd_kex_create called with method %d", method);

    if (method != KE_QKD) {
        DBG1(DBG_LIB, "QKD_plugin: unsupported key exchange method");
        return NULL;
    }

    INIT(this,
         .public =
             {
                 .ke =
                     {
                         .get_shared_secret = _get_shared_secret,
                         .get_method = _get_method,
                         .destroy = _destroy,
                         .get_public_key = _get_public_key,
                         .set_public_key = _set_public_key,
#ifdef TESTABLE_KE
                         .set_seed = _set_seed,
#endif
                     },
             },
         .method = method, .handle = NULL, .role = QKD_ROLE_UNKNOWN,
         .key_retrieved = FALSE);

#ifdef QKD_ENABLE_TIMING_LOG
    gettimeofday(&this->create_time, NULL);
#endif

    if (!qkd_open(&this->handle)) {
        free(this);
        return NULL;
    }

#ifdef ETSI_004_API
    DBG1(DBG_LIB, "QKD_plugin: key exchange object created (ETSI 004 mode)");
#else
    DBG1(DBG_LIB, "QKD_plugin: key exchange object created (ETSI 014 mode)");
#endif

    return &this->public;
}
