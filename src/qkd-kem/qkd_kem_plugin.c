/* SPDX-License-Identifier: MIT */
/*
 * Copyright (C) 2024 Javier Blanco-Romero @fj-blanco (UC3M, QURSA project)
 */

/*
 * qkd_kem_plugin.c
 */

#include "qkd_kem_plugin.h"
#include "qkd_kem.h"
#include <openssl/crypto.h>

#include <crypto/proposal/proposal_keywords.h>
#include <library.h>

/* Secure heap sized for a handful of concurrent exchanges; must be a power of
 * two and is rounded up to a page by OpenSSL. */
#define QKD_SECURE_HEAP_SIZE (1 << 17)
#define QKD_SECURE_HEAP_MIN_ALLOC (1 << 5)

typedef struct private_qkd_kem_plugin_t private_qkd_kem_plugin_t;

struct private_qkd_kem_plugin_t {
    qkd_kem_plugin_t public;
    plugin_feature_t *features;
    int count;
};

static bool register_methods(private_qkd_kem_plugin_t *this) {
    size_t count;
    const qkd_kem_method_t *methods = qkd_kem_methods(&count);
    proposal_keywords_t *proposal = lib->proposal;

    this->features = calloc(count + 1, sizeof(*this->features));
    if (!this->features) {
        return FALSE;
    }
    this->features[this->count++] = PLUGIN_REGISTER(KE, qkd_kem_create);
    for (size_t i = 0; i < count; i++) {
        if (methods[i].available) {
            this->features[this->count++] = PLUGIN_PROVIDE(KE, methods[i].method);
            proposal->register_token(proposal, methods[i].token,
                                     KEY_EXCHANGE_METHOD, methods[i].method, 0);
        }
    }
    if (this->count == 1) {
        DBG1(DBG_LIB, "QKD-KEM: no usable KEMs. Check the inner provider "
                      "and QKDKEM_INNER_PROPERTIES");
        return FALSE;
    }
    return TRUE;
}

/**
 * Make OPENSSL_secure_malloc() actually use a secure heap.
 *
 * Without this the shared secrets fall back to plain malloc: no mlock, so they
 * can reach swap or a core dump. Failure is not fatal, it just restores the
 * previous behaviour.
 */
static void init_secure_heap(void) {
    if (CRYPTO_secure_malloc_initialized()) {
        return;
    }
    if (CRYPTO_secure_malloc_init(QKD_SECURE_HEAP_SIZE,
                                  QKD_SECURE_HEAP_MIN_ALLOC) != 1) {
        DBG1(DBG_LIB, "QKD_KEM_plugin: could not enable OpenSSL's secure heap; "
                      "shared secrets will use regular heap memory");
        return;
    }
    DBG2(DBG_LIB, "QKD_KEM_plugin: OpenSSL secure heap enabled (%d bytes)",
         QKD_SECURE_HEAP_SIZE);
}

METHOD(plugin_t, get_name, char *, private_qkd_kem_plugin_t *this) {
    return "qkd-kem";
}

METHOD(plugin_t, get_features, int, private_qkd_kem_plugin_t *this,
       plugin_feature_t *features[]) {
    *features = this->features;
    return this->count;
}

METHOD(plugin_t, destroy, void, private_qkd_kem_plugin_t *this) {
    DBG2(DBG_LIB, "QKD_KEM_plugin: destroying QKD-KEM plugin");

    free(this->features);
    qkd_kem_deinit();

    /*
     * OpenSSL's secure heap is deliberately left alone. It is process-wide, and
     * anything else inside charon may still hold allocations in it, so calling
     * CRYPTO_secure_malloc_done() from a plugin's destroy would be worse than
     * leaving it mapped until the process exits.
     */

    free(this);
}

#ifdef PLUGIN_DEFINE
PLUGIN_DEFINE(qkd_kem)
#else
plugin_t *qkd_kem_plugin_create(void)
#endif
{
    private_qkd_kem_plugin_t *this;

    DBG1(DBG_LIB, "QKD_KEM_plugin: plugin_create called");

    INIT(this,
         .public = {
             .plugin =
                 {
                     .get_name = _get_name,
                     .get_features = _get_features,
                     .destroy = _destroy,
                 },
         }, );

    if (!this) {
        DBG1(DBG_LIB, "QKD_KEM_plugin: INIT failed");
        return NULL;
    }

    init_secure_heap();

    if (!qkd_kem_init() || !register_methods(this)) {
        destroy(this);
        return NULL;
    }

    DBG1(DBG_LIB, "QKD_KEM_plugin: plugin initialized successfully");
    return &this->public.plugin;
}