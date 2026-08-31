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
};

static void register_algorithm_names(void) {
    proposal_keywords_t *proposal = lib->proposal;

    /* Register QKD-KEM key exchange methods */
    proposal->register_token(proposal, "qkd_frodoa1", KEY_EXCHANGE_METHOD,
                             KE_QKD_FRODO_AES_L1, 0);
    proposal->register_token(proposal, "qkd_frodos1", KEY_EXCHANGE_METHOD,
                             KE_QKD_FRODO_SHAKE_L1, 0);
    proposal->register_token(proposal, "qkd_frodoa3", KEY_EXCHANGE_METHOD,
                             KE_QKD_FRODO_AES_L3, 0);
    proposal->register_token(proposal, "qkd_frodos3", KEY_EXCHANGE_METHOD,
                             KE_QKD_FRODO_SHAKE_L3, 0);
    proposal->register_token(proposal, "qkd_frodoa5", KEY_EXCHANGE_METHOD,
                             KE_QKD_FRODO_AES_L5, 0);
    proposal->register_token(proposal, "qkd_frodos5", KEY_EXCHANGE_METHOD,
                             KE_QKD_FRODO_SHAKE_L5, 0);
    proposal->register_token(proposal, "qkd_kyber1", KEY_EXCHANGE_METHOD,
                             KE_QKD_KYBER_L1, 0);
    proposal->register_token(proposal, "qkd_kyber3", KEY_EXCHANGE_METHOD,
                             KE_QKD_KYBER_L3, 0);
    proposal->register_token(proposal, "qkd_kyber5", KEY_EXCHANGE_METHOD,
                             KE_QKD_KYBER_L5, 0);
    proposal->register_token(proposal, "qkd_mlkem1", KEY_EXCHANGE_METHOD,
                             KE_QKD_MLKEM_L1, 0);
    proposal->register_token(proposal, "qkd_mlkem3", KEY_EXCHANGE_METHOD,
                             KE_QKD_MLKEM_L3, 0);
    proposal->register_token(proposal, "qkd_mlkem5", KEY_EXCHANGE_METHOD,
                             KE_QKD_MLKEM_L5, 0);
    proposal->register_token(proposal, "qkd_bike1", KEY_EXCHANGE_METHOD,
                             KE_QKD_BIKE_L1, 0);
    proposal->register_token(proposal, "qkd_bike3", KEY_EXCHANGE_METHOD,
                             KE_QKD_BIKE_L3, 0);
    proposal->register_token(proposal, "qkd_bike5", KEY_EXCHANGE_METHOD,
                             KE_QKD_BIKE_L5, 0);
    proposal->register_token(proposal, "qkd_hqc1", KEY_EXCHANGE_METHOD,
                             KE_QKD_HQC_L1, 0);
    proposal->register_token(proposal, "qkd_hqc3", KEY_EXCHANGE_METHOD,
                             KE_QKD_HQC_L3, 0);
    proposal->register_token(proposal, "qkd_hqc5", KEY_EXCHANGE_METHOD,
                             KE_QKD_HQC_L5, 0);

    DBG1(DBG_LIB, "QKD_KEM_plugin: registered QKD-KEM algorithm names");
}

/*
 * Note: strongSwan's proposal_keywords_t offers register_token() but no way to
 * remove a token again, so the names above necessarily outlive a plugin
 * unload. Nothing can be done about that from here.
 */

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
    static plugin_feature_t f[] = {
        /* QKD-KEM key exchange methods */
        PLUGIN_REGISTER(KE, qkd_kem_create),
        PLUGIN_PROVIDE(KE, KE_QKD_FRODO_AES_L1),
        PLUGIN_PROVIDE(KE, KE_QKD_FRODO_SHAKE_L1),
        PLUGIN_PROVIDE(KE, KE_QKD_FRODO_AES_L3),
        PLUGIN_PROVIDE(KE, KE_QKD_FRODO_SHAKE_L3),
        PLUGIN_PROVIDE(KE, KE_QKD_FRODO_AES_L5),
        PLUGIN_PROVIDE(KE, KE_QKD_FRODO_SHAKE_L5),
        PLUGIN_PROVIDE(KE, KE_QKD_KYBER_L1),
        PLUGIN_PROVIDE(KE, KE_QKD_KYBER_L3),
        PLUGIN_PROVIDE(KE, KE_QKD_KYBER_L5),
        PLUGIN_PROVIDE(KE, KE_QKD_MLKEM_L1),
        PLUGIN_PROVIDE(KE, KE_QKD_MLKEM_L3),
        PLUGIN_PROVIDE(KE, KE_QKD_MLKEM_L5),
        PLUGIN_PROVIDE(KE, KE_QKD_BIKE_L1),
        PLUGIN_PROVIDE(KE, KE_QKD_BIKE_L3),
        PLUGIN_PROVIDE(KE, KE_QKD_BIKE_L5),
        PLUGIN_PROVIDE(KE, KE_QKD_HQC_L1),
        PLUGIN_PROVIDE(KE, KE_QKD_HQC_L3),
        PLUGIN_PROVIDE(KE, KE_QKD_HQC_L5),
    };

    *features = f;
    DBG1(DBG_LIB, "QKD_KEM_plugin: QKD-KEM plugin providing %d features",
         (int)countof(f));
    return countof(f);
}

METHOD(plugin_t, destroy, void, private_qkd_kem_plugin_t *this) {
    DBG2(DBG_LIB, "QKD_KEM_plugin: destroying QKD-KEM plugin");

    qkd_kem_deinit();

    /*
     * OpenSSL's secure heap is deliberately left alone. It is process-wide, and
     * anything else inside charon may still hold allocations in it, so calling
     * CRYPTO_secure_malloc_done() from a plugin's destroy would be worse than
     * leaving it mapped until the process exits.
     */

    free(this);
}

plugin_t *qkd_kem_plugin_create(void) {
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

    /*
     * Load the provider before registering anything. proposal_keywords_t has
     * no way to remove a token again (see the note above), so a plugin that is
     * going to fail must not leave its algorithm names behind in charon.
     */
    if (!qkd_kem_init()) {
        DBG1(DBG_LIB, "QKD_KEM_plugin: QKD-KEM provider unavailable, the "
                      "plugin will not be loaded");
        free(this);
        return NULL;
    }

    /* Register algorithm names dynamically */
    register_algorithm_names();

    DBG1(DBG_LIB, "QKD_KEM_plugin: plugin initialized successfully");
    return &this->public.plugin;
}