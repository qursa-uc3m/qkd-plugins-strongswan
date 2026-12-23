/* SPDX-License-Identifier: MIT */
/*
 * Copyright (C) 2024 Javier Blanco-Romero @fj-blanco (UC3M, QURSA project)
 */

/*
 * qkd_kem.c
 */

#include "qkd_kem.h"
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <stdio.h>
#include <utils/debug.h>

#ifdef QKD_ENABLE_TIMING_LOG
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#endif

/**
 * Largest KE payload we are willing to hand to the provider.
 *
 * An IKEv2 payload cannot exceed 64 KiB anyway, and neither a KEM public key
 * nor a ciphertext of the supported algorithms comes close. Rejecting the rest
 * up front keeps unbounded peer-controlled lengths out of the provider, which
 * is the only component that would otherwise validate them.
 */
#define QKD_KEM_MAX_PAYLOAD 65535

typedef struct private_qkd_kem_t private_qkd_kem_t;

/**
 * IKE role of this key exchange object.
 *
 * Latched on the first call: strongSwan always calls get_public_key() first on
 * the initiator and set_public_key() first on the responder.
 */
typedef enum {
    QKD_KEM_ROLE_UNKNOWN = 0,
    QKD_KEM_ROLE_INITIATOR,
    QKD_KEM_ROLE_RESPONDER,
} qkd_kem_role_t;

/**
 * OpenSSL library context and QKD-KEM provider, shared by every exchange.
 *
 * These used to be created and torn down per key_exchange_t, which meant a
 * dlopen()/dlclose() of the provider module on every IKE_SA, every rekey and
 * every COOKIE or INVALID_KE_PAYLOAD retry -- with the provider's QKD backend
 * being brought up again each time, on the critical path of the negotiation.
 * Providers are meant to be loaded once per library context and kept; repeated
 * unloading of a module that may hold thread-local state or atexit handlers is
 * also a good way to crash a long-lived daemon.
 *
 * Set up once from qkd_kem_init() while the plugin loads (single-threaded) and
 * only read afterwards, so no locking is needed: a loaded OSSL_LIB_CTX and
 * OSSL_PROVIDER are safe for concurrent use from charon's worker threads.
 */
static OSSL_LIB_CTX *qkd_libctx;
static OSSL_PROVIDER *qkd_provider;

struct private_qkd_kem_t {
    qkd_kem_t public;
    key_exchange_method_t method;
    EVP_PKEY_CTX *ctx;
    EVP_PKEY *key;
    qkd_kem_role_t role;
    unsigned char *ciphertext;
    size_t ciphertext_len;
    /* Size actually allocated: the *_len fields are in/out parameters that
     * OpenSSL overwrites, so they cannot be trusted to free the buffer. */
    size_t ciphertext_alloc;
    unsigned char *shared_secret;
    size_t shared_secret_len;
    size_t shared_secret_alloc;
#ifdef QKD_ENABLE_TIMING_LOG
    struct timeval create_time;
#endif
};

/**
 * Release the shared secret using the length it was allocated with.
 *
 * The *_len field is reset too, not just the pointer: get_shared_secret() and
 * get_public_key() decide whether they hold usable material by looking at the
 * length, so leaving a stale one behind lets a failed exchange hand out an
 * uninitialised buffer.
 */
static void clear_shared_secret(private_qkd_kem_t *this) {
    if (this->shared_secret) {
        OPENSSL_secure_clear_free(this->shared_secret,
                                  this->shared_secret_alloc);
        this->shared_secret = NULL;
    }
    this->shared_secret_alloc = 0;
    this->shared_secret_len = 0;
}

static void clear_ciphertext(private_qkd_kem_t *this) {
    if (this->ciphertext) {
        OPENSSL_free(this->ciphertext);
        this->ciphertext = NULL;
    }
    this->ciphertext_alloc = 0;
    this->ciphertext_len = 0;
}

#ifdef QKD_ENABLE_TIMING_LOG

#ifndef QKD_TIMING_LOG
#define QKD_TIMING_LOG "/var/log/strongswan-qkd-timing.csv"
#endif

/**
 * Append one timing record.
 *
 * O_NOFOLLOW keeps a pre-planted symlink from redirecting charon's root-owned
 * writes to an arbitrary file. Compiled out unless --enable-timing-log.
 */
static void log_time(private_qkd_kem_t *this) {
    struct timeval destroy_time;
    int fd;
    FILE *fp;

    gettimeofday(&destroy_time, NULL);

    fd = open(QKD_TIMING_LOG,
              O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW | O_CLOEXEC,
              S_IRUSR | S_IWUSR);
    if (fd < 0) {
        DBG1(DBG_LIB, "QKD-KEM plugin: could not open timing log file: %s",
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

static inline void log_time(private_qkd_kem_t *this) { (void)this; }

#endif /* QKD_ENABLE_TIMING_LOG */

static const char *get_kem_name(key_exchange_method_t method) {
    DBG1(DBG_LIB, "QKD-KEM plugin: get_kem_name called with method %d", method);
    uint32_t method_number = (uint32_t)method;
    switch (method_number) {
    case KE_QKD_FRODO_AES_L1:
        return "qkd_frodo640aes";
    case KE_QKD_FRODO_SHAKE_L1:
        return "qkd_frodo640shake";
    case KE_QKD_FRODO_AES_L3:
        return "qkd_frodo976aes";
    case KE_QKD_FRODO_SHAKE_L3:
        return "qkd_frodo976shake";
    case KE_QKD_FRODO_AES_L5:
        return "qkd_frodo1344aes";
    case KE_QKD_FRODO_SHAKE_L5:
        return "qkd_frodo1344shake";
    case KE_QKD_KYBER_L1:
        return "qkd_kyber512";
    case KE_QKD_KYBER_L3:
        return "qkd_kyber768";
    case KE_QKD_KYBER_L5:
        return "qkd_kyber1024";
    case KE_QKD_MLKEM_L1:
        return "qkd_mlkem512";
    case KE_QKD_MLKEM_L3:
        return "qkd_mlkem768";
    case KE_QKD_MLKEM_L5:
        return "qkd_mlkem1024";
    case KE_QKD_BIKE_L1:
        return "qkd_bikel1";
    case KE_QKD_BIKE_L3:
        return "qkd_bikel3";
    case KE_QKD_BIKE_L5:
        return "qkd_bikel5";
    case KE_QKD_HQC_L1:
        return "qkd_hqc128";
    case KE_QKD_HQC_L3:
        return "qkd_hqc192";
    case KE_QKD_HQC_L5:
        return "qkd_hqc256";
    default:
        return NULL;
    }
}

/**
 * Load the QKD-KEM provider into our library context.
 *
 * Returns the provider reference, which the caller owns and must release with
 * OSSL_PROVIDER_unload(). Dropping it (as this function used to) leaks the
 * provider and its dlopen handle on every single key exchange, because
 * OSSL_LIB_CTX_free() cannot free a provider whose refcount is still held.
 */
static OSSL_PROVIDER *load_provider_to_context(OSSL_LIB_CTX *libctx,
                                               const char *modulename) {
    OSSL_PROVIDER *provider;
    char *config_file, *modules_dir;

    DBG1(DBG_LIB, "QKD-KEM plugin: loading provider '%s'", modulename);

    config_file = getenv("OPENSSL_CONF");
    modules_dir = getenv("OPENSSL_MODULES");
    DBG1(DBG_LIB, "QKD-KEM: OPENSSL_CONF=%s",
         config_file ? config_file : "not set");
    DBG1(DBG_LIB, "QKD-KEM: OPENSSL_MODULES=%s",
         modules_dir ? modules_dir : "not set");

    if (!libctx) {
        DBG1(DBG_LIB, "QKD-KEM: OpenSSL library context is NULL");
        return NULL;
    }

    if (!modules_dir &&
        !OSSL_PROVIDER_set_default_search_path(libctx, QKD_KEM_PROVIDER_DIR)) {
        DBG1(DBG_LIB, "QKD-KEM: failed to set provider search path to '%s'",
             QKD_KEM_PROVIDER_DIR);
        return NULL;
    }

    provider = OSSL_PROVIDER_load(libctx, modulename);
    if (!provider) {
        DBG1(DBG_LIB, "QKD-KEM: failed to load provider '%s'", modulename);
        return NULL;
    }

    if (!OSSL_PROVIDER_available(libctx, modulename)) {
        DBG1(DBG_LIB, "QKD-KEM: provider '%s' is not available after loading",
             modulename);
        OSSL_PROVIDER_unload(provider);
        return NULL;
    }

    return provider;
}

bool qkd_kem_init(void) {
    if (qkd_libctx) {
        return TRUE;
    }

    qkd_libctx = OSSL_LIB_CTX_new();
    if (!qkd_libctx) {
        DBG1(DBG_LIB,
             "QKD-KEM plugin: Failed to create OpenSSL library context");
        return FALSE;
    }

    qkd_provider = load_provider_to_context(qkd_libctx, "qkdkemprovider");
    if (!qkd_provider) {
        DBG1(DBG_LIB, "QKD-KEM plugin: Failed to load QKD-KEM provider");
        OSSL_LIB_CTX_free(qkd_libctx);
        qkd_libctx = NULL;
        return FALSE;
    }

    return TRUE;
}

void qkd_kem_deinit(void) {
    /* The provider holds a reference on the context, so it goes first. */
    if (qkd_provider) {
        OSSL_PROVIDER_unload(qkd_provider);
        qkd_provider = NULL;
    }
    if (qkd_libctx) {
        OSSL_LIB_CTX_free(qkd_libctx);
        qkd_libctx = NULL;
    }
}

static bool encaps_shared_secret(private_qkd_kem_t *this, chunk_t value) {
    unsigned long err;
    char err_buf[256];
    size_t ct_len = 0, ss_len = 0;

    DBG1(DBG_LIB, "QKD-KEM plugin: performing encapsulation; the provider "
                  "handles QKD key generation");

    DBG1(DBG_LIB, "QKD-KEM plugin: received peer public key, size: %zu bytes",
         value.len);

    /*
     * Drop the results of any earlier exchange before looking at the new key.
     * Every failure below then leaves nothing behind for get_shared_secret()
     * or get_public_key() to serve.
     */
    clear_ciphertext(this);
    clear_shared_secret(this);

    if (!value.ptr || value.len == 0 || value.len > QKD_KEM_MAX_PAYLOAD) {
        DBG1(DBG_LIB, "QKD-KEM plugin: rejecting public key of %zu bytes",
             value.len);
        return FALSE;
    }

    const char *kem_name = get_kem_name(this->method);
    EVP_PKEY *alice_key = NULL;

    if (!this->ctx) {
        this->ctx = EVP_PKEY_CTX_new_from_name(qkd_libctx, kem_name, NULL);
        if (!this->ctx) {
            err = ERR_get_error();
            ERR_error_string_n(err, err_buf, sizeof(err_buf));
            DBG1(DBG_LIB, "QKD-KEM plugin: Failed to create context: %s",
                 err_buf);
            return FALSE;
        }
    }

    if (EVP_PKEY_fromdata_init(this->ctx) <= 0) {
        err = ERR_get_error();
        ERR_error_string_n(err, err_buf, sizeof(err_buf));
        DBG1(DBG_LIB, "QKD-KEM plugin: Failed to initialize fromdata: %s",
             err_buf);
        return FALSE;
    }

    OSSL_PARAM import_params[] = {
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, value.ptr,
                                          value.len),
        OSSL_PARAM_END};

    if (EVP_PKEY_fromdata(this->ctx, &alice_key, EVP_PKEY_PUBLIC_KEY,
                          import_params) <= 0) {
        err = ERR_get_error();
        ERR_error_string_n(err, err_buf, sizeof(err_buf));
        DBG1(DBG_LIB, "QKD-KEM plugin: Failed to import peer public key: %s",
             err_buf);
        return FALSE;
    }

    EVP_PKEY_CTX_free(this->ctx);
    /* Use our own library context: the default one has no QKD-KEM provider. */
    this->ctx = EVP_PKEY_CTX_new_from_pkey(qkd_libctx, alice_key, NULL);

    if (!this->ctx) {
        err = ERR_get_error();
        ERR_error_string_n(err, err_buf, sizeof(err_buf));
        DBG1(DBG_LIB,
             "QKD-KEM plugin: Failed to create encapsulation context: %s",
             err_buf);
        EVP_PKEY_free(alice_key);
        return FALSE;
    }

    if (EVP_PKEY_encapsulate_init(this->ctx, NULL) <= 0) {
        err = ERR_get_error();
        ERR_error_string_n(err, err_buf, sizeof(err_buf));
        DBG1(DBG_LIB, "QKD-KEM plugin: Encapsulate init failed: %s", err_buf);
        EVP_PKEY_free(alice_key);
        return FALSE;
    }

    if (EVP_PKEY_encapsulate(this->ctx, NULL, &ct_len, NULL, &ss_len) <= 0) {
        err = ERR_get_error();
        ERR_error_string_n(err, err_buf, sizeof(err_buf));
        DBG1(DBG_LIB, "QKD-KEM plugin: Failed to get buffer sizes: %s",
             err_buf);
        EVP_PKEY_free(alice_key);
        return FALSE;
    }

    if (ct_len == 0 || ss_len == 0) {
        DBG1(DBG_LIB, "QKD-KEM plugin: provider reported a zero-length buffer");
        EVP_PKEY_free(alice_key);
        return FALSE;
    }

    this->ciphertext = OPENSSL_malloc(ct_len);
    this->shared_secret = OPENSSL_secure_malloc(ss_len);

    if (!this->ciphertext || !this->shared_secret) {
        this->ciphertext_alloc = ct_len;
        this->shared_secret_alloc = ss_len;
        clear_ciphertext(this);
        clear_shared_secret(this);
        DBG1(DBG_LIB, "QKD-KEM plugin: Failed to allocate buffers");
        EVP_PKEY_free(alice_key);
        return FALSE;
    }
    this->ciphertext_alloc = ct_len;
    this->shared_secret_alloc = ss_len;
    this->ciphertext_len = ct_len;
    this->shared_secret_len = ss_len;

    if (EVP_PKEY_encapsulate(this->ctx, this->ciphertext, &this->ciphertext_len,
                             this->shared_secret,
                             &this->shared_secret_len) <= 0) {
        err = ERR_get_error();
        ERR_error_string_n(err, err_buf, sizeof(err_buf));
        DBG1(DBG_LIB, "QKD-KEM plugin: Encapsulation failed: %s", err_buf);
        /* Both buffers are allocated but hold nothing usable: drop them so the
         * getters cannot serve uninitialised memory to IKE or to the peer. */
        clear_ciphertext(this);
        clear_shared_secret(this);
        EVP_PKEY_free(alice_key);
        return FALSE;
    }

    EVP_PKEY_free(alice_key);

    DBG1(DBG_LIB, "QKD-KEM plugin: Encapsulation successful");
    DBG1(DBG_LIB,
         "QKD-KEM plugin: Encapsulation succeeded - ciphertext_len: %zu, "
         "shared_secret_len: %zu",
         this->ciphertext_len, this->shared_secret_len);
    return TRUE;
}

static bool set_ciphertext(private_qkd_kem_t *this, chunk_t value) {
    unsigned long err;
    char err_buf[256];
    size_t ss_len = 0;

    DBG1(DBG_LIB, "QKD-KEM plugin: performing decapsulation; the provider "
                  "handles QKD key retrieval");

    /* As above: a rejected ciphertext must not leave an older secret behind. */
    clear_shared_secret(this);

    /*
     * The decapsulating side has no expected size yet, so the old
     * "ciphertext_len == 0 then compare against itself" logic accepted any
     * length at all. Bound it before handing peer data to the provider.
     */
    if (!value.ptr || value.len == 0 || value.len > QKD_KEM_MAX_PAYLOAD) {
        DBG1(DBG_LIB, "QKD-KEM plugin: rejecting ciphertext of %zu bytes",
             value.len);
        return FALSE;
    }

    if (this->ciphertext_len != 0 && value.len != this->ciphertext_len) {
        DBG1(DBG_LIB,
             "QKD-KEM plugin: wrong ciphertext size of %zu bytes, %zu bytes "
             "expected",
             value.len, this->ciphertext_len);
        return FALSE;
    }
    this->ciphertext_len = value.len;

    if (this->ctx) {
        EVP_PKEY_CTX_free(this->ctx);
    }

    this->ctx = EVP_PKEY_CTX_new_from_pkey(qkd_libctx, this->key, NULL);
    if (!this->ctx) {
        err = ERR_get_error();
        ERR_error_string_n(err, err_buf, sizeof(err_buf));
        DBG1(DBG_LIB, "QKD-KEM plugin: Failed to create context from key: %s",
             err_buf);
        return FALSE;
    }

    if (EVP_PKEY_decapsulate_init(this->ctx, NULL) <= 0) {
        err = ERR_get_error();
        ERR_error_string_n(err, err_buf, sizeof(err_buf));
        DBG1(DBG_LIB, "QKD-KEM plugin: Decapsulate init failed: %s", err_buf);
        return FALSE;
    }

    if (EVP_PKEY_decapsulate(this->ctx, NULL, &ss_len, value.ptr,
                             value.len) <= 0) {
        err = ERR_get_error();
        ERR_error_string_n(err, err_buf, sizeof(err_buf));
        DBG1(DBG_LIB,
             "QKD-KEM plugin: Failed to determine shared secret length: %s",
             err_buf);
        return FALSE;
    }

    DBG1(DBG_LIB, "QKD-KEM plugin: Determined shared secret length: %zu bytes",
         ss_len);

    if (ss_len == 0) {
        DBG1(DBG_LIB, "QKD-KEM plugin: provider reported a zero-length secret");
        return FALSE;
    }

    this->shared_secret = OPENSSL_secure_malloc(ss_len);
    if (!this->shared_secret) {
        DBG1(DBG_LIB, "QKD-KEM plugin: Failed to allocate secure memory for "
                      "shared secret");
        return FALSE;
    }
    this->shared_secret_alloc = ss_len;
    this->shared_secret_len = ss_len;

    if (EVP_PKEY_decapsulate(this->ctx, this->shared_secret,
                             &this->shared_secret_len, value.ptr,
                             value.len) <= 0) {
        err = ERR_get_error();
        ERR_error_string_n(err, err_buf, sizeof(err_buf));
        DBG1(DBG_LIB, "QKD-KEM plugin: Decapsulation failed: %s", err_buf);
        clear_shared_secret(this);
        return FALSE;
    }

    DBG1(DBG_LIB,
         "QKD-KEM plugin: Decapsulation successful - shared_secret_len: %zu",
         this->shared_secret_len);
    return TRUE;
}

METHOD(key_exchange_t, get_public_key, bool, private_qkd_kem_t *this,
       chunk_t *value) {
    unsigned char *pubkey = NULL;
    size_t pubkey_len = 0;
    EVP_PKEY_CTX *gen_ctx;
    const char *kem_name;

    if (!this || !value) {
        DBG1(DBG_LIB, "QKD-KEM plugin: Invalid parameters in get_public_key");
        return FALSE;
    }

    if (this->role == QKD_KEM_ROLE_UNKNOWN) {
        this->role = QKD_KEM_ROLE_INITIATOR;
        DBG2(DBG_LIB, "QKD-KEM plugin: acting as IKE initiator");
    }

    /*
     * The direction of a KEM over IKEv2 is fixed by the exchange itself: the
     * initiator sends the public key, the responder answers with the
     * ciphertext. The QKD initiation mode selects which peer the provider
     * treats as QKD master; it cannot invert the IKE roles. The two
     * mode-specific branches this replaced were byte-for-byte identical apart
     * from log labels, and those labels were swapped.
     */
    if (this->role == QKD_KEM_ROLE_RESPONDER) {
        if (!this->ciphertext || this->ciphertext_len == 0) {
            DBG1(DBG_LIB, "QKD-KEM plugin: no ciphertext to send");
            return FALSE;
        }
        *value = chunk_clone(chunk_create(this->ciphertext,
                                          this->ciphertext_len));
        return value->ptr != NULL;
    }

    if (!this->key) {
        kem_name = get_kem_name(this->method);
        if (!kem_name) {
            DBG1(DBG_LIB, "QKD-KEM plugin: Invalid KEM method");
            return FALSE;
        }
        DBG1(DBG_LIB, "QKD-KEM plugin: generating %s keypair", kem_name);

        gen_ctx = EVP_PKEY_CTX_new_from_name(qkd_libctx, kem_name, NULL);
        if (!gen_ctx) {
            DBG1(DBG_LIB,
                 "QKD-KEM plugin: Failed to create key generation context "
                 "for %s",
                 kem_name);
            return FALSE;
        }
        if (EVP_PKEY_keygen_init(gen_ctx) <= 0 ||
            EVP_PKEY_generate(gen_ctx, &this->key) <= 0) {
            DBG1(DBG_LIB, "QKD-KEM plugin: Failed to generate keypair");
            EVP_PKEY_CTX_free(gen_ctx);
            return FALSE;
        }
        EVP_PKEY_CTX_free(gen_ctx);
    }

    if (EVP_PKEY_get_raw_public_key(this->key, NULL, &pubkey_len) <= 0 ||
        pubkey_len == 0) {
        DBG1(DBG_LIB, "QKD-KEM plugin: Failed to get public key length");
        return FALSE;
    }

    pubkey = OPENSSL_malloc(pubkey_len);
    if (!pubkey) {
        DBG1(DBG_LIB,
             "QKD-KEM plugin: Failed to allocate memory for public key");
        return FALSE;
    }

    if (EVP_PKEY_get_raw_public_key(this->key, pubkey, &pubkey_len) <= 0) {
        DBG1(DBG_LIB, "QKD-KEM plugin: Failed to extract public key");
        OPENSSL_free(pubkey);
        return FALSE;
    }

    *value = chunk_clone(chunk_create(pubkey, pubkey_len));
    OPENSSL_free(pubkey);
    if (!value->ptr) {
        return FALSE;
    }

    DBG1(DBG_LIB, "QKD-KEM plugin: public key sent (%zu bytes)", pubkey_len);
    return TRUE;
}

METHOD(key_exchange_t, set_public_key, bool, private_qkd_kem_t *this,
       chunk_t value) {
    if (!this) {
        return FALSE;
    }

    DBG1(DBG_LIB, "QKD-KEM plugin: set_public_key() (size: %zu bytes)",
         value.len);

    if (this->role == QKD_KEM_ROLE_UNKNOWN) {
        this->role = QKD_KEM_ROLE_RESPONDER;
        DBG2(DBG_LIB, "QKD-KEM plugin: acting as IKE responder");
    }

    if (this->role == QKD_KEM_ROLE_RESPONDER) {
        /* We received the initiator's public key: encapsulate against it. */
        return encaps_shared_secret(this, value);
    }
    /* We are the initiator: this is the responder's ciphertext. */
    return set_ciphertext(this, value);
}

METHOD(key_exchange_t, get_shared_secret, bool, private_qkd_kem_t *this,
       chunk_t *secret) {
    chunk_t copy;

    if (!this || !secret) {
        return FALSE;
    }

    /*
     * Without these checks a failed encapsulation or decapsulation still
     * returned TRUE with an empty chunk, and strongSwan would derive SKEYSEED
     * from nothing instead of aborting the exchange.
     */
    if (!this->shared_secret || this->shared_secret_len == 0) {
        DBG1(DBG_LIB, "QKD-KEM plugin: no shared secret available");
        return FALSE;
    }

    copy = chunk_clone(chunk_create(this->shared_secret,
                                    this->shared_secret_len));
    if (!copy.ptr) {
        return FALSE;
    }
    *secret = copy;
    return TRUE;
}

METHOD(key_exchange_t, get_method, key_exchange_method_t,
       private_qkd_kem_t *this) {
    DBG1(DBG_LIB, "QKD-KEM plugin: get_method()");
    return this->method;
}

#ifdef TESTABLE_KE
METHOD(key_exchange_t, set_seed, bool, private_qkd_kem_t *this, chunk_t value,
       drbg_t *drbg) {
    /* The secret comes from the QKD system and the KEM provider, so there is
     * nothing here that can be seeded deterministically. */
    return FALSE;
}
#endif

METHOD(key_exchange_t, destroy, void, private_qkd_kem_t *this) {
    if (!this) {
        return;
    }

    log_time(this);

    clear_shared_secret(this);
    clear_ciphertext(this);

    if (this->key) {
        EVP_PKEY_free(this->key);
        this->key = NULL;
    }

    if (this->ctx) {
        EVP_PKEY_CTX_free(this->ctx);
        this->ctx = NULL;
    }

    /* qkd_libctx and qkd_provider belong to the plugin, not to this exchange;
     * they are released once in qkd_kem_deinit(). */

    free(this);
}

qkd_kem_t *qkd_kem_create(key_exchange_method_t method) {
    DBG1(DBG_LIB, "QKD-KEM plugin: qkd_kem_create called with method %d",
         method);
    private_qkd_kem_t *this;
    const char *kem_name = get_kem_name(method);

    if (!kem_name) {
        DBG1(DBG_LIB, "QKD-KEM plugin: unsupported key exchange method %d",
             method);
        return NULL;
    }

    DBG1(DBG_LIB, "QKD-KEM plugin: kem_name = %s", kem_name);

    if (!qkd_libctx) {
        DBG1(DBG_LIB, "QKD-KEM plugin: provider context is not initialised");
        return NULL;
    }

    INIT(this,
         .public =
             {
                 .ke =
                     {
                         .get_method = _get_method,
                         .get_public_key = _get_public_key,
                         .set_public_key = _set_public_key,
                         .get_shared_secret = _get_shared_secret,
                         .destroy = _destroy,
#ifdef TESTABLE_KE
                         .set_seed = _set_seed,
#endif
                     },
             },
         .method = method, .ctx = NULL, .key = NULL,
         .role = QKD_KEM_ROLE_UNKNOWN,
         .ciphertext = NULL, .ciphertext_len = 0, .ciphertext_alloc = 0,
         .shared_secret = NULL, .shared_secret_len = 0,
         .shared_secret_alloc = 0);

#ifdef QKD_ENABLE_TIMING_LOG
    /* Started before the setup below rather than after it, so a record covers
     * everything this object does. It used to be taken last, which left the
     * provider load out of the measurement entirely. This matches what
     * qkd_kex.c does around qkd_open(). */
    gettimeofday(&this->create_time, NULL);
#endif

    this->ctx = EVP_PKEY_CTX_new_from_name(qkd_libctx, kem_name, NULL);
    if (!this->ctx) {
        DBG1(DBG_LIB, "QKD-KEM plugin: Failed to create EVP_PKEY_CTX");
        destroy(this);
        return NULL;
    }

#if defined(QKD_SERVER_INITIATED)
    DBG2(DBG_LIB, "QKD-KEM plugin: built in server-initiated QKD mode");
#elif defined(QKD_CLIENT_INITIATED)
    DBG2(DBG_LIB, "QKD-KEM plugin: built in client-initiated QKD mode");
#else
#error "Must define either QKD_CLIENT_INITIATED or QKD_SERVER_INITIATED"
#endif

    DBG1(DBG_LIB, "QKD-KEM plugin: Key exchange object created successfully");
    return &this->public;
}
