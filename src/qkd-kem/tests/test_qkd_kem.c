/* SPDX-License-Identifier: MIT */
/*
 * test_qkd_kem.c - what of the QKD-KEM exchange can be checked without a
 * provider.
 *
 * Encapsulation and decapsulation need the qkd-kem OpenSSL provider and, behind
 * it, a live QKD backend, so the full role state machine belongs in the
 * end-to-end docker test. Everything reachable before the provider is called is
 * covered here: the algorithm name table, the bounds applied to peer-controlled
 * payloads, and the invariant that a cleared buffer is never served to IKE or
 * to the peer.
 *
 * The file includes the implementation so it can reach its static functions and
 * the private object layout; there is no other way in, and no header worth
 * inventing for it.
 */

#include "../qkd_kem.c"

#include <stdio.h>
#include <string.h>

static unsigned tests_run, tests_failed;

static void ok(bool condition, const char *name) {
    tests_run++;
    if (!condition) {
        tests_failed++;
        printf("not ok %u - %s\n", tests_run, name);
    } else {
        printf("ok %u - %s\n", tests_run, name);
    }
}

static void test_every_method_has_a_name(void) {
    static const struct {
        uint32_t method;
        const char *name;
    } expected[] = {
        {KE_QKD_FRODO_AES_L1, "qkd_frodo640aes"},
        {KE_QKD_FRODO_SHAKE_L1, "qkd_frodo640shake"},
        {KE_QKD_FRODO_AES_L3, "qkd_frodo976aes"},
        {KE_QKD_FRODO_SHAKE_L3, "qkd_frodo976shake"},
        {KE_QKD_FRODO_AES_L5, "qkd_frodo1344aes"},
        {KE_QKD_FRODO_SHAKE_L5, "qkd_frodo1344shake"},
        {KE_QKD_KYBER_L1, "qkd_kyber512"},
        {KE_QKD_KYBER_L3, "qkd_kyber768"},
        {KE_QKD_KYBER_L5, "qkd_kyber1024"},
        {KE_QKD_MLKEM_L1, "qkd_mlkem512"},
        {KE_QKD_MLKEM_L3, "qkd_mlkem768"},
        {KE_QKD_MLKEM_L5, "qkd_mlkem1024"},
        {KE_QKD_BIKE_L1, "qkd_bikel1"},
        {KE_QKD_BIKE_L3, "qkd_bikel3"},
        {KE_QKD_BIKE_L5, "qkd_bikel5"},
        {KE_QKD_HQC_L1, "qkd_hqc128"},
        {KE_QKD_HQC_L3, "qkd_hqc192"},
        {KE_QKD_HQC_L5, "qkd_hqc256"},
    };
    size_t i;
    bool all_ok = TRUE;

    for (i = 0; i < countof(expected); i++) {
        const char *got = get_kem_name((key_exchange_method_t)expected[i].method);

        if (!got || strcmp(got, expected[i].name) != 0) {
            printf("# method %u maps to %s, expected %s\n", expected[i].method,
                   got ? got : "(null)", expected[i].name);
            all_ok = FALSE;
        }
    }
    ok(all_ok, "every registered method maps to its provider algorithm name");
    ok(get_kem_name(KE_NONE) == NULL, "an unregistered method has no name");
}

static void test_clearing_resets_the_length(void) {
    private_qkd_kem_t obj;

    /*
     * The getters below decide whether they hold usable material from the
     * length, so a clear that leaves the length behind lets a failed
     * encapsulation serve an uninitialised buffer.
     */
    memset(&obj, 0, sizeof(obj));
    obj.shared_secret = OPENSSL_secure_malloc(32);
    obj.shared_secret_alloc = 32;
    obj.shared_secret_len = 32;
    clear_shared_secret(&obj);
    ok(obj.shared_secret == NULL && obj.shared_secret_len == 0 &&
           obj.shared_secret_alloc == 0,
       "clearing the shared secret resets pointer, length and allocation");

    obj.ciphertext = OPENSSL_malloc(64);
    obj.ciphertext_alloc = 64;
    obj.ciphertext_len = 64;
    clear_ciphertext(&obj);
    ok(obj.ciphertext == NULL && obj.ciphertext_len == 0 &&
           obj.ciphertext_alloc == 0,
       "clearing the ciphertext resets pointer, length and allocation");
}

static void test_cleared_state_serves_nothing(void) {
    private_qkd_kem_t obj;
    chunk_t out = chunk_empty;

    memset(&obj, 0, sizeof(obj));
    obj.method = KE_QKD_MLKEM_L3;

    ok(!get_shared_secret(&obj, &out),
       "no shared secret is handed to IKE when none was derived");
    ok(out.len == 0, "and nothing was written to the output chunk");

    obj.role = QKD_KEM_ROLE_RESPONDER;
    ok(!get_public_key(&obj, &out),
       "no ciphertext is sent to the peer when none was produced");
}

static void test_responder_sends_the_ciphertext_it_holds(void) {
    private_qkd_kem_t obj;
    chunk_t out = chunk_empty;
    unsigned char canned[] = {1, 2, 3, 4, 5};

    memset(&obj, 0, sizeof(obj));
    obj.method = KE_QKD_MLKEM_L3;
    obj.role = QKD_KEM_ROLE_RESPONDER;
    obj.ciphertext = OPENSSL_malloc(sizeof(canned));
    memcpy(obj.ciphertext, canned, sizeof(canned));
    obj.ciphertext_alloc = sizeof(canned);
    obj.ciphertext_len = sizeof(canned);

    ok(get_public_key(&obj, &out), "the responder sends its ciphertext");
    ok(out.len == sizeof(canned) &&
           memcmp(out.ptr, canned, sizeof(canned)) == 0,
       "and sends it unchanged");

    chunk_free(&out);
    clear_ciphertext(&obj);
}

/*
 * The payload sizes below are refused before the provider is ever called, so
 * these run with no provider loaded.
 */
static void test_peer_payload_bounds(void) {
    private_qkd_kem_t obj;
    unsigned char *big;
    chunk_t oversized, empty = chunk_empty;

    big = malloc(QKD_KEM_MAX_PAYLOAD + 1);
    if (!big) {
        ok(FALSE, "payload bounds: allocation");
        return;
    }
    memset(big, 0, QKD_KEM_MAX_PAYLOAD + 1);
    oversized = chunk_create(big, QKD_KEM_MAX_PAYLOAD + 1);

    memset(&obj, 0, sizeof(obj));
    obj.method = KE_QKD_MLKEM_L3;
    ok(!encaps_shared_secret(&obj, oversized),
       "an over-long public key is refused");
    ok(!encaps_shared_secret(&obj, empty), "an empty public key is refused");

    memset(&obj, 0, sizeof(obj));
    obj.method = KE_QKD_MLKEM_L3;
    ok(!set_ciphertext(&obj, oversized), "an over-long ciphertext is refused");
    ok(!set_ciphertext(&obj, empty), "an empty ciphertext is refused");

    free(big);
}

/* Put an object in the state a successful exchange leaves behind. */
static void fake_completed_exchange(private_qkd_kem_t *obj,
                                    qkd_kem_role_t role) {
    memset(obj, 0, sizeof(*obj));
    obj->method = KE_QKD_MLKEM_L3;
    obj->role = role;
    obj->shared_secret = OPENSSL_secure_malloc(32);
    memset(obj->shared_secret, 0xaa, 32);
    obj->shared_secret_alloc = 32;
    obj->shared_secret_len = 32;
    if (role == QKD_KEM_ROLE_RESPONDER) {
        obj->ciphertext = OPENSSL_malloc(64);
        memset(obj->ciphertext, 0xbb, 64);
        obj->ciphertext_alloc = 64;
        obj->ciphertext_len = 64;
    }
}

/*
 * A rejected payload used to leave the results of the previous exchange in
 * place, so the getters went on serving the old secret and ciphertext.
 */
static void test_a_rejected_payload_drops_earlier_results(void) {
    private_qkd_kem_t obj;
    chunk_t out = chunk_empty;

    fake_completed_exchange(&obj, QKD_KEM_ROLE_RESPONDER);
    ok(get_shared_secret(&obj, &out), "responder: the first exchange completed");
    chunk_clear(&out);
    ok(!set_public_key(&obj, chunk_empty),
       "responder: an empty key after a completed exchange is refused");
    ok(!get_shared_secret(&obj, &out),
       "responder: the previous secret is no longer served");
    ok(!get_public_key(&obj, &out),
       "responder: the previous ciphertext is no longer sent");
    clear_ciphertext(&obj);
    clear_shared_secret(&obj);

    fake_completed_exchange(&obj, QKD_KEM_ROLE_INITIATOR);
    ok(!set_public_key(&obj, chunk_empty),
       "initiator: an empty ciphertext after a completed exchange is refused");
    ok(!get_shared_secret(&obj, &out),
       "initiator: the previous secret is no longer served");
    clear_shared_secret(&obj);
}

static void test_create_needs_an_initialised_provider(void) {
    ok(qkd_kem_create(KE_NONE) == NULL, "an unsupported method is refused");
    ok(qkd_libctx == NULL, "this test runs with no provider loaded");
    ok(qkd_kem_create(KE_QKD_MLKEM_L3) == NULL,
       "a supported method is refused while the provider is not initialised");
}

int main(void) {
    test_every_method_has_a_name();
    test_clearing_resets_the_length();
    test_cleared_state_serves_nothing();
    test_responder_sends_the_ciphertext_it_holds();
    test_peer_payload_bounds();
    test_a_rejected_payload_drops_earlier_results();
    test_create_needs_an_initialised_provider();

    printf("1..%u\n", tests_run);
    if (tests_failed) {
        printf("# %u of %u assertions failed\n", tests_failed, tests_run);
        return 1;
    }
    printf("# all %u assertions passed\n", tests_run);
    return 0;
}
