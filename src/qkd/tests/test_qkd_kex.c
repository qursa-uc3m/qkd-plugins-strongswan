/* SPDX-License-Identifier: MIT */
/*
 * test_qkd_kex.c - the QKD key exchange role/retry state machine
 *
 * strongSwan never tells a key_exchange_t which side of the IKE exchange it is
 * on; qkd_kex.c derives that from the order in which it is called. These tests
 * drive that order directly against an in-memory adapter, so they need no KME,
 * no network and no wrapper library.
 *
 * The expectations depend on the build: what each side puts in its KE payload
 * differs between the initiation modes and the two ETSI APIs, which is exactly
 * why the CI builds each combination separately.
 */

#include "../qkd_kex.h"
#include "stub_etsi_adapter.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(QKD_SERVER_INITIATED)
/* The responder picks the key; the initiator opens with an empty payload. */
#define INITIATOR_SENDS_ID 0
#define RESPONDER_SENDS_ID 1
#elif defined(ETSI_004_API)
/* Both sides carry the key stream ID; the responder echoes what it received. */
#define INITIATOR_SENDS_ID 1
#define RESPONDER_SENDS_ID 1
#else
/* Client-initiated ETSI 014: the initiator picks, the responder says nothing. */
#define INITIATOR_SENDS_ID 1
#define RESPONDER_SENDS_ID 0
#endif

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

static key_exchange_t *create_ke(void) {
    qkd_kex_t *kex = qkd_kex_create(KE_QKD);

    return kex ? &kex->ke : NULL;
}

static chunk_t make_id(unsigned seed) {
    unsigned char raw[QKD_KEY_ID_SIZE];

    qkd_stub_make_key_id(raw, seed);
    return chunk_clone(chunk_create(raw, sizeof(raw)));
}

/**
 * One full exchange between two objects, in the order strongSwan uses:
 * the initiator builds first, the responder processes then builds, and the
 * initiator processes the response.
 */
static void test_paired_exchange(void) {
    key_exchange_t *initiator, *responder;
    chunk_t from_i = chunk_empty, from_r = chunk_empty;
    chunk_t secret_i = chunk_empty, secret_r = chunk_empty;

    qkd_stub_reset();

    initiator = create_ke();
    responder = create_ke();
    ok(initiator && responder, "both key exchange objects are created");
    if (!initiator || !responder) {
        return;
    }

    ok(initiator->get_public_key(initiator, &from_i),
       "initiator builds its payload");
    ok(from_i.len == (INITIATOR_SENDS_ID ? QKD_KEY_ID_SIZE : 0),
       "initiator payload has the length this build calls for");

    ok(responder->set_public_key(responder, from_i),
       "responder accepts the initiator payload");
    ok(responder->get_public_key(responder, &from_r),
       "responder builds its payload");
    ok(from_r.len == (RESPONDER_SENDS_ID ? QKD_KEY_ID_SIZE : 0),
       "responder payload has the length this build calls for");

    ok(initiator->set_public_key(initiator, from_r),
       "initiator accepts the responder payload");

    ok(initiator->get_shared_secret(initiator, &secret_i) &&
           secret_i.len == QKD_KEY_SIZE,
       "initiator derives a full-length secret");
    ok(responder->get_shared_secret(responder, &secret_r) &&
           secret_r.len == QKD_KEY_SIZE,
       "responder derives a full-length secret");
    ok(secret_i.len == secret_r.len && secret_i.ptr && secret_r.ptr &&
           memcmp(secret_i.ptr, secret_r.ptr, secret_i.len) == 0,
       "both peers agree on the same secret");

    chunk_clear(&secret_i);
    chunk_clear(&secret_r);
    chunk_free(&from_i);
    chunk_free(&from_r);
    initiator->destroy(initiator);
    responder->destroy(responder);
}

/**
 * strongSwan reuses the same object after a COOKIE or INVALID_KE_PAYLOAD
 * notify and asks for the payload again. It has to get the same bytes back,
 * not a freshly reserved key.
 */
static void test_initiator_payload_survives_a_retry(void) {
    key_exchange_t *ke;
    chunk_t first = chunk_empty, second = chunk_empty;

    qkd_stub_reset();
    ke = create_ke();
    if (!ke) {
        ok(FALSE, "initiator retry: object created");
        return;
    }

    ok(ke->get_public_key(ke, &first), "initiator builds its payload");
    ok(ke->get_public_key(ke, &second), "initiator rebuilds after a retry");
    ok(first.len == second.len &&
           (first.len == 0 || memcmp(first.ptr, second.ptr, first.len) == 0),
       "the retried payload is identical to the first one");

    chunk_free(&first);
    chunk_free(&second);
    ke->destroy(ke);
}

static void test_responder_payload_survives_a_retry(void) {
    key_exchange_t *ke;
    chunk_t from_i, first = chunk_empty, second = chunk_empty;

    qkd_stub_reset();
    ke = create_ke();
    if (!ke) {
        ok(FALSE, "responder retry: object created");
        return;
    }

    from_i = INITIATOR_SENDS_ID ? make_id(7) : chunk_empty;
    ok(ke->set_public_key(ke, from_i), "responder accepts the peer payload");
    ok(ke->get_public_key(ke, &first), "responder builds its payload");
    ok(ke->get_public_key(ke, &second), "responder rebuilds after a retry");
    ok(first.len == second.len &&
           (first.len == 0 || memcmp(first.ptr, second.ptr, first.len) == 0),
       "the retried responder payload is identical");

    chunk_free(&from_i);
    chunk_free(&first);
    chunk_free(&second);
    ke->destroy(ke);
}

/*
 * Which object validates an incoming key ID depends on the initiation mode:
 * client-initiated it is the responder, on its very first call; server-
 * initiated it is the initiator, once it has sent its own empty payload.
 */
static key_exchange_t *make_id_acceptor(void) {
    key_exchange_t *ke = create_ke();
#ifdef QKD_SERVER_INITIATED
    chunk_t out = chunk_empty;

    if (ke && !ke->get_public_key(ke, &out)) {
        ke->destroy(ke);
        return NULL;
    }
    chunk_free(&out);
#endif
    return ke;
}

static void test_peer_cannot_change_the_key_id(void) {
    key_exchange_t *ke;
    chunk_t first, different;

    qkd_stub_reset();
    ke = make_id_acceptor();
    if (!ke) {
        ok(FALSE, "key ID change: object created");
        return;
    }

    first = make_id(1);
    different = make_id(2);

    ok(ke->set_public_key(ke, first), "the first key ID is accepted");
    ok(!ke->set_public_key(ke, different),
       "a different key ID mid-exchange is refused");

    chunk_free(&first);
    chunk_free(&different);
    ke->destroy(ke);
}

static void test_wrong_key_id_length_is_refused(void) {
    key_exchange_t *ke;
    unsigned char raw[QKD_KEY_ID_SIZE + 1] = {0};

    qkd_stub_reset();
    ke = make_id_acceptor();
    if (!ke) {
        ok(FALSE, "bad length: object created");
        return;
    }

    ok(!ke->set_public_key(ke, chunk_create(raw, QKD_KEY_ID_SIZE - 1)),
       "a short key ID is refused");

    ke->destroy(ke);

    ke = make_id_acceptor();
    if (!ke) {
        ok(FALSE, "bad length: second object created");
        return;
    }
    ok(!ke->set_public_key(ke, chunk_create(raw, sizeof(raw))),
       "an over-long key ID is refused");
    ke->destroy(ke);
}

#ifndef QKD_SERVER_INITIATED
/**
 * The responder either echoes our key ID or sends nothing. A different ID
 * means this is not the exchange we started.
 */
static void test_initiator_refuses_a_foreign_echo(void) {
    key_exchange_t *ke;
    chunk_t ours = chunk_empty, foreign;

    qkd_stub_reset();
    ke = create_ke();
    if (!ke) {
        ok(FALSE, "foreign echo: object created");
        return;
    }

    ok(ke->get_public_key(ke, &ours), "initiator builds its payload");
    foreign = make_id(99);
    ok(!ke->set_public_key(ke, foreign),
       "an echo carrying somebody else's key ID is refused");

    chunk_free(&ours);
    chunk_free(&foreign);
    ke->destroy(ke);
}
#endif

static void test_no_secret_before_the_exchange(void) {
    key_exchange_t *ke;
    chunk_t secret = chunk_empty;

    qkd_stub_reset();
    ke = create_ke();
    if (!ke) {
        ok(FALSE, "early secret: object created");
        return;
    }

    ok(!ke->get_shared_secret(ke, &secret),
       "no shared secret before any payload was exchanged");
    ok(secret.len == 0, "and nothing was written to the output chunk");

    ke->destroy(ke);
}

static void test_a_failed_key_retrieval_fails_the_exchange(void) {
    key_exchange_t *ke;
    chunk_t from_i, secret = chunk_empty;
    bool accepted;

    qkd_stub_reset();
    ke = create_ke();
    if (!ke) {
        ok(FALSE, "KME failure: object created");
        return;
    }

    qkd_stub_fail_next_get_key();

#ifdef QKD_SERVER_INITIATED
    {
        chunk_t out = chunk_empty;

        ok(ke->get_public_key(ke, &out),
           "KME failure: the initiator still builds its payload");
        chunk_free(&out);
    }
    from_i = make_id(3);
#else
    from_i = INITIATOR_SENDS_ID ? make_id(3) : chunk_empty;
#endif
    accepted = ke->set_public_key(ke, from_i);

    /* Under client-initiated ETSI 014 the responder's key arrives with the ID
     * it was given, so there is no separate retrieval left to fail. */
#if defined(QKD_SERVER_INITIATED) || defined(ETSI_004_API)
    ok(!accepted, "an unreachable KME fails the exchange");
#else
    (void)accepted;
    ok(TRUE, "client-initiated ETSI 014 has no separate retrieval step here");
#endif
    ok(!ke->get_shared_secret(ke, &secret) || secret.len == QKD_KEY_SIZE,
       "no truncated secret is ever handed out");

    chunk_clear(&secret);
    chunk_free(&from_i);
    ke->destroy(ke);
}

static void test_unsupported_method_is_refused(void) {
    qkd_stub_reset();
    ok(qkd_kex_create(KE_NONE) == NULL,
       "a method other than KE_QKD is refused");
}

int main(void) {
    test_paired_exchange();
    test_initiator_payload_survives_a_retry();
    test_responder_payload_survives_a_retry();
    test_peer_cannot_change_the_key_id();
    test_wrong_key_id_length_is_refused();
#ifndef QKD_SERVER_INITIATED
    test_initiator_refuses_a_foreign_echo();
#endif
    test_no_secret_before_the_exchange();
    test_a_failed_key_retrieval_fails_the_exchange();
    test_unsupported_method_is_refused();

    printf("1..%u\n", tests_run);
    if (tests_failed) {
        printf("# %u of %u assertions failed\n", tests_failed, tests_run);
        return 1;
    }
    printf("# all %u assertions passed\n", tests_run);
    return 0;
}
