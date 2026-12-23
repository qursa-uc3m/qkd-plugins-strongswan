/* SPDX-License-Identifier: MIT */
#include <library.h>
#include <crypto/proposal/proposal_keywords.h>
#include "../qkd_kem.h"

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "Failed: %s\n", #expr); goto done; \
} } while (0)

/* Run two peers in one process so the simulated KME can serve both. */
int main(void) {
    const char *profile = getenv("QKD_TEST_PROFILE");
    key_exchange_t *a = NULL, *b = NULL;
    chunk_t pk = chunk_empty, retry = chunk_empty, ct = chunk_empty;
    chunk_t sa = chunk_empty, sb = chunk_empty;
    int result = 1;

    if (!profile) {
        return 77;
    }
    if (!library_init(NULL, "qkd-test")) {
        return 1;
    }
    lib->plugins->add_path(lib->plugins, ".libs");
    if (streq(profile, "missing")) {
        CHECK(!lib->plugins->load(lib->plugins, "qkd-kem!"));
        CHECK(!lib->proposal->get_token(lib->proposal, "qkd_mlkem3"));
        result = 0;
        goto done;
    }
    CHECK(lib->plugins->load(lib->plugins, "qkd-kem!"));
    CHECK(lib->proposal->get_token(lib->proposal, "qkd_mlkem3"));
    if (streq(profile, "modern")) {
        CHECK(!lib->proposal->get_token(lib->proposal, "qkd_frodoa1"));
        CHECK(!lib->crypto->create_ke(lib->crypto, KE_QKD_FRODO_AES_L1));
    } else {
        CHECK(streq(profile, "legacy"));
    }
    a = lib->crypto->create_ke(lib->crypto, KE_QKD_MLKEM_L3);
    b = lib->crypto->create_ke(lib->crypto, KE_QKD_MLKEM_L3);
    CHECK(a && b);
    CHECK(a->get_public_key(a, &pk));
    CHECK(pk.len == (streq(profile, "legacy") ? 1204 : 1200));
    CHECK(a->get_public_key(a, &retry) && chunk_equals(pk, retry));
    CHECK(b->set_public_key(b, pk));
    CHECK(b->get_public_key(b, &ct) && ct.len == 1104);
    CHECK(a->set_public_key(a, ct));
    CHECK(a->get_shared_secret(a, &sa) && b->get_shared_secret(b, &sb));
    CHECK(sa.len == 64 && chunk_equals_const(sa, sb));
    result = 0;
done:
    chunk_free(&pk);
    chunk_free(&retry);
    chunk_free(&ct);
    chunk_clear(&sa);
    chunk_clear(&sb);
    DESTROY_IF(a);
    DESTROY_IF(b);
    library_deinit();
    return result;
}
