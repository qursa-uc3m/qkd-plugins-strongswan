/* SPDX-License-Identifier: MIT */
/*
 * Copyright (C) 2024 Javier Blanco-Romero @fj-blanco (UC3M, QURSA project)
 */

/*
 * qkd_kem.h
 */
#ifndef QKD_KEM_H_
#define QKD_KEM_H_

typedef struct qkd_kem_t qkd_kem_t;

#include <crypto/key_exchange.h>

#ifndef KE_QKD_FRODO_AES_L1
#define KE_QKD_FRODO_AES_L1 65534
#endif

#ifndef KE_QKD_FRODO_SHAKE_L1
#define KE_QKD_FRODO_SHAKE_L1 65533
#endif

#ifndef KE_QKD_FRODO_AES_L3
#define KE_QKD_FRODO_AES_L3 65532
#endif

#ifndef KE_QKD_FRODO_SHAKE_L3
#define KE_QKD_FRODO_SHAKE_L3 65531
#endif

#ifndef KE_QKD_FRODO_AES_L5
#define KE_QKD_FRODO_AES_L5 65530
#endif

#ifndef KE_QKD_FRODO_SHAKE_L5
#define KE_QKD_FRODO_SHAKE_L5 65529
#endif

#ifndef KE_QKD_KYBER_L1
#define KE_QKD_KYBER_L1 65528
#endif

#ifndef KE_QKD_KYBER_L3
#define KE_QKD_KYBER_L3 65527
#endif

#ifndef KE_QKD_KYBER_L5
#define KE_QKD_KYBER_L5 65526
#endif

#ifndef KE_QKD_MLKEM_L1
#define KE_QKD_MLKEM_L1 65525
#endif

#ifndef KE_QKD_MLKEM_L3
#define KE_QKD_MLKEM_L3 65524
#endif

#ifndef KE_QKD_MLKEM_L5
#define KE_QKD_MLKEM_L5 65523
#endif

#ifndef KE_QKD_BIKE_L1
#define KE_QKD_BIKE_L1 65522
#endif

#ifndef KE_QKD_BIKE_L3
#define KE_QKD_BIKE_L3 65521
#endif

#ifndef KE_QKD_BIKE_L5
#define KE_QKD_BIKE_L5 65520
#endif

#ifndef KE_QKD_HQC_L1
#define KE_QKD_HQC_L1 65519
#endif

#ifndef KE_QKD_HQC_L3
#define KE_QKD_HQC_L3 65518
#endif

#ifndef KE_QKD_HQC_L5
#define KE_QKD_HQC_L5 65517
#endif

struct qkd_kem_t {
    key_exchange_t ke;
};

typedef struct {
    key_exchange_method_t method;
    char *token;
    const char *name;
    bool available;
} qkd_kem_method_t;

const qkd_kem_method_t *qkd_kem_methods(size_t *count);
qkd_kem_t *qkd_kem_create(key_exchange_method_t method);

/**
 * Create the OpenSSL library context and load the QKD-KEM provider.
 *
 * Called once while the plugin loads. Every key exchange then shares them
 * instead of loading the provider module again for itself.
 *
 * @return  TRUE on success, FALSE if the provider could not be loaded
 */
bool qkd_kem_init(void);

/**
 * Release what qkd_kem_init() set up. Called once when the plugin is unloaded,
 * after every key exchange object has been destroyed.
 */
void qkd_kem_deinit(void);

#endif /** QKD_KEM_H_ @}*/
