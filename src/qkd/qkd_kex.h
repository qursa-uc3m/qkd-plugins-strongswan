/* SPDX-License-Identifier: MIT */
/*
 * Copyright (C) 2024 Javier Blanco-Romero @fj-blanco (UC3M, QURSA project)
 */

/*
 * qkd_kex.h
 */
#ifndef QKD_KEX_H_
#define QKD_KEX_H_

#include "qkd_plugin.h"
#include <crypto/key_exchange.h>

typedef struct qkd_kex_t qkd_kex_t;

/* KE_QKD comes from qkd_plugin.h, which is included above. */

struct qkd_kex_t {
    key_exchange_t ke;
};

qkd_kex_t *qkd_kex_create(key_exchange_method_t method);

#endif /** QKD_KEX_H_ */