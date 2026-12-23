/* SPDX-License-Identifier: MIT */
/*
 * Copyright (C) 2024 Javier Blanco-Romero @fj-blanco (UC3M, QURSA project)
 */

/**
 * @defgroup qkd_p qkd
 * @ingroup plugins
 *
 * @defgroup qkd_plugin qkd_plugin
 * @{ @ingroup qkd_p
 */

#ifndef QKD_PLUGIN_H_
#define QKD_PLUGIN_H_

#include <plugins/plugin.h>

/**
 * Key exchange method identifier for pure QKD.
 *
 * Single definition for the whole plugin: it used to be declared both as an
 * enumerator here (65516) and as a macro in qkd_kex.h (65535). The macro always
 * won, so 65535 is the value that has ever been on the wire; changing it now
 * would break interoperability with already deployed peers.
 *
 * The value lives in the IKEv2 private use range for transform type 4
 * (1024-65535, RFC 7296). It is not registered with IANA, so both peers must
 * run this plugin.
 */
#define KE_QKD 65535

typedef struct qkd_plugin_t qkd_plugin_t;

struct qkd_plugin_t {
    plugin_t plugin;
};

#endif /** QKD_PLUGIN_H_ @}*/