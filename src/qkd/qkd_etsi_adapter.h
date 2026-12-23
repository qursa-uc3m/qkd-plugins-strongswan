/* SPDX-License-Identifier: MIT */
/*
 * Copyright (C) 2024-2025 Javier Blanco-Romero @fj-blanco (UC3M, QURSA project)
 * Copyright (C) 2024-2025 Pedro Otero-García @pedrotega (UVigo, QURSA project)
 */

/*
 * qkd_etsi_adapter.h - Adapter between StrongSwan plugin and external QKD ETSI
 * API
 */

#ifndef QKD_ETSI_ADAPTER_H_
#define QKD_ETSI_ADAPTER_H_

#include <library.h>

/**
 * Key and Key ID sizes
 */
#define QKD_KEY_SIZE 32
#define QKD_KEY_ID_SIZE 16

/*
 * No QoS or metadata types are declared here on purpose: the ETSI 004 paths
 * pass the wrapper's own struct qkd_qos_s and struct qkd_metadata_s. This
 * header used to carry a qkd_qos_t and a qkd_metadata_t with different members
 * that nothing defined or used, which read as if they were what OPEN_CONNECT
 * and GET_KEY receive.
 */

/**
 * Forward declaration of handle struct
 */
typedef struct qkd_handle_t *qkd_handle_t;

/**
 * Open a QKD connection and initialize the handle
 *
 * @param handle      pointer to store the created handle
 * @return            TRUE if successful, FALSE otherwise
 */
bool qkd_open(qkd_handle_t *handle);

/**
 * Close a QKD connection and free resources
 *
 * @param handle      QKD handle to close
 * @return            TRUE if successful, FALSE otherwise
 */
bool qkd_close(qkd_handle_t handle);

/**
 * Get a key ID (Alice's side)
 * This generates a new key ID and retrieves the corresponding key
 *
 * @param handle      QKD handle
 * @param key_id      pointer to store the generated key ID
 * @return            TRUE if successful, FALSE otherwise
 */
bool qkd_get_key_id(qkd_handle_t handle, chunk_t *key_id);

/**
 * Set a key ID (Bob's side)
 * This stores the key ID received from Alice
 *
 * @param handle      QKD handle
 * @param key_id      key ID received from Alice
 * @return            TRUE if successful, FALSE otherwise
 */
bool qkd_set_key_id(qkd_handle_t handle, chunk_t key_id);

/**
 * Get the QKD key associated with the current key ID
 *
 * @param handle      QKD handle
 * @return            TRUE if successful, FALSE otherwise
 */
bool qkd_get_key(qkd_handle_t handle);

/**
 * Check if key ID is NULL
 *
 * @param handle      QKD handle
 * @return            TRUE if key ID is NULL, FALSE otherwise
 */
bool qkd_is_key_id_null(qkd_handle_t handle);

/**
 * Get the stored key ID from the handle without generating a new one
 * Used in server-initiated mode to retrieve a previously generated key ID
 *
 * @param handle      QKD handle containing the stored key ID
 * @param key_id      pointer to store the retrieved key ID (caller must free)
 * @return            TRUE if successful and key ID exists, FALSE otherwise
 */
bool qkd_get_stored_key_id(qkd_handle_t handle, chunk_t *key_id);

/**
 * Get the shared secret key from the handle
 *
 * @param handle        QKD handle
 * @param key           Where to store the key (will be allocated)
 * @return              TRUE if successful, FALSE otherwise
 */
bool qkd_get_shared_secret(qkd_handle_t handle, chunk_t *key);

#endif /* QKD_ETSI_ADAPTER_H_ */
