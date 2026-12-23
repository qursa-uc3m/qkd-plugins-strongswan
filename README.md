# QKD plugins for strongSwan

This repository contains plugins for strongSwan that implement quantum key distribution (QKD) protocols for the IKEv2 protocol.

## Requirements

* **strongSwan >= 6.0**, built with `--with-dev-headers`. Earlier releases use
  `diffie_hellman_t` instead of `key_exchange_t` and will not build. Distribution
  packages do not ship the plugin headers, so strongSwan has to be built from
  source; `./scripts/build_strongswan.sh` does that (run it with `-h` first, it
  installs over `/usr` by default).
* **OpenSSL >= 3.0**. The plugins use `OSSL_LIB_CTX`, `OSSL_PROVIDER_load` and
  `EVP_PKEY_encapsulate`, none of which exist in 1.1.x.
* **libuuid** (`uuid-dev`, `libuuid-devel`, `util-linux-libs`).
* **autoconf, automake, libtool, pkg-config.**
* **gettext, gperf, flex, bison**, to build strongSwan from Git.
* [**qkd-etsi-api-c-wrapper**](https://github.com/qursa-uc3m/qkd-etsi-api-c-wrapper),
  for the `qkd` plugin.
* [**qkd-kem-provider**](https://github.com/qursa-uc3m/qkd-kem-provider), for the
  `qkd-kem` plugin. It is loaded through OpenSSL at runtime, so it does not need
  to be present when building.
* A reachable **ETSI 004/014 KME**. The wrapper's simulated backend keeps its
  state in a single process, so it cannot serve two strongSwan peers, which run
  as separate processes. See
  [etsi-qkd-004](https://github.com/qursa-uc3m/etsi-qkd-004) for a usable one.

## Building and Installing

**Note:** Tested on Ubuntu 22.04 and Ubuntu 24.04.

### QKD Configuration Options

The pure QKD plugin links directly to the QKD ETSI API C wrapper. It supports
both the API-specific library names produced by a dual-API wrapper installation
and the historical library name produced by a single-API installation. The
QKD-KEM plugin obtains QKD keys through the QKD-KEM provider and does not link
the wrapper or provider module as a normal library. It asks OpenSSL to load
`qkdkemprovider` at runtime.
The `--with-qkd-kem-provider` directory is used as OpenSSL's provider search
path unless `OPENSSL_MODULES` is set at runtime. A missing provider is only a
warning at configure time, since it is a runtime dependency.

**QKD Initiation Mode:**

- `--with-qkd-initiation-mode=client` (default): Client initiates QKD key exchange
- `--with-qkd-initiation-mode=server`: Server initiates QKD key exchange

**ETSI API Version:**

- `--with-etsi-api-version=014` (default): Use ETSI GS QKD 014 API
- `--with-etsi-api-version=004`: Use ETSI GS QKD 004 API

Both options are validated: an unrecognised value is now an error rather than a
silent fallback to the default.

**Other options:**

- `--with-strongswan-config-h=FILE`: strongSwan's installed `config.h`. Searched
  under the usual `LIBDIR/ipsec/include` locations; pass this if strongSwan is
  installed somewhere else (Fedora's `/usr/lib64`, Debian multiarch, a custom
  prefix).
- `--with-plugin-dir=DIR`: defaults to the `plugins` directory next to the
  strongSwan `config.h` that was found.
- `--enable-timing-log` (default off) and `--with-timing-log-file=FILE`:
  per-exchange benchmarking records. Off by default because charon runs as root
  and appends to this file; do not place it in a world-writable directory.

ETSI 014 key sizes are expressed in bits. The adapter requests 256 bits for its
32-byte shared secret. ETSI 004 `OPEN_CONNECT` status 1 is a successful stream
reservation whose peer has not connected yet; QoS status 7 is a counterproposal
and is not treated as an established connection.

> **Both peers must be built with the same initiation mode and the same ETSI API
> version.** These are compile-time options that change what goes on the wire,
> and nothing in the IKE negotiation detects a mismatch: both builds advertise
> the same `qkd` proposal token and the same key exchange method identifier. A
> mismatch shows up as an exchange that fails on an unexpected payload length,
> not as "no proposal chosen".

### Building the Plugins

First build strongSwan:

```bash
./scripts/build_strongswan.sh          # see -h for options
```

Initialize the build system:

```bash
autoreconf -i
```

Configure the build system:

```bash
./configure --with-strongswan-headers=/usr/include/strongswan \
            --with-plugin-dir=/usr/lib/ipsec/plugins \
            --with-qkd-etsi-api=/usr/local \
            --with-qkd-kem-provider=/usr/local/lib/ossl-modules \
            --with-qkd-initiation-mode=client \
            --with-etsi-api-version=014
```

Build and install the plugins:

```bash
make
sudo make install
```

### Running the tests

```bash
make check
```

Unit tests run without a KME. To exercise the installed OpenSSL provider
with the simulated wrapper, set the runtime variables below and run
`QKD_TEST_PROFILE=modern make check` (or `legacy`). The modern test expects
only the default inner provider. The test loads the newly built plugin
and checks a two-peer ML-KEM-768 exchange and retry.

## Tested profiles

Both use strongSwan 6.2.0, plugins 1.1.0 and wrapper revision `666ecd4`.

| Profile | OpenSSL | qkdkemprovider | ML-KEM |
| --- | --- | --- | --- |
| Legacy | 3.0 | 0.1.2 | liboqs 0.12.0 |
| Modern | 3.5 | 0.2.0 or 0.3.0 | OpenSSL default provider |

Match provider version, ETSI API and `QKD_KEY_ID_CH` on both peers. Set
`QKD_KEY_ID_CH=ON` for client initiation (required for 004) and `OFF` for
server initiation when building the provider. The plugin cannot change that
setting. Upgrade both peers together. The 0.1.x raw ML-KEM-768 share has
a four-byte header that 0.2.0 removed. Mixed peers fail even though they
use the same proposal name. Pure QKD does not use this provider.

If you run 0.1.1, update to 0.1.2. It keeps the old format and fixes a
crash when the KME is unavailable.

## Runtime Configuration

The QKD plugin is configured entirely through environment variables read by
`charon`. **Without them the plugin fails to open a QKD handle and the exchange
never starts.** With systemd, set them in a drop-in
(`systemctl edit strongswan.service`) with `Environment=`.

### ETSI 014 (default)

| Variable | Required | Description |
|---|---|---|
| `QKD_MASTER_KME_HOSTNAME` | yes | KME the QKD master requests keys from |
| `QKD_SLAVE_KME_HOSTNAME` | yes | KME the QKD slave retrieves keys from |
| `QKD_MASTER_SAE` | yes | SAE ID of the master side |
| `QKD_SLAVE_SAE` | yes | SAE ID of the slave side |
| `QKD_BACKEND` | no | Backend label for logging (default `simulated`) |

> **The KME roles are pinned by this configuration, not negotiated.** Which peer
> plays QKD master follows the initiation mode, not the IKE role on its own.
> With `--with-qkd-initiation-mode=client` the IKE **initiator** is the master:
> it requests a fresh key from `QKD_MASTER_KME_HOSTNAME` for `QKD_SLAVE_SAE`,
> and the responder retrieves that key from `QKD_SLAVE_KME_HOSTNAME` as
> `QKD_MASTER_SAE`. With `--with-qkd-initiation-mode=server` the two sides swap
> and the IKE **responder** is the master. Both hosts read the same variable
> names either way. A deployment therefore only works while the same peer always
> initiates: an IKE_SA rekey started from the other end, or a reconnection in
> the opposite direction, uses the wrong KME/SAE pair. Pin the direction (for
> example with `start_action`/`dpd_action`) until this is addressed.

> **The retrieving side queries the KME before IKE authentication.** A peer that
> gets as far as sending a KE payload can make it issue a `GET_KEY_WITH_IDS`
> request for any key ID it chooses. That peer learns nothing — the exchange
> still fails at AUTH — but it can drive KME requests without authenticating
> first. Rate limiting or an SAE ACL on the KME is the mitigation; the plugin
> cannot apply one, because at that point in the exchange it does not yet know
> who the peer is.

### ETSI 004

| Variable | Required | Description |
|---|---|---|
| `QKD_SOURCE_URI` | yes | Local endpoint URI |
| `QKD_DEST_URI` | yes | Remote endpoint URI |
| `QKD_BACKEND` | no | Backend label for logging (default `simulated`) |
| `QKD_KEY_CHUNK_SIZE` | no | Key size in bytes. Only 32 is supported; any other value is rejected with a log message and forced back to 32 |
| `QKD_TIMEOUT` | no | `OPEN_CONNECT` timeout in ms (default 60000) |
| `QKD_MAX_BPS` | no | QoS maximum bit rate (default 40000) |
| `QKD_MIN_BPS` | no | QoS minimum bit rate (default 5000, clamped to `QKD_MAX_BPS`) |

Non-numeric or zero values in the QoS variables are ignored with a warning and
the default is used.

### QKD-KEM plugin

| Variable | Required | Description |
|---|---|---|
| `OPENSSL_MODULES` | no | Overrides the provider search path chosen at configure time |
| `QKD_KEM_LOAD_OQS` | no | Set to `1` to require oqsprovider in the same module directory |
| `QKDKEM_INNER_PROPERTIES` | no | Optional inner provider selection, e.g. `provider=default` (0.2.0+) |

The plugin loads `default` and `qkdkemprovider` in a private OpenSSL
context. A global `OPENSSL_CONF` does not activate modules there. Only
available methods are registered. If none are available, the plugin
fails to load. OpenSSL before 3.5 needs another inner provider for ML-KEM
with qkdkemprovider 0.2.0 or later.

## Using the Plugins

The plugins provide the following key exchange methods:

### QKD Plugin

`qkd`: Pure QKD key exchange

### QKD-KEM Plugin

* `qkd_kyber1`, `qkd_kyber3`, `qkd_kyber5`: QKD with Kyber
* `qkd_mlkem1`, `qkd_mlkem3`, `qkd_mlkem5`: QKD with ML-KEM
* `qkd_frodoa1`, `qkd_frodos1`, `qkd_frodoa3`, `qkd_frodos3`, `qkd_frodoa5`, `qkd_frodos5`: QKD with FrodoKEM
* `qkd_bike1`, `qkd_bike3`, `qkd_bike5`: QKD with BIKE
* `qkd_hqc1`, `qkd_hqc3`, `qkd_hqc5`: QKD with HQC

### Example Configurations

Use these methods in your connection configurations. For example:

For Client (Alice) add to `swanctl.conf`:

```config
connections {
   home {
      # ...
      proposals = aes128-sha256-qkd
      children {
         net {
            esp_proposals = aes128-sha256-qkd
         }
      }
   }
}
```

And for the Server (Bob) add to `swanctl.conf`:

```config
connections {
   rw {
      # ...
      proposals = aes128-sha256-qkd
      children {
         net {
            esp_proposals = aes128-sha256-qkd
         }
      }
   }
}
```

Make sure to load the plugins in your `strongswan.conf`, for example:

```config
charon {
    ...
    load = random nonce openssl hmac pem pubkey x509 kernel-netlink socket-default vici qkd qkd-kem
}
pki {
   load = plugins: random drbg x509 pubkey pkcs1 pkcs8 pkcs12 pem openssl qkd qkd-kem
}
```

You can see a working dockerized example in [qursa-uc3m/qkd-ipsec-docker-test](https://github.com/qursa-uc3m/qkd-ipsec-docker-test).

## Contributing

Contributions are welcome!
