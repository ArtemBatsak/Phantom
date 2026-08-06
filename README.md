# Phantom

Phantom is a lightweight TCP reverse-proxy **client** for an Obelisk gateway.

It lets a service behind NAT accept traffic from the public internet by opening a persistent outbound connection to Obelisk. Remote clients connect to the gateway; Phantom forwards that traffic to a local server on your machine or LAN.

```
Internet client  →  Obelisk (public VPS)  ⇄  Phantom (behind NAT)  →  local service
```

## Overview

Many environments (home networks, private infrastructure, corporate networks) place servers behind NAT, so they cannot accept inbound connections from the internet.

Phantom solves this with a reverse tunnel:

1. Phantom dials out to Obelisk over TLS (control channel).
2. Obelisk exposes a public TCP port for your service.
3. When someone connects to that port, Obelisk signals Phantom.
4. Phantom opens a data path and splices bytes to your local service.

No inbound port forwarding is required on the home/router side.

## Architecture

![Architecture](docs/Architecture.png)

| Piece | Role |
|---|---|
| **Obelisk** | Public gateway: accepts clients, manages control + data ports |
| **Phantom** | Outbound client behind NAT: control session + TCP splice |
| **Local service** | Your game server / app listening on `LOCAL_IP:LOCAL_PORT` |

## Connection flow

1. Phantom opens a **TLS control channel** to `SERVER_IP:CONTROL_PORT`.
2. Phantom authenticates with mutual TLS (`CERTIFICATE` / `PRIVATE_KEY`) and `ID_CLIENT`.
3. Obelisk replies with an assigned **public client port** and **data port**.
4. On a new remote connection, Obelisk sends a control command:
   - `PING (1)` → Phantom replies `PONG (3)`
   - `CONNECT (2)` + OTP → Phantom opens a data socket
5. Phantom connects to the local service, then **splices** both directions until either side closes.

### Lifecycle

- If the control channel drops, Phantom closes active tunnel pairs, stops the I/O context, waits ~5 seconds, and reconnects.
- `SIGINT` / `SIGTERM` trigger a clean session teardown and process exit.
- Logs go to the console and to rotating files under `logs/phantom.log`.

## Features

- Reverse proxy for TCP services behind NAT
- TLS control channel with client certificates and peer verification
- Bidirectional async TCP splicing (Asio)
- Automatic reconnect on control-channel loss
- Graceful shutdown on `SIGINT` / `SIGTERM`
- JSON config with cert/key match validation
- Rotating file + colored console logging
- CMake presets, vcpkg manifest, GitHub Actions CI

## Security model

| Path | Protection |
|---|---|
| Phantom ↔ Obelisk **control** | TLS 1.2+, `verify_peer`, client cert + trusted server/CA cert |
| Phantom ↔ Obelisk **data** | Plain TCP (as designed with Obelisk) |
| Phantom ↔ local service | Plain TCP |

Assumptions:

- The host running Phantom and the local service are trusted.
- `config.json` is private — it currently stores PEM material in plaintext.

Do not commit real certificates or private keys.

## Use cases

- Home-hosted game servers reached via a cheap VPS
- Exposing a LAN TCP service without opening inbound ports on the home router

## Requirements

- C++20 compiler (MSVC / GCC / Clang)
- CMake 3.16+
- [vcpkg](https://vcpkg.io/) with `VCPKG_ROOT` set
- Ninja (used by the CMake presets)

### Dependencies (vcpkg)

- Asio
- OpenSSL
- spdlog
- nlohmann-json
- GTest (tests only)

## Build

Configure once per preset (needed again after adding/removing source files, because sources are discovered with `GLOB_RECURSE`):

```bash
# Windows
cmake --preset win-debug
cmake --build --preset build-win-debug

# Linux
cmake --preset linux-debug
cmake --build --preset build-linux-debug
```

Release presets: `win-release`, `linux-release`.

### Test

```bash
ctest --test-dir out/build/win-debug --output-on-failure
# or
ctest --test-dir out/build/linux-debug --output-on-failure
```

You can also run the binary directly:

```bash
./out/build/win-debug/phantom_tests.exe
./out/build/linux-debug/phantom_tests
```

### CI

GitHub Actions (`.github/workflows/main.yml`) builds and tests on Ubuntu for:

- push to `master`
- pull requests
- manual **Run workflow** (`workflow_dispatch`)

## Run

1. Place a working directory with `config.json` (see below), or let Phantom prompt for missing fields on first start.
2. Start your local service on `LOCAL_IP:LOCAL_PORT`.
3. Run Phantom from that working directory:

```bash
./out/build/win-release/Phantom.exe
# or
./out/build/linux-release/Phantom
```

Phantom writes logs to stdout and `logs/phantom.log`.

## Configuration

Phantom reads `config.json` from the **current working directory**. Missing non-secret fields are prompted interactively; the file is then rewritten. Certificate fields are required and validated (`PRIVATE_KEY` must match `CERTIFICATE`).

| Key | Meaning |
|---|---|
| `SERVER_IP` | Obelisk hostname or IP |
| `LOCAL_IP` | Local service address (usually `127.0.0.1`) |
| `CONTROL_PORT` | Obelisk control port |
| `LOCAL_PORT` | Local service port |
| `ID_CLIENT` | Client identity expected by Obelisk |
| `POOL_SIZE` | Hint sent to Obelisk for how many ready data connections to keep **server-side**. Phantom opens a data socket per `CONNECT` (no client-side warm pool yet). `1` is enough for low/moderate traffic. |
| `CERTIFICATE` | Client certificate PEM |
| `PRIVATE_KEY` | Client private key PEM (must match `CERTIFICATE`) |
| `TRUSTED_SERVER_CERTIFICATE` | Obelisk / CA certificate PEM for `verify_peer` |

Example:

```json
{
    "SERVER_IP": "example.com",
    "LOCAL_IP": "127.0.0.1",
    "CONTROL_PORT": 4455,
    "LOCAL_PORT": 55555,
    "ID_CLIENT": 1234567,
    "POOL_SIZE": 1,
    "CERTIFICATE": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n",
    "PRIVATE_KEY": "-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----\n",
    "TRUSTED_SERVER_CERTIFICATE": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n"
}
```

## Project structure

```
src/
  app/               entry point, reconnect loop, signals
  config/            Config + load_config()
  logging/           spdlog setup
  protocol/          Packet + PING / CONNECT / PONG constants
  control/           TLS Session, auth, control commands
  data/              TunnelClient, pair pool, TCP splice
tests/               unit + integration tests (mock Obelisk, splice integrity)
docs/                architecture diagram
.github/workflows/   CI
vcpkg.json           dependency manifest
CMakeLists.txt       build
CMakePresets.json    win/linux debug & release presets
```

## License

See [LICENSE.txt](LICENSE.txt).
