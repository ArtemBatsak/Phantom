# Phantom

Phantom is a lightweight TCP reverse-proxy client designed to work with an Obelisk gateway.

It lets a service behind NAT accept traffic from the public internet by opening a persistent outbound connection to an Obelisk gateway. Remote clients connect to Obelisk; Phantom forwards that traffic to a local server.

## Overview

Many environments (home networks, private infrastructure, corporate networks) place servers behind NAT, making them unreachable from the public internet.

Phantom solves this by creating a reverse connection to an Obelisk server that has a public IP address. Once authorized, Phantom receives incoming traffic through the gateway and forwards it to the configured local service.

## Architecture

![Architecture](docs/Architecture.png)

## Connection flow

1. Phantom opens a TLS control channel to Obelisk.
2. Phantom authenticates with `ID_CLIENT` and mutual TLS certificates.
3. Obelisk assigns a public client port and a data port.
4. When a remote client connects, Obelisk sends a `CONNECT` command with an OTP.
5. Phantom opens a data connection to Obelisk, presents the OTP, connects to the local service, and splices both sockets.

If the control channel drops, Phantom closes active tunnels and reconnects after a short delay. `SIGINT` / `SIGTERM` stop the process cleanly.

## Features

- Reverse proxy for TCP services behind NAT
- TLS-protected control channel with client certificates
- Bidirectional TCP splicing
- Automatic reconnect on control-channel loss
- Graceful shutdown on `SIGINT` / `SIGTERM`
- Rotating file + console logging
- Low resource usage, simple design

## Security model

- The control channel uses TLS with peer verification.
- Phantom presents a client certificate (`CERTIFICATE` + `PRIVATE_KEY`) and trusts Obelisk via `TRUSTED_SERVER_CERTIFICATE`.
- Data-plane sockets between Phantom and Obelisk, and between Phantom and the local service, are plain TCP.
- Local traffic is assumed to run on a trusted host/network.

Keep `config.json` private: it currently stores PEM material in plaintext.

## Use cases

- Home-hosted game servers
- Exposing a LAN service through a cheap VPS gateway without inbound port forwarding on the home router

## Dependencies

Managed with vcpkg (manifest mode):

- Asio
- OpenSSL
- spdlog
- nlohmann-json
- GTest (tests)

## Requirements

- C++20 compiler
- CMake 3.16+
- vcpkg (`VCPKG_ROOT` set)
- Ninja (recommended; used by CMake presets)

## Build

```bash
cmake --preset win-debug          # or linux-debug
cmake --build --preset build-win-debug
ctest --test-dir out/build/win-debug --output-on-failure
```

## Configuration

On first run Phantom reads `config.json` from the working directory. Missing non-secret fields are prompted interactively; the file is then rewritten.

| Key | Meaning |
|---|---|
| `SERVER_IP` | Obelisk hostname or IP |
| `LOCAL_IP` | Local service address (usually `127.0.0.1`) |
| `CONTROL_PORT` | Obelisk control port |
| `LOCAL_PORT` | Local service port |
| `ID_CLIENT` | Client identity expected by Obelisk |
| `POOL_SIZE` | Hint sent to Obelisk for how many ready data connections to keep server-side. Phantom itself opens a data socket per `CONNECT` (no client-side warm pool yet). `1` is enough for low/moderate traffic. |
| `CERTIFICATE` | Client certificate PEM |
| `PRIVATE_KEY` | Client private key PEM (must match `CERTIFICATE`) |
| `TRUSTED_SERVER_CERTIFICATE` | Obelisk / CA certificate PEM used for `verify_peer` |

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
  app/               process entry, reconnect loop, signals
  config/            config.json load/validate/save
  logging/           spdlog setup
  protocol/          shared packet / command constants
  control/           TLS control session with Obelisk
  data/              tunnel client, TCP splice
tests/               unit and integration tests
docs/                architecture diagram
vcpkg.json           dependency manifest
CMakeLists.txt       build configuration
CMakePresets.json    configure/build presets
.github/workflows/   CI
```

## License

See [LICENSE.txt](LICENSE.txt).
