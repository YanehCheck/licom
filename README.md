# LiCoM

Lightweight middleware for distributed control of embedded systems. LiCoM is a
single-hop, peer-to-peer protocol with publish/subscribe, request/response,
discovery, liveliness supervision, and optional timing, security, and service
layers, designed to run on microcontrollers (ESP32) and hosts (Windows, Linux).

> Status: work in progress. Part of the master's thesis at Brno
> University of Technology, Faculty of Information Technology.

## Features

- Peer-to-peer topology with masterless discovery and node ID assignment
- Publish/subscribe and request/response, with optional RPC, parameter,
  diagnostic, and lease services
- Reliable delivery (ACK/NACK, retransmission), priorities, and soft real-time
  attributes
- Optional authentication and encryption with pre-shared keys
- Static memory only after initialisation, no exceptions or RTTI in the core
- Normative UDP binding over IPv4 and IPv6

## Repository structure

```
core/       Platform-independent protocol library (C++17)
  include/    Public headers (licom/...)
  src/        Private sources, one folder per module
ports/      Platform code: UDP transport, clock, storage (posix, win, esp32)
backends/   Crypto implementations behind the core's interfaces (mbedtls)
tests/      Tests
examples/   Small programs using the library
cmake/      Shared CMake modules
docs/       Specification and thesis text
```

The core depends only on the C++ standard library. Ports and backends depend
on the core, never the other way round.

## Requirements

- CMake 3.24 or newer and Ninja
- A C++17 compiler: MSVC (Visual Studio 2022 or newer), GCC, or Clang
- Git (GoogleTest is fetched during configuration)
- Optional: ESP-IDF [version] for the ESP32 port, mbedTLS for the crypto backend

## Building

Configure, build, and test with a preset:

```
cmake --preset win-msvc-debug
cmake --build out/build/win-msvc-debug
ctest --test-dir out/build/win-msvc-debug --output-on-failure
```

Other presets: `linux-gcc-debug`, `linux-clang-debug`, `size-check`.

In Visual Studio: **File → Open → Folder**, choose the repository, select a
configuration, and run the tests from **Test Explorer**.

### Options

| Option | Default | Meaning |
|---|---|---|
| `LICOM_BUILD_TESTS` | ON | Build unit tests |
| `LICOM_ENABLE_TIMING` | ON | TIMING sections |
| `LICOM_ENABLE_SECURITY` | ON | SECURITY section |
| `LICOM_ENABLE_RPC` / `PARAM` / `DIAG` / `LEASE` | ON | Optional services |
| `LICOM_MAX_PEERS` | 16 | Peer table size |
| `LICOM_MAX_SUBSCRIBERS` | 8 | Subscribers per topic |
| `LICOM_MAX_INFLIGHT` | 8 | Outstanding reliable messages |
| `LICOM_ASAN` / `UBSAN` / `TSAN` | OFF | Sanitizers |
| `LICOM_WERROR` | ON | Treat warnings as errors |

## Usage

```cpp
// placeholder
```

## Documentation

- Protocol specification: `docs/[file]`
- Thesis: [link]

## Contributing

Format code with `clang-format` before committing and keep the core free of
platform headers. Tests are expected for every new module.

## License

MIT. See `LICENSE`.