# AGENTS.md

Guidance and implementation plan for AI coding agents working in **LiCoM**
(lightweight single-hop peer-to-peer middleware for distributed embedded control,
C++17).

> **Protocol source of truth:** [docs/SPECIFICATION-DIGEST.md](docs/SPECIFICATION-DIGEST.md)
> (derived from thesis Chapter 4 and Appendices A–E, spec version 1.0). Do not duplicate
> protocol tables here, and do not invent protocol behavior where the spec is silent,
> ambiguous, or contradictory—implement the safest literal reading and report it under
> **Spec issues**. Never edit the spec unless asked.

Design priorities (in order):

1. **Small and predictable** — MCU-friendly, no heap allocation, no exceptions/RTTI, bounded work.
2. **Correct on untrusted input** — bounds-check every read; hostile bytes never crash or UB.
3. **Portable** — platform-free `core/` behind abstract interfaces.
4. **Testable** — fake clock/random/storage and in-memory network, no hardware required.
5. **Honest about limits** — document weak points and spec conflicts explicitly.

---

## 1. Repository Layout

```text
core/
  include/licom/
    config.hpp status.hpp platform.hpp node.hpp
    helpers/      span.hpp endian.hpp wrap_sequence.hpp
    types/        base, priority, reason, security, pubsub, requests, modifiers, capabilities
    wire/         reader.hpp writer.hpp header.hpp sections.hpp message.hpp
    simpleargs/   type.hpp value.hpp reader.hpp writer.hpp
    state/        replay_window.hpp peer_table.hpp link_state.hpp
    interfaces/   transport.hpp clock.hpp storage.hpp random.hpp crypto.hpp
  src/            node.cpp, wire/{header,sections,capabilities,message}.cpp, simpleargs/{half,reader,writer}.cpp
  sources.cmake   ONLY list of core .cpp files (no globbing)
ports/win/        Draft headers only (win_{udp_transport,clock,random,file_storage}.hpp); no CMakeLists.txt yet
cmake/            LicomOptions.cmake, LicomTests.cmake
tests/core/       GoogleTest unit tests mirroring core/ (registered in tests/CMakeLists.txt)
docs/             SPECIFICATION-DIGEST.md
```

Planned dirs (not created yet): `ports/posix/`, `ports/esp32/`, `backends/mbedtls/`,
`tests/sim/`, `tests/fuzz/`, `examples/`.

Dependency direction is strictly one-way: **ports, backends, tests, examples → `core`**.
`core/` includes only allowed C++ standard headers and its own headers—never
`<winsock2.h>`, `<sys/socket.h>`, ESP-IDF, or mbedTLS.

---

## 2. Coding & Style Rules

- **C++17 only.** No C++20 (`std::span`, designated initializers, concepts, `std::endian`, etc.).
- **No exceptions, no RTTI, no heap in `core/`.** Compiled with `-fno-exceptions -fno-rtti`
  (`/EHs-c- /GR-`). No `new`, `malloc`, `std::vector`, `std::string`, `std::map`,
  `std::function`, smart pointers, iostreams, or `printf`. Allowed: `<array>`, `<cstdint>`,
  `<cstring>`, `<cstddef>`, `<optional>`, `<string_view>`, `<type_traits>`, `<algorithm>`,
  `<limits>`, `<tuple>`, `<utility>`. No threads/locks/OS calls in `core/`.
- **Wire safety:** read/write only via `wire::Reader`, `wire::Writer`, and `helpers/endian.hpp`
  (`memcpy`-based LE helpers). Never cast/memcpy structs onto the wire, use bit-fields, or
  `reinterpret_cast`. Check remaining bytes in `std::size_t` before every read. Decoded
  payloads are non-owning views into the RX buffer. On decode failure, outputs are unspecified.
  Use `WrapSequence` / explicit modular casts for wrapping counters and timers (never raw `<`).
  Use `std::memcpy` for float/bit punning. Encoders always write reserved bits as 0.
- **API & structure:**
  - Strong, trivially copyable, zero-overhead value types with `raw()` and methods (`NodeId`,
    `SequenceNumber`, `RestartEpoch`, `Priority`, `SecuritySuite`, `NackReason`, etc.).
  - Wire structs are aggregates with default member initializers, `static_assert` trivially
    copyable + standard layout, `static Status decode(Reader&, T&)`, `Status encode(Writer&) const`.
  - Keep `Status` (internal) and `NackReason` (wire) distinct; convert with `to_nack_reason()`.
  - Every function that can fail returns `[[nodiscard]] Status`.
  - Avoid `using namespace ...;` / `using ...;` at global scope in public headers.
  - Naming: `CamelCase` types/enums, `snake_case` functions/vars/files, `kCamelCase` constants,
    `LICOM_UPPER_CASE` macros. Follow `.clang-format` / `.editorconfig` (tabs, width 4, LF).
  - Every header starts with `#pragma once`, includes what it uses, and compiles standalone.
  - Config switches are `0`/`1` in `core/include/licom/config.hpp` and `core/CMakeLists.txt`
    (`PUBLIC` compile defs). Test with `#if` or `if constexpr`, never `#ifdef`.
  - Brief Doxygen comments on public APIs referencing spec sections.
- **No `assert` on untrusted input**, no swallowed `Status`, no platform `#ifdef` in `core/`
  (isolate compiler/platform macros to `platform.hpp`). Keep core free of floats outside SimpleArgs.

---

## 3. Build & Test

Primary environment: Windows + Visual Studio / CMake 3.24+ / Ninja.

```text
cmake --preset win-msvc-debug
cmake --build out/build/win-msvc-debug
ctest --test-dir out/build/win-msvc-debug --output-on-failure
```

Other presets: `linux-gcc-debug`, `linux-clang-debug` (ASan + UBSan), `size-check`.

- Register new `.cpp` files in `core/sources.cmake` and new tests in `tests/CMakeLists.txt`.
- Warnings are errors (`/W4 /WX`, `-Wall -Wextra -Wpedantic -Wconversion -Werror`). Fix causes.
- One CMake command per line. Do not add external dependencies without asking.
- MSVC ASan (`LICOM_ASAN`) must apply directory-wide (including GoogleTest).

**Minimum test coverage for new code:**
- Golden byte literals (both encode and decode).
- Truncation sweep (cut valid input at every byte; only boundaries may pass).
- Malformed input table (one test per rule, failing only for that rule).
- Round trips with extremes (min/max/0/NaN/-0/empty/max length) and unaligned offsets.
- Wrap-around edge tests for 8/16-bit sequences, epochs, and 32-bit times.
- Writer overflow (every too-small size fails, sticky failure, exact size succeeds).
- State machines tested with fake clock + in-memory network (no sleep, no wall clock).
- Agreement tests (e.g. `validate()` vs `next()` loop) on seeded random inputs.

---

## 4. Current Implementation Status

Audited against `docs/SPECIFICATION-DIGEST.md` at commit `fc963d1`.

| Area | Status | Notes |
|---|---|---|
| Build, options, `config.hpp` | Done (minor typo) | `LICOM_ENABLE_SUITE_AES128_GMAC_AEAD` should be `GCM`. `LICOM_CORE_{SECURITY,TIMING}_SOURCES` are empty. |
| Helpers (`Span`, LE endian, `WrapSequence`) | Done (minor fix) | `wrap_sequence.hpp` missing `#include <type_traits>`. Tested in `tests/core/helpers/`. |
| Core types (`base`, `priority`, `reason`, `security`, `pubsub`, `requests`, `modifiers`, `capabilities`) | Done (draft fixes) | `ApplicationService` missing `Ota = 0x5` (and typo `Paramaters`); `ResponseStatus` lacks `error()`; `to_nack_reason()` missing `WouldBlock`/`TransportError`; `modifiers.hpp` missing `<type_traits>`; `requests.hpp` missing `wrap_sequence.hpp`. Tested (partial). |
| Wire primitives (`Reader`, `Writer`, `CommonHeader`) | Done | Golden/roundtrip tested. `header.cpp` ignores reserved bits (see Spec Conflicts). |
| Wire sections (`0x0`–`0x8`, `0xF`) & `Capabilities` | Done | All 10 section types decode/encode (`core/src/wire/{sections,capabilities}.cpp`), tested. |
| `MessageView`, `SectionIterator`, `MessageBuilder` | Done (minor note) | `MessageView::parse()` takes `tag_len_bytes = 0` default; callers must pass suite tag length explicitly (or helper should derive it). |
| SimpleArgs (`Type`, `Half`, `Value`, `ArrayView`, `ArgsReader`, `ArgsWriter`, UTF-8 helper) | Done | Complete + tested (`half`, `reader`, `writer`, `roundtrip`, `type`). |
| Abstract interfaces (`ITransport`, `IClock`, `IStorage`, `IRandom`, `ICryptoBackend`) | Done | Covers core seams; OTA staging/key-store interfaces not yet defined. |
| State drafts (`ReplayWindow`, `PeerTable`, `LinkState`) | Draft | Basic 32-entry window, epoch classification, observer-first eviction, TTL expiry exist and pass `peer_test.cpp`. Missing: hardware ID storage, subscription tables, publisher subscriber lists, inflight retry queue, request tx table, per-key replay windows, priority queues. |
| `Node` (`node.hpp` / `node.cpp`) | Minimal draft | Only `init`, `poll`, `tick`, `publish`, `subscribe`, `unsubscribe`, `advertise` skeleton. **Bug:** `handle_datagram()` checks/advances `peer->dup_window` *before* checking `view.has_security`. Missing: `dest` filter, hardware ID in `ADVERTISEMENT`, ACK/NACK, retransmission, dynamic ID probing/collision, solicitation, unknown-sender handling, restart re-solicitation, local sub filtering, req/resp, TIMING, security, EXTENSION, services. No `node_test.cpp`. |
| Windows port (`ports/win/*.hpp`) | Draft / unbuilt | No `CMakeLists.txt`. `win_udp_transport.hpp` has undeclared `last_tos_`, wrong multicast group (`239.255.x.x` vs `239.192.0.1`/`239.193.x.x`), no IPv6, no DF bit, no broadcast fallback. |
| POSIX / ESP32 ports | Not started | — |
| Crypto backend (`backends/mbedtls`) | Not started | — |
| Sim network (`tests/sim/`), fuzz (`tests/fuzz/`), examples | Not started | — |

---

## 5. Implementation Plan

Implement in small, reviewable steps (one module/feature per change, tests alongside).
Target conformance order: **Cleanup → Core → Core+QoS → Core+Security → Full services → Ports/Fuzz**.

### PHASE 0 DONE
### Phase 0 — Foundation Cleanup & Fixes
- Fix missing direct includes: `wrap_sequence.hpp` (`<type_traits>`), `modifiers.hpp`
  (`<type_traits>`), `requests.hpp` (`wrap_sequence.hpp`).
- Remove global `using namespace ...;` / `using ...;` from public headers (`header.hpp`,
  `sections.hpp`, `capabilities.hpp`, `peer_table.hpp`, `link_state.hpp`, `reader.hpp`,
  `writer.hpp`, `value.hpp`, `base.hpp`, `security.hpp`, `simpleargs/{reader,writer}.hpp`).
- In `types/requests.hpp`: add `ApplicationService::Ota = 0x5u`, fix `Paramaters` typo (confirm
  rename scope), add `ResponseStatus::error()` (`0x01`).
- In `types/reason.hpp`: handle `Status::WouldBlock` and `Status::TransportError` in
  `to_nack_reason()` (returning `std::nullopt`).
- Add `HardwareId` fixed-capacity value type (max 16 B, lexicographic unsigned byte comparison,
  shorter prefix is lower; spec §6.1) to `types/base.hpp` and store it in `LinkState`/`PeerEntry`.
- Fix `LICOM_ENABLE_SUITE_AES128_GMAC_AEAD` → `GCM` in `config.hpp` and `core/CMakeLists.txt`
  (check before changing if external callers depend on it).
- Add convenience overload or helper for `MessageView::parse()` that validates `SECURITY`
  suite tag length safely and rejects reserved/unknown section types via `NackReason::bad_section()`.
- Resolve the **Spec Conflicts** below before enforcing reserved-bit rejection or multicast defaults.

### PHASE 1 DONE
### Phase 1 — Test Harness & Core Reliability (`Core`)
- Build `tests/sim/`: fake `IClock` (ms/us, manual advance, wrap tests), deterministic `IRandom`,
  in-memory `IStorage`, fake `ICryptoBackend`, and an in-memory multi-node `SimNetwork` /
  `SimTransport` supporting loss, duplication, reordering, delay, and unicast/multicast/broadcast.
- Add `tests/core/node_test.cpp` covering the existing `Node` skeleton and new state machines.
- Implement core RX pipeline order in `Node::handle_datagram()`:
  1. Envelope parse (`MessageView::parse`).
  2. Ignore own loopback; filter `destination` (accept `self_id` or `0xFFFF`).
  3. (Phase 5 hook) Security policy + replay check + tag verify **before** touching peer/dup state.
  4. Epoch check (`0` same, `1..127` restart, `128..255` silent drop; `volatile_only` treats non-zero as restart).
  5. Sequence duplicate window check; duplicates of reliable unicast re-ACK without re-dispatch.
  6. Section validation/iteration in wire order; drop whole message and NACK on error (never NACK broadcasts).
- Add fixed-capacity `InflightTable` (`LICOM_MAX_INFLIGHT`) for reliable unicast (`A=1`):
  retain encoded bytes, `seq`, `dest`, retry timer (RTO 100 ms → doubling, cap 1000 ms, max 5
  transmissions total), delivery-failure callback. Never allow `A=1` on broadcasts or `send=0xFFFF`.
- Implement `ACK`/`NACK` send & receive: abort immediately on permanent NACKs (`MALFORMED`,
  `BAD_SECTION`, `BAD_VALUE`, `UNSUPPORTED`, `TOO_LARGE`, `NOT_FOUND`, `UNAUTHORIZED`, `BAD_ARGS`);
  allow retry on transient NACKs (`NO_RESOURCES`, `BUSY`, `GATEWAY`). Keep ACK-only messages `A=0`.

### PHASE 2 DONE
### Phase 2 — Identity, Discovery, Collision & Liveliness (`Core`)
- Emit local `HardwareId` in `ADVERTISEMENT` payload; validate major `ver` (ignore incompatible).
- Static assignment (`Node::init` with explicit static ID): immediate use, no probing.
- Dynamic ID assignment state machine (`0xB000–0xFFFE`): `send=0xFFFF`, 0–50 ms startup jitter,
  3 broadcast `SOLICITATION(P=1)` probes spaced random 50–150 ms; abandon on matching `ADVERTISEMENT`
  or competing probe with lower `HardwareId`; backoff + failure callback after repeated failures.
- Answer conflicting probe for own ID with `ADVERTISEMENT`.
- Collision resolution on `ADVERTISEMENT` with `sender == self_id` and different `HardwareId`:
  higher `HardwareId` yields (dynamic reassigns; static halts and reports); lower re-advertises.
- `SOLICITATION(P=0)`: answer unicast (or broadcast if requester is `0xFFFF`); jitter all-nodes
  replies; send solicitation at startup, on unknown sender, and on peer epoch restart (unless the
  restarting message already carried `ADVERTISEMENT`).
- Peer lifecycle: update link address on valid message from known peer; enforce `ttl=0` graceful
  departure (remove peer + associated state, notify app); `ttl=0xFFFF` permanent; refresh own
  `ADVERTISEMENT` at ≤ TTL/3 with jitter; 3 startup broadcasts (50–150 ms + 0–50 ms jitter);
  evict observers first; fire peer appear/restart/leave/timeout callbacks.
- Enforce `max_rx` (and minimum 64 B rule for send-to-all); persist/increment epoch on startup
  and leave→rejoin (or random epoch when `V=1`).

### DONE
### Phase 3 — Pub/Sub, Request/Response & Extensions (`Core`)
- **Pub/Sub:**
  - Local subscription set (fixed capacity): filter incoming `PUBLISH` so only subscribed topics
    deliver to application.
  - Publisher subscriber table (`LICOM_MAX_SUBSCRIBERS` per topic): track `SUBSCRIBE(U=0/1)`,
    clear on peer restart/leave/timeout, reply `NACK(NOT_FOUND)` to unicast subscribe for an
    unserved topic, support multicast/broadcast or per-subscriber unicast publication modes.
  - Re-send active `SUBSCRIBE` when a publisher restarts/reappears if link lacks multicast/broadcast.
- **Request/Response:**
  - Fixed-capacity client transaction table: unique 8-bit `tx_id` per target, `T_req` timeout,
    implicit ACK on matching `RESPONSE` (cancels retransmission), terminal NACK aborts.
  - Server dispatch: reject unsupported `srv` (`NACK(UNSUPPORTED)`), unknown endpoint
    (`NACK(NOT_FOUND)`), concurrency limit (`NACK(BUSY)`), access violation (`NACK(UNAUTHORIZED)`).
  - Support piggybacked ACK with fast `RESPONSE` and mandatory `MESSAGE` (`srv=0`) handler.
- **Extensions (`0xF`):** track positional scope (preceding section/TIMING). Skip unknown `C=0`;
  discard message and NACK(`UNSUPPORTED`) on unknown `C=1`; expose `EAUXDATA` (`vend=0, etype=0`).
- **Batching helper:** allow batching multiple sections sharing priority and delivery class;
  prevent unintended recipient exposure.
- *Milestone: verify `Core` conformance end-to-end in `tests/sim/` (loss, dup, reorder, restart, collision).*

### DONE
### Phase 4 — Priorities & TIMING (`Core+QoS`)
- Add bounded priority RX/TX queues scaled by `LICOM_PRIORITY_LEVELS` (`plvl`), mapping wire
  priorities via `Priority::effective()`. Strict priority + FIFO within level; REALTIME unthrottled;
  prioritize control (`ACK`, `ADVERTISEMENT`); drop lower-priority best-effort under pressure and
  NACK(`NO_RESOURCES`) reliable messages that cannot be buffered.
- Create `core/src/timing/` (`LICOM_CORE_TIMING_SOURCES`, gated by `LICOM_ENABLE_TIMING`):
  - Track chained `TIMING` modifiers scoped to the next operational section (last of duplicate `ttype` wins).
  - When TIME disabled: NACK(`UNSUPPORTED`) reliable messages containing `TIMING`; ignore on best effort.
  - Enforce `TIMESTAMP`, `EXEC_DEADLINE` (REQUEST only, local timer, error RESPONSE/NACK(TIMING)),
    `DELIVERY_DEADLINE` (requires `TIMESTAMP`, else `MALFORMED`), `UPDATE_DEADLINE` (PUBLISH only,
    local miss notification), `VALIDITY` (PUBLISH/RESPONSE, remaining lifespan passed to app).
  - Reject reserved `ttype` (`101–111`) with `BAD_VALUE`.

### Phase 5 — Security (`Core+Security`)
- Create `core/src/security/` (`LICOM_CORE_SECURITY_SOURCES`, gated by `LICOM_ENABLE_SECURITY`).
- Implement `IKeyStore` interface (lookup PSK by `key_id`, scoped permissions if needed).
- Implement in-core IEEE 802.3 CRC-32 (`0x04C11DB7`) for suite `0x1` (`INTEGRITY`).
- Build 96-bit nonce (`send(2) || dest(2) || epoch(1) || 0x000000(3) || crypto_seq(4)`) and 14-byte AAD.
- TX path: random initial `crypto_seq` with MSB cleared; increment on every protected TX including
  retransmissions; rotate epoch/PSK before `0xFFFFFFFF` wrap; respect peer `sreq`/`suites`/`spref`.
- RX path: enforce local `sreq`, suite support, and `key_id`; pre-check per-peer/key/epoch 32-entry
  `ReplayWindow<CryptoSequence>`; call `ICryptoBackend::open()` (or CRC-32); advance replay window,
  dup window, and peer state **only after** verification succeeds. On failure, discard and
  SHOULD NACK(`SECURITY`) for unicast.
- Implement `backends/mbedtls/` behind `ICryptoBackend` for suites `0x2–0x5` (ChaCha20-Poly1305
  Auth-Only/AEAD, AES-128-GMAC/GCM), compiling only enabled suites.
- Add test vectors for CRC-32, nonce layout, replay rejection, tamper rejection, and policy downgrade.

### Phase 6 — Optional Services (`Full`)
All services live under `core/src/services/`, gated by `LICOM_ENABLE_*` and `capabilities.services`,
validate entire SimpleArgs payload via `ArgsReader::validate()` before dispatch, and return
`BAD_ARGS`/`MALFORMED`/`NOT_FOUND`/`UNAUTHORIZED`/`UNSUPPORTED` per spec §9:
- `DIAG` (`srv=3`): `ECHO` (`0x0000`), `STATUS` (`0x0001`), `COUNTERS` (`0x0002`, wire counters +
  avg time-to-ACK), `VERSION` (`0x0003`), `RESET` (`0x0004`, magic `0x52455354`).
- `PARAM` (`srv=2`): fixed-type table, get/set, RO→`UNAUTHORIZED`, range/type→`BAD_ARGS`, optional
  `0xFFFF` paginated introspection.
- `RPC` (`srv=1`): endpoint dispatch table, optional `0xFFFF` paginated introspection (`argc=0xFF`
  variadic, `ARRAY` specs).
- `LEASE` (`srv=4`): inspect/acquire/renew/preempt/release, monotonic U16 fencing token, client
  expiry from `t_req` with drift margin, reliable eviction notice (`BOOL false`), revoke on
  restart/leave/timeout, enforce token on protected writes.
- `OTA` (`srv=5`): `BEGIN`/`CHUNK`/`VERIFY`/`ABORT`, single session, idempotent contiguous chunks,
  chunk size bounded by `max_rx`, `MAINTENANCE` health hint, `IStorage`/staging interface.

### Phase 7 — Platform Ports, Fuzzing, Examples & Footprint
- **`ports/win/`**: add `CMakeLists.txt`; fix undeclared `last_tos_`; change multicast defaults to
  `239.192.0.1` / `239.193.0xHH.0xLL` (configurable); add IPv4 DF flag, broadcast fallback, and
  optional IPv6 (`ff12::1`, `ff12::2:HHLL`, reject zero UDP checksum).
- **`ports/posix/`**: UDP IPv4/IPv6 transport, monotonic clock, CSPRNG, epoch file storage.
- **`ports/esp32/`**: ESP-IDF component wrapping UDP/LwIP, `esp_timer`, `esp_random`, NVS epoch.
- **`tests/fuzz/`**: libFuzzer targets (`MessageView::parse` + `SectionIterator`, `ArgsReader::validate`
  vs `next()` agreement, `Node::handle_datagram` end-to-end) under Clang ASan/UBSan.
- **`examples/`** and README usage section; verify `linux-gcc-debug`, `linux-clang-debug`, and
  `size-check` builds (including selective `LICOM_ENABLE_*=0` matrices).

  ### Phase "Finish the low priority tasks"
  - Add key rotation and expiry when crypto_seq wraps.
  - Response handlers do not take SECURITY into account when calculating callback handler buffer room.

---

## 6. Spec Conflicts & Open Decisions

Confirm with the human before changing wire behavior:

1. **Reserved bits on receive:** `docs/SPECIFICATION-DIGEST.md` §2 says *"transmitted as zero and
   ignored on reception."* Older notes in this repo said *"rejected on receive."* Current
   `header.cpp` and `sections.cpp` ignore reserved bits on decode.
2. **UDP multicast defaults:** Confirm `239.192.0.1` / `239.193.0xHH.0xLL` (IPv4) and
   `ff12::1` / `ff12::2:HHLL` (IPv6) from spec §12.2 before hardcoding in ports (`ports/win`
   currently uses `239.255.x.x`).
3. **Appendix A R6–R9:** Marked "Must" in the thesis requirement table, treated as optional
   compile-time services with capability advertisement per spec §16.
4. **Access control (R32) / OTA digest algorithm:** Spec §9.5 mentions SHA-256 or CRC-32 as
   examples without mandating one; per-node ACL representation is not specified.
5. **Naming cleanups:** `LICOM_ENABLE_SUITE_AES128_GMAC_AEAD` (`GCM` typo) and
   `ApplicationService::Paramaters` (`Parameters` typo) — confirm before breaking downstream names.

---

## 7. Working Rules

1. **Understand first:** read relevant spec sections and adjacent code before editing.
2. **State the plan briefly** before coding: spec sections, files, interfaces, tests.
3. **Small steps:** one module/phase slice per change; don't mix refactors with features.
4. **Verify:** build and run tests (report actual results). Never claim green without running.
5. **Report:** implemented items, files touched, tests added, assumptions, and spec issues.
6. **Do not:** alter wire formats/registries, add platform `#ifdef` or heap/exceptions to `core/`,
   weaken warnings/tests, or commit build outputs/secrets.
