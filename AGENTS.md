# AGENTS.md

Guidance for AI coding agents working in this repository. Read it fully before
changing anything. If something here conflicts with what you were asked to do,
stop and ask.

---

## 1. What this project is

**LiCoM** is a lightweight middleware and wire protocol for distributed control
of embedded systems. It is the subject of a master's thesis at Brno University of
Technology (Faculty of Information Technology). The repository contains the
reference implementation of the protocol that the thesis specifies.

In one paragraph: LiCoM is a **single-hop, peer-to-peer** protocol for small
networks of microcontrollers and hosts (ESP32, Linux, Windows). There is no broker,
agent or master. Nodes find each other with masterless discovery, exchange data with
**publish/subscribe** and **request/response**, supervise each other's liveliness,
and can optionally use priorities, soft real-time attributes, pre-shared-key
security, and a few services built on request/response (RPC, parameters,
diagnostics, resource leases). The normative transport binding is **UDP over IPv4
and IPv6**.

Design goals, in priority order:

1. **Small and predictable.** Fits on a microcontroller. No dynamic allocation after
   initialisation, no exceptions, no RTTI, bounded work per message.
2. **Correct on untrusted input.** Every byte that arrives from the network is
   hostile until validated. Parsing never reads out of bounds.
3. **Portable.** One platform-free core library, with platform code (sockets,
   clocks, storage, crypto) behind small interfaces.
4. **Testable.** All logic is exercised on a host with fake clocks and an in-memory
   network, with no hardware.
5. **Honest about limits.** Weak points in the design are documented, not hidden.

### The specification is the source of truth

The protocol is specified in the thesis, **Chapter 4** and **Appendices A–E**
(see `docs/`). You implement the specification. You do not design the protocol.

- If the spec is ambiguous, contradictory, or silent, **do not invent behaviour.**
  Implement the safest literal reading if one exists, and list the problem under
  "Spec issues" in your final report.
- Where Chapter 4 prose conflicts with an Appendix table (B grammar, C registries,
  D constants), treat the appendix as authoritative until the human says otherwise,
  and report the conflict.
- Never edit the specification yourself unless asked to.

---

## 2. Repository layout

```
core/                 Platform-independent protocol library (C++17)
  include/licom/        Public headers (included as "licom/...")
    config.hpp            Build switches and capacities (macros with defaults)
    types.hpp status.hpp priority.hpp span.hpp
    wire/                 Byte-level layer: endian, cursor, header, sections, parser
    simpleargs/           SimpleArgs argument format (RPC/PARAM/DIAG/LEASE payloads)
    interfaces/           Abstract seams: transport, clock, storage, random, crypto
  src/                  Private sources and headers, one folder per module
  sources.cmake         The ONLY list of core .cpp files (no globbing)
ports/                Platform code: posix, win (UDP transport, clock, storage), esp32
backends/             Crypto implementations behind interfaces/crypto.hpp (mbedtls)
tests/
  core/                 Unit tests (GoogleTest), mirrors core/src and core/include
  sim/                  In-memory multi-node network simulation
  fuzz/                 libFuzzer targets (Clang only)
examples/             Small programs using the library
cmake/                Shared CMake modules (warnings, sanitizers, test helper)
docs/                 Specification and thesis text
```

Dependency direction is one-way: **ports, backends, tests and examples depend on
`core`; `core` never depends on them.** The core includes only the C++ standard
library and its own headers. No `<winsock2.h>`, `<sys/socket.h>`, ESP-IDF or mbedTLS
headers in `core/`, ever.

Public headers go in `core/include/licom/` and are included with the prefix
(`#include "licom/wire/header.hpp"`). Private headers live next to their `.cpp` in
`core/src/<module>/` and are included relative to `src` (`#include "wire/cursor.hpp"`).
Ports and backends use only public headers.

---

## 3. Protocol primer

Enough to orient yourself. The spec has the details.

### 3.1 Message

A message is one UDP datagram:

```
[ common header (8 B) ] [ SECURITY section (optional, MUST be first) ]
[ section ]*            [ authentication tag (only with a SECURITY section) ]
```

Minimum message size every link must carry: **64 B**. Over UDP, messages never exceed
the path MTU without IP fragmentation (1472 B IPv4 / 1452 B IPv6 on 1500 B Ethernet).

**Byte order is little-endian everywhere. There is no endianness flag.**
Bits within a byte are numbered from 0 for the least significant bit in the
spec's tables. Figures in the spec may label bit offsets left-to-right; follow the
tables and the Appendix B grammar when in doubt.

### 3.2 Common header (8 bytes, in every message)

| Bytes | Field | Type | Notes |
|---|---|---|---|
| 0-1 | destination | u16 | `0xFFFF` = all nodes |
| 2-3 | sender | u16 | `0xFFFF` = sender has no node ID yet |
| 4-5 | sequence | u16 | per sender and link, wrapping |
| 6 | epoch | u8 | changes on every restart of the sender |
| 7 | flags | | bits 7-4 reserved (MUST be 0), bit 3 = ack requested (A), bits 2-0 = priority |

Reserved bits are written as 0 and **rejected on receive**.

### 3.3 Sections

A message body is a sequence of sections. The first 4 bits of every section are its
type (`stype`). Sizes below are fixed header sizes; payloads follow where noted.

| stype | Section | Header | Purpose |
|---|---|---|---|
| 0x0 | SECURITY | 6 B | Suite, key id, crypto counter. Must be first if present. |
| 0x1 | ACK | 4 B | Positive or negative acknowledgement, reason code, acked sequence |
| 0x2 | SOLICITATION | 4 B + hw id | Discovery query, or node-ID address probe |
| 0x3 | ADVERTISEMENT | 12 B + hw id | Presence, protocol version, ttl, 64-bit capabilities |
| 0x4 | SUBSCRIBE | 3 B | Subscribe or unsubscribe to a topic |
| 0x5 | PUBLISH | 5 B + data | Topic data |
| 0x6 | REQUEST | 6 B + data | Service/endpoint request with transaction id |
| 0x7 | RESPONSE | 5 B + data | Response with status code |
| 0x8 | TIMING | 5 B | Modifier: attaches a time attribute to the next operational section |
| 0x9-0xE | reserved | | A message containing one is dropped |
| 0xF | EXTENSION | 4 B + payload | Skippable (non-critical) or message-killing (critical) extension |

Exact field layouts: spec Section 4.4 and the Appendix B grammar (ABNF-style, with
bit-level extensions). Unknown or reserved section type: the whole message is
dropped (and NACKed if it was reliable unicast). Only EXTENSION may be skipped, and
only when its critical flag is 0.

### 3.4 Identity and discovery

- **Node IDs** are 16 bit. Static: `0x0000-0xAFFF`. Dynamic: `0xB000-0xFFFE`.
  `0xFFFF` is broadcast / "no ID yet".
- **Hardware identifier** (up to 16 B): permanent, unique per physical node, used as
  tie-breaker. Compared as unsigned byte strings.
- **Dynamic ID assignment (masterless):** pick a random candidate in the dynamic
  range, broadcast three probes (SOLICITATION, probe flag set, sender `0xFFFF`) spaced
  by a random 50-150 ms after 0-50 ms startup jitter. Give up the candidate if the
  candidate ID advertises itself, or a competing probe for it carries a lower hardware
  id.
- **Collision:** an ADVERTISEMENT whose sender equals my own ID but with a different
  hardware id. The node with the **higher** hardware id yields.
- **Peer table:** per peer, capabilities, ttl expiry, epoch, duplicate window.
- **Liveliness:** the ADVERTISEMENT `ttl` (unit flag: 0 = ms, 1 = s) is the lease on a
  node's presence. `0xFFFF` = never expires, `0` = leaving. Nodes refresh at no more
  than one third of their ttl.
- **Version** of the protocol is announced in ADVERTISEMENT (`ver`), not in the common
  header.

### 3.5 Reliability, duplicates, restarts

- **Sequence numbers** wrap. Comparison is modular: `a` is later than `b` if
  `(a - b) mod 2^N` is non-zero and less than half the range. **Never compare wrapping
  values with `<`.** The same applies to epochs and 32-bit times.
- **Duplicate detection:** 32-entry sliding window (bitmask) per peer, relative to the
  highest sequence seen. Duplicates of reliable messages are re-ACKed, not
  reprocessed.
- **Reliable delivery:** only unicast, flag A=1. The receiver answers with an ACK
  section (positive, or negative with a reason code, Table C.6). The sender
  retransmits the message with the **same sequence number**, starting at a timeout of
  100 ms, doubling up to 1000 ms, at most 5 transmissions in total (including the
  first). Never acknowledge broadcasts.
- **Epoch rules** (`delta = (epoch_rx - epoch_peer) mod 256`): `0` = same run;
  `1..127` = the peer restarted (reset peer state, re-solicit capabilities);
  `128..255` = stale, discard silently without touching state. The epoch is 8 bit,
  incremented and **persisted** on every startup.
- **Priorities:** 8 values on the wire (0 lowest .. 7 realtime, 3 default). A node
  supports 1, 2, 4 or 8 distinct levels (`LICOM_PRIORITY_LEVELS`, advertised as the
  2-bit `plvl`). Unsupported values are handled at the nearest supported level
  **not above** them (or the lowest level if none): Appendix C.7, Table C.10.

### 3.6 Interaction models and services

- **Publish/subscribe:** topic-based, 16-bit topic ids. One publication goes to the
  topic's multicast group when there are several subscribers, or by unicast when
  there is exactly one subscriber or reliability is required.
- **Request/response:** REQUEST carries `srv` (service), `tx_id`, `endpoint_id`;
  RESPONSE mirrors `srv` and `tx_id` and carries a status.
- **Services** are conventions on top of REQUEST/RESPONSE (`srv`): 0 MESSAGE (raw),
  1 RPC, 2 PARAM, 3 DIAG, 4 LEASE. They do not need their own section types.
  Their payloads use **SimpleArgs** (Section 5).
- **TIMING** types: timestamp, execution deadline, delivery deadline, update deadline,
  validity (Table C.3). The protocol has **no clock synchronisation** of its own.
  Deadlines measured locally by the receiver need none.

### 3.7 Security (optional module)

- Pre-shared symmetric keys, identified by a link-unique `key_id`. A key may be shared
  by several nodes, so authenticity proves "a holder of this key", not "this node".
  Key provisioning is out of scope.
- Suites (Table C.4): `0x1` CRC-32 (**accidental corruption only, no protection
  against an attacker**), `0x2` ChaCha20-Poly1305 auth-only, `0x3` AES-128-GMAC
  auth-only, `0x4` ChaCha20-Poly1305 AEAD, `0x5` AES-128-GCM AEAD.
- The authenticated data is the 8 B common header plus the 6 B SECURITY header
  (14 B). For AEAD suites all following sections are encrypted.
- Nonce (96 bit): `sender(2) || destination(2) || epoch(1) || 0x000000(3) || crypto_seq(4)`.
- Replay protection: 32-entry window over `crypto_seq`, advanced **only after** the
  tag verified. `crypto_seq` starts at a random value with its top bit clear.
- **Never** let unauthenticated data change peer state when a SECURITY section is
  required.

### 3.8 Conformance levels

`Core` (header, ACK/NACK handling, discovery, pub/sub, raw request/response, at
least one transport binding), `Core+QoS` (priorities, TIMING), `Core+Security`
(SECURITY section with an AEAD suite), `Full`. Optional modules are compile-time
switches (Section 6). Features that are absent are announced as absent in the
capability flags.

### 3.9 Reference bytes

Appendix E, example 1: node `0x0007`, epoch 5, publishes `f32 1.0` on topic `0x0102`,
sequence `0x1234`, default priority, no ack, to all nodes (17 bytes):

```
FF FF 07 00 34 12 05 03 | 50 04 00 02 01 | 00 00 80 3F
header (8)                PUBLISH (5)       payload (4)
```

---

## 4. Coding rules

### 4.1 Language and library

- **C++17.** No C++20 features (`std::span`, designated initialisers, `__VA_OPT__`,
  concepts, `std::endian`, `consteval`). Use the project's own `Span<T>`.
- **The core is compiled with `-fno-exceptions -fno-rtti`** (`/EHs-c- /GR-` on MSVC).
  Do not use `throw`, `try`, `dynamic_cast`, `typeid`.
- **No dynamic allocation in the core.** No `new`, `malloc`, `std::vector`,
  `std::string`, `std::map`, `std::function`, `std::shared_ptr`, `std::unique_ptr`
  with allocation, iostreams, `printf` to stdout. Allowed: `<array>`, `<cstdint>`,
  `<cstring>`, `<cstddef>`, `<optional>`, `<string_view>`, `<type_traits>`,
  `<algorithm>`, `<limits>`, `<tuple>`, `<utility>`. Containers have fixed capacity
  chosen at compile time (`LICOM_MAX_*`).
- **No threads, locks or OS calls in the core.** The core is single-threaded and
  called from one context.
- Platform behaviour (time, network, storage, randomness, crypto) is injected through
  the abstract interfaces in `core/include/licom/interfaces/`. Tests use fakes.
- Tests may use the full standard library (including `std::vector`, `<random>`).

### 4.2 Wire format and memory safety

- **Never** cast a byte buffer to a struct, `memcpy` a struct onto the wire, use
  bit-fields, or `reinterpret_cast` to read multi-byte values. Read and write field by
  field through `wire::Reader` / `wire::Writer` and `wire/endian.hpp`
  (`memcpy`-based little-endian helpers that are safe for unaligned addresses).
- **Validate before you read.** Check remaining length before every read. Never trust
  a length field. Compute sizes in `std::size_t` and compare against what remains
  before advancing.
- Decoded payloads are **views** (pointer + length) into the receive buffer, valid
  only until the buffer is reused. Never copy them implicitly.
- On decode failure the output object is unspecified; callers must not use it.
- Encoders always write reserved bits as zero. Decoders reject reserved bits that are
  set.
- Wrapping arithmetic uses the helpers in `wire/serial.hpp`. Integer promotion is a
  trap: cast back explicitly (`static_cast<std::uint16_t>(a - b)`).
- No undefined behaviour, including signed overflow, shifts by the width, and
  strict-aliasing violations. Use `std::memcpy` for type punning (e.g. float bits).

### 4.3 Structure and style

- **Wire structs are aggregates:** public fields with default member initialisers, no
  constructors, trivially copyable (`static_assert` it). Give them methods:
  `[[nodiscard]] static Status decode(Reader&, T& out)` and
  `[[nodiscard]] Status encode(Writer&) const`. Use the same shape for every section.
- **Classes with invariants** (readers, writers, state machines, tables) have
  constructors; mark single-argument constructors `explicit`; use `constexpr` where
  possible; do not do fallible work in constructors (use `init()` returning `Status`).
- Small closed sets are `enum class` (`Priority`, `NackReason`, `Type`, ...).
- **Errors:** functions that can fail return `Status` (`[[nodiscard]]`). `Status` is an
  internal result type. `NackReason` is the wire reason code (Table C.6). They are
  different types, converted by `to_nack_reason()`. Do not mix them.
- Pass small trivially-copyable types by value (ids, enums, `Span`), large ones by
  const reference.
- Naming: types `CamelCase`, functions and variables `snake_case`, constants
  `kCamelCase`, enum values `CamelCase`, macros `LICOM_UPPER_CASE`, namespaces
  `lower_case`. Files `snake_case`. Namespace `licom`, with `licom::wire`,
  `licom::simpleargs`, and so on.
- Every header starts with `#pragma once` and includes what it uses. It must compile
  when included alone.
- Doc comments on public API: Doxygen style (`/** @brief ... @param ... */`). State
  preconditions, what happens on failure, and view lifetimes.
- Macros: avoid. Allowed uses are build switches, X-macro tables, and the helpers in
  `compiler.hpp`. Keep them short, prefix `LICOM_`, parenthesise parameters. Compiler
  or platform differences (`_MSC_VER`, `__GNUC__`, `ESP_PLATFORM`) go in
  `compiler.hpp` and `platform.hpp` only.
- Formatting: `.clang-format` and `.editorconfig` are authoritative (tabs, width 4,
  same-line braces, LF line endings). Run clang-format on files you touch. Do not
  reformat unrelated code.
- Comments explain *why* and cite the spec section (`// Section 4.6.1`), not what the
  next line does.
- Keep the core free of floating point unless a feature needs it (SimpleArgs does).
  `double` is software-emulated on some targets.

### 4.4 Build configuration

Feature switches and capacities are compile definitions set by CMake and given
defaults in `core/include/licom/config.hpp`:

| Macro | Default | Meaning |
|---|---|---|
| `LICOM_ENABLE_TIMING` / `SECURITY` / `RPC` / `PARAM` / `DIAG` / `LEASE` | 1 | Optional modules |
| `LICOM_MAX_PEERS` | 16 | Peer table size |
| `LICOM_MAX_SUBSCRIBERS` | 8 | Subscribers per topic |
| `LICOM_MAX_INFLIGHT` | 8 | Outstanding reliable messages |
| `LICOM_MAX_MESSAGE` | 1472 | Largest message handled (bytes) |
| `LICOM_PRIORITY_LEVELS` | 8 | Distinct priority levels: 1, 2, 4 or 8 |

Switch values are `0` or `1`: test them with `#if`, not `#ifdef`. Prefer the typed
`constexpr` constants (`kMaxPeers`, `kSecurity`) in normal code and `#if` only where
code must not compile at all. Definitions are `PUBLIC` on `licom_core` so every target
sees identical values (no ODR or layout mismatches).

---

## 5. SimpleArgs (argument format)

Used by RPC, PARAM, DIAG and LEASE payloads. Flat, self-describing, single-pass,
non-recursive, allocation-free. Each value is a **1-byte type tag** followed by its
little-endian value bytes. Several values are simply concatenated.

| Tag | Type | Value bytes |
|---|---|---|
| 0x00 | VOID | none |
| 0x01 | BOOL | 1 byte, `0x00` or `0x01` only |
| 0x02-0x09 | U8, I8, U16, I16, U32, I32, U64, I64 | 1, 1, 2, 2, 4, 4, 8, 8 (two's complement) |
| 0x0A | F16 | 2 (IEEE 754 half) |
| 0x0B | F32 | 4 |
| 0x0C | F64 | 8 |
| 0x0D | STR | u16 length N, then N bytes of UTF-8 (no terminator, no BOM) |
| 0x0E | BYTES | u16 length N, then N raw bytes |
| 0x0F | ARRAY | u8 `elem_tag`, u16 count N, then N element payloads with no tags |
| 0x10-0xFF | reserved | |

Rules that make a whole message **malformed**: unknown or reserved tag; BOOL byte
other than 0/1 (also inside arrays); `elem_tag` outside `0x01-0x0C` (no nested arrays,
VOID, STR or BYTES elements); any length or count that exceeds the remaining bytes.
Validate the whole payload once on receipt, before dispatching anything.

Library behaviour decisions: empty STR/BYTES/arrays are valid; VOID is valid as a
top-level value; UTF-8 is not validated by default (separate helper); a typed read of
the wrong type returns `TypeMismatch` without consuming the value (maps to BAD_ARGS),
while structural errors map to MALFORMED. Array elements are read through
`load_le*`, never through typed pointers (they are unaligned).

---

## 6. Build, test, run

Windows with Visual Studio (File > Open > Folder) is the primary environment. WSL
(Ubuntu) is used for GCC/Clang, UBSan and fuzzing. CMake 3.24+ and Ninja.

```
cmake --preset win-msvc-debug
cmake --build out/build/win-msvc-debug
ctest --test-dir out/build/win-msvc-debug --output-on-failure
```

Other presets: `linux-gcc-debug`, `linux-clang-debug` (ASan + UBSan), `size-check`
(footprint measurement). After changing CMake files or presets, reconfigure with a
clean cache.

Things that bite:

- **New `.cpp` file:** add it to `core/sources.cmake` (or the module's list). New
  headers need no CMake change. New test files go into `tests/CMakeLists.txt`.
  `file(GLOB)` is deliberately not used.
- **Each CMake command goes on its own line.** No one-liner `if(...) ... endif()`.
- **MSVC ASan** (`LICOM_ASAN`) must apply to every target including the fetched
  GoogleTest (directory-wide `add_compile_options`), otherwise the linker reports an
  `annotate_*` mismatch. The runtime DLL `clang_rt.asan_dynamic-x86_64.dll` is copied
  next to test executables by `licom_add_test`.
- Warnings are errors (`/W4 /WX`, `-Wall -Wextra -Wpedantic -Wconversion -Werror`
  ...). Fix the cause; do not silence a warning without a scoped, commented
  suppression through the `compiler.hpp` macros.
- **Do not add dependencies** (libraries, submodules, FetchContent) without asking.
  Currently: GoogleTest (tests), mbedTLS (crypto backend only).

---

## 7. Testing requirements

GoogleTest, one executable per module, built with `licom_add_test(...)`. Tests mirror
the source tree (`tests/core/wire/header_test.cpp` tests `wire/header`). Suite and test
names are `CamelCase`: `TEST(CommonHeader, ReservedBitsRejected)`.

Every change that touches behaviour needs tests. For parsing code, the expected
minimum is:

1. **Golden bytes** written out as literals (never computed with the code under test),
   in both directions: encode produces exactly these bytes, decode of these bytes
   gives exactly these values. Use the Appendix E bytes where applicable.
2. **Truncation sweep:** a valid input cut at every position. Only cuts at value
   boundaries may succeed; all others must fail cleanly (run under ASan).
3. **Malformed input table:** reserved bits, bad enum values, lengths past the end,
   one test per rule in the spec.
4. **Round trip** for every type, including extremes (min, max, zero, NaN, -0, empty,
   maximum length).
5. **Wrap-around edges** for sequence numbers, epochs and 32-bit times.
6. **Unaligned input:** decode from a buffer offset by an odd number of bytes.
7. **Writer failure:** every too-small buffer size fails; failure is sticky; an exactly
   sized buffer succeeds.
8. State machines are tested with a **fake clock** advanced by hand and the in-memory
   network (`tests/sim/`) with configurable loss, duplication, reordering and delay.
   No sleeping, no wall-clock time.
9. Where two code paths must agree (e.g. `validate()` vs. a loop of `next()`), test
   agreement, including on randomly generated input with a fixed seed.

A test that passes for the wrong reason is a bug: make a failure test fail only for
the rule it is named after (for example, an "oversize string" test needs a buffer big
enough that only the size rule can trigger).

Fuzz targets live in `tests/fuzz/` (Clang, `-fsanitize=fuzzer,address,undefined`) and
must never crash, hang, or disagree with the reference path.

---

## 8. How to work

1. **Understand before coding.** Read the relevant spec sections and the existing
   code. Look at how a similar module is written and match it.
2. **Say what you are about to build and why** before writing code: which spec
   sections, which files, which interfaces, which tests. Keep it short, but do it.
   The previous pass wrote code without explaining what it implemented; do not repeat
   that.
3. **Small, reviewable steps.** One module or one section per change. Do not mix
   refactors with features.
4. **Tests first or alongside.** Nothing is done without tests that fail when the code
   is wrong.
5. **Run the build and tests** (at least the MSVC preset; the Linux presets if you can)
   and report the result. Do not claim something works without running it.
6. **Do not guess the protocol.** Ask, or list the assumption in your report.
7. **Stay in scope.** Do not rename, restructure or reformat code that the task does
   not require. Do not delete tests to make a build pass.
8. **Leave the tree buildable:** every file you add is listed in CMake, every header
   compiles alone.

### Definition of done

- Builds without warnings on MSVC and (if available) GCC/Clang.
- New and existing tests pass, including under ASan.
- No new dynamic allocation, exception, RTTI or platform include in `core/`.
- Public API has doc comments with the spec reference.
- The report lists: what was implemented, files touched, tests added, assumptions
  made, and spec issues found.

---

## 9. Decisions already made

Do not revisit these without being asked.

- Default UDP port **44454**, configurable.
- One UDP binding section for both IPv4 and IPv6. Multicast TTL / hop limit **1**.
  Each topic has a multicast group derived from its `topic_id`; there is an all-nodes
  group. IPv4 has a broadcast fallback for networks that block multicast.
  *(Proposed defaults, confirm before hard-coding: IPv4 all-nodes `239.192.0.1`, topic
  `239.193.<id high>.<id low>`; IPv6 all-nodes `ff12::1`, topic `ff12::2:<id>`.)*
- UDP checksums are required. One message per datagram; no IP fragmentation.
- Priority is mapped to DSCP as a hint only; received DSCP never changes message
  priority. *(Proposed mapping: 7 EF, 6 AF41, 5 AF31, 4 AF21, 3 and 2 CS0, 1 CS1,
  0 LE.)*
- Looping back of own multicast messages is not specified by the binding.
- The **epoch is persisted** across restarts and incremented on every startup.
- Requirement levels in Appendix A describe what the protocol and this implementation
  must be *capable of*, not what every node must do at all times.
- `Priority` is an `enum class`. Level names (low to high): `Lowest`, `Low`,
  `BelowNormal`, `Normal`, `AboveNormal`, `High`, `Highest`, `Realtime`.
- `Status` (internal) and `NackReason` (wire) are separate types.
- Wire structs use `decode` (static) / `encode` (const) member functions and are
  aggregates without constructors.
- Little-endian helpers use `memcpy` plus a compile-time host-endianness check.

---

## 10. Things not to do

- Do not change the wire format, constants, reason codes or registry values to make
  code or tests easier.
- Do not add `#ifdef <platform>` to core code. Add an interface or a capability
  macro.
- Do not add `std::vector`, `std::string`, exceptions or `new` "just for convenience".
- Do not swallow a `Status`. Do not use `assert` for conditions that untrusted input
  can trigger. Peer misbehaviour is an error value, never an assertion or a crash.
- Do not call into the core from an interrupt handler.
- Do not weaken a test or a warning flag to get green.
- Do not commit generated files, build output, or secrets.

## Core Layout
- `core/include/licom/` — public API headers
- `core/include/licom/wire/` — wire-format and serialization primitives
- `core/src/` — non-header implementations
- `tests/core/` — unit tests mirroring core modules

## Observed API Conventions
- THe most important aspect is to provide embedded-friendly, performance, temporal determinism (soft RT) oriented constructs and code.
- Prefer small, strong value types with `raw()` accessors over plain aliases where behavior is attached.
  - Examples: `NodeId`, `SequenceNumber`, `RestartEpoch`, `Priority`.
- Prefer method-oriented APIs over free helper functions.
  - Example style: `id.is_static()`, `priority.effective(levels)`.
- Keep wrappers zero-overhead:
  - `constexpr` where applicable
  - trivially copyable / standard-layout
  - no virtual methods, no runtime polymorphism
- Keep wire-level code explicit and cheap:
  - fixed-width integers
  - little-endian helpers
  - bounds-checked cursor operations

## Style and Documentation
- Use concise Doxygen comments on public types and useful methods.
- Keep comments brief and practical.
- Follow existing naming style in each module; avoid unnecessary renames.

## Build/Config Conventions
- Feature and capacity knobs are exposed via CMake options/definitions in `core/CMakeLists.txt` and `core/include/licom/config.hpp`.
- Public compile definitions are used for protocol feature flags and limits.

## Testing Conventions
- Add/adjust GTest unit tests with behavior changes.
- Test files are grouped by module (e.g., `tests/core/wire/...`).
- Prefer deterministic tests validating wire round-trips and boundary behavior.

## Refactoring Guidelines
- Make minimal, local changes.
- Preserve protocol behavior and binary/wire compatibility unless explicitly requested.
- Maintain performance characteristics (no hidden allocations, no virtual dispatch).
- Validate with a full build after non-trivial edits.
