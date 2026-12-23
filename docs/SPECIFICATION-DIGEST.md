# LiCoM Protocol Specification — Agent Reference

> **Source:** *Lightweight Middleware for Distributed Control of Embedded Systems*, Chapter 4 and Appendices A–E.
>
> **Specification version:** 1.0  
> **Protocol name as used in the specification:** LiCoM  

## 1. Purpose and design

LiCoM is a lightweight, single-hop, peer-to-peer application-layer protocol and middleware for soft real-time distributed embedded control.

Core characteristics:

- Equal peers; no mandatory broker, agent, or router.
- Unreliable datagram transport; messages may be lost, duplicated, delayed, or reordered.
- Native Publish/Subscribe and Request/Response primitives.
- Schema-free binary framing with opaque application payloads.
- Multiple protocol sections may be batched in one datagram.
- Masterless discovery, deterministic node-ID collision resolution, and restart epochs.
- Optional reliability, priority/QoS, timing, security, and higher-level services.
- Intended for bounded, statically configured memory on constrained devices.
- Gateways may bridge separate links/protocols, but forwarding is outside the core protocol.

The protocol does not define application payload schemas for ordinary publications or `MESSAGE` requests. Optional services define their own payload formats.

## 2. Normative language and encoding conventions

Interpret `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT`, `SHOULD`, `SHOULD NOT`, `RECOMMENDED`, `NOT RECOMMENDED`, `MAY`, and `OPTIONAL` according to RFC 2119.

- A byte is 8 bits.
- Offsets are byte offsets from the first byte, starting at zero.
- Hexadecimal values use `0x`.
- **All multi-byte integers and floating-point values are little-endian.**
- Bits in a byte are numbered from bit 0 (least significant).
- Reserved bits and bytes are transmitted as zero and ignored on reception.
- Reserved/undefined enum values invalidate a message unless a field explicitly says otherwise.
- A short or malformed message is invalid.
- Wrapping counters/times are compared by subtracting modulo their width and interpreting the result as a signed integer of the same width. This is valid when compared values are less than half the counter range apart.

## 3. Conformance profiles

A conformant implementation satisfies all `MUST` requirements of its level and all levels it depends on.

### Core

Must implement:

- 8-byte common header and sequential section parsing.
- Node identity, masterless discovery, and collision resolution (`SOLICITATION`, `ADVERTISEMENT`).
- Basic reliable delivery: ACK/NACK, retransmission, duplicate suppression.
- Publish/Subscribe (`PUBLISH`, `SUBSCRIBE`).
- Raw Request/Response transactions (`REQUEST`, `RESPONSE`, `srv = 0`).
- At least one standard transport binding.

### Core+QoS

Core plus:

- Multi-level priority scheduling for at least two priority classes (`plvl >= 01`).
- `TIMING` section enforcement.
- Advertise TIME service support in capabilities.

### Core+Security

Core plus:

- `SECURITY` section processing.
- Security policy enforcement.
- At least one AEAD cryptographic suite.

### Full

Functionally complete implementation of all specified features.

Implementations may selectively compile features. A defined feature omitted by an implementation **MUST** be marked absent in capability flags and **MUST** be handled appropriately on reception. A transport may limit features; those limitations must be documented and announced as absent for that link.

## 4. Architecture and link model

A node consists of:

1. LiCoM core.
2. One or more transport bindings.
3. Application.

The core must not depend on link-address format or link-specific properties beyond the link model below. A node may attach to multiple links; identity, peer tables, and leases are maintained separately per link. The protocol does not forward between links. A forwarding node is a gateway and is outside the core.

Every binding must provide:

- **Single hop:** every node on the link can reach every other node directly.
- **Datagram service:** message boundaries are preserved; a message arrives whole or not at all; corrupted datagrams are discarded. Stream links must add framing.
- **Addressing:** unicast to one node and send-to-all (multicast, broadcast, or the sole neighbour).
- **Source address:** received messages are accompanied by the sender's link address.
- **Minimum size:** the link carries messages of at least 64 bytes.

The protocol assumes loss, duplication, delay, and reordering. It must not assume send-to-all reaches every peer and must not rely on link-layer encryption.

Messages contain **node IDs**, not link addresses. A peer's link address is learned from the source address of a valid received message and is updated when a valid message arrives from a new address.

## 5. Message wire format

Every message occupies exactly one link datagram:

```text
+------------------------------+
| Common header (8 bytes)      |
+------------------------------+
| SECURITY section (optional)  |  Must be first when present
+------------------------------+
| Section 1                    |
+------------------------------+
| ...                          |
+------------------------------+
| Section N                    |
+------------------------------+
| Authentication tag (if       |
| SECURITY is present)         |
+------------------------------+
```

There is no message-level length field; the datagram length defines the message length.

A section consists of a section header and variable-length payload. Its first four bits are always the section type. The receiver must be able to determine the section boundary from the section header (implied length or explicit length).

Parsing rules:

- Parse sections sequentially until datagram end or authentication tag.
- Unknown or reserved section types, or sections whose length cannot be determined, cause the entire message to be dropped and negatively acknowledged when possible.
- `EXTENSION` is the only section that can be skipped safely because it has an explicit length.
- Process sections in wire order.
- Sections in one message share the common-header priority and delivery class. A sender must batch only sections with the same priority and delivery class.
- Do not accidentally expose sections to unintended recipients merely as a side effect of batching.

### 5.1 Common header — exactly 8 bytes

| Byte offset | Field | Type | Meaning |
|---:|---|---|---|
| 0–1 | `dest` | `u16` | Destination node ID; `0xFFFF` means all nodes |
| 2–3 | `send` | `u16` | Sender node ID |
| 4–5 | `seq` | `u16` | Sender-assigned message sequence number |
| 6 | `epoch` | `u8` | Sender restart epoch |
| 7 bit 3 | `A` | 1 bit | ACK request: 1 = acknowledged delivery, 0 = best effort |
| 7 bits 2–0 | `prio` | 3 bits | Priority, default 3 (`NORMAL`) |

The first 8 bytes have invariant layout across protocol versions.

### 5.2 Section registry and layouts

All fields below are in transmission order. Multi-byte fields are little-endian.

| Type (`stype`) | Section | Header size | Purpose |
|---:|---|---:|---|
| `0x0` | `SECURITY` | 6 B | Integrity/authentication/confidentiality and replay protection |
| `0x1` | `ACK` | 4 B | Positive or negative acknowledgement |
| `0x2` | `SOLICITATION` | 4 B + hardware ID | Discovery query or address probe |
| `0x3` | `ADVERTISEMENT` | 12 B + hardware ID | Presence, version, capabilities, TTL |
| `0x4` | `SUBSCRIBE` | 3 B | Subscribe/unsubscribe to a topic |
| `0x5` | `PUBLISH` | 5 B + payload | Publish opaque topic data |
| `0x6` | `REQUEST` | 6 B + payload | Request transaction |
| `0x7` | `RESPONSE` | 5 B + payload | Request result |
| `0x8` | `TIMING` | 5 B | Temporal modifier for next operational section |
| `0x9–0xE` | Reserved | — | Drop message |
| `0xF` | `EXTENSION` | 4 B + payload | Backwards-compatible extension |

#### SECURITY (`0x0`)

| Field | Size | Meaning |
|---|---:|---|
| `stype` | 4 bits | `0x0` |
| `suite` | 4 bits | Security suite ID |
| `key_id` | 1 B | Pre-shared key identifier |
| `crypto_seq` | 4 B | Cryptographic sequence counter |

If protected, SECURITY immediately follows the common header. All following sections are the protected payload; the tag is appended at the end. See [Security](#11-security).

#### ACK (`0x1`)

| Field | Size | Meaning |
|---|---:|---|
| `N` | 1 bit | 0 = ACK, 1 = NACK |
| Reserved | 3 bits | Zero |
| `reason` | 1 B | NACK reason; MUST be zero for ACK |
| `seq` | 2 B | Sequence number being acknowledged |

#### SOLICITATION (`0x2`)

| Field | Size | Meaning |
|---|---:|---|
| `P` | 1 bit | 0 = discovery, 1 = address probe |
| Reserved | 3 bits | Zero |
| `length` | 1 B | Hardware-ID payload length |
| `target_id` | 2 B | Node ID being probed/requested |
| payload | `length` B | Permanent unique hardware identifier for probe |

- Discovery (`P=0`): `length` MUST be 0 and payload omitted.
- Probe (`P=1`): `length` MUST be greater than 0 and payload must contain the permanent unique identifier.
- Probe is valid only when common-header `send = 0xFFFF`.

#### ADVERTISEMENT (`0x3`)

| Field | Size | Meaning |
|---|---:|---|
| `ver` | 3 bits | Major protocol version; current value 1 |
| `U` | 1 bit | TTL unit: 0 = milliseconds, 1 = seconds |
| `length` | 1 B | Hardware-ID payload length |
| `ttl` | 2 B | Presence lifetime, unit selected by `U` |
| `capabilities` | 8 B | Capability/requirement bit field |
| payload | `length` B | Permanent unique hardware identifier |

The payload must contain a unique permanent node identifier. Nodes with incompatible major versions should gracefully ignore one another.

#### SUBSCRIBE (`0x4`)

| Field | Size | Meaning |
|---|---:|---|
| `U` | 1 bit | 0 = subscribe, 1 = unsubscribe |
| Reserved | 3 bits | Zero |
| `topic_id` | 2 B | Topic identifier |

#### PUBLISH (`0x5`)

| Field | Size | Meaning |
|---|---:|---|
| Reserved | 4 bits | Zero |
| `length` | 2 B | Payload length |
| `topic_id` | 2 B | Topic identifier |
| payload | `length` B | Application-defined opaque bytes |

#### REQUEST (`0x6`)

| Field | Size | Meaning |
|---|---:|---|
| `srv` | 3 bits | Service ID |
| Reserved | 1 bit | Zero |
| `tx_id` | 1 B | Transaction ID |
| `length` | 2 B | Payload length |
| `endpoint_id` | 2 B | Service-specific endpoint |
| payload | `length` B | Service-specific bytes |

#### RESPONSE (`0x7`)

| Field | Size | Meaning |
|---|---:|---|
| `srv` | 3 bits | Must match request |
| Reserved | 1 bit | Zero |
| `tx_id` | 1 B | Must match request |
| `length` | 2 B | Return payload length |
| `status` | 1 B | Response status |
| payload | `length` B | Service-specific return bytes |

#### TIMING (`0x8`)

| Field | Size | Meaning |
|---|---:|---|
| `U` | 1 bit | 0 = microseconds, 1 = seconds |
| `ttype` | 3 bits | Timing type |
| `time` | 4 B | Unsigned time/duration |

TIMING modifies the immediately following operational section. Multiple TIMING sections with distinct types may be chained. If multiple TIMING sections of the same type modify one section, only the last applies.

#### EXTENSION (`0xF`)

| Field | Size | Meaning |
|---|---:|---|
| `vend` | 3 bits | Extension set: 0 = official; other values vendor-specific |
| `C` | 1 bit | Critical flag |
| `etype` | 1 B | Extension type |
| `length` | 2 B | Payload length |
| payload | `length` B | Extension data |

If an extension relates to another section, it must immediately precede that section or its TIMING modifiers. Multiple extensions may be chained.

- Unknown extension with `C=0`: skip using its length and continue.
- Unknown extension with `C=1`: discard the entire message; for reliable delivery, NACK(UNSUPPORTED) should be sent.
- Official `EAUXDATA` uses `vend=0`, `etype=0x00`, and is informational only; it must be safe to omit (`C=0`).

### 5.3 Capability bit field (8 bytes)

Capabilities and requirements are carried in every ADVERTISEMENT.

| Field | Width | Meaning |
|---|---:|---|
| `plvl` | 2 bits | Supported priority-level count/mapping |
| `ntype` | 4 bits | Node type |
| `sreq` | 2 bits | Minimum required security policy |
| `spref` | 4 bits | Preferred security suite; 0 = no preference |
| Reserved | 3 bits | Zero |
| `V` | 1 bit | 1 = no non-volatile memory |
| `suites` | 16 bits | Bit mask of supported security suites; bit N = suite N |
| `max_rx` | 16 bits | Maximum message size receivable; 0x0000–0x003F means no explicit limit; otherwise at least 64 |
| Reserved | 8 bits | Zero |
| `services` | 8 bits | Optional service support mask |

Service mask bits:

| Bit | Service |
|---:|---|
| 0 | TIME |
| 1 | RPC |
| 2 | PARAM |
| 3 | DIAG |
| 4 | LEASE |
| 5 | OTA |
| 6–7 | Reserved |

A feature not implemented must be advertised as absent.

## 6. Node identity, discovery, and liveliness

### 6.1 Node IDs and hardware identity

- Node ID is `u16`; valid node IDs are `0x0000–0xFFFE`.
- `0xFFFF` is reserved for broadcast/unassigned sender.
- Recommended static range: `0x0000–0xAFFF`.
- Recommended dynamic range: `0xB000–0xFFFE`.
- The split is recommended, not enforced.
- Node ID must be unique on each link.
- A node may use different IDs on different links; peers treat them as separate nodes.
- A permanent unique hardware identifier is at most 16 bytes (e.g. MAC or silicon serial). Longer identifiers must be hashed/truncated to 16 bytes. Nodes without one may use a persistent random 16-byte value.
- Hardware IDs are compared as unsigned byte strings, lexicographically; if one is a prefix of another, the shorter is lower.
- Behaviour for identical hardware IDs is undefined.

Node types (`ntype`):

| Value | Type | Meaning |
|---:|---|---|
| `0x0` | NODE | Standard physical node |
| `0x1` | VIRTUAL | Simulated/proxied logical node |
| `0x2` | GATEWAY | Bridges networks/protocols |
| `0x3` | OBSERVER | Monitoring/logging node |
| `0x4–0xF` | Application-defined | Defined by application |

Special considerations:

- GATEWAY traffic may justify extended retransmission/request timeouts. A gateway may translate TIMESTAMP into a destination clock domain when forwarding timing-constrained sections across unsynchronised links.
- OBSERVER nodes need not be subject to liveliness/retransmission fault handling; missed ACKs/timeouts/TTL expiry must not trigger fail-safe states. Evict observers first under peer-table pressure. They may be restricted to read-only access.

### 6.2 Static assignment

A statically configured node ID is used immediately at startup without probing. Configuration authority is responsible for uniqueness. Static IDs should be in `0x0000–0xAFFF`.

### 6.3 Dynamic assignment and collision resolution

An unconfigured node sends with `send=0xFFFF` until assigned.

1. Choose a candidate in `0xB000–0xFFFE` (hardware-ID-derived or random).
2. Broadcast SOLICITATION with `P=1`, candidate `target_id`, and permanent hardware ID.
3. Send 3 probes, spaced by random 50–150 ms; initial startup jitter 0–50 ms.
4. Abandon candidate if an ADVERTISEMENT already uses it, or another probe for it has a lower hardware ID.
5. If all probes complete without conflict, claim candidate and send initial ADVERTISEMENT.
6. Repeated failure to find an ID requires backoff and reporting failure to the application.

A node using an ID must answer a conflicting probe with ADVERTISEMENT. If two nodes nevertheless share an ID, they detect an ADVERTISEMENT with their own sender ID but a different hardware ID:

- Higher hardware ID yields and dynamically obtains another ID.
- Lower hardware ID keeps its ID and advertises again.
- If comparison or reassignment is impossible, the node must stop communication and report the collision.
- A statically assigned node that would have to yield stops communication and reports the collision.

### 6.4 Epoch and restart handling

Epoch is an 8-bit counter in every message.

- Persist epoch and increment by one on every startup (wrap `0xFF` to `0x00`).
- Keep it unchanged during one run.
- A stateful node should also increment epoch before re-announcing after leaving.
- Compare `delta = (incoming_epoch - known_epoch) mod 256`:
  - `delta=0`: current run.
  - `1..127`: newer run/restart; update epoch and discard state tied to previous run. Keep peer entry and refresh capabilities using unicast SOLICITATION unless the revealing message already contained ADVERTISEMENT.
  - `128..255`: stale/older frame; silently discard.
- For a node with `V=1` (no NVM), generate a fresh random epoch at startup. Receivers treat any non-zero delta as a new run. This weakens SECURITY replay protection.

### 6.5 Discovery and peer table

Send ADVERTISEMENT:

- At startup after obtaining an ID: 3 broadcasts, random 50–150 ms spacing plus 0–50 ms startup jitter.
- As a SOLICITATION response: unicast to requester, or broadcast if requester has no ID.
- When capabilities change.
- When TTL is close to expiry.
- On graceful departure.

Periodic advertisements are optional. A SOLICITATION with `P=0` asks `target_id`; `0xFFFF` asks all nodes. A node must answer requests for its own ID or all nodes. For all-node queries, randomise response delay within startup-jitter bounds.

Send SOLICITATION at startup, when receiving from an unknown sender, and when detecting a restart.

Peer table entries hold node ID, link address, epoch, capabilities, expiry, state, and transaction information. Entries are created by valid ADVERTISEMENT. A valid message from a known peer at a new source address updates the address. Table size may be bounded; eviction policy is implementation-defined.

Unknown senders: process sections as possible, but create no peer entry; answer requests to the source address and SHOULD solicit the sender. Until advertised, assume only Core and minimum message length.

Peer capabilities remain valid until replaced by ADVERTISEMENT. Send-to-all messages must fit the minimum message size because receiver limits are unknown.

Static peer tables are allowed. Static entries do not expire (`ttl=0xFFFF`). A fully static network may disable discovery exchange; further behaviour in that mode is not specified by the source.

### 6.6 Liveliness and departure

ADVERTISEMENT `ttl`/`U` defines presence lifetime.

- Finite-TTL nodes must advertise again before the previous TTL elapses.
- Recommended refresh interval: no more than one-third TTL, with small random jitter.
- Receiver starts local expiry timer on ADVERTISEMENT; same-epoch advertisements reset it.
- `ttl=0xFFFF`: permanent entry, no timeout.
- `ttl=0`: graceful departure; receivers immediately remove peer and run-associated state and notify application.
- On timeout, remove peer and associated state (subscriptions, sequence tracking, open transactions), and report peer loss. A final solicitation before removal is optional.
- A node going offline or changing ID should broadcast `ttl=0`; on rejoin it must select a new epoch before further messages.

## 7. Delivery, reliability, priorities, and QoS

### 7.1 Sequence numbers and duplicate suppression

Each node maintains a 16-bit transmit sequence counter per link. Initialise to 0 or random on startup/epoch change; increment for every new message. Retransmissions reuse the original `seq`.

Receiver tracks per peer:

- Highest accepted sequence `seq_max`.
- Sliding history bitmask, default width `W=32`.

Let `d = s - seq_max` modulo 2^16, interpreted signed:

- `d>0`: newer; shift history, set new max, process.
- `d=0`, or `-W<d<0` with bit already set: duplicate. If `A=1`, resend ACK; do not deliver operational sections again.
- `-W<d<0` with bit not set: out-of-order within window; mark and process.
- `d<=-W`: stale; silently discard.

### 7.2 Reliable delivery

Default `A=0`: best effort, one transmission, no retained copy.

Reliable delivery:

- Set `A=1`.
- Use only proper unicast (`dest != 0xFFFF` and `send != 0xFFFF`).
- Retain message buffer and start retransmission timer.
- Default initial RTO: 100 ms.
- On timeout, retransmit same message and double RTO up to default maximum 1000 ms.
- Default maximum transmissions/retry count is 5, including initial transmission.
- On exhaustion, abort and report delivery failure.
- ACK-only messages should use `A=0`. If ACK-with-ACK is allowed, implementation must prevent ACK loops.

Receiver ACKs a valid reliable unicast after header validation, security verification, and section parsing. ACK may be immediate or piggybacked, but delay must be less than RTO and application must not be critical.

NACK handling:

- Use appropriate reason code for distinguishable failures.
- A NACK for a permanent error aborts retransmission immediately.
- For transient `NO_RESOURCES`, `BUSY`, or `GATEWAY`, sender may let retry timer continue.
- No ACK/NACK may be sent in response to broadcast.
- A receiver may send a NACK even when original message had `A=0`.

### 7.3 Priority

Priority is 3 bits:

| Value | Name |
|---:|---|
| 7 | REALTIME |
| 6 | HIGHEST |
| 5 | HIGH |
| 4 | HIGHER |
| 3 | NORMAL (default) |
| 2 | LOWER |
| 1 | LOW |
| 0 | LOWEST |

`plvl` support mapping:

| `plvl` | Number of levels | Distinguished priority values |
|---:|---:|---|
| `00` | 1 | 3 |
| `01` | 2 | 7, 3 |
| `10` | 4 | 7, 5, 3, 1 |
| `11` | 8 | 7, 6, 5, 4, 3, 2, 1, 0 |

Map incoming priority to the highest supported level not above it, or lowest supported level if none. Core (`plvl=00`) processes FIFO regardless of priority. Core+QoS enforces strict priority: higher effective priority before lower; FIFO within equal priority. Starvation mitigation is allowed, but REALTIME traffic remains unthrottled. ACK/ADVERTISEMENT control traffic should be prioritised sufficiently to avoid starvation. Under pressure, lower-priority best-effort buffered messages may be discarded; reliable messages that cannot be buffered receive NACK(NO_RESOURCES).

### 7.4 TIMING types

TIME-capable nodes enforce TIMING modifiers. A node without TIME must reject reliable messages containing TIMING with NACK(UNSUPPORTED), and ignore TIMING on best-effort messages.

LiCoM does not define clock synchronisation. Cross-node timestamp timing assumes clocks synchronised by platform, link, or application.

| `ttype` | Name | Meaning / target | Clock sync |
|---:|---|---|---|
| `000` | TIMESTAMP | Sampling/generation instant in sender clock, microseconds modulo 2^32; may modify any operational section | No special requirement by itself |
| `001` | EXEC_DEADLINE | Maximum time from request reception until execution completes; REQUEST only | No |
| `010` | DELIVERY_DEADLINE | Maximum transit time from TIMESTAMP to receiver delivery; any operational section | Yes |
| `011` | UPDATE_DEADLINE | Maximum interval until next sample expected; PUBLISH only | No |
| `100` | VALIDITY | Data lifespan from TIMESTAMP or reception; PUBLISH/RESPONSE | Depends |
| `101–111` | Reserved | Invalid/reserved | — |

Enforcement:

- TIMESTAMP is passed to application and anchors DELIVERY_DEADLINE/VALIDITY.
- EXEC_DEADLINE starts a local timer at request reception. If execution and RESPONSE enqueue exceed duration, abort and reply NACK(TIMING) or preferably an error RESPONSE.
- DELIVERY_DEADLINE requires TIMESTAMP on same section. Missing timestamp is MALFORMED. If late or receiver cannot evaluate due to unsynchronised clock, discard and NACK(TIMING) when reliable.
- UPDATE_DEADLINE starts a local timer at sample reception. If no next sample from same sender/topic arrives, notify application of deadline miss.
- VALIDITY is measured from TIMESTAMP when present, otherwise from local reception time. Pass remaining validity to application. May discard only if already expired while waiting in receive buffer; reliable case may NACK(TIMING).

## 8. Interaction patterns

### 8.1 Publish/Subscribe

Topics are 16-bit `topic_id`s. Multiple publishers/subscribers may coexist. Payload encoding and semantics are application-defined.

- Subscribe: send SUBSCRIBE with `U=0`, usually broadcast. Unicast is allowed but does not guarantee subscriptions only from the unicast target.
- Unsubscribe: send SUBSCRIBE with `U=1`.
- A publisher may track subscribers in bounded per-topic tables or remain stateless and rely on broadcast/multicast.
- A unicast subscription to a topic the receiver does not/will not publish must receive NACK(NOT_FOUND).
- Remove subscriber state when peer restarts, leaves, or times out.
- Broadcast-only topics may omit subscription exchange.
- If not tracking subscribers or if broadcast preferred, send one best-effort broadcast PUBLISH.
- If tracking subscribers and unicast preferred, send unreliable unicast PUBLISH to each subscriber.
- Receivers deliver PUBLISH only when local application subscribed; otherwise silently discard.
- Topic-to-link multicast mapping is allowed. SUBSCRIBE messages must still be sent when individual subscriber tracking is needed.
- If link cannot broadcast/multicast publications, subscribers should re-send SUBSCRIBE when publisher reappears with new identity.

### 8.2 Request/Response

REQUEST and RESPONSE must be unicast.

Client:

1. Choose an 8-bit `tx_id` not already in flight toward target.
2. Set `srv`, `endpoint_id`, and payload.
3. Send REQUEST and start `T_req`.

Server:

1. Unsupported service or service advertised absent: NACK(UNSUPPORTED).
2. Unknown endpoint: NACK(NOT_FOUND).
3. At concurrency limit or temporarily unavailable: NACK(BUSY).
4. Otherwise execute and send RESPONSE with matching `srv` and `tx_id`, plus status.

If timeout occurs before matching RESPONSE or terminal NACK, abort and report request timeout. REQUEST/RESPONSE should use reliable delivery (`A=1`). If server can execute quickly, piggyback request ACK with RESPONSE. A valid RESPONSE matching an in-flight transaction is an implicit positive ACK of the request and cancels retransmission.

Default service `MESSAGE` (`srv=0`) must be supported. Its payload is application-defined; `endpoint_id` is an application route. Endpoints may enforce access control; violations should NACK(UNAUTHORIZED).

## 9. Optional request services

Service IDs (`srv`):

| Value | Name | Purpose |
|---:|---|---|
| 0 | MESSAGE | Application-defined raw request |
| 1 | RPC | Remote procedure calls |
| 2 | PARAM | Runtime parameters |
| 3 | DIAG | Diagnostics |
| 4 | LEASE | Resource leases |
| 5 | OTA | Firmware update |
| 6–7 | Reserved | Do not use |

Services use REQUEST/RESPONSE and advertise support in the `services` capability mask. RPC/PARAM/DIAG/LEASE use SimpleArgs where stated. OTA payloads also use SimpleArgs.

### 9.1 RPC (`srv=1`)

- `endpoint_id` identifies procedure.
- Input arguments are zero or more SimpleArgs values.
- Complex structures must be decomposed into primitives or encoded as BYTES.
- Unknown procedure: NACK(NOT_FOUND).
- Type mismatch: NACK(BAD_ARGS).
- Success: RESPONSE(OK), return values as SimpleArgs.
- Failure: RESPONSE(ERROR) or application-specific status.

Optional introspection endpoint `0xFFFF`:

- Empty payload means start index 0; alternatively one U16 start index.
- RESPONSE(OK) contains U16 total procedure count, then BYTES containing as many consecutive descriptors as fit.
- Descriptor: `endpoint_id:u16`, `ret_tag:u8`, `argc:u8`, followed by argument type specifications if `0 < argc < 0xFF`.
- `argc=0xFF` means variadic.
- ARRAY argument spec additionally includes `elem_tag:u8` and `K:u16`; `K>0` means exactly K elements, `K=0` any length.
- Introspection support is optional; otherwise NACK(UNSUPPORTED).

### 9.2 PARAM (`srv=2`)

Parameter endpoint IDs: `0x0000–0xFFFE`; each parameter has fixed SimpleArgs type.

- Read: empty request payload; response contains one SimpleArgs value.
- Write: payload contains one SimpleArgs value.
- Read-only write: NACK(UNAUTHORIZED).
- Wrong type/out of range: NACK(BAD_ARGS).
- Successful write: RESPONSE(OK) returns effective value.

Optional introspection endpoint `0xFFFF` follows RPC pagination. Each descriptor: `endpoint_id:u16`, `type_tag:u8`, `attribute_mask:u8`; bit 0 read-only, bit 1 non-volatile. Unsupported introspection returns NACK(UNSUPPORTED).

### 9.3 DIAG (`srv=3`)

| Endpoint | Name | Request/response |
|---:|---|---|
| `0x0000` | ECHO | Return exact request payload |
| `0x0001` | STATUS | SimpleArgs: uptime ms U32, health state U8, active peer count U16 |
| `0x0002` | COUNTERS | SimpleArgs cumulative U32 counters: transmitted, received, retransmissions, suppressed duplicates, malformed/unauthenticated drops; also average time-to-ACK |
| `0x0003` | VERSION | SimpleArgs: protocol major U8, minor U8, firmware version U32, optional 4-byte build hash/commit prefix U32 |
| `0x0004` | RESET | Requires U32 magic token `0x52455354` (`"REST"`); responds OK before reboot; wrong token NACK(UNAUTHORIZED) |
| `0x8000–0xFFFE` | Application-defined | Implementation-specific |

Unsupported/unimplemented endpoint: NACK(UNSUPPORTED). Zero may represent null/N/A.

Health codes:

| Code | State |
|---:|---|
| `0x00` | BOOT |
| `0x01` | READY / OK |
| `0x02` | DEGRADED |
| `0x03` | FAULT |
| `0x04` | ESTOP |
| `0x05` | MAINTENANCE |
| `0x06–0x7F` | Reserved |
| `0x80–0xFF` | Application-specific |

### 9.4 LEASE (`srv=4`)

`endpoint_id` identifies resource; SimpleArgs payload.

- Inspect (empty payload): returns leaseholder Node ID U16 (`0xFFFF` if none), remaining duration ms U32, priority U8, fencing token U16 (0 if unleased).
- Acquire/renew/preempt: one U32 requested duration ms (`0xFFFFFFFF` = permanent). Client records local transmit time `t_req`.
- Grant duration may be clamped to configured maximum. New grant/preemption increments per-resource monotonic U16 fencing token; renewal by current holder preserves token. RESPONSE(OK) contains granted duration U32 and fencing token U16.
- Holder measures expiry from `t_req`, not response arrival. Implementations must allow a clock-drift safety margin.
- If held by another peer, reject BUSY unless requester has strictly higher effective priority; then preempt and notify evicted peer.
- Release: duration 0 from current holder; RESPONSE(OK).
- Eviction: server sends reliable LEASE REQUEST with one BOOL false to evicted holder so it can halt output.
- Expire/revoke when duration elapses or holder restarts, leaves, or times out.
- Writes/commands from non-holder or with stale fencing token must be rejected with NACK(UNAUTHORIZED).

### 9.5 OTA (`srv=5`)

- One active OTA session per node.
- Use SimpleArgs; requests should be reliable (`A=1`) and low priority (0 or 1).
- During update, node should report MAINTENANCE through DIAG if available.
- Chunking is application-level; no protocol fragmentation is required.

| Endpoint | Operation | Payload / behaviour |
|---:|---|---|
| `0x0000` | BEGIN | U32 image size, U16 requested max chunk, U32 target firmware version, BYTES digest (e.g. SHA-256 or CRC-32). Allocate staging slot; return U16 session ID + U16 accepted max chunk. Too large/storage unavailable: NACK(NO_RESOURCES); active session: NACK(BUSY). |
| `0x0001` | CHUNK | U16 session ID, U32 zero-based offset, BYTES firmware data. Writes are idempotent and contiguous. Return next expected offset U32. Unknown/expired session: NACK(NOT_FOUND). Out-of-order chunk does not advance offset; return current expected offset. |
| `0x0002` | VERIFY | U16 session ID. Verify complete image against BEGIN digest. Success marks bootable and returns OK; failure discards image and returns ERROR. |
| `0x0003` | ABORT | U16 session ID. Release staging slot, return to normal operation, return OK. |

After successful VERIFY, client may reboot through DIAG RESET or application mechanism. Use extended request timeout because flash writes may stall receiver. Accepted chunk size is bounded by `max_rx`.

## 10. SimpleArgs binary format

SimpleArgs is a flat, self-describing binary representation for RPC, PARAM, DIAG, and LEASE values. Each value begins with a 1-byte type tag followed by payload. Values in a structure are concatenated. No dynamic allocation is required for parsing.

| Tag | Type | Payload encoding |
|---:|---|---|
| `0x00` | VOID | 0 bytes |
| `0x01` | BOOL | 1 byte: `0x00` false, `0x01` true; all other values invalid |
| `0x02` | U8 | 1 byte |
| `0x03` | I8 | 1 byte, two's complement |
| `0x04` | U16 | 2 bytes |
| `0x05` | I16 | 2 bytes |
| `0x06` | U32 | 4 bytes |
| `0x07` | I32 | 4 bytes |
| `0x08` | U64 | 8 bytes |
| `0x09` | I64 | 8 bytes |
| `0x0A` | F16 | 2-byte IEEE 754 half |
| `0x0B` | F32 | 4-byte IEEE 754 single |
| `0x0C` | F64 | 8-byte IEEE 754 double |
| `0x0D` | STR | U16 byte length N, then N UTF-8 bytes; no NUL terminator or BOM |
| `0x0E` | BYTES | U16 length N, then N raw bytes |
| `0x0F` | ARRAY | U8 element tag, U16 count N, then N raw fixed-size element payloads |
| `0x10–0xFF` | Reserved | Invalid |

ARRAY restrictions:

- Element tag must be a fixed-size numeric or boolean type (`0x01–0x0C`).
- No nested arrays, VOID, STR, or BYTES elements.
- Element type tag appears once, not repeated for each element.
- Unknown/reserved tag, invalid BOOL/element tag, or length beyond enclosing payload makes the whole message malformed.

## 11. Security

Security is optional and may be compiled out. Core+Security requires SECURITY processing, policy enforcement, and at least one AEAD suite.

### 11.1 Policy and keys

Each node advertises minimum policy `sreq`:

| `sreq` | Policy | Requirement |
|---:|---|---|
| `00` | OPEN | Accept unprotected and any supported suite |
| `01` | INTEGRITY | At least checksum/integrity against accidental corruption; not attacker protection |
| `10` | AUTHENTICITY | Cryptographic authentication against spoofing/modification; plaintext allowed |
| `11` | CONFIDENTIALITY | Authenticated encryption required |

Suite registry:

| Suite | Algorithm | Tag length | Policy |
|---:|---|---:|---|
| `0x1` | CRC-32 (integrity only) | 4 B | INTEGRITY |
| `0x2` | ChaCha20-Poly1305 Auth-Only | 16 B | AUTHENTICITY |
| `0x3` | AES-128-GMAC Auth-Only | 16 B | AUTHENTICITY |
| `0x4` | ChaCha20-Poly1305 AEAD | 16 B | CONFIDENTIALITY |
| `0x5` | AES-128-GCM AEAD | 16 B | CONFIDENTIALITY |

Reserved suite IDs must not be used. Supported suites are advertised in `suites` mask. If policy, suite, or key ID is unsupported/unknown, discard following sections and SHOULD NACK(SECURITY) for unicast.

Keys are pre-shared and assigned link-unique key IDs before communication. Keys may be pair-specific or shared; shared-key authenticity proves sender is a key holder, not necessarily a specific node. Prefer scoped/private keys for critical operations.

### 11.2 Authenticated data and payload

- AAD is exactly 14 bytes: common header (8 B) + SECURITY fixed header (6 B).
- Protected payload is the contiguous bytes of all sections after SECURITY.
- CRC-32 uses IEEE 802.3 polynomial `0x04C11DB7` over the 14-byte prefix plus protected payload; `key_id` and `crypto_seq` are zero/ignored for CRC suite.
- AEAD encrypts protected payload in place and authenticates it with AAD; append 16-byte tag.
- Auth-Only leaves payload plaintext but authenticates AAD and payload; append 16-byte tag.

### 11.3 Nonce and replay protection

Nonce is 96 bits:

```text
nonce96 = send (2 B) + dest (2 B) + epoch (1 B)
          + 0x000000 (3 B) + crypto_seq (4 B)
```

- Initialise `crypto_seq` to random value with MSB cleared on boot.
- Increment for every protected transmission, including retransmissions.
- If it reaches `0xFFFFFFFF`, node should increment epoch or change PSK before further protected transmissions.
- Receiver maintains highest verified crypto sequence and at least a 32-bit sliding anti-replay window per active peer/key ID/current epoch.
- Before crypto verification, discard sequence below window (`crypto_seq + 32 <= cseqmax`) or already seen.
- Verify tag; failed verification is discarded without changing replay window or peer state.
- Only after successful verification update window and dispatch sections.

## 12. Normative UDP binding

UDP over IPv4 or IPv6 is the normative binding. Nodes on different IP versions cannot communicate directly; dual-stack attachment is treated as two links with separate identity, peer table, and leases.

### 12.1 Datagram and addressing

- One LiCoM message per UDP datagram; no additional framing.
- Default UDP port: **44454**, configurable and same for all nodes on a link.
- Send from the listening port.
- IPv6 link-local addresses include zone/interface identifier.
- Sender must compute UDP checksum.
- Discard invalid UDP checksums and zero checksum over IPv6.
- Do not send datagrams requiring IP fragmentation; IPv4 SHOULD set DF.
- Advertised `max_rx` must respect binding limits.

Maximum message sizes without IP fragmentation:

| IP version | Path MTU | Maximum LiCoM message |
|---|---:|---:|
| IPv4 | 1500 B | 1472 B (`1500 - 20 - 8`) |
| IPv6 | 1500 B | 1452 B (`1500 - 40 - 8`) |
| IPv6 | 1280 B minimum | 1232 B (`1280 - 40 - 8`) |

### 12.2 Multicast groups

Default groups:

| Purpose | IPv4 | IPv6 |
|---|---|---|
| Send to all | `239.192.0.1` | `ff12::1` |
| Topic `0xHHLL` | `239.193.0xHH.0xLL` | `ff12::2:HHLL` |

Topic address encodes 16-bit `topic_id` in low-order group-address bits, big-endian. Multicast TTL/hop limit MUST be 1. Group addresses SHOULD be configurable.

- Every node must join all-nodes group before communication.
- Subscriber must join topic group before sending SUBSCRIBE and leave after unsubscribe.
- If join fails, report to application, do not send SUBSCRIBE, and answer unicast subscription with NACK(NO_RESOURCES).
- Receivers must accept either multicast or broadcast method.
- If multicast is not forwarded, IPv4 may use limited/subnet broadcast as configured; IPv6 has no broadcast fallback.
- With broadcast fallback, publications are also broadcast and filtered by `topic_id`.

### 12.3 Priority-to-DSCP mapping

Sender SHOULD set IPv4 DSCP / IPv6 Traffic Class as follows; mapping may be configurable.

| `prio` | Name | DSCP | Decimal |
|---:|---|---|---:|
| 7 | REALTIME | EF | 46 |
| 6 | HIGHEST | AF41 | 34 |
| 5 | HIGH | AF31 | 26 |
| 4 | HIGHER | AF21 | 18 |
| 3 | NORMAL | CS0 | 0 |
| 2 | LOWER | CS0 | 0 |
| 1 | LOW | CS1 | 8 |
| 0 | LOWEST | LE | 1 |

## 13. Error and status registries

### 13.1 NACK reason codes

`reason` is meaningful only when `N=1`; for ACK it MUST be 0.

| Code | Name | Meaning |
|---:|---|---|
| `0x00` | UNSPECIFIED | Generic failure |
| `0x01` | MALFORMED | Malformed message/section or inconsistent length |
| `0x02` | BAD_SECTION | Unknown/reserved section or unknown critical extension |
| `0x03` | BAD_VALUE | Unknown/reserved enum value |
| `0x04` | UNSUPPORTED | Feature not supported/advertised absent |
| `0x05` | TOO_LARGE | Message/section exceeds receiver limit |
| `0x06` | TIMING | Timing requirement not met |
| `0x07` | SECURITY | Security policy/tag failure |
| `0x08` | NO_RESOURCES | Peer table, queue, or buffer exhausted |
| `0x09` | NOT_FOUND | Topic, endpoint, or parameter absent |
| `0x0A` | UNAUTHORIZED | Access denied |
| `0x0B` | BUSY | Node/request/resource busy |
| `0x0C` | GATEWAY | Gateway routing failure |
| `0x0D` | BAD_ARGS | Invalid RPC arguments |
| `0x0E–0x7F` | Reserved | Do not use |
| `0x80–0xFF` | Implementation-specific | Transport-level errors only |

Retry guidance from registry: permanent errors such as MALFORMED, BAD_SECTION, UNSUPPORTED, NOT_FOUND are not retried; NO_RESOURCES, BUSY, GATEWAY may succeed on retry; TIMING depends on circumstances.

### 13.2 RESPONSE status

| Code | Name | Meaning |
|---:|---|---|
| `0x00` | OK | Successful execution |
| `0x01` | ERROR | Generic failure |
| `0x02–0x7F` | Reserved | Protocol service-defined |
| `0x80–0xFF` | Application | Application-defined |

## 14. Appendix A requirement checklist

The thesis lists these requirements. “Must/Should/May” below reflects the requirement table, not a claim that every optional feature is required in every conformance profile.

| ID | Requirement | Level |
|---|---|---|
| R1 | Native Pub/Sub for process data | Must |
| R2 | Native Request/Response for commands, not topic emulation | Must |
| R3 | Direct node communication; no required broker/agent/router | Must |
| R4 | Equal protocol-level nodes | Must |
| R5 | Single-hop; gateways handle bridging | Must |
| R6 | Optional RPC service with self-describing arguments and introspection | Must |
| R7 | Optional parameter Get/Set/Inspect service | Must |
| R8 | Standard diagnostics service | Must |
| R9 | Time-bounded exclusive resource leasing with priority preemption | Must |
| R10 | Masterless dynamic discovery and deterministic hardware-ID collision resolution | Must |
| R11 | Static peer configuration alternative | Should |
| R12 | Opaque application payloads; only optional services define encodings | May |
| R13 | Unreliable datagram transport; no ordered stream requirement | Must |
| R14 | UDP/IP binding with multicast/broadcast and unicast | Must |
| R15 | Additional transports (ESP-NOW, raw Ethernet, UART, IPv6, CAN, etc.) via abstraction | May |
| R16 | Selectable best-effort or acknowledged/retransmitted delivery | Should |
| R17 | Bounded single-datagram message size and minimum payload guarantee; reject oversized messages | Must |
| R18 | Fragmentation/reassembly | May |
| R19 | Priority; avoid needless delay by lower-priority traffic | Must |
| R20 | Publication update deadline without clock synchronisation | Must |
| R21 | Request execution deadline without clock synchronisation | Must |
| R22 | Delivery deadline from timestamp | Should |
| R23 | Data validity lifespan | Should |
| R24 | Optional clock synchronisation module | May |
| R25 | TTL-based liveliness leases | Must |
| R26 | Presence notification on appearance/restart/leave/timeout | Must |
| R27 | Stable identity across restarts | Must |
| R28 | Restart epoch; challenge fallback for no-NVM nodes | Must |
| R29 | Security optional/compilable out | May |
| R30 | Transport-independent security suitable for MCUs | May |
| R31 | Symmetric-key message authentication, optional AEAD, anti-tamper/replay | May |
| R32 | Per-node access control for topics/endpoints/resources | May |
| R33 | Bounded memory via build-time configuration; no dynamic allocation after init | Must |
| R34 | No dynamic allocation at all, including init | May |
| R35 | Selective compilation without wire-format/interoperability changes | Must |
| R36 | ESP32/ESP8266 on ESP-IDF/FreeRTOS implementation | Must |
| R37 | STM32, Arduino, bare-metal support | May |
| R38 | Linux/POSIX host implementation and gateway to at least one existing environment | Must |

## 15. Implementation guidance derived directly from the specification

This section restates implementation constraints, without prescribing architecture beyond the source:

- Keep all per-link state separate: node identity, peer table, leases, sequence tracking, link addresses.
- Use fixed/bounded storage for peer tables, subscriber lists, queues, in-flight transactions, retransmission buffers, and replay windows.
- Do not assume packet ordering, delivery, or uniqueness.
- Parse and validate message/section lengths before dispatch.
- Process sections in order and preserve TIMING/EXTENSION positional scope.
- Validate reserved bits/values and enforce advertised capability limits.
- Treat epoch changes as a new peer run and invalidate state tied to the old run.
- Suppress duplicate application delivery but repeat ACKs for duplicate reliable messages.
- Keep request transaction IDs unique among in-flight requests to the same target.
- Do not send reliable broadcast messages.
- Ensure all sections batched in one message share priority and delivery class.
- Reject or report datagrams exceeding binding/receiver size limits; do not rely on IP fragmentation.
- Make optional services genuinely optional and advertise their absence.
- Keep security verification before dispatch; update anti-replay state only after successful authentication.

## 16. Source limitations and points requiring care

The source is a thesis draft, not a separately published final protocol standard. Requirements R6–R9 are marked Must in Appendix A even though their corresponding services are described as optional in the protocol architecture and capability flags. Interpret “Must” as a thesis design requirement for the specified middleware/service set, while individual constrained implementations may selectively omit modules and advertise absence.
