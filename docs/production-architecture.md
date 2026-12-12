# Orion production architecture proposal

## Status and scope

The repository contains an experimental V3 implementation, not a protocol
specification or a production-ready implementation. V3 has a new chain ID and
hash domains, rejects old V1/V2 state, archives blocks locally, and replays
that archive at startup. Each block commits to the deterministic account state
after transactions and miner reward; nodes verify the commitment while
executing the block. It tracks cumulative work and can reorganize a supplied
branch that connects within its retained 50-block window. It also has an
experimental Iroh unicast synchronization protocol that downloads and
validates the full archive from genesis, mDNS and Mainline DHT peer discovery,
and peer-to-peer multi-process integration tests. State roots are commitments,
not Merkle proofs for partial state verification. Wallet encryption uses
AES-GCM with a key derived using Argon2id and BLAKE3. No mainnet should launch
until the consensus rules are frozen, independent implementations pass shared
test vectors, and the code has undergone security review and adversarial
testing.

The current implementation is useful for local development and exercising the
wallet, transaction accounting, PoW, REST API, and iroh gossip paths. It is not
safe for real funds or for exposing the API to untrusted networks.

The original requirements combine goals that cannot all be guaranteed:

- A network with no shared directory, DNS discovery, or relay cannot connect
  arbitrary Internet peers by NodeID alone. This build disables Iroh's default
  external discovery and relay services; mDNS covers the local network and
  Mainline DHT discovery with signed UDP handshakes is best-effort. NAT and
  firewall behavior can still prevent direct connections.
- Gossip transports announcements; it does not provide authoritative chain
  synchronization, data availability, or consensus.
- Keeping only 50 full blocks is compatible with pruned operation, but not with
  independently rebuilding or auditing the entire chain state. Nodes still
  need a verifiable chain of headers and a defined trust/verification path to a
  state snapshot. The current state root does not supply a Merkle proof or
  permit validation from a snapshot alone.
- A newly written cryptocurrency cannot honestly be declared production-ready
  without a formal protocol, reviewed implementation, testing, and operational
  infrastructure.

## Recommended initial protocol

### Consensus and block validation

Specify a single deterministic account-based state machine before implementing
the network or API. A block must commit to its chain identifier, height,
previous block hash, timestamp, transaction root, state root, target, and
nonce. Domain-separate every hash by purpose and version the encoding.

Use canonical, length-delimited transaction encoding. A signed transaction
includes the chain identifier, sender public key, recipient, amount in integer
micro-ORN, nonce, memo, and transaction version. Reject overflow, malformed
encodings, invalid signatures, incorrect nonces, insufficient funds, oversized
memos, and transactions whose amount cannot cover the required burn.

Use ML-DSA-65 as specified by FIPS 204 through a maintained, audited
implementation. Pin dependency versions and publish known-answer tests for key
generation, signatures, address derivation, and serialization. Never accept a
private key in a routine transaction request.

Define the address format before launch. A full 256-bit BLAKE3 digest does not
fit a 44-character text address once a human-readable prefix and checksum are
included. Prefer a versioned, checksummed encoding with the `orn1` human-readable
prefix; do not silently truncate the digest just to meet a character count.

For PoW, define the exact header byte encoding and count leading zero bits in
the resulting digest. Difficulty must be a deterministic function of prior
headers, with bounded adjustment and specified timestamp rules (for example,
median-time-past plus a maximum future drift). Nodes compare cumulative work,
not height alone. Publish test vectors for target boundaries, retargets,
fork choice, and all invalid-block cases. A target average of ten seconds is a
goal, not a guarantee; it requires measured network-wide hashrate and a
carefully specified adjustment window.

The monetary rules can be expressed without floating point: a valid block
credits exactly 1,000,000 micro-ORN to its coinbase account. A transfer burns
1,000 micro-ORN, or 10,000 when its memo is non-empty. The burn is debited but
never credited. Specify whether the transfer amount is inclusive or additional
to the burn; the recommended rule is that the amount is delivered in full and
the sender must fund amount plus burn. Preserve account nonces even at zero
balance.

### Storage and pruned verification

Persist:

1. A versioned state snapshot containing every account balance and nonce, its
   block height, and the committed state root.
2. The most recent 50 full blocks, as an operational window rather than the
   sole source of consensus history.
3. The current experimental implementation stores the canonical full-block
   archive in `blocks.jsonl` and replays it from genesis. An Iroh sync protocol
   can fetch this archive from known peers, but it is not pruned and has no
   authenticated state root.
4. Known peer records, kept separate from consensus state.

Write snapshots and block updates atomically (temporary file, sync, rename) or
use a transactional embedded database. On startup, verify checksums, schema
versions, and state roots; fail visibly on corruption. Do not silently reset
state or accept an unauthenticated peer snapshot.

New nodes need a defined trust model: either replay from genesis, or verify a
published/checkpointed snapshot against a chain of headers and state
commitments. A peer's `state.json` is not proof by itself. Document checkpoint
signing, key rotation, and the consequences of trusting checkpoints.

### P2P connectivity and synchronization

Use direct-only Iroh transports and gossip for best-effort announcements of
blocks, transactions, and heartbeats. No relay service, DNS directory, fixed
NodeID, peer address, or bootstrap server is configured in the source.
Operators may provide peer NodeIDs with `--peer`; the LAN mDNS service resolves
those identities to direct IPv4 addresses. Automatic local discovery can be
restricted with `--manual-peers-only`. mDNS is not Internet-wide discovery,
and direct connections can fail across NATs or firewalls. Peer heartbeats
remain untrusted hints; a downloaded peer list never establishes correctness.

The experimental implementation separates synchronization from gossip: it
fetches bounded pages of blocks from genesis, validates each block and state
transition locally, then replaces the archive only when the verified
cumulative work is strictly greater. Gossip heartbeats can trigger a sync, but
they are untrusted hints. The `tests/multi_node.rs` integration suite launches
separate node processes and covers competing forks, transitive peer sync, and
rejection of a corrupt peer response. These tests are not a substitute for
multi-node fault, partition, or adversarial testing. Handle partitions, stale peers,
reorganizations, duplicate messages, and resource limits before production.
The operator must be able to run a node without relying on a single bootstrap
operator.

With relays disabled, the node requires direct reachability; NAT traversal and
zero-port-forwarding connectivity are not provided by this build.

### Mining and external work

The local miner should use a bounded worker pool, stop/restart work when the
tip or target changes, and report measured hashes per second. It must not
promise zero power cost or reliable performance on every MCU. Hardware limits,
thermal behavior, and network latency make an ESP32 an optional constrained
worker, not a universally useful miner.

External work is issued as an expiring job bound to the chain ID, height,
parent hash, transaction root, target, timestamp constraints, and job ID.
Submission validates all those fields, rejects stale/replayed work, verifies
the PoW, and runs full block validation before committing or relaying it.
Expose this endpoint only on an explicitly configured interface; a public
unauthenticated submit endpoint needs strict rate, size, and resource limits.

### Wallet, API, and SDK

The default HTTP API binds to loopback only. Disable permissive CORS. Use
request size limits, input validation, explicit error responses, and
rate-limiting where appropriate. Remote access should require authenticated,
encrypted transport configured by the operator.

Generate a wallet with OS-backed cryptographic randomness. Store private keys
encrypted at rest with a password-based KDF and an authenticated encryption
scheme. Do not put secret keys in command-line arguments, logs, or plaintext
JSON request bodies. Keep the node process and wallet signer separable so a
node compromise does not automatically expose spending keys.

Define stable JSON schemas and API versioning for wallet creation, balances,
transaction submission, status, peers, feed, and mining jobs. The JavaScript
SDK should be a thin client of those schemas, with no embedded signing secrets
or assumptions that a request succeeded merely because it returned HTTP 200.

### Release gates

Before any real-funds launch:

- Freeze and publish the protocol, serialization rules, genesis parameters,
  allocation/reward rules, and upgrade process.
- Add unit, property, fuzz, and integration tests for signatures, encodings,
  transaction accounting, state roots, PoW boundaries, retargeting,
  synchronization, pruning, and reorganization handling.
- Run multi-node partition/restart/resource-exhaustion simulations and verify
  independent nodes converge on the same state.
- Obtain independent cryptographic and consensus reviews; resolve findings and
  publish a reproducible build and software bill of materials.
- Operate diverse bootstrap/relay infrastructure and document incident
  response, backups, key custody, and protocol upgrade coordination.
- Do not market the software as audited, bug-free, cost-free, or production
  ready until those claims are independently substantiated.

## Decisions required before implementation

The project owners must approve the following protocol-level choices:

- Exact genesis block, initial peer/discovery policy, and checkpoint trust
  model.
- Canonical transaction and block encodings, state-root algorithm, and
  chain-upgrade/version rules.
- Timestamp bounds, difficulty adjustment window, retarget limits, and fork
  choice tie-breaker.
- Whether a transfer amount is net of or inclusive of the burn (this proposal
  recommends net delivery plus a separately funded burn).
- Wallet backup/recovery UX and whether signing runs in a separate process.
- Minimum supported operating systems and the hardware/resource policy for
  mining and relaying.
