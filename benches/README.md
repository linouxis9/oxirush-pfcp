# Benchmarks of oxirush-pfcp

`measure` runs a workload on a message, and prints the time of a round. With the feature `heap`,
it prints the allocations of one round instead.

Both builds prepare the input before the first measured round.
`encode_into` starts with room for a complete message and
clears the buffer between rounds. `node` takes one request before measurement.
Run the commands in `benches/`.

```sh
# Times: 100,000 rounds of a decode, on one core
cargo build --release --features tree,node
taskset -c 1 target/release/measure decode ser-16 100000

# Allocations of one round
cargo build --release --features heap,tree,node
target/release/measure decode ser-16 1
```

## Messages

| Message | Content | Octets |
|---|---|---|
| `heartbeat` | A Heartbeat Request with a Source IP Address | 41 |
| `sxa` | An SGW-C request with a separate tunnel on each side | 146 |
| `sxb` | A PGW-C request with an access tunnel and the phone's IPv4 address | 158 |
| `ser-4` | A Session Establishment Request with 4 PDRs, 4 FARs, 2 URRs and a QER | 820 |
| `ser-16` | The same with 16 PDRs, 16 FARs, 8 URRs and a QER | 2,824 |
| `go-pfcp-ser` | "Multiple IEs", a Session Establishment Request of the tests of go-pfcp | 2,110 |
| `captures` | The 213 messages of the lab captures, each once in a round | |

Two messages need a file:

- `go-pfcp-ser`: set `PFCP_VECTORS` to the output of `../tests/go-pfcp-vectors.py`.
- `captures`: set `PFCP_CAPTURES=../tests/captures/messages.tsv`.

## Workloads

| Workload | What it does |
|---|---|
| `frame` | Reads the IEs as slices (`framing`), without decoding |
| `decode` | `Message::decode` |
| `read` | Decodes and reads selected numeric fields, including IPv4 addresses and rule IDs |
| `owned` | `Message::decode_owned` |
| `keep` | `decode`, then `into_owned()` |
| `clone` | `clone()` of an `OwnedMessage` |
| `node` | Delivers a new establishment to a UP function, reads its event and forgets the request |
| `apply`, `apply_partial` | Updates `SessionRules` for a full or partial acceptance of `ser-4` or `ser-16` |
| `encode` | `Message::encode` |
| `encode_into` | `Message::encode_into` a buffer that is used again |
| `check` | `Message::check` |
| `to_tree`, `from_tree` | A message to its tree, and back |

## Comparison with go-pfcp

The Go program uses go-pfcp v0.0.24. Check that the selected fields and the
encoded bytes agree before timing the two programs.

| Workload | go-pfcp |
|---|---|
| `decode` | `message.Parse`. It keeps each IE as octets until you ask for its value |
| `read` | Parses and reads the selected fields through the IE accessors. Any accessor error stops the run |
| `encode` | `MarshalTo` with a new output buffer |
| `encode_into` | `MarshalTo` with a reused output buffer |

It prints the allocations that the Go runtime counts in a round.

```sh
set -eu
go build -C compare/go-pfcp -o go-pfcp .
cargo build --release --features tree,node
rust=target/release/measure
go=compare/go-pfcp/go-pfcp
for shape in heartbeat sxa sxb ser-4 ser-16; do
    hex=$("$rust" hex "$shape" 1)
    expected=$("$rust" verify "$shape" 1)
    actual=$("$go" verify 1 "$hex")
    test -n "$expected"
    test "$actual" = "$expected"
    "$rust" read "$shape" 10000
    "$go" read 10000 "$hex"
done
```

The `verify` command checks a byte-for-byte round trip and prints each field name,
rule index and numeric value. It runs outside the timing loop. A decode alone
does different work in the two libraries.

## Replace an association under load

`churn` uses an in-memory CP node. Each cycle releases and restores one association.
A different peer has 16 modifications outstanding. Their replies arrive in reverse order.
One reply is lost. After one simulated T1 the program checks the retransmission byte for byte.

The arguments are the peer count, sessions per peer (at least 16) and cycles. Each
completed cycle must preserve all sessions and finish all 16 outstanding requests.

```sh
cargo build --release --features tree,node
target/release/churn 64 16 1000
target/release/churn 64 1024 1000
target/release/churn 1024 64 1000
cargo build --release --features heap,tree,node
target/release/churn 64 1024 10
```

The timing build reports requests per second and p50 and p99 cycle times. These
measure local work without a socket. The heap build counts allocations and reports
retained bytes. Both builds report offers, completions, retransmissions, evictions and refusals.

## Historical results

These are measurements of `4a06bbe` for the codec and `583d295` for the node.
The old `read` programs consumed different fields. Their figures describe those
runs and cannot compare the two implementations.

Each cell shows a time and an allocation count. The time is the median of ten
runs, alternating between the libraries.

| Message | | `frame` | `decode` | `read` | `owned` | `keep` | `encode` | `check` | `to_tree` | `from_tree` |
|---|---|---|---|---|---|---|---|---|---|---|
| heartbeat | this crate | 0.07 µs, 0 | 0.10 µs, 1 | 0.10 µs, 1 | 0.09 µs, 1 | 0.12 µs, 2 | 0.07 µs, 1 | 0.16 µs, 0 | 0.60 µs, 7 | 1.1 µs, 15 |
| | go-pfcp |  | 0.40 µs, 5 | 0.40 µs, 5 |  |  | 0.47 µs, 2 |  |  |  |
| ser-4 | this crate | 2.1 µs, 0 | 4.1 µs, 7 | 4.2 µs, 7 | 4.2 µs, 10 | 6.9 µs, 11 | 2.2 µs, 1 | 9.8 µs, 12 | 14.1 µs, 113 | 62.4 µs, 292 |
| | go-pfcp |  | 18.2 µs, 128 | 41.7 µs, 292 |  |  | 25.1 µs, 2 |  |  |  |
| ser-16 | this crate | 7.5 µs, 0 | 13.5 µs, 13 | 14.1 µs, 13 | 13.3 µs, 22 | 23.5 µs, 23 | 6.9 µs, 1 | 30.3 µs, 12 | 49.4 µs, 364 | 191 µs, 1,005 |
| | go-pfcp |  | 68.1 µs, 441 | 152 µs, 1,043 |  |  | 91.0 µs, 2 |  |  |  |
| go-pfcp-ser | this crate | 4.5 µs, 0 | 8.0 µs, 38 | 7.8 µs, 38 | 8.0 µs, 42 | 12.8 µs, 52 | 5.4 µs, 1 | 110 µs, 339 | 52.3 µs, 352 | 177 µs, 681 |
| | go-pfcp |  | 44.1 µs, 261 | 79.5 µs, 526 |  |  | 58.8 µs, 2 |  |  |  |
| captures | this crate | 47.9 µs, 0 | 117 µs, 405 | 119 µs, 405 | 122 µs, 415 | 216 µs, 648 |  |  |  |  |

`Message::encode_into` and `clone()` of an `OwnedMessage`:

| Message | `encode_into` | `clone` |
|---|---|---|
| heartbeat | 0.05 µs, 0 | 0.06 µs, 1 |
| ser-4 | 2.1 µs, 0 | 3.4 µs, 10 |
| ser-16 | 6.8 µs, 0 | 12.0 µs, 22 |
| go-pfcp-ser | 4.9 µs, 0 | 3.8 µs, 42 |

`Node::handle_datagram` with a new request, and then its event:

| Message | `node` |
|---|---|
| ser-4 | 6.1 µs, 18 |
| ser-16 | 17.2 µs, 30 |

How far to trust the times:

- The ten rounds of most cells are within 15 % of each other. The worst cell is `encode` of
  `go-pfcp-ser`, with 44 %.
- The rounds of the two libraries never overlap.
- The Rust allocator and Go runtime counted allocations separately.

The `check` of `go-pfcp-ser` takes longer than the others. That message has IEs that the crate keeps
as octets, which `check` decodes again, and it has deviations.

### Conditions

| | |
|---|---|
| This crate | 4a06bbe, on 2026-12-19. The `node` workload: 583d295, on 2026-12-20 |
| go-pfcp | v0.0.24 |
| Compilers | Rust 1.100.0, Go 1.27.4 |
| CPU | One core of an Intel Xeon E5-2680 v4 at 2.4 GHz, in a KVM guest |
| System | Linux 7.0 |
