# Benchmarks of oxirush-pfcp

A package of its own, which the published crate does not have. `measure` runs one
workload on one message, ROUNDS times, and prints the time of a round; with the feature
`heap`, it counts the allocations of one round with dhat.

```sh
cargo build --release --features tree,node   # measure, with the workloads of the trees and of a node
taskset -c 1 target/release/measure decode ser-16 100000
cargo build --release --features heap,tree,node   # measure, counting the allocations of a round
target/release/measure decode ser-16 1
```

## The messages

- `heartbeat`: a Heartbeat Request with a Source IP Address, 41 octets.
- `ser-4` and `ser-16`: Session Establishment Requests the size of those of a lab:
  4 or 16 PDRs, as many FARs, half as many URRs and a QER, with the SMF's Node ID as an
  FQDN; 820 and 2,824 octets.
- `go-pfcp-ser`: the Session Establishment Request "Multiple IEs" of go-pfcp's tests,
  2,110 octets, with `PFCP_VECTORS` naming the file of go-pfcp's vectors
  (`tests/go-pfcp-vectors.py`).
- `captures`: the 213 messages of the lab runs, each once a round, with
  `PFCP_CAPTURES=tests/captures/messages.tsv`.

## The workloads

| Workload | What it does |
|---|---|
| `frame` | The IEs walked as slices (`framing`), without decoding |
| `decode` | `Message::decode` |
| `read` | `decode`, then each value that a program takes from the message read |
| `owned` | `Message::decode_owned`: a message decoded to keep, which borrows nothing |
| `keep` | `decode`, then `into_owned()` |
| `clone` | `clone()` of a decoded message made owned |
| `node` | `Node::handle_datagram` of a UPF that takes the message as a request of a new sequence number, then its event, with the feature `node`: `ser-4` and `ser-16`; with `heap`, the allocations of the second request that the UPF takes |
| `encode` | `Message::encode` of a decoded message |
| `encode_into` | `Message::encode_into` of a decoded message, into a buffer that is cleared and used again |
| `check` | `Message::check` of a decoded message |
| `to_tree`, `from_tree` | The tree of a decoded message, and the message of its tree |

`compare/go-pfcp/` runs `decode`, `read` and `encode` with go-pfcp v0.0.24: `decode` is
`message.Parse`, which leaves each IE as octets until a value is asked; `read` is
`message.Parse`, then the same values through go-pfcp's accessors, the IEs of each
grouped IE taken once; `encode` is `MarshalTo` of the parsed message. It prints the
allocations that the Go runtime counts for a round.

```sh
cd compare/go-pfcp && go build -o go-pfcp . && cd ../..
taskset -c 1 compare/go-pfcp/go-pfcp read 100000 HEX
```

## At 4a06bbe

The time of a round and the allocations of a round, taken on 2026-12-19 at 4a06bbe
with Rust 1.100.0 and Go 1.27.4, on core 2 of an Intel Xeon E5-2680 v4 (Broadwell,
2.4 GHz; a KVM guest bound to NUMA node 0; Linux 7.0): `measure` of the features
`tree,node` for the times, of `heap,tree` for the allocations, and go-pfcp of the same
octets. Every cell ran once a round, for about half a second, in turns with the others,
ten rounds: a time is the median of the ten. The ten runs of 47 of the 65 cells were
within 15 % of each other, and those of the others within 44 % (`encode` of
go-pfcp-ser); for every cell that go-pfcp has, its ten times and this crate's do not
overlap. The allocations are exact. A cell is the time of a round, then its
allocations.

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

`clone()` of an owned message takes 0.06 µs for the heartbeat, 3.4 µs for ser-4,
12.0 µs for ser-16 and 3.8 µs for go-pfcp-ser, with the allocations of `owned`.
`encode_into` takes 0.05 µs, 2.1 µs, 6.8 µs and 4.9 µs, and allocates nothing.

`Node::handle_datagram` of a UPF that takes the message as a request of a new sequence
number, then its event:

| Message | e4ddce2 | d88d8ce | 638da90 | 583d295 |
|---|---|---|---|---|
| ser-4 | 7.57 µs, 32 | 6.43 µs, 18 | 5.70 µs, 18 | 6.12 µs, 18 |
| ser-16 | 23.5 µs, 80 | 19.2 µs, 30 | 15.8 µs, 30 | 17.2 µs, 30 |

Medians of ten rounds of the four, in turns, on 2026-12-20, and the allocations of
`measure` with `heap` and `node` (e4ddce2 with the same workload). e4ddce2 is the last
commit before the borrowed decode. At d88d8ce the node hashed a kept request one octet at
a time, as e4ddce2 did. From 4a06bbe it hashes eight octets at a time. 638da90 mixed
each word by a multiply and a fold of the high half, and requests that differ in three
high bits had one digest. 583d295 mixes each word with the finalizer of MurmurHash3, and
no two requests of 48 octets that differ in two or three bits have one digest.

The times of 583d295 ranged from 5.86 µs to 6.50 µs for ser-4 and from 17.0 µs to
17.8 µs for ser-16. Against e4ddce2 (6.85 µs to 8.27 µs, 22.1 µs to 24.8 µs) and, for
ser-16, against d88d8ce (18.5 µs to 20.3 µs), the ranges do not overlap. For ser-4,
d88d8ce ranged from 6.32 µs to 7.06 µs, and 638da90 from 5.39 µs to 6.14 µs for ser-4
and from 15.4 µs to 17.4 µs for ser-16: each overlaps 583d295, which these rounds do not
tell apart from either.

e4ddce2 ran in two sets of rounds on the same core, other than those of 4a06bbe. The
heartbeat is slower at 4a06bbe:

| Workload, heartbeat | 4a06bbe | e4ddce2, first rounds | e4ddce2, second rounds |
|---|---|---|---|
| `decode` | 99 ns (98–104 ns) | 92 ns (90–102 ns) | 92 ns (90–94 ns) |
| `decode`, then read | 102 ns (98–110 ns) | 92 ns (90–97 ns) | 92 ns (89–106 ns) |

Each figure of 4a06bbe is apart from the range of one set and overlaps the other.
`decode_owned` of the heartbeat takes 88 ns (86–92 ns). An inference, not measured: a
heartbeat holds no octets, so its borrowed and its owned decode do the same work, and the
gap between them and against e4ddce2 is likely the layout and inlining of the code, not
work that the decode adds. In three runs of `perf stat` each on the same core, the
heartbeat at 4a06bbe takes fewer instructions than at e4ddce2: 709 against 749 for
`decode`, and 723 against 763 for `decode` then read.
Every other `decode` and `decode`, then read, is faster than at e4ddce2: 13.5 µs in
place of 16.2 µs for ser-16.

Decoding allocates the box of the message, each row that is a list of grouped IEs or of
values that borrow octets, a list of other values from its second value, and each
grouped IE that its row boxes. It borrows each octet string from the octets that it
decodes.
`encode` allocates once, as it computes the length first, and `check` allocates 12 times
for a message without a deviation that keeps no IE as octets (none for the heartbeat):
one that keeps some, as go-pfcp's does, is read again from its octets, an `encode` and a
`decode` that its check counts, and has deviations, whose paths it writes.
