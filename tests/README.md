# The tests of oxirush-pfcp

```sh
cargo test --all-features
```

| Test | What it checks |
|---|---|
| `spec` | The messages, IEs, tables, flags and values of the crate against the text of TS 29.244 |
| `captures` | 213 messages that Open5GS and free5GC sent |
| `check` | The deviations that `check()` finds, with their clause and their Cause |
| `codec` | Encoding, decoding, trees and paths |
| `node` | The procedures of clause 6: one test for each requirement in `spec/requirements.tsv` |
| `names` | A program needs no other crate to decode a message and keep its values |
| `endpoint` | Two endpoints on the loopback, with full queues, timeouts and dropped requests |
| `allocation` | The memory that a decoded message and a rejected message use |
| `go_pfcp` | The crate against go-pfcp. It runs each week, see [below](#comparison-with-go-pfcp) |
| `wireshark` | The crate against Wireshark. It runs each week, see [below](#comparison-with-wireshark) |

Every message of `captures` decodes, and encodes to the same octets. Its tree reads back as
the same message. The test also checks it with its context: 100 responses with their request,
187 messages with the features of their association, and 104 messages with the rules of their
session.

## The specification

`spec/extract.py` reads the tables and figures of TS 29.244 V19.6.0 and writes the files of
`spec/`. It checks the document by its SHA-256, and `--fetch` downloads it from the 3GPP archive.
CI writes the files again and fails if they differ.

Some files are written by hand, as they need a decision:

| File | Content |
|---|---|
| `errata.tsv` | Mistakes in the document, and what the crate does instead |
| `fields.tsv` | Fields that have another name in the crate than in the figure |
| `requirements.tsv` | The requirements of clause 6: the test for each, or why it is up to the application |
| `flag-rules.tsv` | The sentences of clause 8.2 about flags, with the rule of `check()` for each |
| `range-rules.tsv` | The sentences of clause 8.2 that limit a value, with the rule of `check()` for each |

`spec/mutations.tsv` lists changes to the crate that the test `spec` must notice. This command
makes each of them in a copy of the crate, and runs the test:

```sh
python3 tests/spec/mutate.py
```

## The captures

`captures/messages.tsv` has the messages of seven runs in a lab, from 2026-10-31:

| Runs | Peer | Interface |
|---|---|---|
| 5GS lifecycle, handover, restart of the UPF | Open5GS 157f611a (SMF and UPF) | N4 |
| EPS lifecycle, handover | Open5GS 157f611a (SGW-C and SGW-U; SMF and UPF as PGW-C and PGW-U) | Sxa, Sxb |
| 5GS lifecycle, handover | free5GC 3b34a08e (SMF and go-upf) | N4 |

## The messages of a fuzz target

`check()` must find the same before and after a message is encoded and decoded. To test this with
the corpus of the fuzz target `decode`, `tree` or `check`, first run the target. This makes
`fuzz/corpus/`. Then run the test:

```sh
PFCP_CORPUS=fuzz/corpus/decode cargo test --release --all-features --test captures -- --ignored
```

## The vectors of go-pfcp

The 41 vectors of the message tests of go-pfcp are not in this repository. This gets and tests
them:

```sh
python3 tests/go-pfcp-vectors.py "$(go mod download -json github.com/wmnsk/go-pfcp@v0.0.24 | jq -r .Dir)" /tmp/vectors.tsv
PFCP_VECTORS=/tmp/vectors.tsv cargo test --all-features --test codec other_vectors -- --ignored --nocapture
```

`go-pfcp-deviations.tsv` lists the deviations that `check()` finds in them.

## Comparison with go-pfcp

The test `go_pfcp` reads the same messages with the crate and with go-pfcp v0.0.24, and compares
the IEs and the values. Each known difference is a row of `go-pfcp-differences.tsv`, with its
clause and the side that is right. Any other difference fails the test. Leave out
`fuzz/corpus/decode` if you do not have it.

```sh
python3 tests/go-pfcp-vectors.py "$(go mod download -json github.com/wmnsk/go-pfcp@v0.0.24 | jq -r .Dir)" /tmp/vectors.tsv
python3 tests/go-pfcp/corpus.py /tmp/corpus.tsv fuzz/seeds/messages /tmp/vectors.tsv fuzz/corpus/decode
(cd tests/go-pfcp && go build -o /tmp/go-pfcp .) && /tmp/go-pfcp < /tmp/corpus.tsv > /tmp/readings.jsonl
PFCP_GO_CORPUS=/tmp/corpus.tsv PFCP_GO_READINGS=/tmp/readings.jsonl \
    cargo test --release --all-features --test go_pfcp -- --ignored --nocapture
```

`go-pfcp/accessors.py` writes `go-pfcp/accessors.go` from the sources of go-pfcp.

## Comparison with Wireshark

`wireshark/compare.py` compares how the crate and tshark 4.6.4 read the same messages: the
header, the IEs, and the 437 fields in `wireshark/mapping.tsv`. Each known difference is a row of
`wireshark/known.tsv`, with its clause and the side that is right. Any other difference fails the
run. Leave out `fuzz/corpus/decode` if you do not have it.

```sh
python3 tests/go-pfcp/corpus.py /tmp/corpus.tsv fuzz/seeds/messages /tmp/vectors.tsv fuzz/corpus/decode
PFCP_WIRESHARK_CORPUS=/tmp/corpus.tsv PFCP_WIRESHARK_CRATE=/tmp/crate.jsonl \
    cargo test --release --all-features --test wireshark -- --ignored
python3 -I tests/wireshark/compare.py --corpus /tmp/corpus.tsv --crate /tmp/crate.jsonl \
    --mapping tests/wireshark/mapping.tsv --known tests/wireshark/known.tsv --output /tmp/wireshark
```

The file `coverage.tsv` in the output says how each field was compared.

## What the crate finds in others

All of these are differences from TS 29.244 V19.6.0, in the versions named here.

### Open5GS 157f611a

The test `captures` expects these:

- The SMF sends a Create BAR on Sxb, but Table 7.5.2.1-1 has it only on Sxa and N4
  (`smf_n4_build_session_establishment_request()`).
- After a restart of the UPF, the SMF restores a session with the old SEID of the UPF in the
  header. The SEID must be 0 (§7.2.2.4.2, `smf_5gc_pfcp_send_session_establishment_request()`).
- A usage report has no Start Time, unless the URR has ISTM. Tables 7.5.5.2-1, 7.5.7.2-1 and
  7.5.8.3-1 require it (`upf_n4_handle_create_urr()`).
- The APN/DNN has no Operator Identifier: `internet` instead of `internet.mnc070.mcc999.gprs`
  (§8.2.117).

### free5GC 3b34a08e

The test `captures` expects this one in seven messages:

- Every Update Forwarding Parameters has a PFCPSMReq-Flags IE, also if no flag is set
  (Table 7.5.4.3-2, `farToUpdateFAR()` of the SMF).

### The vectors of go-pfcp v0.0.24

Wrong format of an IE:

- UE IP address Pool Identity has a length of one octet instead of two (§8.2.128).
- SMF Set ID has no spare octet before the FQDN (§8.2.131).
- IE 198 is a TSN Bridge ID with a MAC address. It is the 5GS User Plane Node ID, with eight
  octets (§8.2.143).

Wrong values:

- Spare bits that are 1: in Usage Report Trigger, QER Control Indications, Outer Header Removal,
  Downlink Data Service Information, SDF Filter and Reporting Frequency.
- Additional Usage Reports Information has AURI and a number, which must then be 0 (§8.2.91).
- Access Type 3 is spare (Table 8.2.153-1).
- The Flow Description `aaaaaaaa` is not an IPFilterRule (§8.2.5, §8.2.61).
- Both accesses of a Create MAR have the same Priority (Table 7.5.2.8-2, NOTE 2).
- The UPF Instance ID is not a UUID of version 4 (§8.2.175).
- The mask of a Transport Level Marking is not 0xFC (§8.2.12).
- The APN/DNN `some.apn.example` has no Operator Identifier (§8.2.117).
- QoS Monitoring Measurement has PLMF together with packet delays (§8.2.171).

Missing IEs, or IEs that must not be there:

- PDIs with a Traffic Endpoint ID also have an F-TEID, a Network Instance and a UE IP address
  (Table 7.5.2.2-2).
- An SDF Filter is beside an Ethernet Packet Filter (Table 7.5.2.2-2, NOTE 3).
- GTP-U Path QoS Control Information with periodic reports has no Measurement Period
  (Table 7.4.4.1.3-1).
- An Association Setup Response with MPAS has no SMF Set ID (Table 7.4.4.2-1).
- A TSC Management Information has a container but no NW-TT Port Number (Tables 7.5.4.18-1 and
  7.5.8.5-1).
- Several IEs are not in the table of their grouped IE, for example a Measurement Method in GTP-U
  Path QoS Control Information, and IE 116.
- Two Session Establishment Requests and a Heartbeat Request lack mandatory IEs.

Wrong use of a message:

- Session Establishment Requests have a SEID other than 0 in the header (§7.2.2.4.2).
- Session Report Requests have an Old CP F-SEID, but no SEID of 0 (Table 7.5.8.1-1).
- Session Modification Requests create, update and remove the same rule (§6.3.3.2).

### The code of go-pfcp v0.0.24

- `ParseHeader` does not use the Message Length (§7.2.2.1, §7.6.3). Bundled messages are read as
  one (§6.5).
- `ie.UnmarshalBinary` accepts an IE that ends after its header, whatever its Length (§7.6.7).
- MAC Addresses Detected and Removed: it reads one address too many, and one octet for the lengths
  of the C-TAG and S-TAG (§8.2.103, §8.2.104).
- Outer Header Creation: it reads the C-TAG and S-TAG flags from the wrong bits (Table 8.2.56-1).
- IE 116 is read as the User Plane IP Resource Information of Release 15.
- User Plane Node ID is written with six octets instead of eight (§8.2.143).
- The PMF ports are read without a PMF address (§8.2.159).
- Values that run past their octets are read without an error: Multiplier, Flow Information,
  Forwarding Policy, FQ-CSID, Dropped DL Traffic Threshold and Packet Rate.

### tshark 4.6.4

- PDUSM of QER Indications and N6JMI of Traffic Parameter Measurement Indication are read from the
  bit of another flag.
- A GBR longer than its fixed length is reported as wrongly encoded.
- A Downlink Data Service Information with only QFII is reported as malformed.
- A label is shown only up to its first zero octet.
- Bit 14/2 of UP Function Features is "ULM N4" instead of UN6DM.
- An IE whose Length is past the end of its scope is read without an error.
- IE type 170, the MAR ID, has the name "Unknown".
