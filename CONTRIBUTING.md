# Contributing to oxirush-pfcp

## Pull requests

Add a test for what you change. Sign off your commits with `git commit -s`: this
means that you agree to the
[Developer Certificate of Origin](https://developercertificate.org/).

## Tests

```sh
cargo test --all-features
```

[`tests/README.md`](tests/README.md) describes the tests.

## Fuzzing

```sh
cargo install cargo-fuzz
cargo run --example fuzz_dictionary > fuzz/pfcp.dict
cargo +nightly fuzz run tree -- -max_total_time=60 -dict=fuzz/pfcp.dict
```

| Target | Tests |
|--------|-------|
| `decode` | Messages and datagrams from any octets |
| `owned` | `decode_owned` against `decode` |
| `check` | The paths and the Causes of the deviations |
| `tree` | Trees of messages, and messages from them |
| `paths` | `paths::select` and `paths::set` with any path |
| `edit` | Messages from trees with edited values |
| `node` | An SMF set and a UPF, with any datagrams and calls |
| `endpoint` | Two endpoints on the loopback |

CI runs each target for a minute on every push, and for longer on most days.

## Benchmarks

See [`benches/README.md`](benches/README.md).
