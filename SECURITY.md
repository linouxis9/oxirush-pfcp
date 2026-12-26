# Security policy

## Report a vulnerability

Use **Report a vulnerability** on the
[Security tab](https://github.com/linouxis9/oxirush-pfcp/security) of the
repository. Please do not open a public issue.

Include the crate version, the function you called and the expected and actual results.
Provide a minimal synthetic example. Never include a real key, password or subscriber
record.

These are vulnerabilities:

- a datagram that causes a panic, an endless loop or unbounded memory use
- a node that one peer can make act for another peer
- a key or a password in an error or in a `Debug` text

## What the crate does not protect from

- PFCP has no authentication and no encryption. Whoever reaches the port can send
  messages, so use a protected network or IPsec.
- A decoded message can use 196 times the memory of its octets: 13 MB for a datagram of
  64 KiB. An `Endpoint` limits its queue by this size (`Queues::incoming_octets`). If you
  keep many decoded messages, limit them too.

## Supported versions

Only the latest version on crates.io receives fixes.
