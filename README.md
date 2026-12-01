# swornmail (Rust)

Independent Rust verifier for [SwornMail](https://github.com/swornmail/spec): checks that a connecting IPv6
address belongs to a prefix one accountable domain attests. Verification only, no signing.

[![CI](https://github.com/swornmail/swornmail/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/swornmail/swornmail/actions/workflows/ci.yml) [![crates.io](https://img.shields.io/crates/v/swornmail.svg)](https://crates.io/crates/swornmail) [![docs.rs](https://img.shields.io/docsrs/swornmail)](https://docs.rs/swornmail) [![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**Status:** experimental. The `-01` wire format is frozen; the Internet-Draft is not yet
submitted to the IETF and is not a standard. There are no public deployments.

[Internet-Draft](https://github.com/swornmail/spec/blob/main/draft-kafedzhy-swornmail-01.md) · [test vectors](https://github.com/swornmail/spec/blob/main/test-vectors/v1.json) · [threat model](https://github.com/swornmail/spec/blob/main/threat-model.md) · [docs](https://swornmail.dev) · [changelog](https://github.com/swornmail/swornmail/blob/main/CHANGELOG.md)

```rust
use swornmail::{verify, KeyRecord, Outcome, PolicyRecord};

// Both DNS records are already fetched; `verify` does no I/O.
let key = KeyRecord::parse(key_txt)?;
let policy = PolicyRecord::parse(policy_txt)?;
match verify(&token, &key.public_key, &policy, source, now) {
    Ok(Outcome::Pass(v)) => println!("sworn=pass unit={}", v.observed_unit),
    // t=y, never a pass
    Ok(Outcome::ObserveOnly(_)) => println!("sworn=none policy.testing=y policy.wouldbe=pass"),
    Err(reason) => println!("not verified: {reason:?}"), // attribute nothing to anyone
}
```

Live DNS needs the staged API, which checks the policy before the key is fetched: see the
[crate docs](https://docs.rs/swornmail). So does a receiver behind NAT64 or SIIT, which must pass its
translation prefix to `parse_excluding` (see below).

## What it covers

`0.2`: token verification against the shared v1 vectors. Mode-2 tokens
(tagged `COSE_Sign1` over a CBOR payload) and operator key/policy records
are verified and parsed per `draft-kafedzhy-swornmail-01`. The staged API
runs all local checks, authorizes the signed prefix against the policy, and
only then permits key verification; signing is not implemented.
The ordinary `verify` helper requires both the key and policy; the explicitly
named `verify_signature_only` primitive exists only for frozen-vector tooling
and is not a complete protocol verdict.

`verify` returns an `Outcome`, not a `Verified`: an observe-only (`t=y`)
operator is a separate variant, so it is not possible to read a testing
deployment as `sworn=pass` without noticing. Key reputation on
`Verified::observed_unit` (the source `/64` this connection corroborated), not
on `Verified::unit` (the aggregation the operator asked for).

A receiver that reaches IPv4 clients through NAT64 or SIIT must pass its
translation prefix to `parse_excluding` (instead of `parse`): every
translated client appears inside it, so a token covering it would
otherwise pass for all of them. The one-shot `verify`, `verify_authorized`
and `verify_signature_only` helpers take no such list, so such a receiver
must use the staged flow, starting with `parse_excluding`.

A token longer than `MAX_TOKEN_LEN` (3072 octets) is malformed and is
rejected before any CBOR decoding. The longest SWORN command line carries at
most 3066 octets of token, so nothing a client can send over SMTP is
affected; the bound protects callers that take tokens from elsewhere.

This is an **independent** implementation, written from the draft rather
than ported from the Go reference implementation
([swornmail-go](https://github.com/swornmail/swornmail-go)). Both verify
against the same file, `test-vectors/v1.json` in the specification
repository, which is the cross-implementation freeze gate.

The `-01` wire format and v1 conformance vectors are frozen. Library APIs may
still change before crate v1.0, but wire changes require a new protocol
revision and vector set.

## Testing

`cargo test` resolves the vectors from `$SWORN_VECTORS`, then a sibling
`swornmail-spec` checkout, then the vendored snapshot in
`tests/testdata/v1.json`. When the sibling checkout is present, the tests
also assert that the snapshot has not drifted from it.

## Security

Report privately to security@swornmail.dev (see the spec repo's
`SECURITY.md`).

## License

Apache-2.0 (see `LICENSE`).

Maintained by Val Kafedzhy. Copyright:
see `NOTICE`.
