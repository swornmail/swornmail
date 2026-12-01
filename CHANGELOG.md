# Changelog

Releases are on [crates.io](https://crates.io/crates/swornmail). The `-01` wire format is frozen.

## Later 0.2.x

Later 0.2.x releases changed token and record acceptance further: see the
[spec changelog](https://github.com/swornmail/spec/blob/main/CHANGELOG.md).

## 0.2.0

`0.2` is a breaking API change from `0.1`: `verify` takes a policy record,
returns `Outcome`, and `Verified` carries the observed unit.

It also tightens which *records* parse, within the same `-01` wire format.
Token bytes are unchanged and every pre-existing conformance vector still
passes byte-identically, but three record shapes `0.1` accepted are now
malformed: a policy `u=` coarser than any prefix in the same record, a `rua=`
outside a conservative ASCII `mailto:<dot-atom>@<domain>`, and any octet
outside printable US-ASCII anywhere in a record. Each closed a way for two
conforming verifiers to read one record differently — the last of those was
a measured three-way disagreement between this crate, the Go reference and
the rspamd module over what counts as whitespace.
