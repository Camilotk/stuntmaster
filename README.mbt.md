# Camilotk/stuntmaster

stuntmaster is a production-oriented STUN library for MoonBit.

## Scope

The library implements RFC 8489 STUN. Planned optional capabilities cover RFC
5769 test vectors, RFC 5780 NAT behavior discovery, and RFC 7983 packet
multiplexing.

## Status

Version 0.1.0 provides the pure RFC 8489 wire model, fixed-header codec, generic
attribute framing, and generic message codec. Authentication and networking are
not included in this release.

## Development

```sh
moon fmt
moon fmt --check
moon check --deny-warn
moon test --deny-warn
```

See `DEVELOPMENT.md` for the audited MoonBit workflow and `DEPENDENCIES.md` for
dependency decisions.
