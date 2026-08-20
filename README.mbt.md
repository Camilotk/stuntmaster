# Camilotk/stuntmaster

stuntmaster is a production-oriented STUN library for MoonBit.

## Scope

The library implements RFC 8489 STUN. Planned optional capabilities cover RFC
5769 test vectors, RFC 5780 NAT behavior discovery, and RFC 7983 packet
multiplexing.

## Status

Initial module bootstrap. No STUN protocol API is available yet.

## Development

```sh
moon fmt
moon fmt --check
moon check --deny-warn
moon test --deny-warn
```

See `DEVELOPMENT.md` for the audited MoonBit workflow and `DEPENDENCIES.md` for
dependency decisions.
