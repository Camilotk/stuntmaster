# Development Workflow

## Toolchain

Audited 2026-08-20 with Moon `0.1.20260819`, MoonC `0.10.9+6e6c44045`, and MoonRun `0.1.20260819`.

The toolchain is installed in `~/.moon/bin`. Add it to `PATH` before invoking `moon` or its companion tools:

```sh
export PATH="$HOME/.moon/bin:$PATH"
```

`moon ide` delegates to the `moon-ide` executable and fails unless that directory is on `PATH`.

## Module Files

Use `moon.mod` for module metadata and `moon.pkg` for package metadata. The module pins its cryptographic and checksum providers in `moon.mod`; inspect the resolved graph with `moon tree`.

Use `moon new [--user <user>] [--name <name>] <path>` to create a module. The installed CLI does not support `--dry-run` for `moon new`.

## Commands

Use `moon add [--upgrade] [--no-update] <module>` to add a registry dependency. Inspect the resulting dependency graph with `moon tree`.

Use `moon test [--deny-warn] [--enable-coverage] [--target <target>] [path ...]` for tests. Use `moon bench` with the same target, warning, package, and path selection options for benchmarks.

Use `moon info` to generate `pkg.generated.mbti` for each selected package. It selects the module or workspace preferred backend, defaulting to `wasm`; use `moon info --target <target>` to inspect backend-specific interfaces without changing the canonical generated interface.

Use `moon package --list` to inspect package contents. Run `moon publish --dry-run` before `moon publish`; frozen publication cannot install dependencies while validating the extracted archive in this toolchain.

Use `moon ide doc <symbol>` for locally resolvable symbol documentation. `moon doc <symbol>` supports the same lookup only as a deprecated compatibility form.

## Required Verification

Run these commands for each coherent change:

```sh
moon fmt
moon fmt --check
moon check --deny-warn
moon test --deny-warn
```
