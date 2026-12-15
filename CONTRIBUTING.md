# Contributing to goose-mcp

This document covers architectural invariants, repository layout, and testing
workflows for `goose-mcp`.

## Architectural invariants

`goose-mcp` is a Model Context Protocol (MCP) server library written in
[Goose](https://github.com/aardappel/goose). Contributions must follow these
rules:

1. Use bounded buffers (`u8[..N]`) with explicit compile-time capacities on hot
   JSON-RPC 2.0 framing paths where sizes are statically bounded, and parse
   incoming messages from borrowed byte slices (`const u8[:]`).
2. Return explicit error status values or `(result, bool)` tuples on invalid
   JSON-RPC 2.0 frames or malformed parameters. Never panic on untrusted client
   input.
3. Write mutating APIs as free functions that take the target struct by
   reference as the first parameter so callers can chain calls with Uniform
   Function Call Syntax (UFCS).

## Prerequisites

- Goose compiler `v2026.5+` on `PATH`.
- GCC 14+ (MinGW-w64 on Windows, native GCC on Linux) or Clang 18+.
- Python 3.10+ for `tools/licensing.py`.
- `just` (optional) for running recipes from [`Justfile`](Justfile).

## Development and testing workflow

### 1. Typechecking and LIT tests

```bash
just check
just lit
```

### 2. Formatting and license headers

Format all `.goose` files and verify Apache-2.0 SPDX headers before committing:

```bash
goose format .
goose format --check .
python tools/licensing.py --check
```

If new files are missing SPDX headers, run `python tools/licensing.py --fix`.

## Coding standards

Define explicit compile-time capacity bounds where fixed limits apply:

```goose
var buffer: u8[..4096] = [];
```

## Pull request checklist

- [ ] All test suites pass `just check` and `just lit`.
- [ ] All changed `.goose` files are formatted with `goose format`.
- [ ] License header check passes (`python tools/licensing.py --check`).
- [ ] Commit messages follow Conventional Commits (`feat:`, `fix:`, `refactor:`,
  `perf:`, `style:`, `test:`, `chore:`).
