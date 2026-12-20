# Architecture

`goose-mcp` keeps two existing public packages (`mcp.goose` and `mcp_http.goose`)
unchanged and adds a pure, caller-owned vertical slice under `core_v2/`
(`namespace mcp_v2`).

Standard protocol terms stay unchanged: MCP, JSON-RPC, SSE, HTTP, Streamable
HTTP, RFC 9728, Bearer, Origin, Last-Event-ID, URI Template, and CSPRNG.

## Internal glossary (`core_v2/`)

- **Kernel State** (`McpKernelState`): caller-owned session, task, rate-limit,
  inflight, and replay ledger with zero module globals and zero heap growth.
- **Wire Envelope** (`WireEnvelope`): flat parsed request header referencing
  caller bytes by offset and length instead of intermediate span structs.
- **Replay Ring** (`replay_ring`): 64-slot buffer serving `Last-Event-ID` resync
  and rejecting evicted (`410`) or future (`409`) cursors.
- **Entropy Feed** (`entropy: u64`): caller-injected randomness replacing
  direct `::random_bytes` calls for task IDs and session hashes.
- **Race Harness** (`sim.goose`): seeded simulator exercising batch/cancel
  races, task TTL and entropy collisions, replay wrap, SSE splits, and teardown.

## Layer boundaries and current findings

- `core_v2/` depends only on `std`, `json`, and `wire/*` (`adapter_wire.goose`).
  `core_v2/adapter_sse.goose` parses SSE chunks with pure `std` so `mcp.build`
  stays free of `http/` and `wing_h1`.
- Existing public APIs are not renamed. Seven module-level mutable globals remain
  in the legacy packages (`schema/builder.goose:83`, `server/args.goose:12`,
  `server/registry.goose:122`, `server/server.goose:156`,
  `server/tasks.goose:38`, `transport/memory.goose:43`,
  `transport/stdio.goose:43`).
- `http/streamable.goose` binds `wing_tcp_*` and `wing_epoll_*` directly, and
  `server/tasks.goose:75` and `http/session.goose:91` call `::random_bytes`
  directly.
- Upward layer imports remain in `types/client_reqs.goose:8` and
  `types/tools.goose:8`, both importing `schema.builder` for
  `mcp_schema::Schema`. Changing that would alter public struct layouts, so it
  remains documented rather than refactored.
- `mcp_http.goose:13` keeps `import crypto from "SorinS/goose-crypto@v0.9.9";`
  even though `mcp_http` has zero direct `crypto::` calls: `wing_h1@v0.4.0`
  requires root-file package declaration and `goose check mcp_http.goose` fails
  without it.
- Generated source annotations live in [internals.md](internals.md) via
  `tools/logbook.py`.
