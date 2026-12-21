# goose-mcp

<p>
  <a href="https://github.com/Lemon4ksan/goose-mcp/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/Lemon4ksan/goose-mcp/ci.yml?branch=main&style=flat-square" alt="CI"></a>
  <a href="https://github.com/Lemon4ksan/goose-mcp/releases"><img src="https://img.shields.io/github/v/release/Lemon4ksan/goose-mcp?style=flat-square" alt="Release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-lightgrey.svg?style=flat-square" alt="License"></a>
  <a href="https://github.com/aardappel/goose"><img src="https://img.shields.io/badge/goose-v2026.5+-1f2328.svg?style=flat-square" alt="Goose"></a>
</p>

Sans-IO Model Context Protocol (MCP) server and client library for [Goose](https://github.com/aardappel/goose) (`v2026.5+`), supporting revisions `2024-11-05`, `2025-03-26`, `2025-06-18`, `2025-11-25`, and opt-in stateless `2026-07-28`.

<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/arch-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset=".github/assets/arch-light.svg">
    <img alt="goose-mcp architecture" src=".github/assets/arch-light.svg" width="740">
  </picture>
</p>

## Quick start

### Stdio server (`mcp.goose`, stdlib-only)

```goose
import std;
import mcp from "github.com/Lemon4ksan/goose-mcp@v0.1.0";

namespace schema = mcp_schema;
namespace server = mcp_server;
namespace transport = mcp_transport;

fn main() {
    var srv = server::new_server("echo-stdio", "0.1.0");
    var echo_schema = schema::object();
    echo_schema.prop_string("message", "Text to echo back", true);

    let id_echo = srv.add_tool("echo", "Echoes the supplied message", echo_schema);
    let id_greeting = srv.add_resource("echo://greeting", "greeting", "Static greeting", "text/plain");

    transport::log_stderr_line("echo-stdio: listening on stdin/stdout");
    transport::serve_stdio(srv) { ctx, ev =>
        match ev {
            ToolCall call => {
                if call.handler_id == id_echo {
                    let msg, ok = call.args.get_string("message");
                    if !ok {
                        ctx.reply_error("missing message");
                    } else {
                        ctx.reply_text(msg);
                    }
                }
            },
            ResourceRead req => {
                if req.handler_id == id_greeting {
                    ctx.reply_resource_text(req.uri, "text/plain", "hello from goose-mcp");
                }
            },
            _ => {},
        }
    };
}
```

For Streamable HTTP (`/mcp`) and legacy SSE (`/sse`, `/messages`), import `mcp_http` alongside `SorinS/goose-crypto@v0.9.9` and `github.com/Lemon4ksan/goose-wing@v0.4.0`; see [`examples/http_server.goose`](examples/http_server.goose).

## Architecture

`goose-mcp` splits a zero-dependency core (`mcp.goose`) from optional HTTP transport (`mcp_http.goose`). Handlers register at startup for integer `handler_id` values and dispatch inside `dispatch_frame` or `serve_stdio` without function pointers or vtables.

| Namespace | Package | Scope |
| :--- | :--- | :--- |
| `mcp_wire` | `wire/` | JSON-RPC 2.0 `RpcId`, depth-64 validator, zero-copy decoder, single-line encoders. |
| `mcp_schema` | `schema/` | Draft 2020-12 schema builder, `emit_json`, zero-alloc validator. |
| `mcp_types` | `types/` | Revisions, capabilities, `ContentBlock`, `ToolDef`, resources, prompts, tasks. |
| `mcp_server` | `server/` | Registry, RFC 6570 URI templates, pagination, `StageChain`, `Outbox`, `dispatch_frame`. |
| `mcp_client` | `client/` | Lifecycle state machine, `PendingCall[64]` correlation, `feed_frame`. |
| `mcp_transport` | `transport/` | `MemoryTransport` (in-process) and `serve_stdio` (`stderr` diagnostics). |
| `mcp_http` | `http/` | Optional `wing_h1` transport: Streamable HTTP, SSE replay, Bearer auth, RFC 9728, rate limit. |

<details>
<summary>Bounded memory limits</summary>

Control metadata uses fixed `u8[..N]` buffers. Defaults: `MAX_ACTIVE_REQUESTS = 64`, `MAX_TASKS = 256`, `MAX_HTTP_SESSIONS = 64`, `MAX_JSON_DEPTH = 64`, `MAX_BATCH_SIZE = 64`, `max_message_bytes = 4 MiB` (hard cap `16 MiB`).

</details>

## Build and test

```bash
just check
just test
just fmt-check
just license-check
```

## License

Apache License 2.0. See [LICENSE](LICENSE).

Copyright (c) 2026 Lemon4ksan (Komolov Arsenii).
