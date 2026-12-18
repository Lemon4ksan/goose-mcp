# goose-mcp

[![Goose
Language](https://img.shields.io/badge/lang-goose-blue.svg?style=flat-square)](https://github.com/aardappel/goose)
[![License](https://img.shields.io/badge/license-Apache%202.0-lightgrey.svg?style=flat-square)](LICENSE)
[![CI](https://img.shields.io/github/actions/workflow/status/Lemon4ksan/goose-mcp/ci.yml?branch=main&style=flat-square)](https://github.com/Lemon4ksan/goose-mcp/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Lemon4ksan/goose-mcp?style=flat-square)](https://github.com/Lemon4ksan/goose-mcp/releases)
[![Platform: Linux
x64](https://img.shields.io/badge/platform-Linux%20x64-blue.svg?style=flat-square)](https://github.com/Lemon4ksan/goose-mcp/releases)
[![Platform: macOS
arm64](https://img.shields.io/badge/platform-macOS%20arm64-blue.svg?style=flat-square)](https://github.com/Lemon4ksan/goose-mcp/releases)
[![Platform: Windows
x64](https://img.shields.io/badge/platform-Windows%20x64-blue.svg?style=flat-square)](https://github.com/Lemon4ksan/goose-mcp/releases)

Model Context Protocol (MCP) server and client library for the [Goose
programming language](https://github.com/aardappel/goose), targeting Goose
`v2026.5+`.

## Architecture

`goose-mcp` splits into a zero-external-dependency core package (`mcp.goose`)
built on the Goose standard library (`std`, `os`, `json`, `base64`) and an
optional HTTP transport package (`mcp_http.goose`) layered on `wing_h1` from
`goose-wing`.

- **Sans-IO protocol core**: `Server` and `Client` state machines decode and
  encode JSON-RPC 2.0 frames into caller-owned `Outbox` buffers without OS
  sockets or pipes, allowing deterministic in-process testing over
  `MemoryTransport`.
- **Closed-world dispatch**: Tools, resources, resource templates, prompts, and
  completions register at startup and return integer `handler_id` values.
  Incoming calls dispatch inside a compile-time `dispatch_frame` or
  `serve_stdio` block with direct access to caller state, without runtime
  function pointers or vtables.
- **Bounded memory**: Control metadata (`RpcId`, method names, URIs, session
  IDs) lives in fixed-capacity `u8[..N]` buffers, runtime tables enforce
  compile-time caps (`MAX_ACTIVE_REQUESTS = 64`, `MAX_TASKS = 256`,
  `MAX_HTTP_SESSIONS = 64`, `MAX_JSON_DEPTH = 64`), and frames respect
  `max_message_bytes` (default 4 MiB, hard cap 16 MiB).
- **Protocol coverage**: Supports MCP revisions `2024-11-05`, `2025-03-26`,
  `2025-06-18`, and `2025-11-25`, plus opt-in stateless `2026-07-28` mode,
  tools, structured output, RFC 6570 Level 1-3 URI templates, cursor pagination,
  prompts, completions, logging, progress, cancellations, subscriptions,
  server-to-client requests (`roots/list`, `sampling/createMessage`,
  `elicitation/create`), and tasks.

## Subsystems

| Namespace | Package / Modules | Scope |
| :--- | :--- | :--- |
| `mcp_wire` | `wire/` (`mcp.goose`) | JSON-RPC 2.0 `RpcId`, `RpcErrorCode`, `WireConfig`, depth-64 validator, zero-copy `RpcMessage` decoder, version-gated batching (`MAX_BATCH_SIZE = 64`), single-line JSON encoders. |
| `mcp_schema` | `schema/` (`mcp.goose`) | Compact schema AST arena, Draft 2020-12 constructors and UFCS mutators, `emit_json`, and zero-alloc `validate` with JSON path error reporting. |
| `mcp_types` | `types/` (`mcp.goose`) | Protocol revisions, lifecycle enums, capabilities, `ContentBlock`, `ToolDef`, resources, prompts, completions, `SamplingRequest`, `ElicitationRequest`, and `TaskRecord`. |
| `mcp_server` | `server/` (`mcp.goose`) | `Server` registry, RFC 6570 `uri_template`, decimal offset `pagination`, `ArgsReader`, `ResultWriter` on `RequestCtx<Pump>`, `StageChain`, `TaskRegistry`, `Outbox`, and `dispatch_frame`. |
| `mcp_client` | `client/` (`mcp.goose`) | `Client` lifecycle state machine, `PendingCall[64]` correlation table, outgoing request builders, and `feed_frame` response/notification/request dispatcher. |
| `mcp_transport` | `transport/` (`mcp.goose`) | `MemoryTransport` dual-queue in-process transport (`MemoryPump`) and bounded `serve_stdio` reader/writer (`StdioPump`, diagnostics on `stderr`). |
| `mcp_http` | `http/` (`mcp_http.goose`) | Optional transport over `wing_h1`: Streamable HTTP (`/mcp`), legacy HTTP+SSE (`/sse`, `/messages`), `SseParser`, `SessionStore` with `Last-Event-ID` replay, `Origin` 403 guard, constant-time Bearer 401 + `AuthVerifier` hook, RFC 9728 metadata, and per-IP rate limiter. |

## Quick start

### 1. Stdio server (`mcp.goose`)

The core package requires only the Goose standard library. External packages
import `"github.com/Lemon4ksan/goose-mcp@v0.1.0"`; see
[echo_stdio.goose](examples/echo_stdio.goose) and
[tf2_demo_stub.goose](examples/tf2_demo_stub.goose) for complete runnable
examples (which use `"."` inside this repository).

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

### 2. Streamable HTTP server (`mcp_http.goose`)

Callers importing `mcp_http` declare `SorinS/goose-crypto@v0.9.8` and
`github.com/Lemon4ksan/goose-wing@v0.3.0` in their root file. See
[http_server.goose](examples/http_server.goose) for Bearer auth and RFC 9728
configuration.

```goose
import std;
import crypto from "SorinS/goose-crypto@v0.9.8";
import wing_h1 from "github.com/Lemon4ksan/goose-wing@v0.3.0";
import mcp_http from "github.com/Lemon4ksan/goose-mcp@v0.1.0";

namespace h1 = wing_h1;
namespace http = mcp_http;
namespace schema = mcp_schema;
namespace server = mcp_server;

fn main() {
    var srv = server::new_server("goose-mcp-http", "0.1.0");
    var echo_schema = schema::object();
    echo_schema.prop_string("message", "Message to echo back", true);
    let id_echo = srv.add_tool("echo", "Echo back the supplied message", echo_schema);

    var state = http::HttpServerState { .. };
    http::init_http_state(state);

    var lis, ok = h1::tcp_listen("127.0.0.1", 8080, 128);
    guard ok else { exit(1); }
    defer h1::close(lis);

    let _ = http::serve_http_listener(lis, srv, state, 0, 1000) { ctx, ev =>
        match ev {
            ToolCall call => {
                if call.handler_id == id_echo {
                    let msg, has_msg = call.args.get_string("message");
                    if has_msg { ctx.reply_text(msg); } else { ctx.reply_error("missing message"); }
                }
            },
            _ => {},
        }
    };
}
```

## Build and test

Verify types, test suites, source formatting, and SPDX license headers:

```bash
just check
just test
just fmt-check
just license-check
just bce-check
just interop
```

## Documentation

- [Contributing](CONTRIBUTING.md) and [Security policy](SECURITY.md):
  Development workflow, coding standards, and vulnerability disclosure.

## License

`goose-mcp` uses the Apache License, Version 2.0. See [LICENSE](LICENSE) for
details.

Copyright (c) 2026 Lemon4ksan (Komolov Arsenii).
