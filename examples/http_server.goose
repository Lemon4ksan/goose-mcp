// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Example MCP Streamable HTTP + Legacy SSE server built on mcp_http and wing_h1.
import std;
import os;
import crypto from "SorinS/goose-crypto@v0.9.8";
import wing_h1 from "github.com/Lemon4ksan/goose-wing@v0.3.0";
import mcp_http from "..";

namespace h1 = wing_h1;
namespace http = mcp_http;
namespace schema = mcp_schema;
namespace server = mcp_server;

fn main() {
    var srv = server::new_server("goose-mcp-http-example", "0.1.0");

    var echo_schema = schema::object();
    echo_schema.prop_string("message", "Message to echo back", true);
    let id_echo = srv.add_tool("echo", "Echo back the supplied message", echo_schema);
    let id_status = srv.add_resource("mcp://status", "Status", "Server status JSON", "application/json");

    var cfg = http::HttpServerConfig {
        endpoint_path:        "/mcp",
        legacy_sse_path:      "/sse",
        legacy_messages_path: "/messages",
        enable_legacy_sse:    true,
        ..
    };

    var token_env: u8[>..] = [];
    if ::env("MCP_BEARER_TOKEN", token_env) && token_env.len > 0 {
        cfg.auth_config.required = true;
        let _ = http::set_bearer_token(cfg.auth_config, token_env[..]);
        let _ = http::set_resource_metadata_url(
            cfg.auth_config,
            "http://127.0.0.1:8080/.well-known/oauth-protected-resource",
        );
        let _ = http::set_protected_resource(cfg.protected_resource, "http://127.0.0.1:8080/mcp");
        let _ = http::add_authorization_server(cfg.protected_resource, "https://auth.example.com");
        let _ = http::add_scope_supported(cfg.protected_resource, "mcp:tools");
    }

    var state = http::HttpServerState { .. };
    http::init_http_state(state, cfg);
    var lis, ok = h1::tcp_listen("127.0.0.1", 8080, 128);
    guard ok else {
        ::write_stderr("failed to bind 127.0.0.1:8080\n");
        exit(1);
    }
    defer h1::close(lis);

    ::write_stderr("goose-mcp HTTP server listening on http://127.0.0.1:8080/mcp\n");

    let _ = http::serve_http_listener(lis, srv, state, 0, 1000) { ctx, ev =>
        match ev {
            ToolCall call => {
                if call.handler_id == id_echo {
                    let msg, has_msg = call.args.get_string("message");
                    if !has_msg {
                        ctx.reply_error("missing message argument");
                    } else {
                        ctx.reply_text(msg);
                    }
                }
            },
            ResourceRead req => {
                if req.handler_id == id_status {
                    ctx.reply_resource_text(req.uri, "application/json", "{\"status\":\"ok\"}");
                }
            },
            _ => {},
        }
    };
}
