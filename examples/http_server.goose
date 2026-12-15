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

    var host_env: u8[>..] = [];
    let has_host = ::env("MCP_HTTP_HOST", host_env);
    let host: const u8[:] = if has_host && host_env.len > 0 { host_env[..] } else { "127.0.0.1" };

    var port:     u16     = 8080;
    var port_env: u8[>..] = [];
    if ::env("MCP_HTTP_PORT", port_env) && port_env.len > 0 {
        let parsed, ok_p = parse_int(port_env[..], 10);
        if ok_p && parsed > 0 && parsed <= 65535 {
            port = parsed as u16;
        }
    }

    var meta_url: u8[>..] = [];
    format(meta_url, "http://", host, ":", port, "/.well-known/oauth-protected-resource");
    var res_url: u8[>..] = [];
    format(res_url, "http://", host, ":", port, "/mcp");

    var token_env: u8[>..] = [];
    if ::env("MCP_BEARER_TOKEN", token_env) && token_env.len > 0 {
        cfg.auth_config.required = true;
        let _ = http::set_bearer_token(cfg.auth_config, token_env[..]);
        let _ = http::set_resource_metadata_url(cfg.auth_config, meta_url[..]);
        let _ = http::set_protected_resource(cfg.protected_resource, res_url[..]);
        let _ = http::add_authorization_server(cfg.protected_resource, "https://auth.example.com");
        let _ = http::add_scope_supported(cfg.protected_resource, "mcp:tools");
    }

    var state = http::HttpServerState { .. };
    http::init_http_state(state, cfg);
    var lis, ok = h1::tcp_listen(host, port, 128);
    guard ok else {
        var err_msg: u8[>..] = [];
        format(err_msg, "failed to bind ", host, ":", port, "\n");
        ::write_stderr(err_msg[..]);
        exit(1);
    }
    defer h1::close(lis);

    var ready_msg: u8[>..] = [];
    format(ready_msg, "goose-mcp HTTP server listening on http://", host, ":", lis.port, "/mcp\n");
    ::write_stderr(ready_msg[..]);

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
