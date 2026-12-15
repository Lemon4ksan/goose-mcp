// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Integration tests for mcp_http Wave 2: Streamable HTTP, Legacy SSE, Origin 403,
// Bearer 401 + AuthVerifier hook, RFC 9728 metadata, rate-limit 429, and Last-Event-ID replay.
//
// RUN: goose build -o %t.exe %s
// RUN: %t.exe
import std;
import json;
import crypto from "SorinS/goose-crypto@v0.9.8";
import wing_h1 from "github.com/Lemon4ksan/goose-wing@v0.3.0";
import mcp_http from "..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";

namespace h1 = wing_h1;
namespace http = mcp_http;
namespace schema = mcp_schema;
namespace server = mcp_server;
namespace types = mcp_types;

struct CustomTokenVerifier {
    prefix: const u8[:] = "custom_",
}

fn mcp_http::verify_token(v: const CustomTokenVerifier&, cfg: const http::AuthConfig&, token: const u8[:]) -> bool {
    let _ = cfg;
    return token.len > v.prefix.len && token[..v.prefix.len] == v.prefix;
}

fn build_test_mcp_server(stateless: bool = false) -> server::Server, i32 {
    var cfg = server::ServerConfig {
        name:      "http-test-srv",
        version:   "0.1.0",
        stateless: stateless,
        ..
    };
    var srv = server::new_server(cfg);
    var s = schema::object();
    s.prop_string("msg", "Echo message", true);
    let id_echo = srv.add_tool("echo", "Echo back message", s);
    return srv, id_echo;
}

fn dispatch_test_event<Pump>(ctx: server::RequestCtx<Pump>&, ev: server::ServerEvent, id_echo: i32) {
    match ev {
        ToolCall call => {
            if call.handler_id == id_echo {
                let msg, ok = call.args.get_string("msg");
                if !ok {
                    ctx.reply_error("missing msg");
                } else {
                    ctx.reply_text(msg);
                }
            }
        },
        _ => {},
    }
}

fn tcp_exchange_one(
    port:       u16,
    method:     const u8[:],
    target:     const u8[:],
    extra_hdrs: const u8[:],
    body:       const u8[:],
    rx_buf:     u8[>..]&,
) -> h1::ResponseHeadView, bool {
    var empty = h1::ResponseHeadView { .. };
    var cli, ok_c = h1::tcp_connect("127.0.0.1", port, 2000);
    guard ok_c else { return empty, false; }
    defer h1::close(cli);

    var hdrs: u8[>..] = [];
    hdrs.append(extra_hdrs);
    hdrs.append("Connection: close\r\n");

    var tx_buf: u8[..4096] = [];
    guard h1::encode_client_request(method, target, "127.0.0.1", hdrs[..], body, tx_buf) else {
        return empty, false;
    }
    guard h1::send_all(cli, tx_buf[..]) else { return empty, false; }

    rx_buf.clear();
    var chunk: u8[4096] = [0; 4096];
    loop {
        let n = h1::recv_slice(cli, chunk[..], 2000);
        if n <= 0 { break; }
        rx_buf.append(chunk[..n]);
    }
    let res, _, st = h1::parse_response_view(rx_buf[..], method == "HEAD");
    return res, st == h1::ParseStatus.Complete;
}

fn tcp_roundtrip(
    lis:        const h1::TcpListener&,
    srv:        server::Server&,
    state:      http::HttpServerState&,
    id_echo:    i32,
    method:     const u8[:],
    target:     const u8[:],
    extra_hdrs: const u8[:],
    body:       const u8[:],
    rx_buf:     u8[>..]&,
) -> h1::ResponseHeadView, bool {
    var cli, ok_c = h1::tcp_connect("127.0.0.1", lis.port, 2000);
    guard ok_c else { return h1::ResponseHeadView { .. }, false; }
    defer h1::close(cli);

    var hdrs: u8[>..] = [];
    hdrs.append(extra_hdrs);
    hdrs.append("Connection: close\r\n");

    var tx_buf: u8[..4096] = [];
    guard h1::encode_client_request(method, target, "127.0.0.1", hdrs[..], body, tx_buf) else {
        return h1::ResponseHeadView { .. }, false;
    }
    guard h1::send_all(cli, tx_buf[..]) else { return h1::ResponseHeadView { .. }, false; }

    let _ = http::serve_http_listener(lis, srv, state, 1, 2000) { ctx, ev =>
        dispatch_test_event(ctx, ev, id_echo);
    };

    rx_buf.clear();
    var chunk: u8[4096] = [0; 4096];
    loop {
        let n = h1::recv_slice(cli, chunk[..], 2000);
        if n <= 0 { break; }
        rx_buf.append(chunk[..n]);
    }
    let res, _, st = h1::parse_response_view(rx_buf[..], method == "HEAD");
    return res, st == h1::ParseStatus.Complete;
}

fn decode_chunked_sse_payload(raw_body: const u8[:], out_sse: u8[>..]&) -> bool {
    out_sse.clear();
    var tmp: u8[..] = [..raw_body.len];
    let _, st = h1::decode_chunked_body(raw_body, tmp);
    guard st == h1::ParseStatus.Complete else { return false; }
    out_sse.append(tmp[..]);
    return true;
}

// ---- 1. Loopback TCP Streamable HTTP (/mcp) & Last-Event-ID Replay ----------

fn test_streamable_http_loopback(t: lit::T&) {
    t.run("POST initialize -> 202 initialized -> tools/call -> GET replay -> DELETE") { sub =>
        var srv, id_echo = build_test_mcp_server(false);
        var state = http::HttpServerState { .. };
        http::init_http_state(state);
        var lis, ok_lis = h1::tcp_listen("127.0.0.1", 0, 16);
        sub.assert_true(ok_lis && lis.port > 0, "listen ephemeral TCP port");
        defer h1::close(lis);

        var rx: u8[>..] = [];
        let init_req = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{},\"clientInfo\":{\"name\":\"cli\",\"version\":\"1.0\"}}}";
        let r_init, ok1 = tcp_roundtrip(
            lis, srv, state, id_echo,
            "POST", "/mcp",
            "Accept: application/json, text/event-stream\r\nContent-Type: application/json\r\n",
            init_req, rx,
        );
        sub.assert_true(ok1, "POST initialize parsed");
        sub.assert_eq(r_init.status_code, 200, "initialize returns 200");
        sub.assert_bytes_eq(h1::header(r_init, "content-type"), "application/json", "JSON response");
        let sid_view = h1::header(r_init, "mcp-session-id");
        sub.assert_eq(sid_view.len, 32, "128-bit hex Mcp-Session-Id returned");

        var sid: u8[..64] = [];
        sid.append(sid_view);

        var sess_hdrs: u8[>..] = [];
        sess_hdrs.append("Accept: application/json, text/event-stream\r\n");
        sess_hdrs.append("Content-Type: application/json\r\n");
        sess_hdrs.append("Mcp-Session-Id: ");
        sess_hdrs.append(sid[..]);
        sess_hdrs.append("\r\nMCP-Protocol-Version: 2025-11-25\r\n");

        // notifications/initialized -> 202 Accepted
        let notif_req = "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}";
        let r_inited, ok2 = tcp_roundtrip(
            lis, srv, state, id_echo,
            "POST", "/mcp", sess_hdrs[..], notif_req, rx,
        );
        sub.assert_true(ok2 && r_inited.status_code == 202, "notifications/initialized returns 202 Accepted");

        // tools/call without Mcp-Session-Id -> 400
        let call_req = "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"echo\",\"arguments\":{\"msg\":\"hello-tcp\"}}}";
        let r_nosid, ok_nosid = tcp_roundtrip(
            lis, srv, state, id_echo,
            "POST", "/mcp",
            "Accept: application/json\r\nContent-Type: application/json\r\n",
            call_req, rx,
        );
        sub.assert_true(ok_nosid && r_nosid.status_code == 400, "missing Mcp-Session-Id -> 400");

        // tools/call with unknown Mcp-Session-Id -> 404
        let r_badsid, ok_badsid = tcp_roundtrip(
            lis, srv, state, id_echo,
            "POST", "/mcp",
            "Accept: application/json\r\nContent-Type: application/json\r\nMcp-Session-Id: deadbeef\r\n",
            call_req, rx,
        );
        sub.assert_true(ok_badsid && r_badsid.status_code == 404, "unknown Mcp-Session-Id -> 404");

        // tools/call with valid session -> 200 OK echoing "hello-tcp"
        let r_call, ok3 = tcp_roundtrip(
            lis, srv, state, id_echo,
            "POST", "/mcp", sess_hdrs[..], call_req, rx,
        );
        sub.assert_true(ok3 && r_call.status_code == 200, "tools/call returns 200");
        var doc: json::Node[>..] = [];
        var dec: u8[>..]         = [];
        let root, err = json::parse(r_call.body, doc, dec);
        sub.assert_true(err.len == 0, "valid JSON-RPC response");
        let res_obj = json::member(root, "result");
        let content_arr = json::member(res_obj, "content");
        var txt: u8[..64] = [];
        if content_arr {
            json::each(content_arr) { blk =>
                let s, ok_s = json::as_string(json::member(blk, "text"));
                if ok_s { txt.append(s); }
            };
        }
        sub.assert_bytes_eq(txt[..], "hello-tcp", "echo tool output matches");

        // Unsupported MCP-Protocol-Version -> 400, bad Content-Type -> 415, bad Accept -> 406
        var bad_ver_hdrs: u8[>..] = [];
        bad_ver_hdrs.append("Accept: application/json\r\nContent-Type: application/json\r\nMCP-Protocol-Version: 1999-01-01\r\nMcp-Session-Id: ");
        bad_ver_hdrs.append(sid[..]);
        bad_ver_hdrs.append("\r\n");
        let r_badver, _ = tcp_roundtrip(lis, srv, state, id_echo, "POST", "/mcp", bad_ver_hdrs[..], call_req, rx);
        sub.assert_eq(r_badver.status_code, 400, "unsupported MCP-Protocol-Version -> 400");

        let r_ct, _ = tcp_roundtrip(
            lis, srv, state, id_echo, "POST", "/mcp",
            "Accept: application/json\r\nContent-Type: text/plain\r\n", call_req, rx,
        );
        sub.assert_eq(r_ct.status_code, 415, "non-JSON Content-Type -> 415");

        let r_acc, _ = tcp_roundtrip(
            lis, srv, state, id_echo, "POST", "/mcp",
            "Accept: text/xml\r\nContent-Type: application/json\r\n", call_req, rx,
        );
        sub.assert_eq(r_acc.status_code, 406, "unacceptable Accept -> 406");

        // SSE response mode + GET /mcp Last-Event-ID replay
        state.config.prefer_sse_response = true;
        let r_sse_post, ok_sp = tcp_roundtrip(
            lis, srv, state, id_echo,
            "POST", "/mcp", sess_hdrs[..], call_req, rx,
        );
        sub.assert_true(ok_sp && r_sse_post.status_code == 200, "SSE POST returns 200");
        sub.assert_bytes_eq(h1::header(r_sse_post, "content-type"), "text/event-stream", "SSE content-type");
        var sse_raw: u8[>..] = [];
        sub.assert_true(decode_chunked_sse_payload(r_sse_post.body, sse_raw), "decode chunked SSE POST body");

        var sse_p = http::new_sse_parser();
        var ev_id1:   u8[..64] = [];
        var ev_data1: u8[>..]  = [];
        http::sse_feed(sse_p, sse_raw[..]) { ev =>
            ev_id1.clear();
            ev_id1.append(ev.id);
            ev_data1.clear();
            ev_data1.append(ev.data);
        };
        sub.assert_true(ev_id1.len > 0 && ev_data1.len > 0, "SSE POST emitted event with ID");

        // Queue a server notification into state.pending_sse and fetch via GET /mcp with Last-Event-ID
        server::notify_tools_changed(srv, state.pending_sse);
        var get_hdrs: u8[>..] = [];
        get_hdrs.append("Accept: text/event-stream\r\nMcp-Session-Id: ");
        get_hdrs.append(sid[..]);
        get_hdrs.append("\r\nLast-Event-ID: ");
        get_hdrs.append(ev_id1[..]);
        get_hdrs.append("\r\n");

        let r_get, ok_get = tcp_roundtrip(lis, srv, state, id_echo, "GET", "/mcp", get_hdrs[..], "", rx);
        sub.assert_true(ok_get && r_get.status_code == 200, "GET /mcp returns 200 SSE");
        var get_sse_raw: u8[>..] = [];
        sub.assert_true(decode_chunked_sse_payload(r_get.body, get_sse_raw), "decode chunked GET SSE body");

        var gp = http::new_sse_parser();
        var got_notif = false;
        http::sse_feed(gp, get_sse_raw[..]) { ev =>
            if ev.data.len > 0 {
                got_notif = true;
            }
        };
        sub.assert_true(got_notif, "GET /mcp delivered pending tools/list_changed SSE event");

        // DELETE /mcp terminates session; subsequent POST returns 404
        var del_hdrs: u8[>..] = [];
        del_hdrs.append("Mcp-Session-Id: ");
        del_hdrs.append(sid[..]);
        del_hdrs.append("\r\n");
        let r_del, ok_del = tcp_roundtrip(lis, srv, state, id_echo, "DELETE", "/mcp", del_hdrs[..], "", rx);
        sub.assert_true(ok_del && r_del.status_code == 200, "DELETE /mcp returns 200");

        let r_after_del, ok_ad = tcp_roundtrip(lis, srv, state, id_echo, "POST", "/mcp", sess_hdrs[..], call_req, rx);
        sub.assert_true(ok_ad && r_after_del.status_code == 404, "POST after DELETE returns 404");
    };

    t.run("Stateless Mode Accepts Direct tools/call Without Session") { sub =>
        var srv, id_echo = build_test_mcp_server(true);
        var state = http::HttpServerState { .. };
        http::init_http_state(state);
        var lis, ok_lis = h1::tcp_listen("127.0.0.1", 0, 16);
        sub.assert_true(ok_lis, "listen stateless port");
        defer h1::close(lis);

        var rx: u8[>..] = [];
        let call_req = "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":\"echo\",\"arguments\":{\"msg\":\"stateless-ok\"}}}";
        let r, ok = tcp_roundtrip(
            lis, srv, state, id_echo,
            "POST", "/mcp",
            "Accept: application/json\r\nContent-Type: application/json\r\n",
            call_req, rx,
        );
        sub.assert_true(ok && r.status_code == 200, "stateless direct tools/call -> 200");
        sub.assert_eq(h1::header(r, "mcp-session-id").len, 0, "no session ID required in stateless mode");
    };
}

// ---- 2. Loopback TCP Security: Origin 403, Bearer 401, RFC 9728, Rate Limit 429

fn test_http_security_integration(t: lit::T&) {
    t.run("Origin 403, Bearer 401 + WWW-Authenticate, and RFC 9728 Metadata over Loopback TCP") { sub =>
        var srv, id_echo = build_test_mcp_server(true);
        var cfg = http::HttpServerConfig { .. };
        cfg.auth_config.required = true;
        let _ = http::set_bearer_token(cfg.auth_config, "mcp-secret-token");
        let _ = http::set_resource_metadata_url(
            cfg.auth_config,
            "http://127.0.0.1/.well-known/oauth-protected-resource",
        );
        let _ = http::set_auth_scope(cfg.auth_config, "mcp:tools");
        let _ = http::set_protected_resource(cfg.protected_resource, "http://127.0.0.1/mcp");
        let _ = http::add_authorization_server(cfg.protected_resource, "https://auth.example.com");
        let _ = http::add_scope_supported(cfg.protected_resource, "mcp:tools");

        var state = http::HttpServerState { .. };
        http::init_http_state(state, cfg);
        var lis, ok_lis = h1::tcp_listen("127.0.0.1", 0, 16);
        sub.assert_true(ok_lis, "listen security port");
        defer h1::close(lis);

        var rx: u8[>..] = [];
        let ping_req = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}";

        // 1. Disallowed Origin -> 403
        let r_403, ok_403 = tcp_roundtrip(
            lis, srv, state, id_echo,
            "POST", "/mcp",
            "Origin: https://evil.example\r\nAccept: application/json\r\nContent-Type: application/json\r\nAuthorization: Bearer mcp-secret-token\r\n",
            ping_req, rx,
        );
        sub.assert_true(ok_403 && r_403.status_code == 403, "evil Origin -> 403");

        // 2. Missing/invalid Bearer -> 401 with WWW-Authenticate
        let r_401, ok_401 = tcp_roundtrip(
            lis, srv, state, id_echo,
            "POST", "/mcp",
            "Origin: http://localhost:5173\r\nAccept: application/json\r\nContent-Type: application/json\r\nAuthorization: Bearer wrong\r\n",
            ping_req, rx,
        );
        sub.assert_true(ok_401 && r_401.status_code == 401, "bad Bearer -> 401");
        let www = h1::header(r_401, "www-authenticate");
        sub.assert_bytes_eq(
            www,
            "Bearer resource_metadata=\"http://127.0.0.1/.well-known/oauth-protected-resource\", scope=\"mcp:tools\"",
            "WWW-Authenticate header present",
        );

        // 3. RFC 9728 /.well-known/oauth-protected-resource accessible without auth -> 200 JSON
        let r_wk, ok_wk = tcp_roundtrip(
            lis, srv, state, id_echo,
            "GET", "/.well-known/oauth-protected-resource", "", "", rx,
        );
        sub.assert_true(ok_wk && r_wk.status_code == 200, "RFC 9728 metadata -> 200");
        var doc: json::Node[>..] = [];
        var dec: u8[>..]         = [];
        let root, jerr = json::parse(r_wk.body, doc, dec);
        sub.assert_true(jerr.len == 0, "RFC 9728 valid JSON");
        let res_s, ok_rs = json::as_string(json::member(root, "resource"));
        sub.assert_true(ok_rs && res_s == "http://127.0.0.1/mcp", "RFC 9728 resource matches");

        // 4. Allowed Origin + valid Bearer -> 200 OK
        let r_ok, ok_200 = tcp_roundtrip(
            lis, srv, state, id_echo,
            "POST", "/mcp",
            "Origin: http://[::1]:6274\r\nAccept: application/json\r\nContent-Type: application/json\r\nAuthorization: Bearer mcp-secret-token\r\n",
            ping_req, rx,
        );
        sub.assert_true(ok_200 && r_ok.status_code == 200, "localhost Origin + valid Bearer -> 200");
    };

    t.run("Compile-Time AuthVerifier Hook and Deterministic Rate-Limit 429 (MemoryStream)") { sub =>
        var srv, id_echo = build_test_mcp_server(true);
        var cfg = http::HttpServerConfig {
            rate_limit: http::RateLimitConfig { enabled: true, capacity: 2, refill_per_sec: 1 },
            ..
        };
        cfg.auth_config.required = true;
        var state = http::HttpServerState { .. };
        http::init_http_state(state, cfg);
        var stage = server::NoOpStage {};
        let verifier = CustomTokenVerifier { prefix: "custom_" };

        let req_bad_auth = "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: application/json\r\nContent-Type: application/json\r\nAuthorization: Bearer nope_1\r\nContent-Length: 39\r\nConnection: close\r\n\r\n{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}";
        var ms_bad = h1::MemoryStream { .. };
        sub.assert_true(h1::feed_input(ms_bad, req_bad_auth), "feed bad auth");
        let _ = http::serve_http_connection<h1::MemoryStream, server::NoOpStage, CustomTokenVerifier>(
            ms_bad, srv, state, stage, verifier, "203.0.113.5", 1000, 1000,
        ) { ctx, ev => dispatch_test_event(ctx, ev, id_echo); };
        var raw_out: u8[4096] = [0; 4096];
        let n_bad = h1::drain_output(ms_bad, raw_out[..]);
        let res_bad, _, st_bad = h1::parse_response_view(raw_out[..n_bad], false);
        sub.assert_true(st_bad == h1::ParseStatus.Complete && res_bad.status_code == 401, "custom verifier rejects -> 401");

        // Token bucket capacity=2: first consumed at t=1000 above, second succeeds at t=1000, third at t=1000 -> 429
        let req_ok_auth = "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: application/json\r\nContent-Type: application/json\r\nAuthorization: Bearer custom_ok\r\nContent-Length: 39\r\nConnection: close\r\n\r\n{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}";

        var ms2 = h1::MemoryStream { .. };
        sub.assert_true(h1::feed_input(ms2, req_ok_auth), "feed ok 2");
        let _ = http::serve_http_connection<h1::MemoryStream, server::NoOpStage, CustomTokenVerifier>(
            ms2, srv, state, stage, verifier, "203.0.113.5", 1000, 1000,
        ) { ctx, ev => dispatch_test_event(ctx, ev, id_echo); };
        let n2 = h1::drain_output(ms2, raw_out[..]);
        let res2, _, _ = h1::parse_response_view(raw_out[..n2], false);
        sub.assert_eq(res2.status_code, 200, "2nd req at t=1000 allowed -> 200");

        var ms3 = h1::MemoryStream { .. };
        sub.assert_true(h1::feed_input(ms3, req_ok_auth), "feed 3rd (rate limited)");
        let _ = http::serve_http_connection<h1::MemoryStream, server::NoOpStage, CustomTokenVerifier>(
            ms3, srv, state, stage, verifier, "203.0.113.5", 1000, 1000,
        ) { ctx, ev => dispatch_test_event(ctx, ev, id_echo); };
        let n3 = h1::drain_output(ms3, raw_out[..]);
        let res3, _, _ = h1::parse_response_view(raw_out[..n3], false);
        sub.assert_eq(res3.status_code, 429, "3rd req at t=1000 -> 429");
        sub.assert_bytes_eq(h1::header(res3, "retry-after"), "1", "Retry-After: 1");

        // Advance clock by 1000ms -> 1 token refilled
        var ms4 = h1::MemoryStream { .. };
        sub.assert_true(h1::feed_input(ms4, req_ok_auth), "feed 4th at t=2000");
        let _ = http::serve_http_connection<h1::MemoryStream, server::NoOpStage, CustomTokenVerifier>(
            ms4, srv, state, stage, verifier, "203.0.113.5", 2000, 1000,
        ) { ctx, ev => dispatch_test_event(ctx, ev, id_echo); };
        let n4 = h1::drain_output(ms4, raw_out[..]);
        let res4, _, _ = h1::parse_response_view(raw_out[..n4], false);
        sub.assert_eq(res4.status_code, 200, "req at t=2000 allowed -> 200");
    };
}

// ---- 3. Loopback TCP Legacy 2024-11-05 HTTP+SSE (/sse + /messages) -----------

fn test_legacy_sse_loopback(t: lit::T&) {
    t.run("GET /sse -> endpoint event -> POST /messages -> 202 -> GET /sse replay") { sub =>
        var srv, id_echo = build_test_mcp_server(false);
        var state = http::HttpServerState { .. };
        http::init_http_state(state);
        var lis, ok_lis = h1::tcp_listen("127.0.0.1", 0, 16);
        sub.assert_true(ok_lis, "listen legacy sse port");
        defer h1::close(lis);

        var rx: u8[>..] = [];
        let r_sse, ok1 = tcp_roundtrip(
            lis, srv, state, id_echo,
            "GET", "/sse", "Accept: text/event-stream\r\n", "", rx,
        );
        sub.assert_true(ok1 && r_sse.status_code == 200, "GET /sse -> 200");
        sub.assert_bytes_eq(h1::header(r_sse, "content-type"), "text/event-stream", "SSE content-type");

        var sse_raw: u8[>..] = [];
        sub.assert_true(decode_chunked_sse_payload(r_sse.body, sse_raw), "decode /sse chunked body");
        var p = http::new_sse_parser();
        var ep_url: u8[..128] = [];
        var ep_ev:  u8[..32]  = [];
        http::sse_feed(p, sse_raw[..]) { ev =>
            ep_ev.append(ev.event);
            ep_url.append(ev.data);
        };
        sub.assert_bytes_eq(ep_ev[..], "endpoint", "legacy event type is endpoint");
        sub.assert_true(ep_url.len > 20 && ep_url[..21] == "/messages?sessionId=", "endpoint URL format");

        // POST /messages?sessionId=... -> 202 Accepted
        let init_req = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2024-11-05\",\"capabilities\":{},\"clientInfo\":{\"name\":\"old-cli\",\"version\":\"0.1\"}}}";
        let r_post, ok2 = tcp_roundtrip(
            lis, srv, state, id_echo,
            "POST", ep_url[..], "Content-Type: application/json\r\n", init_req, rx,
        );
        sub.assert_true(ok2 && r_post.status_code == 202, "POST /messages -> 202 Accepted");

        // Missing or bad sessionId -> 400 / 404
        let r_missing, _ = tcp_roundtrip(
            lis, srv, state, id_echo,
            "POST", "/messages", "Content-Type: application/json\r\n", init_req, rx,
        );
        sub.assert_eq(r_missing.status_code, 400, "missing sessionId -> 400");

        let r_unknown, _ = tcp_roundtrip(
            lis, srv, state, id_echo,
            "POST", "/messages?sessionId=nonexistent", "Content-Type: application/json\r\n", init_req, rx,
        );
        sub.assert_eq(r_unknown.status_code, 404, "unknown sessionId -> 404");

        // Re-fetch SSE stream for that sessionId to receive dispatched JSON-RPC response
        var sid_only = ep_url[21..];
        var poll_path: u8[..128] = [];
        poll_path.append("/sse?sessionId=");
        poll_path.append(sid_only);
        let r_poll, ok3 = tcp_roundtrip(
            lis, srv, state, id_echo,
            "GET", poll_path[..], "Accept: text/event-stream\r\n", "", rx,
        );
        sub.assert_true(ok3 && r_poll.status_code == 200, "GET /sse?sessionId=... -> 200");

        var poll_sse: u8[>..] = [];
        sub.assert_true(decode_chunked_sse_payload(r_poll.body, poll_sse), "decode polled SSE body");
        var p2 = http::new_sse_parser();
        var msg_data: u8[>..] = [];
        http::sse_feed(p2, poll_sse[..]) { ev =>
            if ev.event == "message" {
                msg_data.append(ev.data);
            }
        };
        var doc: json::Node[>..] = [];
        var dec: u8[>..]         = [];
        let root, jerr = json::parse(msg_data[..], doc, dec);
        sub.assert_true(jerr.len == 0, "valid JSON-RPC response delivered on SSE stream");
        let res_obj = json::member(root, "result");
        let ver_s, ok_v = json::as_string(json::member(res_obj, "protocolVersion"));
        sub.assert_true(ok_v && ver_s == "2024-11-05", "legacy 2024-11-05 version echoed");
    };
}

fn main() {
    var runner = lit::new_runner("mcp_http Wave 2 Streamable HTTP & Legacy SSE Suite", lit::Verbosity.Verbose);

    lit::run_case(runner, "1. Loopback TCP Streamable HTTP (/mcp)", test_streamable_http_loopback);
    lit::run_case(runner, "2. HTTP Security (Origin 403, Bearer 401, RFC 9728, 429)", test_http_security_integration);
    lit::run_case(runner, "3. Loopback TCP Legacy HTTP+SSE (/sse + /messages)", test_legacy_sse_loopback);

    let ok = lit::finish(runner);
    assert(ok);
}
