// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Integration tests for mcp_http Wave 2: Streamable HTTP, Legacy SSE, Origin 403,
// Bearer 401 + AuthVerifier hook, RFC 9728 metadata, rate-limit 429, and Last-Event-ID replay.
//
// RUN: goose build -o %t.exe %s
// RUN: %t.exe
import std;
import json;
import crypto from "SorinS/goose-crypto@v0.9.9";
import wing_h1 from "github.com/Lemon4ksan/goose-wing@v0.4.0";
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

fn send_http_req_raw(
    port:       u16,
    method:     const u8[:],
    target:     const u8[:],
    extra_hdrs: const u8[:],
    body:       const u8[:],
) -> h1::TcpStream, bool {
    var cli, ok_c = h1::tcp_connect("127.0.0.1", port, 2000);
    guard ok_c else { return h1::TcpStream { .. }, false; }
    var tx_buf: u8[..4096] = [];
    guard h1::encode_client_request(method, target, "127.0.0.1", extra_hdrs, body, tx_buf) else {
        h1::close(cli);
        return h1::TcpStream { .. }, false;
    }
    guard h1::send_all(cli, tx_buf[..]) else {
        h1::close(cli);
        return h1::TcpStream { .. }, false;
    }
    return cli, true;
}

fn recv_http_head_and_some(cli: h1::TcpStream&, rx_buf: u8[>..]&, min_bytes: i64 = 1) -> bool {
    var chunk: u8[4096] = [0; 4096];
    for _ in 20 {
        let n = h1::recv_slice(cli, chunk[..], 500);
        if n > 0 {
            rx_buf.append(chunk[..n]);
            if rx_buf.len >= min_bytes {
                return true;
            }
        } else if n == 0 {
            return rx_buf.len >= min_bytes;
        }
    }
    return rx_buf.len >= min_bytes;
}

fn find_hdr_end(buf: const u8[:]) -> i64 {
    guard buf.len >= 4 else { return -1; }
    for i in 0..(buf.len - 3) {
        if buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' && buf[i + 3] == '\n' {
            return i + 4;
        }
    }
    return -1;
}

fn extract_chunked_data_best_effort(raw_chunks: const u8[:], out_data: u8[>..]&) {
    out_data.clear();
    var cursor: i64 = 0;
    loop {
        if cursor >= raw_chunks.len { break; }
        let d_start, d_end, st = h1::parse_next_chunk_span(raw_chunks, cursor);
        if st != h1::ParseStatus.Complete { break; }
        if d_start == d_end { break; }
        if d_start >= 0 && d_start <= d_end && d_end <= raw_chunks.len {
            out_data.append(raw_chunks[d_start..d_end]);
        }
    }
}

fn reactor_roundtrip(
    reactor:    http::HttpReactor&,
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
    var hdrs: u8[>..] = [];
    hdrs.append(extra_hdrs);
    hdrs.append("Connection: close\r\n");
    var cli, ok_s = send_http_req_raw(lis.port, method, target, hdrs[..], body);
    guard ok_s else { return h1::ResponseHeadView { .. }, false; }
    defer h1::close(cli);

    let _ = http::step_http_reactor(reactor, lis, srv, state, 200, 2000) { ctx, ev =>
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

// ---- 4. Multi-Client Lifecycle Isolation & Live Reactor SSE -----------------

fn extract_echo_text(body: const u8[:], out_txt: u8[>..]&) -> bool {
    out_txt.clear();
    var doc: json::Node[>..] = [];
    var dec: u8[>..]         = [];
    let root, err = json::parse(body, doc, dec);
    guard err.len == 0 else { return false; }
    let res_obj = json::member(root, "result");
    let content_arr = json::member(res_obj, "content");
    guard content_arr else { return false; }
    json::each(content_arr) { blk =>
        let s, ok_s = json::as_string(json::member(blk, "text"));
        if ok_s { out_txt.append(s); }
    };
    return true;
}

fn test_multi_client_and_live_reactor_sse(t: lit::T&) {
    t.run("Two Concurrent Stateful HTTP Clients Initialize & Call Tools Independently") { sub =>
        var srv, id_echo = build_test_mcp_server(false);
        var state = http::HttpServerState { .. };
        http::init_http_state(state);
        var lis, ok_lis = h1::tcp_listen("127.0.0.1", 0, 16);
        sub.assert_true(ok_lis, "listen multi-client port");
        defer h1::close(lis);

        var reactor = http::HttpReactor { .. };
        sub.assert_true(http::init_http_reactor(reactor, lis), "init reactor");
        defer http::close_http_reactor(reactor);

        var rx: u8[>..] = [];
        let init_a = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{},\"clientInfo\":{\"name\":\"cli-a\",\"version\":\"1.0\"}}}";
        let init_b = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2024-11-05\",\"capabilities\":{},\"clientInfo\":{\"name\":\"cli-b\",\"version\":\"1.0\"}}}";

        let ra, oka = reactor_roundtrip(
            reactor, lis, srv, state, id_echo, "POST", "/mcp",
            "Accept: application/json\r\nContent-Type: application/json\r\n", init_a, rx,
        );
        sub.assert_true(oka && ra.status_code == 200, "client A initialize 200");
        var sid_a: u8[..64] = [];
        sid_a.append(h1::header(ra, "mcp-session-id"));
        sub.assert_eq(sid_a.len, 32, "client A session ID");

        let rb, okb = reactor_roundtrip(
            reactor, lis, srv, state, id_echo, "POST", "/mcp",
            "Accept: application/json\r\nContent-Type: application/json\r\n", init_b, rx,
        );
        sub.assert_true(okb && rb.status_code == 200, "client B initialize 200 on same Server");
        var sid_b: u8[..64] = [];
        sid_b.append(h1::header(rb, "mcp-session-id"));
        sub.assert_eq(sid_b.len, 32, "client B session ID");
        sub.assert_true(sid_a[..] != sid_b[..], "distinct session IDs");

        var hdr_a: u8[>..] = [];
        hdr_a.append("Accept: application/json\r\nContent-Type: application/json\r\nMcp-Session-Id: ");
        hdr_a.append(sid_a[..]);
        hdr_a.append("\r\n");

        var hdr_b: u8[>..] = [];
        hdr_b.append("Accept: application/json\r\nContent-Type: application/json\r\nMcp-Session-Id: ");
        hdr_b.append(sid_b[..]);
        hdr_b.append("\r\n");

        // Interleave notifications/initialized and tools/call across A and B
        let inited = "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}";
        let r_ia, ok_ia = reactor_roundtrip(reactor, lis, srv, state, id_echo, "POST", "/mcp", hdr_a[..], inited, rx);
        sub.assert_true(ok_ia && r_ia.status_code == 202, "client A initialized -> 202");

        // Before B sends notifications/initialized, B is still Initializing -> tools/call rejected
        let call_b = "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"echo\",\"arguments\":{\"msg\":\"from-b\"}}}";
        let r_early_b, ok_eb = reactor_roundtrip(reactor, lis, srv, state, id_echo, "POST", "/mcp", hdr_b[..], call_b, rx);
        sub.assert_true(ok_eb && r_early_b.status_code == 200, "early tools/call returns JSON-RPC error");
        var doc_e: json::Node[>..] = [];
        var dec_e: u8[>..]         = [];
        let re, _ = json::parse(r_early_b.body, doc_e, dec_e);
        var has_err = false;
        if json::member(re, "error") { has_err = true; }
        sub.assert_true(has_err, "client B still rejected as not ready while A is ready");

        // Now initialize B and verify both A and B execute tools independently
        let r_ib, ok_ib = reactor_roundtrip(reactor, lis, srv, state, id_echo, "POST", "/mcp", hdr_b[..], inited, rx);
        sub.assert_true(ok_ib && r_ib.status_code == 202, "client B initialized -> 202");

        let call_a = "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"echo\",\"arguments\":{\"msg\":\"from-a\"}}}";
        let r_ca, ok_ca = reactor_roundtrip(reactor, lis, srv, state, id_echo, "POST", "/mcp", hdr_a[..], call_a, rx);
        var txt_a: u8[>..] = [];
        sub.assert_true(ok_ca && extract_echo_text(r_ca.body, txt_a) && txt_a[..] == "from-a", "client A echo");

        let r_cb, ok_cb = reactor_roundtrip(reactor, lis, srv, state, id_echo, "POST", "/mcp", hdr_b[..], call_b, rx);
        var txt_b: u8[>..] = [];
        sub.assert_true(ok_cb && extract_echo_text(r_cb.body, txt_b) && txt_b[..] == "from-b", "client B echo");
    };

    t.run("Live Open GET /sse Receives POST /messages Event via HttpReactor + Dead Peer Reclaim") { sub =>
        var srv, id_echo = build_test_mcp_server(false);
        var state = http::HttpServerState { .. };
        http::init_http_state(state);
        var lis, ok_lis = h1::tcp_listen("127.0.0.1", 0, 16);
        sub.assert_true(ok_lis, "listen live legacy sse port");
        defer h1::close(lis);

        var reactor = http::HttpReactor { .. };
        sub.assert_true(http::init_http_reactor(reactor, lis), "init reactor");
        defer http::close_http_reactor(reactor);

        var cli_sse, ok_sse = send_http_req_raw(lis.port, "GET", "/sse", "Accept: text/event-stream\r\n", "");
        sub.assert_true(ok_sse, "open GET /sse");
        let _ = http::step_http_reactor(reactor, lis, srv, state, 200, 2000) { ctx, ev =>
            dispatch_test_event(ctx, ev, id_echo);
        };
        sub.assert_eq(reactor.active_count, 1, "GET /sse socket held open in reactor");

        var raw_sse: u8[>..] = [];
        sub.assert_true(recv_http_head_and_some(cli_sse, raw_sse, 64), "received GET /sse headers + endpoint");
        let hdr_end = find_hdr_end(raw_sse[..]);
        sub.assert_true(hdr_end > 0, "headers complete");

        var sse_body: u8[>..] = [];
        extract_chunked_data_best_effort(raw_sse[hdr_end..], sse_body);
        var p = http::new_sse_parser();
        var ep_url: u8[..128] = [];
        http::sse_feed(p, sse_body[..]) { ev =>
            if ev.event == "endpoint" {
                ep_url.append(ev.data);
            }
        };
        sub.assert_true(ep_url.len > 20 && ep_url[..21] == "/messages?sessionId=", "live endpoint event received");

        // Send POST /messages?sessionId=... while cli_sse stays open
        let init_req = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2024-11-05\",\"capabilities\":{},\"clientInfo\":{\"name\":\"live\",\"version\":\"1.0\"}}}";
        var rx_post: u8[>..] = [];
        let r_post, ok_p = reactor_roundtrip(
            reactor, lis, srv, state, id_echo,
            "POST", ep_url[..], "Content-Type: application/json\r\n", init_req, rx_post,
        );
        sub.assert_true(ok_p && r_post.status_code == 202, "POST /messages returns 202");

        // cli_sse MUST immediately receive event: message without closing
        let prev_len = raw_sse.len;
        sub.assert_true(recv_http_head_and_some(cli_sse, raw_sse, prev_len + 20), "live SSE message pushed to open socket");
        extract_chunked_data_best_effort(raw_sse[hdr_end..], sse_body);
        var p2 = http::new_sse_parser();
        var got_msg = false;
        http::sse_feed(p2, sse_body[..]) { ev =>
            if ev.event == "message" && ev.data.len > 0 {
                got_msg = true;
            }
        };
        sub.assert_true(got_msg, "live event: message decoded from open GET /sse socket");

        // Closing cli_sse causes reactor to reclaim the dead SSE peer socket
        h1::close(cli_sse);
        let _ = http::step_http_reactor(reactor, lis, srv, state, 100, 2000) { ctx, ev =>
            dispatch_test_event(ctx, ev, id_echo);
        };
        sub.assert_eq(reactor.active_count, 0, "dead SSE socket reclaimed");
    };

    t.run("Live Open GET /mcp Receives Server-Pushed SSE Notifications") { sub =>
        var srv, id_echo = build_test_mcp_server(false);
        var state = http::HttpServerState { .. };
        http::init_http_state(state);
        var lis, ok_lis = h1::tcp_listen("127.0.0.1", 0, 16);
        sub.assert_true(ok_lis, "listen live GET /mcp port");
        defer h1::close(lis);

        var reactor = http::HttpReactor { .. };
        sub.assert_true(http::init_http_reactor(reactor, lis), "init reactor");
        defer http::close_http_reactor(reactor);

        var rx: u8[>..] = [];
        let init_req = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{},\"clientInfo\":{\"name\":\"sse-cli\",\"version\":\"1.0\"}}}";
        let r_init, ok_i = reactor_roundtrip(
            reactor, lis, srv, state, id_echo, "POST", "/mcp",
            "Accept: application/json\r\nContent-Type: application/json\r\n", init_req, rx,
        );
        sub.assert_true(ok_i && r_init.status_code == 200, "initialize ok");
        var sid: u8[..64] = [];
        sid.append(h1::header(r_init, "mcp-session-id"));

        var get_hdrs: u8[>..] = [];
        get_hdrs.append("Accept: text/event-stream\r\nMcp-Session-Id: ");
        get_hdrs.append(sid[..]);
        get_hdrs.append("\r\n");
        var cli_get, ok_g = send_http_req_raw(lis.port, "GET", "/mcp", get_hdrs[..], "");
        sub.assert_true(ok_g, "open GET /mcp");
        defer h1::close(cli_get);

        let _ = http::step_http_reactor(reactor, lis, srv, state, 200, 2000) { ctx, ev =>
            dispatch_test_event(ctx, ev, id_echo);
        };
        sub.assert_eq(reactor.active_count, 1, "GET /mcp held open");

        var raw_get: u8[>..] = [];
        sub.assert_true(recv_http_head_and_some(cli_get, raw_get, 40), "received GET /mcp headers + priming");
        let hdr_end = find_hdr_end(raw_get[..]);
        sub.assert_true(hdr_end > 0, "GET /mcp headers complete");

        // Push live notification via push_sse_notification
        let pushed = http::push_sse_notification(
            reactor, state, "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}",
        );
        sub.assert_eq(pushed, 1, "1 SSE frame flushed live");

        let prev_len = raw_get.len;
        sub.assert_true(recv_http_head_and_some(cli_get, raw_get, prev_len + 20), "received live pushed notification");
        var sse_body: u8[>..] = [];
        extract_chunked_data_best_effort(raw_get[hdr_end..], sse_body);
        var p = http::new_sse_parser();
        var got_notif = false;
        http::sse_feed(p, sse_body[..]) { ev =>
            if ev.data.len > 0 {
                var doc: json::Node[>..] = [];
                var dec: u8[>..]         = [];
                let root, jerr = json::parse(ev.data, doc, dec);
                if jerr.len == 0 {
                    let m_s, ok_m = json::as_string(json::member(root, "method"));
                    if ok_m && m_s == "notifications/tools/list_changed" {
                        got_notif = true;
                    }
                }
            }
        };
        sub.assert_true(got_notif, "GET /mcp received live notifications/tools/list_changed");
    };

    t.run("Distinct Real Peer IPs and Proxy Header Rate Limiting over Loopback TCP") { sub =>
        var srv, id_echo = build_test_mcp_server(true);
        var cfg = http::HttpServerConfig {
            trust_proxy_headers: true,
            rate_limit:          http::RateLimitConfig { enabled: true, capacity: 1, refill_per_sec: 1 },
            ..
        };
        var state = http::HttpServerState { .. };
        http::init_http_state(state, cfg);
        var lis, ok_lis = h1::tcp_listen("127.0.0.1", 0, 16);
        sub.assert_true(ok_lis, "listen proxy rl port");
        defer h1::close(lis);

        var reactor = http::HttpReactor { .. };
        sub.assert_true(http::init_http_reactor(reactor, lis), "init reactor");
        defer http::close_http_reactor(reactor);

        var rx: u8[>..] = [];
        let ping_req = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}";
        let r1, ok1 = reactor_roundtrip(
            reactor, lis, srv, state, id_echo, "POST", "/mcp",
            "Accept: application/json\r\nContent-Type: application/json\r\nX-Forwarded-For: 198.51.100.1, 127.0.0.1\r\n",
            ping_req, rx,
        );
        sub.assert_true(ok1 && r1.status_code == 200, "IP A 1st request -> 200");

        let r2, ok2 = reactor_roundtrip(
            reactor, lis, srv, state, id_echo, "POST", "/mcp",
            "Accept: application/json\r\nContent-Type: application/json\r\nX-Forwarded-For: 198.51.100.1, 127.0.0.1\r\n",
            ping_req, rx,
        );
        sub.assert_true(ok2 && r2.status_code == 429, "IP A 2nd request -> 429");

        let r3, ok3 = reactor_roundtrip(
            reactor, lis, srv, state, id_echo, "POST", "/mcp",
            "Accept: application/json\r\nContent-Type: application/json\r\nX-Real-IP: 198.51.100.2\r\n",
            ping_req, rx,
        );
        sub.assert_true(ok3 && r3.status_code == 200, "IP B request -> 200");
    };
}

// ---- 5. Bidirectional HttpSsePump (POST /mcp -> roots/list -> 202 -> result) -

fn bidir_extract_srv_req_id(sse_data: const u8[:], id_out: u8[>..]&) -> bool {
    id_out.clear();
    var doc: json::Node[>..] = [];
    var dec: u8[>..]         = [];
    let root, err = json::parse(sse_data, doc, dec);
    guard err.len == 0 else { return false; }
    let m_s, ok_m = json::as_string(json::member(root, "method"));
    guard ok_m && m_s == "roots/list" else { return false; }
    let id_s, ok_id = json::as_string(json::member(root, "id"));
    guard ok_id && id_s.len > 0 else { return false; }
    id_out.append(id_s);
    return true;
}

thread_fn bidir_roots_client_worker(port: u16) {
    var rx: u8[>..] = [];
    let init_req = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{\"roots\":{}},\"clientInfo\":{\"name\":\"bidir\",\"version\":\"1.0\"}}}";
    let r_init, ok_i = tcp_exchange_one(
        port, "POST", "/mcp",
        "Accept: application/json\r\nContent-Type: application/json\r\n", init_req, rx,
    );
    assert(ok_i && r_init.status_code == 200);
    var sid: u8[..64] = [];
    sid.append(h1::header(r_init, "mcp-session-id"));
    assert(sid.len == 32);

    var sess_hdrs: u8[>..] = [];
    sess_hdrs.append("Accept: application/json, text/event-stream\r\nContent-Type: application/json\r\nMcp-Session-Id: ");
    sess_hdrs.append(sid[..]);
    sess_hdrs.append("\r\n");

    let inited = "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}";
    let r_in, ok_in = tcp_exchange_one(port, "POST", "/mcp", sess_hdrs[..], inited, rx);
    assert(ok_in && r_in.status_code == 202);

    // Send tools/call requesting roots/list over streaming POST /mcp
    var call_hdrs: u8[>..] = [];
    call_hdrs.append(sess_hdrs[..]);
    call_hdrs.append("Connection: close\r\n");
    let call_req = "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"roots_echo\",\"arguments\":{}}}";
    var cli, ok_c = send_http_req_raw(port, "POST", "/mcp", call_hdrs[..], call_req);
    assert(ok_c);
    defer h1::close(cli);

    var stream_raw: u8[>..] = [];
    assert(recv_http_head_and_some(cli, stream_raw, 40));
    let hdr_end = find_hdr_end(stream_raw[..]);
    assert(hdr_end > 0);

    // Keep reading until we see the roots/list SSE event
    var sse_buf:    u8[>..] = [];
    var srv_req_id: u8[>..] = [];
    for _ in 20 {
        extract_chunked_data_best_effort(stream_raw[hdr_end..], sse_buf);
        var p = http::new_sse_parser();
        http::sse_feed(p, sse_buf[..]) { ev =>
            if srv_req_id.len == 0 && ev.data.len > 0 {
                let _ = bidir_extract_srv_req_id(ev.data, srv_req_id);
            }
        };
        if srv_req_id.len > 0 { break; }
        assert(recv_http_head_and_some(cli, stream_raw, stream_raw.len + 1));
    }
    assert(srv_req_id.len > 0);

    // Reply on a second TCP connection POST /mcp carrying the JSON-RPC response for srv_req_id
    var reply_body: u8[>..] = [];
    reply_body.append("{\"jsonrpc\":\"2.0\",\"id\":");
    json::format_string(reply_body, srv_req_id[..]);
    reply_body.append(",\"result\":{\"roots\":[{\"uri\":\"file:///workspace\",\"name\":\"ws\"}]}}");
    let r_rep, ok_rep = tcp_exchange_one(port, "POST", "/mcp", sess_hdrs[..], reply_body[..], rx);
    assert(ok_rep && r_rep.status_code == 202);

    // Read remaining SSE stream until chunk end and verify final tools/call result
    var tail_chunk: u8[4096] = [0; 4096];
    loop {
        let n = h1::recv_slice(cli, tail_chunk[..], 3000);
        if n <= 0 { break; }
        stream_raw.append(tail_chunk[..n]);
    }
    let res_call, _, st_call = h1::parse_response_view(stream_raw[..], false);
    assert(st_call == h1::ParseStatus.Complete && res_call.status_code == 200);
    var full_sse: u8[>..] = [];
    assert(decode_chunked_sse_payload(res_call.body, full_sse));

    var p_fin = http::new_sse_parser();
    var got_uri: u8[>..] = [];
    http::sse_feed(p_fin, full_sse[..]) { ev =>
        if ev.data.len > 0 {
            let _ = extract_echo_text(ev.data, got_uri);
        }
    };
    assert(got_uri[..] == "file:///workspace");

    // Shut down server listener cleanly
    let shut_req = "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"shutdown\",\"arguments\":{}}}";
    let r_sh, ok_sh = tcp_exchange_one(port, "POST", "/mcp", sess_hdrs[..], shut_req, rx);
    assert(ok_sh && r_sh.status_code == 200);
}

fn test_http_sse_pump_bidir(t: lit::T&) {
    t.run("POST /mcp ctx.request_roots completes end-to-end via HttpSsePump") { sub =>
        var cfg = server::ServerConfig { name: "bidir-http", version: "0.1.0", .. };
        var srv = server::new_server(cfg);
        let id_roots = srv.add_tool("roots_echo", "Request roots from client", schema::object());
        let id_shut = srv.add_tool("shutdown", "Close server", schema::object());

        var state = http::HttpServerState { .. };
        http::init_http_state(state);
        var lis, ok_lis = h1::tcp_listen("127.0.0.1", 0, 16);
        sub.assert_true(ok_lis, "listen bidir port");
        defer h1::close(lis);

        let th = thread_spawn(bidir_roots_client_worker, lis.port);
        let handled = http::serve_http_listener(lis, srv, state, 0, 5000) { ctx, ev =>
            match ev {
                ToolCall call => {
                    if call.handler_id == id_roots {
                        var roots: types::Root[>..] = [];
                        let rst = ctx.request_roots(roots);
                        if rst == server::ServerReqStatus.Ok && roots.len > 0 {
                            ctx.reply_text(roots[0].uri[..]);
                        } else {
                            ctx.reply_error("roots_list_failed");
                        }
                    } else if call.handler_id == id_shut {
                        ctx.reply_text("bye");
                        server::close_server(srv);
                    }
                },
                _ => {},
            }
        };
        sub.assert_true(thread_wait(th), "bidir client thread passed");
        sub.assert_true(handled >= 4, "served initialize, initialized, roots_echo, shutdown");
    };
}

fn main() {
    var runner = lit::new_runner("mcp_http Wave 2 Streamable HTTP & Legacy SSE Suite", lit::Verbosity.Verbose);

    lit::run_case(runner, "1. Loopback TCP Streamable HTTP (/mcp)", test_streamable_http_loopback);
    lit::run_case(runner, "2. HTTP Security (Origin 403, Bearer 401, RFC 9728, 429)", test_http_security_integration);
    lit::run_case(runner, "3. Loopback TCP Legacy HTTP+SSE (/sse + /messages)", test_legacy_sse_loopback);
    lit::run_case(runner, "4. Multi-Client Lifecycle & Live Reactor SSE", test_multi_client_and_live_reactor_sse);
    lit::run_case(runner, "5. Bidirectional HttpSsePump (POST /mcp -> roots/list)", test_http_sse_pump_bidir);

    let ok = lit::finish(runner);
    assert(ok);
}
