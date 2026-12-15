// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Optional HTTP transport package (`mcp_http`) for goose-mcp layered on wing_h1.
// Provides Streamable HTTP (/mcp), legacy HTTP+SSE (/sse, /messages), Origin enforcement,
// constant-time Bearer auth + AuthVerifier hook, RFC 9728 metadata, and per-IP rate limiting.
namespace mcp_http;

import std;
import os;
import json;
import base64;
import crypto from "SorinS/goose-crypto@v0.9.8";
import wing_h1 from "github.com/Lemon4ksan/goose-wing@v0.3.0";
import mcp;

import http.sse;
import http.session;
import http.security;
import http.streamable;
import http.legacy_sse;

fn http_now_ms() -> i64 {
    return ::time_ns() / 1000000;
}

fn send_http_parse_error<Io>(io: Io&, st: wing_h1::ParseStatus) {
    match st {
        HeadersTooLarge => {
            let _ = send_http_status(io, 431, "Request Header Fields Too Large", true);
        },
        PayloadTooLarge => {
            let _ = send_http_status(io, 413, "Content Too Large", true);
        },
        _ => {
            let _ = send_http_status(io, 400, "Bad Request", true);
        },
    };
}

fn dispatch_mcp_endpoint<Io, Stage, Verifier, F>(
    io:         Io&,
    srv:        mcp_server::Server&,
    state:      HttpServerState&,
    stage:      Stage&,
    verifier:   const Verifier&,
    req:        const wing_h1::RequestView&,
    peer_ip:    const u8[:],
    now_ms:     i64,
    close_conn: bool,
) -> bool {
    if req.method == "POST" {
        return handle_mcp_post<Io, Stage, Verifier>(
            io, srv, state, stage, verifier, req, peer_ip, now_ms, close_conn,
        ) { ctx, ev => F(ctx, ev); };
    }
    if req.method == "GET" {
        return handle_mcp_get(io, srv, state, verifier, req, peer_ip, now_ms, close_conn);
    }
    if req.method == "DELETE" {
        return handle_mcp_delete(io, srv, state, verifier, req, peer_ip, now_ms, close_conn);
    }
    return send_http_status(io, 405, "Method Not Allowed", close_conn, "Allow", "GET, POST, DELETE");
}

fn dispatch_legacy_endpoint<Io, Stage, Verifier, F>(
    io:         Io&,
    srv:        mcp_server::Server&,
    state:      HttpServerState&,
    stage:      Stage&,
    verifier:   const Verifier&,
    req:        const wing_h1::RequestView&,
    peer_ip:    const u8[:],
    now_ms:     i64,
    close_conn: bool,
) -> bool, bool {
    if req.path == state.config.legacy_sse_path {
        if req.method == "GET" {
            return handle_legacy_sse_get(io, state, verifier, req, peer_ip, now_ms, close_conn), true;
        }
        return send_http_status(io, 405, "Method Not Allowed", close_conn, "Allow", "GET"), true;
    }
    if req.path == state.config.legacy_messages_path {
        if req.method == "POST" {
            return handle_legacy_sse_post<Io, Stage, Verifier>(
                io, srv, state, stage, verifier, req, peer_ip, now_ms, close_conn,
            ) { ctx, ev => F(ctx, ev); }, true;
        }
        return send_http_status(io, 405, "Method Not Allowed", close_conn, "Allow", "POST"), true;
    }
    return true, false;
}

// Dispatches one parsed HTTP/1.1 request across RFC 9728, Streamable HTTP, and Legacy SSE.
fn dispatch_http_request<Io, Stage, Verifier, F>(
    io:         Io&,
    srv:        mcp_server::Server&,
    state:      HttpServerState&,
    stage:      Stage&,
    verifier:   const Verifier&,
    req:        const wing_h1::RequestView&,
    peer_ip:    const u8[:],
    now_ms:     i64,
    close_conn: bool,
) -> bool {
    if req.path == state.config.well_known_path {
        return handle_well_known_resource(io, state, verifier, req, peer_ip, now_ms, close_conn);
    }
    if req.path == state.config.endpoint_path {
        return dispatch_mcp_endpoint<Io, Stage, Verifier>(
            io, srv, state, stage, verifier, req, peer_ip, now_ms, close_conn,
        ) { ctx, ev => F(ctx, ev); };
    }
    if state.config.enable_legacy_sse {
        let keep_open, matched = dispatch_legacy_endpoint<Io, Stage, Verifier>(
            io, srv, state, stage, verifier, req, peer_ip, now_ms, close_conn,
        ) { ctx, ev => F(ctx, ev); };
        if matched {
            return keep_open;
        }
    }
    return send_http_status(io, 404, "Not Found", close_conn);
}

// Serves one or more HTTP/1.1 requests over `<Io>` (`TcpStream` or `MemoryStream`) with deterministic `now_ms`.
fn serve_http_connection<Io, Stage, Verifier, F>(
    io:         Io&,
    srv:        mcp_server::Server&,
    state:      HttpServerState&,
    stage:      Stage&,
    verifier:   const Verifier&,
    peer_ip:    const u8[:],
    now_ms:     i64,
    timeout_ms: u32 = 5000,
) -> i64 {
    var rx_buf:  u8[>..] = [];
    var handled: i64     = 0;
    let max_total = state.config.max_request_bytes + wing_h1::MAX_H1_HEAD_BYTES;

    loop {
        if srv.lifecycle == mcp_types::ServerLifecycleState.Closed {
            break;
        }
        let req, consumed, st = read_http_request(io, rx_buf, max_total, timeout_ms);
        if st == wing_h1::ParseStatus.Incomplete {
            break;
        }
        if st != wing_h1::ParseStatus.Complete || consumed <= 0 {
            send_http_parse_error(io, st);
            break;
        }
        let close_conn = wing_h1::wants_close(req);
        let keep_open = dispatch_http_request<Io, Stage, Verifier>(
            io, srv, state, stage, verifier, req, peer_ip, now_ms, close_conn,
        ) { ctx, ev => F(ctx, ev); };
        consume_rx_prefix(rx_buf, consumed);
        handled += 1;
        if !keep_open || close_conn {
            break;
        }
    }
    return handled;
}

// Convenience overload with `NoOpStage` and `StaticBearerVerifier`.
fn serve_http_connection<Io, F>(
    io:         Io&,
    srv:        mcp_server::Server&,
    state:      HttpServerState&,
    peer_ip:    const u8[:] = "127.0.0.1",
    now_ms:     i64         = 0,
    timeout_ms: u32         = 5000,
) -> i64 {
    var stage = mcp_server::NoOpStage {};
    let verifier = StaticBearerVerifier {};
    let eff_now = if now_ms > 0 { now_ms } else { http_now_ms() };
    return serve_http_connection<Io, mcp_server::NoOpStage, StaticBearerVerifier>(
        io, srv, state, stage, verifier, peer_ip, eff_now, timeout_ms,
    ) { ctx, ev => F(ctx, ev); };
}

fn accept_and_serve_one<Stage, Verifier, F>(
    lis:        const wing_h1::TcpListener&,
    srv:        mcp_server::Server&,
    state:      HttpServerState&,
    stage:      Stage&,
    verifier:   const Verifier&,
    timeout_ms: u32,
) -> i64, bool {
    var conn, ok = wing_h1::accept(lis, timeout_ms);
    guard ok else { return 0, false; }
    defer wing_h1::close(conn);
    let now_ms = http_now_ms();
    if state.config.session_idle_timeout_ms > 0 {
        let _ = evict_expired_sessions(state.sessions, now_ms, state.config.session_idle_timeout_ms);
    }
    let n = serve_http_connection<wing_h1::TcpStream, Stage, Verifier>(
        conn, srv, state, stage, verifier, "127.0.0.1", now_ms, timeout_ms,
    ) { ctx, ev => F(ctx, ev); };
    return n, true;
}

fn should_continue_accept(srv: const mcp_server::Server&, max_conns: i64, served_conn: i64) -> bool {
    if srv.lifecycle == mcp_types::ServerLifecycleState.Closed { return false; }
    return max_conns <= 0 || served_conn < max_conns;
}

// Accepts and serves TCP connections on `lis` (`max_conns <= 0` loops until server Closed).
fn serve_http_listener<Stage, Verifier, F>(
    lis:        const wing_h1::TcpListener&,
    srv:        mcp_server::Server&,
    state:      HttpServerState&,
    stage:      Stage&,
    verifier:   const Verifier&,
    max_conns:  i64 = 0,
    timeout_ms: u32 = 5000,
) -> i64 {
    guard lis.fd > 0 else { return 0; }
    var total_reqs:  i64 = 0;
    var served_conn: i64 = 0;

    while should_continue_accept(srv, max_conns, served_conn) {
        let n, accepted = accept_and_serve_one<Stage, Verifier>(
            lis, srv, state, stage, verifier, timeout_ms,
        ) { ctx, ev => F(ctx, ev); };
        if !accepted {
            if max_conns > 0 { break; }
            continue;
        }
        total_reqs += n;
        served_conn += 1;
    }
    return total_reqs;
}

// Convenience overload with `NoOpStage` and `StaticBearerVerifier`.
fn serve_http_listener<F>(
    lis:        const wing_h1::TcpListener&,
    srv:        mcp_server::Server&,
    state:      HttpServerState&,
    max_conns:  i64 = 0,
    timeout_ms: u32 = 5000,
) -> i64 {
    var stage = mcp_server::NoOpStage {};
    let verifier = StaticBearerVerifier {};
    return serve_http_listener<mcp_server::NoOpStage, StaticBearerVerifier>(
        lis, srv, state, stage, verifier, max_conns, timeout_ms,
    ) { ctx, ev => F(ctx, ev); };
}
