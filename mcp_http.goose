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
import crypto from "SorinS/goose-crypto@v0.9.9";
import wing_h1 from "github.com/Lemon4ksan/goose-wing@v0.4.0";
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

fn should_continue_listener(srv: const mcp_server::Server&, r: const HttpReactor&, max_conns: i64) -> bool {
    if srv.lifecycle == mcp_types::ServerLifecycleState.Closed { return false; }
    if max_conns > 0 && r.accepted_total >= max_conns && r.active_count == 0 {
        return false;
    }
    return true;
}

const MAX_HTTP_CONNS:           i64 = 64;
const REACTOR_EV_READ:          u32 = 1;
const REACTOR_EV_ERR:           u32 = 4;
const REACTOR_EV_HUP:           u32 = 8;
const RX_ARENA_COMPACT_MIN_LEN: i64 = 262144;

struct HttpConnSlot {
    active:          bool               = false,
    stream:          wing_h1::TcpStream = wing_h1::TcpStream { .. },
    peer_ip:         u8[..64]           = [],
    rx_off:          i64                = 0,
    rx_len:          i64                = 0,
    is_sse:          bool               = false,
    sse_slot:        i64                = -1,
    last_pushed_seq: u64                = 0,
}

// Multiplexed non-blocking TCP + live SSE reactor supporting up to `MAX_HTTP_CONNS` sockets.
root struct HttpReactor {
    epfd:           i64                          = -1,
    listener_fd:    i64                          = -1,
    listener_added: bool                         = false,
    conns:          HttpConnSlot[MAX_HTTP_CONNS] = [HttpConnSlot { .. }; MAX_HTTP_CONNS],
    active_count:   i64                          = 0,
    accepted_total: i64                          = 0,
    handled_reqs:   i64                          = 0,
    dead_rx_bytes:  i64                          = 0,
    rx_arena:       u8[>..]                      = [],
}

fn init_http_reactor(r: HttpReactor&, lis: const wing_h1::TcpListener&) -> bool {
    guard lis.fd > 0 else { return false; }
    if r.epfd >= 0 {
        return r.listener_fd == lis.fd;
    }
    let epfd = native_mcp_epoll_create();
    guard epfd >= 0 else { return false; }
    let _ = native_mcp_tcp_set_nonblocking(lis.fd, 1);
    guard native_mcp_epoll_add(epfd, lis.fd, REACTOR_EV_READ, 0) == 0 else {
        native_mcp_epoll_close(epfd);
        return false;
    }
    r.epfd = epfd;
    r.listener_fd = lis.fd;
    r.listener_added = true;
    return true;
}

fn close_http_reactor(r: HttpReactor&) {
    for i in MAX_HTTP_CONNS {
        let slot .= r.conns[i];
        if slot.active {
            if r.epfd >= 0 && slot.stream.fd > 0 {
                let _ = native_mcp_epoll_del(r.epfd, slot.stream.fd);
            }
            wing_h1::close(slot.stream);
            slot = HttpConnSlot { .. };
        }
    }
    if r.epfd >= 0 {
        native_mcp_epoll_close(r.epfd);
    }
    if r.listener_fd > 0 {
        let _ = native_mcp_tcp_set_nonblocking(r.listener_fd, 0);
    }
    r.epfd = -1;
    r.listener_fd = -1;
    r.listener_added = false;
    r.active_count = 0;
    r.accepted_total = 0;
    r.handled_reqs = 0;
    r.dead_rx_bytes = 0;
    r.rx_arena.clear();
}

fn reactor_close_slot(r: HttpReactor&, idx: i64) {
    guard idx >= 0 && idx < MAX_HTTP_CONNS else { return; }
    let slot .= r.conns[idx];
    guard slot.active else { return; }
    if r.epfd >= 0 && slot.stream.fd > 0 {
        let _ = native_mcp_epoll_del(r.epfd, slot.stream.fd);
    }
    wing_h1::close(slot.stream);
    r.dead_rx_bytes += slot.rx_len;
    slot = HttpConnSlot { .. };
    if r.active_count > 0 {
        r.active_count -= 1;
    }
    if r.active_count == 0 {
        r.rx_arena.clear();
        r.dead_rx_bytes = 0;
    }
}

fn reactor_slot_rx_slice(r: const HttpReactor&, idx: i64) -> const u8[:] {
    guard idx >= 0 && idx < MAX_HTTP_CONNS else { return ""; }
    let slot .= r.conns[idx];
    let off = slot.rx_off;
    let end = off + slot.rx_len;
    guard slot.rx_len > 0 && off >= 0 && end >= off && end <= r.rx_arena.len else {
        return "";
    }
    return r.rx_arena[off..end];
}

fn reactor_compact_rx_if_needed(r: HttpReactor&) {
    guard r.rx_arena.len >= RX_ARENA_COMPACT_MIN_LEN && r.dead_rx_bytes * 2 >= r.rx_arena.len else {
        return;
    }
    var compacted: u8[>..] = [];
    for &slot in r.conns {
        if !slot.active || slot.rx_len <= 0 { continue; }
        let off = slot.rx_off;
        let end = off + slot.rx_len;
        if off >= 0 && end >= off && end <= r.rx_arena.len {
            let new_off = compacted.len;
            compacted.append(r.rx_arena[off..end]);
            slot.rx_off = new_off;
        } else {
            slot.rx_off = 0;
            slot.rx_len = 0;
        }
    }
    r.rx_arena.clear();
    r.rx_arena.append(compacted);
    r.dead_rx_bytes = 0;
}

fn reactor_append_slot_rx(r: HttpReactor&, idx: i64, data: const u8[:]) {
    guard idx >= 0 && idx < MAX_HTTP_CONNS && data.len > 0 else { return; }
    reactor_compact_rx_if_needed(r);
    let slot .= r.conns[idx];
    if slot.rx_len <= 0 {
        slot.rx_off = r.rx_arena.len;
        r.rx_arena.append(data);
        slot.rx_len = data.len;
        return;
    }
    let off = slot.rx_off;
    let end = off + slot.rx_len;
    if off >= 0 && end == r.rx_arena.len {
        r.rx_arena.append(data);
        slot.rx_len += data.len;
        return;
    }
    var relocated: u8[>..] = [];
    if off >= 0 && end >= off && end <= r.rx_arena.len {
        relocated.append(r.rx_arena[off..end]);
        r.dead_rx_bytes += slot.rx_len;
    }
    let new_off = r.rx_arena.len;
    r.rx_arena.append(relocated[..]);
    r.rx_arena.append(data);
    slot.rx_off = new_off;
    slot.rx_len = relocated.len + data.len;
}

fn reactor_consume_slot_rx(r: HttpReactor&, idx: i64, consumed: i64) {
    guard idx >= 0 && idx < MAX_HTTP_CONNS && consumed > 0 else { return; }
    let slot .= r.conns[idx];
    if consumed >= slot.rx_len {
        r.dead_rx_bytes += slot.rx_len;
        slot.rx_off = 0;
        slot.rx_len = 0;
        return;
    }
    slot.rx_off += consumed;
    slot.rx_len -= consumed;
    r.dead_rx_bytes += consumed;
}

fn reactor_find_free_slot(r: const HttpReactor&) -> i64 {
    for &slot, i in r.conns {
        if !slot.active {
            return i;
        }
    }
    return -1;
}

fn reactor_accept_one(r: HttpReactor&) -> i64 {
    guard r.active_count < MAX_HTTP_CONNS else { return -1; }
    let idx = reactor_find_free_slot(r);
    guard idx >= 0 && idx < MAX_HTTP_CONNS else { return -1; }

    let cfd = native_mcp_tcp_accept_nonblocking(r.listener_fd);
    guard cfd > 0 else { return -1; }

    let _ = native_mcp_tcp_set_nonblocking(cfd, 1);
    let _ = native_mcp_tcp_set_nodelay(cfd, 1);
    if native_mcp_epoll_add(r.epfd, cfd, REACTOR_EV_READ, (idx + 1) as u64) != 0 {
        var tmp = wing_h1::TcpStream { fd: cfd };
        wing_h1::close(tmp);
        return -1;
    }

    let slot .= r.conns[idx];
    slot = HttpConnSlot {
        active: true,
        stream: wing_h1::TcpStream { fd: cfd },
        ..
    };
    let _ = get_tcp_peer_ip(cfd, slot.peer_ip);
    r.active_count += 1;
    r.accepted_total += 1;
    return idx;
}

fn reactor_has_sse_conn(r: const HttpReactor&) -> bool {
    for &slot in r.conns {
        if slot.active && slot.is_sse {
            return true;
        }
    }
    return false;
}

fn reactor_push_pending_to_stateless(r: HttpReactor&, state: const HttpServerState&) {
    let n_pending = mcp_server::frame_count(state.pending_sse);
    for i in MAX_HTTP_CONNS {
        let slot .= r.conns[i];
        if !slot.active || !slot.is_sse || slot.sse_slot >= 0 { continue; }
        var ok = true;
        for f_idx in n_pending {
            let frame = mcp_server::frame_at(state.pending_sse, f_idx);
            if !send_sse_chunk(slot.stream, "message", frame, "", 0) {
                ok = false;
                break;
            }
        }
        if !ok {
            reactor_close_slot(r, i);
        }
    }
}

fn reactor_enqueue_pending_sse(r: HttpReactor&, state: HttpServerState&) {
    let n_pending = mcp_server::frame_count(state.pending_sse);
    guard n_pending > 0 else { return; }

    var seen_sess: bool[MAX_HTTP_SESSIONS] = [false; MAX_HTTP_SESSIONS];
    for &slot in r.conns {
        if !slot.active || !slot.is_sse { continue; }
        let s_idx = slot.sse_slot;
        if s_idx >= 0 && s_idx < MAX_HTTP_SESSIONS && !seen_sess[s_idx] {
            seen_sess[s_idx] = true;
            for f_idx in n_pending {
                let frame = mcp_server::frame_at(state.pending_sse, f_idx);
                var ev_id: u8[..64] = [];
                let _ = push_replay_event(state.sessions, s_idx, "message", frame, ev_id);
            }
        }
    }
    reactor_push_pending_to_stateless(r, state);
    mcp_server::clear(state.pending_sse);
}

fn reactor_flush_slot_sse(r: HttpReactor&, idx: i64, state: const HttpServerState&) -> i64 {
    guard idx >= 0 && idx < MAX_HTTP_CONNS else { return 0; }
    let slot .= r.conns[idx];
    guard slot.active && slot.is_sse && slot.sse_slot >= 0 else { return 0; }

    let s_idx = slot.sse_slot;
    var sess_active = false;
    if s_idx >= 0 && s_idx < MAX_HTTP_SESSIONS {
        sess_active = state.sessions.sessions[s_idx].active;
    }
    if !sess_active {
        let _ = send_http_chunk_end(slot.stream);
        reactor_close_slot(r, idx);
        return 0;
    }

    var flushed: i64 = 0;
    var failed = false;
    var max_seq = slot.last_pushed_seq;
    replay_events_after_seq(state.sessions, s_idx, slot.last_pushed_seq) { ev =>
        if !failed {
            if send_sse_chunk(slot.stream, ev.event, ev.data, ev.id, 0) {
                max_seq = ev.seq;
                flushed += 1;
            } else {
                failed = true;
            }
        }
    };
    if failed {
        reactor_close_slot(r, idx);
        return flushed;
    }
    slot.last_pushed_seq = max_seq;
    return flushed;
}

// Flushes pending notifications and newly recorded replay events to all open SSE connections.
fn flush_reactor_sse(r: HttpReactor&, state: HttpServerState&) -> i64 {
    guard reactor_has_sse_conn(r) else { return 0; }
    reactor_enqueue_pending_sse(r, state);
    var total: i64 = 0;
    for i in MAX_HTTP_CONNS {
        if r.conns[i].active && r.conns[i].is_sse {
            total += reactor_flush_slot_sse(r, i, state);
        }
    }
    return total;
}

// Pushes a server-initiated JSON-RPC frame to `state.pending_sse` and immediately flushes open SSE peers.
fn push_sse_notification(r: HttpReactor&, state: HttpServerState&, frame: const u8[:]) -> i64 {
    mcp_server::push_frame(state.pending_sse, frame);
    return flush_reactor_sse(r, state);
}

fn reactor_accept_rx_chunk(r: HttpReactor&, idx: i64, data: const u8[:], max_total: i64) -> bool {
    let slot .= r.conns[idx];
    if slot.is_sse { return true; }
    if slot.rx_len + data.len > max_total {
        let _ = send_http_status(slot.stream, 413, "Content Too Large", true);
        return false;
    }
    reactor_append_slot_rx(r, idx, data);
    return true;
}

fn reactor_drain_socket_rx(r: HttpReactor&, idx: i64, max_total: i64) -> bool, bool {
    guard idx >= 0 && idx < MAX_HTTP_CONNS else { return false, true; }
    let slot .= r.conns[idx];
    var chunk: u8[4096] = [0; 4096];
    loop {
        let recvd = wing_h1::recv_slice(slot.stream, chunk[..], 0);
        if recvd == -2 { return false, false; }
        if recvd == 0 { return true, false; }
        if recvd < 0 { return false, true; }
        let n = recvd as i64;
        guard n > 0 && n <= chunk.len else { return false, true; }
        if !reactor_accept_rx_chunk(r, idx, chunk[..n], max_total) {
            return false, true;
        }
    }
}

fn reactor_dispatch_slot_req<Stage, Verifier, F>(
    r:          HttpReactor&,
    idx:        i64,
    srv:        mcp_server::Server&,
    state:      HttpServerState&,
    stage:      Stage&,
    verifier:   const Verifier&,
    req:        const wing_h1::RequestView&,
    consumed:   i64,
    now_ms:     i64,
    timeout_ms: u32,
    hold_sse:   bool,
) -> bool {
    let slot .= r.conns[idx];
    let close_conn = wing_h1::wants_close(req);
    state.hold_sse = hold_sse;
    state.active_client_fd = slot.stream.fd;
    state.active_listener_fd = r.listener_fd;
    state.active_timeout_ms = timeout_ms;
    state.last_sse_upgraded = false;
    state.last_sse_slot = -1;
    state.last_sse_seq = 0;

    let keep_open = dispatch_http_request<wing_h1::TcpStream, Stage, Verifier>(
        slot.stream, srv, state, stage, verifier, req, slot.peer_ip[..], now_ms, close_conn,
    ) { ctx, ev => F(ctx, ev); };

    state.active_client_fd = -1;
    state.active_listener_fd = -1;
    state.hold_sse = false;

    reactor_consume_slot_rx(r, idx, consumed);
    r.handled_reqs += 1;

    if state.last_sse_upgraded {
        slot.is_sse = true;
        slot.sse_slot = state.last_sse_slot;
        slot.last_pushed_seq = state.last_sse_seq;
        return true;
    }
    if !keep_open || close_conn {
        reactor_close_slot(r, idx);
        return false;
    }
    return true;
}

fn reactor_step_one_slot_request<Stage, Verifier, F>(
    r:          HttpReactor&,
    idx:        i64,
    srv:        mcp_server::Server&,
    state:      HttpServerState&,
    stage:      Stage&,
    verifier:   const Verifier&,
    now_ms:     i64,
    timeout_ms: u32,
    hold_sse:   bool,
) -> i32 {
    let slot .= r.conns[idx];
    let rx_view = reactor_slot_rx_slice(r, idx);
    let req, consumed, st = wing_h1::parse_request_view(rx_view);
    if st == wing_h1::ParseStatus.Incomplete {
        return 0;
    }
    if st != wing_h1::ParseStatus.Complete || consumed <= 0 {
        send_http_parse_error(slot.stream, st);
        return -1;
    }
    let keep_open = reactor_dispatch_slot_req<Stage, Verifier>(
        r, idx, srv, state, stage, verifier, req, consumed, now_ms, timeout_ms, hold_sse,
    ) { ctx, ev => F(ctx, ev); };
    return if keep_open { 1 } else { -2 };
}

fn reactor_process_slot_requests<Stage, Verifier, F>(
    r:          HttpReactor&,
    idx:        i64,
    srv:        mcp_server::Server&,
    state:      HttpServerState&,
    stage:      Stage&,
    verifier:   const Verifier&,
    peer_eof:   bool,
    now_ms:     i64,
    timeout_ms: u32,
    hold_sse:   bool,
) {
    let slot .= r.conns[idx];
    while slot.active && !slot.is_sse && slot.rx_len > 0 {
        let rc = reactor_step_one_slot_request<Stage, Verifier>(
            r, idx, srv, state, stage, verifier, now_ms, timeout_ms, hold_sse,
        ) { ctx, ev => F(ctx, ev); };
        if rc == 0 {
            if peer_eof {
                reactor_close_slot(r, idx);
            }
            return;
        }
        if rc == -1 {
            reactor_close_slot(r, idx);
            return;
        }
        if rc < 0 {
            return;
        }
    }
    if slot.active && !slot.is_sse && peer_eof && slot.rx_len == 0 {
        reactor_close_slot(r, idx);
    }
}

fn reactor_handle_readable_slot<Stage, Verifier, F>(
    r:          HttpReactor&,
    idx:        i64,
    srv:        mcp_server::Server&,
    state:      HttpServerState&,
    stage:      Stage&,
    verifier:   const Verifier&,
    now_ms:     i64,
    timeout_ms: u32,
    hold_sse:   bool,
) {
    guard idx >= 0 && idx < MAX_HTTP_CONNS else { return; }
    let slot .= r.conns[idx];
    guard slot.active else { return; }

    let max_total = state.config.max_request_bytes + wing_h1::MAX_H1_HEAD_BYTES;
    let peer_eof, fatal = reactor_drain_socket_rx(r, idx, max_total);
    if fatal {
        reactor_close_slot(r, idx);
        return;
    }
    if slot.is_sse {
        if peer_eof {
            reactor_close_slot(r, idx);
        }
        return;
    }
    reactor_process_slot_requests<Stage, Verifier>(
        r, idx, srv, state, stage, verifier, peer_eof, now_ms, timeout_ms, hold_sse,
    ) { ctx, ev => F(ctx, ev); };
}

fn reactor_accept_and_drain<Stage, Verifier, F>(
    r:          HttpReactor&,
    srv:        mcp_server::Server&,
    state:      HttpServerState&,
    stage:      Stage&,
    verifier:   const Verifier&,
    now_ms:     i64,
    timeout_ms: u32,
    max_conns:  i64,
    hold_sse:   bool,
) -> i64 {
    var accepted: i64 = 0;
    for _ in MAX_HTTP_CONNS {
        if max_conns > 0 && r.accepted_total >= max_conns {
            if r.listener_added {
                let _ = native_mcp_epoll_del(r.epfd, r.listener_fd);
                r.listener_added = false;
            }
            break;
        }
        let idx = reactor_accept_one(r);
        if idx < 0 { break; }
        accepted += 1;
        reactor_handle_readable_slot<Stage, Verifier>(
            r, idx, srv, state, stage, verifier, now_ms, timeout_ms, hold_sse,
        ) { ctx, ev => F(ctx, ev); };
    }
    return accepted;
}

fn reactor_dispatch_poll_event<Stage, Verifier, F>(
    r:          HttpReactor&,
    udata:      u64,
    ev_mask:    u32,
    srv:        mcp_server::Server&,
    state:      HttpServerState&,
    stage:      Stage&,
    verifier:   const Verifier&,
    now_ms:     i64,
    timeout_ms: u32,
    max_conns:  i64,
    hold_sse:   bool,
) {
    if udata == 0 {
        let _ = reactor_accept_and_drain<Stage, Verifier>(
            r, srv, state, stage, verifier, now_ms, timeout_ms, max_conns, hold_sse,
        ) { ctx, ev => F(ctx, ev); };
        return;
    }
    let idx = (udata - 1) as i64;
    guard idx >= 0 && idx < MAX_HTTP_CONNS else { return; }
    if (ev_mask & REACTOR_EV_READ) != 0 {
        reactor_handle_readable_slot<Stage, Verifier>(
            r, idx, srv, state, stage, verifier, now_ms, timeout_ms, hold_sse,
        ) { ctx, ev => F(ctx, ev); };
    }
    if r.conns[idx].active && (ev_mask & (REACTOR_EV_ERR | REACTOR_EV_HUP)) != 0 {
        reactor_close_slot(r, idx);
    }
}

fn step_http_reactor_internal<Stage, Verifier, F>(
    r:          HttpReactor&,
    lis:        const wing_h1::TcpListener&,
    srv:        mcp_server::Server&,
    state:      HttpServerState&,
    stage:      Stage&,
    verifier:   const Verifier&,
    wait_ms:    i32,
    timeout_ms: u32,
    max_conns:  i64,
    hold_sse:   bool,
) -> i64 {
    if r.epfd < 0 {
        guard init_http_reactor(r, lis) else { return 0; }
    }
    var out_fds:    i64[MAX_HTTP_CONNS] = [0; MAX_HTTP_CONNS];
    var out_udata:  u64[MAX_HTTP_CONNS] = [0; MAX_HTTP_CONNS];
    var out_events: u32[MAX_HTTP_CONNS] = [0; MAX_HTTP_CONNS];

    let n = native_mcp_epoll_wait_events(
        r.epfd, out_fds[..], out_udata[..], out_events[..], wait_ms,
    ) as i64;
    let now_ms = http_now_ms();
    if state.config.session_idle_timeout_ms > 0 {
        let _ = evict_expired_sessions(state.sessions, now_ms, state.config.session_idle_timeout_ms);
    }
    guard n > 0 && n <= MAX_HTTP_CONNS else {
        let _ = flush_reactor_sse(r, state);
        return 0;
    }
    for i in n {
        reactor_dispatch_poll_event<Stage, Verifier>(
            r, out_udata[i], out_events[i], srv, state, stage, verifier, now_ms, timeout_ms, max_conns, hold_sse,
        ) { ctx, ev => F(ctx, ev); };
    }
    let _ = flush_reactor_sse(r, state);
    return n;
}

// Runs one non-blocking reactor step (accepts, reads, dispatches, and flushes live SSE streams).
fn step_http_reactor<Stage, Verifier, F>(
    reactor:    HttpReactor&,
    lis:        const wing_h1::TcpListener&,
    srv:        mcp_server::Server&,
    state:      HttpServerState&,
    stage:      Stage&,
    verifier:   const Verifier&,
    wait_ms:    i32 = 50,
    timeout_ms: u32 = 5000,
) -> i64 {
    return step_http_reactor_internal<Stage, Verifier>(
        reactor, lis, srv, state, stage, verifier, wait_ms, timeout_ms, 0, true,
    ) { ctx, ev => F(ctx, ev); };
}

// Convenience overload with `NoOpStage` and `StaticBearerVerifier`.
fn step_http_reactor<F>(
    reactor:    HttpReactor&,
    lis:        const wing_h1::TcpListener&,
    srv:        mcp_server::Server&,
    state:      HttpServerState&,
    wait_ms:    i32 = 50,
    timeout_ms: u32 = 5000,
) -> i64 {
    var stage = mcp_server::NoOpStage {};
    let verifier = StaticBearerVerifier {};
    return step_http_reactor<mcp_server::NoOpStage, StaticBearerVerifier>(
        reactor, lis, srv, state, stage, verifier, wait_ms, timeout_ms,
    ) { ctx, ev => F(ctx, ev); };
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
    var reactor = HttpReactor { .. };
    guard init_http_reactor(reactor, lis) else { return 0; }
    defer close_http_reactor(reactor);

    let hold_sse = max_conns <= 0;
    let step_ms: i32 = if timeout_ms > 0 { min(timeout_ms as i64, 1000) as i32 } else { 50 };
    var idle_start_ms = http_now_ms();

    while should_continue_listener(srv, reactor, max_conns) {
        let events = step_http_reactor_internal<Stage, Verifier>(
            reactor, lis, srv, state, stage, verifier, step_ms, timeout_ms, max_conns, hold_sse,
        ) { ctx, ev => F(ctx, ev); };
        if events > 0 {
            idle_start_ms = http_now_ms();
            continue;
        }
        if max_conns > 0 && reactor.accepted_total == 0 {
            if (http_now_ms() - idle_start_ms) >= (timeout_ms as i64) {
                break;
            }
        }
    }
    return reactor.handled_reqs;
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
