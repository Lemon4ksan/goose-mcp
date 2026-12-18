// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// MCP legacy HTTP+SSE transport (2024-11-05 compatibility: GET /sse and POST /messages?sessionId=...).
namespace mcp_http;

import std;
import wing_h1 from "github.com/Lemon4ksan/goose-wing@v0.4.0";
import server.server;
import server.result;
import server.dispatch;
import .sse;
import .session;
import .security;
import .streamable;
import types.protocol;

namespace h1 = wing_h1;

fn build_legacy_endpoint_url(messages_path: const u8[:], sid: const u8[:], out: u8[>..]&) {
    out.clear();
    out.append(messages_path);
    out.append("?sessionId=");
    out.append(sid);
}

fn send_legacy_sse_replay<Io>(
    io:            Io&,
    state:         HttpServerState&,
    slot:          i64,
    last_event_id: const u8[:],
) -> bool {
    var stream_ok = true;
    // Without Last-Event-ID on a session reconnect, emit buffered message events after endpoint.
    let after_id = if last_event_id.len > 0 { last_event_id } else { "1" };
    let _ = replay_after(state.sessions, slot, after_id) { ev =>
        if stream_ok {
            stream_ok = send_sse_chunk(io, ev.event, ev.data, ev.id, 0);
        }
    };
    guard stream_ok else { return false; }
    if state.hold_sse {
        state.last_sse_upgraded = true;
        state.last_sse_slot = slot;
        let nseq = get_session_next_seq(state.sessions, slot);
        state.last_sse_seq = if nseq > 0 { nseq - 1 } else { 0 };
        return true;
    }
    return send_http_chunk_end(io);
}

// Handles legacy 2024-11-05 `GET /sse`: creates a session (or reconnects via `?sessionId=...`)
// and streams `event: endpoint` + queued SSE events over HTTP/1.1 chunked framing.
fn handle_legacy_sse_get<Io, Verifier>(
    io:         Io&,
    state:      HttpServerState&,
    verifier:   const Verifier&,
    req:        const h1::RequestView&,
    peer_ip:    const u8[:],
    now_ms:     i64,
    close_conn: bool,
) -> bool {
    guard run_http_security_gate(io, state, verifier, req, peer_ip, now_ms, close_conn) else {
        return true;
    }

    var q_sid: u8[..64] = [];
    let q_match = h1::query_param(req, "sessionId", q_sid);
    if q_match == h1::QueryMatch.Value && q_sid.len > 0 {
        let slot, found = find_session(state.sessions, q_sid[..]);
        if !found {
            return send_http_status(io, 404, "Session not found", close_conn);
        }
        let _ = touch_session(state.sessions, slot, now_ms);
        guard send_sse_stream_headers(io, "", close_conn) else { return false; }
        return send_legacy_sse_replay(io, state, slot, h1::header(req, "last-event-id"));
    }

    let slot, ok = create_session(state.sessions, "2024-11-05", now_ms);
    if !ok {
        return send_http_status(io, 503, "Maximum HTTP sessions reached", close_conn);
    }

    var sid_copy: u8[..64] = [];
    let _ = sec_try_set_buf(sid_copy, get_session_id(state.sessions, slot));
    var endpoint_url: u8[>..] = [];
    build_legacy_endpoint_url(state.config.legacy_messages_path, sid_copy[..], endpoint_url);

    var ep_id: u8[..64] = [];
    let _ = push_replay_event(state.sessions, slot, "endpoint", endpoint_url[..], ep_id);

    guard send_sse_stream_headers(io, "", close_conn) else { return false; }
    guard send_sse_chunk(io, "endpoint", endpoint_url[..], ep_id[..], state.config.sse_retry_ms) else {
        return false;
    }
    if state.hold_sse {
        state.last_sse_upgraded = true;
        state.last_sse_slot = slot;
        let nseq = get_session_next_seq(state.sessions, slot);
        state.last_sse_seq = if nseq > 0 { nseq - 1 } else { 0 };
        return true;
    }
    return send_http_chunk_end(io);
}

// Handles legacy 2024-11-05 `POST /messages?sessionId=...`: dispatches JSON-RPC into the
// session's SSE replay ring and responds with `202 Accepted`.
fn handle_legacy_sse_post<Io, Stage, Verifier, F>(
    io:         Io&,
    srv:        mcp_server::Server&,
    state:      HttpServerState&,
    stage:      Stage&,
    verifier:   const Verifier&,
    req:        const h1::RequestView&,
    peer_ip:    const u8[:],
    now_ms:     i64,
    close_conn: bool,
) -> bool {
    guard run_http_security_gate(io, state, verifier, req, peer_ip, now_ms, close_conn) else {
        return true;
    }
    if !is_json_content_type(h1::header(req, "content-type")) {
        return send_http_status(io, 415, "Unsupported Media Type", close_conn);
    }

    var q_sid: u8[..64] = [];
    let q_match = h1::query_param(req, "sessionId", q_sid);
    if q_match != h1::QueryMatch.Value || q_sid.len == 0 {
        return send_http_status(io, 400, "Missing sessionId query parameter", close_conn);
    }
    let slot, found = find_session(state.sessions, q_sid[..]);
    if !found {
        return send_http_status(io, 404, "Session not found", close_conn);
    }
    let _ = touch_session(state.sessions, slot, now_ms);

    var body_buf: u8[>..] = [];
    let body_err = decode_http_body(req, state.config.max_request_bytes, body_buf);
    if body_err != 0 {
        return send_http_status(io, body_err, "Invalid request body", close_conn);
    }

    mcp_server::set_now_ms(srv, now_ms);
    mcp_server::clear(state.outbox);
    let saved, restore_srv = prepare_post_session_state(srv, state, slot, false);
    var pump = mcp_server::NoOpPump {};
    let ok_disp = mcp_server::dispatch_frame<Stage, mcp_server::NoOpPump>(
        srv, body_buf[..], stage, pump, state.outbox,
    ) { ctx, ev => F(ctx, ev); };
    if !srv.config.stateless {
        save_session_lifecycle(state.sessions, slot, srv);
        if srv.lifecycle == mcp_types::ServerLifecycleState.Ready {
            let _ = set_session_initialized(state.sessions, slot, true);
        }
        let _ = set_protocol_version(
            state.sessions, slot, mcp_types::protocol_version_str(srv.negotiated_version),
        );
    }
    if restore_srv && srv.lifecycle != mcp_types::ServerLifecycleState.Closed {
        restore_server_lifecycle(srv, saved);
    }
    guard ok_disp else {
        let _ = send_http_status(io, 500, "Server closed or aborted", true);
        return false;
    }

    let n = mcp_server::frame_count(state.outbox);
    for i in n {
        let frame = mcp_server::frame_at(state.outbox, i);
        var ev_id: u8[..64] = [];
        let _ = push_replay_event(state.sessions, slot, "message", frame, ev_id);
    }
    return send_http_status(io, 202, "", close_conn);
}
