// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// MCP Streamable HTTP transport (2025-03-26 / 2025-06-18 / 2025-11-25) layered on wing_h1.
namespace mcp_http;

import std;
import wing_h1 from "github.com/Lemon4ksan/goose-wing@v0.4.0";
import wire.error;
import wire.jsonrpc;
import wire.codec;
import types.protocol;
import server.server;
import server.stage;
import server.result;
import server.dispatch;
import .sse;
import .session;
import .security;

namespace h1 = wing_h1;

const HTTP_MAX_EXTRA_HDRS: i64 = 1024;
const HTTP_RECV_CHUNK:     i64 = 4096;

extern fn native_mcp_tcp_accept_nonblocking(listener_fd: i64) -> i64 = "wing_tcp_accept_nonblocking";
extern fn native_mcp_tcp_set_nonblocking(sock_fd: i64, nonblocking: i32) -> i32 = "wing_tcp_set_nonblocking";
extern fn native_mcp_tcp_set_nodelay(sock_fd: i64, enable: i32) -> i32 = "wing_tcp_set_nodelay";
extern fn native_mcp_epoll_create() -> i64 = "wing_epoll_create";
extern fn native_mcp_epoll_add(epfd: i64, sock_fd: i64, events: u32, udata: u64) -> i32 = "wing_epoll_add";
extern fn native_mcp_epoll_del(epfd: i64, sock_fd: i64) -> i32 = "wing_epoll_del";
extern fn native_mcp_epoll_wait_events(
    epfd:       i64,
    out_fds:    i64[:],
    out_udata:  u64[:],
    out_events: u32[:],
    timeout_ms: i32,
) -> i32 = "wing_epoll_wait_events";
extern fn native_mcp_epoll_close(epfd: i64) = "wing_epoll_close";

struct HttpServerConfig {
    endpoint_path:           const u8[:]               = "/mcp",
    legacy_sse_path:         const u8[:]               = "/sse",
    legacy_messages_path:    const u8[:]               = "/messages",
    well_known_path:         const u8[:]               = "/.well-known/oauth-protected-resource",
    require_session_id:      bool                      = true,
    prefer_sse_response:     bool                      = false,
    enable_legacy_sse:       bool                      = true,
    sse_retry_ms:            u32                       = 3000,
    session_idle_timeout_ms: i64                       = 0,
    max_request_bytes:       i64                       = 4194304,
    trust_proxy_headers:     bool                      = false,
    trust_x_forwarded_for:   bool                      = false,
    origin_policy:           OriginPolicy              = new_origin_policy(),
    auth_config:             AuthConfig                = AuthConfig { .. },
    protected_resource:      ProtectedResourceMetadata = ProtectedResourceMetadata { .. },
    rate_limit:              RateLimitConfig           = RateLimitConfig { enabled: true, capacity: 120, refill_per_sec: 60 },
}

root struct HttpServerState {
    config:             HttpServerConfig   = HttpServerConfig { .. },
    sessions:           SessionStore       = SessionStore { .. },
    limiter:            IpRateLimiter      = IpRateLimiter { .. },
    outbox:             mcp_server::Outbox = mcp_server::Outbox { .. },
    pending_sse:        mcp_server::Outbox = mcp_server::Outbox { .. },
    active_client_fd:   i64                = -1,
    active_listener_fd: i64                = -1,
    active_timeout_ms:  u32                = 5000,
    hold_sse:           bool               = false,
    last_sse_upgraded:  bool               = false,
    last_sse_slot:      i64                = -1,
    last_sse_seq:       u64                = 0,
}

fn init_http_state(state: HttpServerState&, cfg: HttpServerConfig = HttpServerConfig { .. }) {
    state.config = cfg;
    state.limiter = new_rate_limiter(cfg.rate_limit.capacity, cfg.rate_limit.refill_per_sec, cfg.rate_limit.enabled);
}

struct HttpResponseBuf {
    status_code:  u16        = 200,
    content_type: u8[..64]   = "application/json",
    extra_hdrs:   u8[..1024] = [],
    close_conn:   bool       = false,
    body:         u8[>..]    = [],
}

// ---- HTTP/1.1 Wire Serialization & Chunked SSE Framing ----------------------

fn append_http_header(res: HttpResponseBuf&, name: const u8[:], val: const u8[:]) -> bool {
    guard h1::is_valid_token(name) && h1::is_valid_field_value(val) else { return false; }
    let needed = name.len + 2 + val.len + 2;
    guard res.extra_hdrs.len + needed <= res.extra_hdrs.cap else { return false; }
    res.extra_hdrs.append(name);
    res.extra_hdrs.append(": ");
    res.extra_hdrs.append(val);
    res.extra_hdrs.append("\r\n");
    return true;
}

fn send_http_response<Io>(io: Io&, res: const HttpResponseBuf&, is_head: bool = false) -> bool {
    guard res.status_code >= 100 && res.status_code <= 599 else { return false; }
    var head: u8[>..] = [];
    head.append("HTTP/1.1 ");
    format(head, res.status_code);
    head.push(' ');
    head.append(h1::status_phrase(res.status_code));
    head.append("\r\n");

    if res.content_type.len > 0 {
        head.append("Content-Type: ");
        head.append(res.content_type[..]);
        head.append("\r\n");
    }
    if !h1::is_empty_body_status(res.status_code) {
        head.append("Content-Length: ");
        format(head, res.body.len);
        head.append("\r\n");
    }
    head.append(if res.close_conn { "Connection: close\r\n" } else { "Connection: keep-alive\r\n" });
    head.append(res.extra_hdrs[..]);
    head.append("\r\n");

    guard h1::send_all(io, head[..]) else { return false; }
    if !is_head && !h1::is_empty_body_status(res.status_code) && res.body.len > 0 {
        return h1::send_all(io, res.body[..]);
    }
    return true;
}

fn send_http_status<Io>(
    io:         Io&,
    status:     u16,
    body_text:  const u8[:],
    close_conn: bool,
    extra_name: const u8[:] = "",
    extra_val:  const u8[:] = "",
) -> bool {
    var res = HttpResponseBuf { status_code: status, close_conn: close_conn, .. };
    let _ = sec_try_set_buf(res.content_type, if body_text.len > 0 { "text/plain" } else { "" });
    if extra_name.len > 0 {
        let _ = append_http_header(res, extra_name, extra_val);
    }
    res.body.append(body_text);
    return send_http_response(io, res);
}

fn send_http_401<Io>(io: Io&, cfg: const AuthConfig&, close_conn: bool) -> bool {
    var www: u8[>..] = [];
    let _ = format_www_authenticate(cfg, www);
    return send_http_status(io, 401, "Unauthorized", close_conn, "WWW-Authenticate", www[..]);
}

fn send_http_429<Io>(io: Io&, verdict: const RateLimitVerdict&, close_conn: bool) -> bool {
    var ra: u8[>..] = [];
    let _ = format_retry_after(verdict, ra);
    return send_http_status(io, 429, "Too Many Requests", close_conn, "Retry-After", ra[..]);
}

fn send_sse_stream_headers<Io>(io: Io&, session_id: const u8[:], close_conn: bool) -> bool {
    var head: u8[>..] = [];
    head.append("HTTP/1.1 200 OK\r\n");
    head.append("Content-Type: text/event-stream\r\n");
    head.append("Cache-Control: no-cache, no-transform\r\n");
    head.append("Transfer-Encoding: chunked\r\n");
    // Defense(header-injection): emits Mcp-Session-Id only after visible-ASCII validation passes.
    // Cost: removing this lets control bytes or CRLF in session IDs split HTTP response headers.
    if session_id.len > 0 && is_valid_session_id(session_id) {
        head.append("Mcp-Session-Id: ");
        head.append(session_id);
        head.append("\r\n");
    }
    head.append(if close_conn { "Connection: close\r\n\r\n" } else { "Connection: keep-alive\r\n\r\n" });
    return h1::send_all(io, head[..]);
}

fn send_http_chunk<Io>(io: Io&, data: const u8[:]) -> bool {
    guard data.len > 0 else { return true; }
    var frame: u8[>..] = [];
    format_uint(frame, data.len as u64, 16);
    frame.append("\r\n");
    frame.append(data);
    frame.append("\r\n");
    return h1::send_all(io, frame[..]);
}

fn send_http_chunk_end<Io>(io: Io&) -> bool {
    return h1::send_all(io, "0\r\n\r\n");
}

fn send_sse_chunk<Io>(
    io:         Io&,
    event_type: const u8[:],
    data:       const u8[:],
    id:         const u8[:] = "",
    retry_ms:   u32         = 0,
) -> bool {
    var sse_buf: u8[>..] = [];
    guard sse_encode_event(sse_buf, event_type, data, id, retry_ms) else { return false; }
    return send_http_chunk(io, sse_buf[..]);
}

// ---- HTTP/1.1 Request Reader & Header Helpers -------------------------------

fn consume_rx_prefix(rx_buf: u8[>..]&, consumed: i64) {
    guard consumed > 0 else { return; }
    let len = rx_buf.len;
    if consumed >= len {
        rx_buf.clear();
        return;
    }
    let rem = len - consumed;
    guard rem > 0 && rem <= rx_buf.len && consumed <= rx_buf.len else { return; }
    rx_buf[..rem].move_from(rx_buf[consumed..]);
    rx_buf.resize(rem);
}

fn read_http_request<Io>(
    io:              Io&,
    rx_buf:          u8[>..]&,
    max_total_bytes: i64,
    timeout_ms:      u32 = 5000,
) -> h1::RequestView, i64, h1::ParseStatus {
    var empty = h1::RequestView { .. };
    var chunk: u8[4096] = [0; 4096];
    let limit = max(max_total_bytes, h1::MAX_H1_HEAD_BYTES);

    loop {
        if rx_buf.len > 0 {
            let req, consumed, st = h1::parse_request_view(rx_buf[..]);
            if st != h1::ParseStatus.Incomplete {
                return req, consumed, st;
            }
        }
        if rx_buf.len >= limit {
            return empty, 0, h1::ParseStatus.PayloadTooLarge;
        }
        let recvd = io.recv_slice(chunk[..], timeout_ms);
        if recvd <= 0 {
            return empty, 0, h1::ParseStatus.Incomplete;
        }
        let n = recvd as i64;
        guard n > 0 && n <= chunk.len else { return empty, 0, h1::ParseStatus.BadRequest; }
        if rx_buf.len + n > limit {
            return empty, 0, h1::ParseStatus.PayloadTooLarge;
        }
        rx_buf.append(chunk[..n]);
    }
}

fn split_media_type_token(raw: const u8[:]) -> const u8[:] {
    var end = raw.len;
    for b, i in raw {
        if b == ';' {
            end = i;
            break;
        }
    }
    return sec_trim_ows(raw[..end]);
}

fn parse_accept_header(accept_hdr: const u8[:]) -> bool, bool {
    let clean = sec_trim_ows(accept_hdr);
    if clean.len == 0 {
        return true, false;
    }
    var accepts_json = false;
    var accepts_sse = false;
    var start: i64 = 0;
    for i in (clean.len + 1) {
        if i == clean.len || clean[i] == ',' {
            guard start >= 0 && start <= i && i <= clean.len else { break; }
            let item = split_media_type_token(clean[start..i]);
            if sec_eq_ascii_fold(item, "application/json") || sec_eq_ascii_fold(item, "application/*") {
                accepts_json = true;
            } else if sec_eq_ascii_fold(item, "text/event-stream") || sec_eq_ascii_fold(item, "text/*") {
                accepts_sse = true;
            } else if item == "*/*" {
                accepts_json = true;
                accepts_sse = true;
            }
            start = i + 1;
        }
    }
    return accepts_json, accepts_sse;
}

fn is_json_content_type(ct_hdr: const u8[:]) -> bool {
    let media = split_media_type_token(ct_hdr);
    return sec_eq_ascii_fold(media, "application/json");
}

fn decode_chunked_http_body(
    raw_body:  const u8[:],
    max_bytes: i64,
    out_body:  u8[>..]&,
) -> u16 {
    var cursor: i64 = 0;
    loop {
        if cursor >= raw_body.len { return 400; }
        let d_start, d_end, st = h1::parse_next_chunk_span(raw_body, cursor);
        if st == h1::ParseStatus.PayloadTooLarge { return 413; }
        if st != h1::ParseStatus.Complete { return 400; }
        if d_start == d_end { return 0; }
        guard d_start >= 0 && d_start <= d_end && d_end <= raw_body.len else { return 400; }
        let seg_len = d_end - d_start;
        if out_body.len + seg_len > max_bytes { return 413; }
        out_body.append(raw_body[d_start..d_end]);
    }
}

fn decode_http_body(
    req:       const h1::RequestView&,
    max_bytes: i64,
    out_body:  u8[>..]&,
) -> u16 {
    out_body.clear();
    if (req.flags & h1::H1_FLAG_HAS_TE) != 0 {
        return decode_chunked_http_body(req.body, max_bytes, out_body);
    }
    if req.body.len > max_bytes {
        return 413;
    }
    out_body.append(req.body);
    return 0;
}

fn first_forwarded_ip(xff: const u8[:]) -> const u8[:] {
    var end = xff.len;
    for b, i in xff {
        if b == ',' {
            end = i;
            break;
        }
    }
    return sec_trim_ows(xff[..end]);
}

fn resolve_client_ip(req: const h1::RequestView&, cfg: const HttpServerConfig&, peer_ip: const u8[:]) -> const u8[:] {
    if cfg.trust_proxy_headers || cfg.trust_x_forwarded_for {
        let xff = h1::header(req, "x-forwarded-for");
        if xff.len > 0 {
            let first = first_forwarded_ip(xff);
            if first.len > 0 { return first; }
        }
        let xrip = sec_trim_ows(h1::header(req, "x-real-ip"));
        if xrip.len > 0 { return xrip; }
    }
    return if peer_ip.len > 0 { peer_ip } else { "127.0.0.1" };
}

// ---- Security Gate & Protocol Header Validation -----------------------------

fn run_http_security_gate<Io, Verifier>(
    io:         Io&,
    state:      HttpServerState&,
    verifier:   const Verifier&,
    req:        const h1::RequestView&,
    peer_ip:    const u8[:],
    now_ms:     i64,
    close_conn: bool,
    check_auth: bool = true,
) -> bool {
    let origin = h1::header(req, "origin");
    let has_origin = h1::has_header(req, "origin");
    if check_origin_status(state.config.origin_policy, origin, has_origin) == HTTP_STATUS_FORBIDDEN {
        let _ = send_http_status(io, 403, "Forbidden: Origin not allowed", close_conn);
        return false;
    }

    let ip = resolve_client_ip(req, state.config, peer_ip);
    let verdict = check_rate_limit(state.limiter, ip, now_ms);
    if !verdict.allowed {
        let _ = send_http_429(io, verdict, close_conn);
        return false;
    }

    if check_auth {
        let auth_hdr = h1::header(req, "authorization");
        if !verify_request_auth(verifier, state.config.auth_config, auth_hdr) {
            let _ = send_http_401(io, state.config.auth_config, close_conn);
            return false;
        }
    }
    return true;
}

fn is_valid_mcp_protocol_header(req: const h1::RequestView&) -> bool {
    if !h1::has_header(req, "mcp-protocol-version") {
        return true;
    }
    let ver_str = h1::header(req, "mcp-protocol-version");
    let _, ok = mcp_types::parse_protocol_version(ver_str);
    return ok;
}

fn resolve_post_allow_batch(
    srv:   const mcp_server::Server&,
    state: const HttpServerState&,
    req:   const h1::RequestView&,
) -> bool {
    var ver_neg = srv.version_negotiated;
    var neg_ver = srv.negotiated_version;
    if !srv.config.stateless {
        let sid_hdr = h1::header(req, "mcp-session-id");
        if sid_hdr.len > 0 {
            let slot, ok = find_session(state.sessions, sid_hdr);
            if ok && slot >= 0 && slot < MAX_HTTP_SESSIONS {
                let sess .= state.sessions.sessions[slot];
                ver_neg = sess.version_negotiated;
                neg_ver = sess.negotiated_version;
            }
        }
    }
    if ver_neg {
        return mcp_types::supports_jsonrpc_batch(neg_ver);
    }
    return srv.config.allow_legacy_batch;
}

fn inspect_incoming_rpc_packet(
    srv:      const mcp_server::Server&,
    state:    const HttpServerState&,
    req:      const h1::RequestView&,
    raw_body: const u8[:],
) -> bool, bool {
    let allow_batch = resolve_post_allow_batch(srv, state, req);
    let cfg = mcp_wire::WireConfig {
        max_message_bytes: srv.config.max_message_bytes,
        max_json_depth:    mcp_wire::MAX_JSON_DEPTH,
        allow_batch:       allow_batch,
    };
    var pkt = mcp_wire::DecodedPacket { .. };
    guard mcp_wire::decode_packet(raw_body, cfg, pkt) else { return false, false; }
    guard pkt.kind == mcp_wire::PacketKind.Single && pkt.items.len == 1 else {
        return false, false;
    }
    match pkt.items[0] {
        Ok m => {
            match m.msg {
                Request r => { return r.method[..] == "initialize", false; },
                Notification n => { return false, n.method[..] == "notifications/initialized"; },
                _ => { return false, false; },
            }
        },
        _ => { return false, false; },
    }
}

struct SavedServerLifecycle {
    lifecycle:           mcp_types::ServerLifecycleState = mcp_types::ServerLifecycleState.Uninitialized,
    negotiated_version:  mcp_types::ProtocolVersion      = mcp_types::ProtocolVersion.V2025_11_25,
    version_negotiated:  bool                            = false,
    client_capabilities: mcp_types::ClientCapabilities   = mcp_types::ClientCapabilities { .. },
}

fn snapshot_server_lifecycle(srv: const mcp_server::Server&) -> SavedServerLifecycle {
    return SavedServerLifecycle {
        lifecycle:           srv.lifecycle,
        negotiated_version:  srv.negotiated_version,
        version_negotiated:  srv.version_negotiated,
        client_capabilities: srv.client_capabilities,
    };
}

fn restore_server_lifecycle(srv: mcp_server::Server&, saved: const SavedServerLifecycle&) {
    srv.lifecycle = saved.lifecycle;
    srv.negotiated_version = saved.negotiated_version;
    srv.version_negotiated = saved.version_negotiated;
    srv.client_capabilities = saved.client_capabilities;
}

fn load_session_lifecycle(store: const SessionStore&, slot: i64, srv: mcp_server::Server&) {
    guard slot >= 0 && slot < MAX_HTTP_SESSIONS else { return; }
    let sess .= store.sessions[slot];
    guard sess.active else { return; }
    srv.lifecycle = sess.lifecycle;
    srv.negotiated_version = sess.negotiated_version;
    srv.version_negotiated = sess.version_negotiated;
    srv.client_capabilities = sess.client_capabilities;
}

fn save_session_lifecycle(store: SessionStore&, slot: i64, srv: const mcp_server::Server&) {
    guard slot >= 0 && slot < MAX_HTTP_SESSIONS else { return; }
    let sess .= store.sessions[slot];
    guard sess.active else { return; }
    sess.lifecycle = srv.lifecycle;
    sess.negotiated_version = srv.negotiated_version;
    sess.version_negotiated = srv.version_negotiated;
    sess.client_capabilities = srv.client_capabilities;
}

// ---- Bidirectional HTTP SSE Pump (POST /mcp server-to-client RPCs) --------

struct HttpSsePump {
    client_fd:         i64         = -1,
    listener_fd:       i64         = -1,
    sess_slot:         i64         = -1,
    sid:               u8[..64]    = [],
    endpoint_path:     const u8[:] = "/mcp",
    headers_sent:      bool        = false,
    close_conn:        bool        = false,
    retry_ms:          u32         = 3000,
    timeout_ms:        u32         = 5000,
    stateless:         bool        = false,
    require_sid:       bool        = true,
    allow_batch:       bool        = false,
    max_request_bytes: i64         = 4194304,
    next_ev_seq:       u64         = 1,
}

fn pump_encode_matched_item(
    item:     mcp_wire::DecodedItem,
    req_id:   mcp_wire::RpcId,
    resp_out: u8[>..]&,
) -> i32 {
    match item {
        Ok m => {
            match m.msg {
                Response r => {
                    if mcp_wire::id_eq(r.id, req_id) {
                        mcp_wire::encode_result(resp_out, r.id, r.result);
                        return 1;
                    }
                },
                ErrorResponse er => {
                    if mcp_wire::id_eq(er.id, req_id) {
                        mcp_wire::encode_error_code(resp_out, er.id, er.code, er.message, er.data);
                        return 1;
                    }
                },
                _ => {},
            }
        },
        _ => {},
    }
    return 0;
}

fn pump_match_reply_frame(
    raw_body:    const u8[:],
    req_id:      mcp_wire::RpcId,
    max_bytes:   i64,
    allow_batch: bool,
    resp_out:    u8[>..]&,
    pong_out:    u8[>..]&,
) -> i32 {
    let cfg = mcp_wire::WireConfig {
        max_message_bytes: max_bytes,
        max_json_depth:    mcp_wire::MAX_JSON_DEPTH,
        allow_batch:       allow_batch,
    };
    var pkt = mcp_wire::DecodedPacket { .. };
    guard mcp_wire::decode_packet(raw_body, cfg, pkt) else { return -1; }
    for &item in pkt.items {
        let matched = pump_encode_matched_item(item, req_id, resp_out);
        if matched == 1 {
            return 1;
        }
    }
    if pkt.kind == mcp_wire::PacketKind.Single && pkt.items.len == 1 {
        if mcp_server::try_reply_interleaved_ping(raw_body, max_bytes, pong_out) {
            return 2;
        }
    }
    return 0;
}

fn pump_send_json_pong(io: h1::TcpStream&, pong: const u8[:]) {
    var res = HttpResponseBuf { status_code: 200, close_conn: true, .. };
    res.body.append(pong);
    let _ = send_http_response(io, res);
}

fn pump_validate_reply_session(p: const HttpSsePump&, io: h1::TcpStream&, req: const h1::RequestView&) -> bool {
    if p.stateless || !p.require_sid || p.sid.len == 0 {
        return true;
    }
    let sid = h1::header(req, "mcp-session-id");
    if sid.len == 0 {
        let _ = send_http_status(io, 400, "Missing Mcp-Session-Id", true);
        return false;
    }
    if sid != p.sid[..] {
        let _ = send_http_status(io, 404, "Session not found", true);
        return false;
    }
    return true;
}

fn pump_handle_reply_conn(
    p:         const HttpSsePump&,
    cfd:       i64,
    req_id:    mcp_wire::RpcId,
    max_bytes: i64,
    rem_ms:    u32,
    resp_out:  u8[>..]&,
) -> i32 {
    var reply_io = h1::TcpStream { fd: cfd };
    defer h1::close(reply_io);
    let _ = native_mcp_tcp_set_nodelay(cfd, 1);

    var rx: u8[>..] = [];
    let max_total = p.max_request_bytes + h1::MAX_H1_HEAD_BYTES;
    let req, _, st = read_http_request(reply_io, rx, max_total, rem_ms);
    if st != h1::ParseStatus.Complete {
        let _ = send_http_status(reply_io, 400, "Bad Request", true);
        return 0;
    }
    if req.path != p.endpoint_path {
        let _ = send_http_status(reply_io, 404, "Not Found", true);
        return 0;
    }
    if req.method != "POST" {
        let _ = send_http_status(reply_io, 405, "Method Not Allowed", true, "Allow", "POST");
        return 0;
    }
    guard pump_validate_reply_session(p, reply_io, req) else { return 0; }

    var body: u8[>..] = [];
    let berr = decode_http_body(req, p.max_request_bytes, body);
    if berr != 0 {
        let _ = send_http_status(reply_io, berr, "Invalid request body", true);
        return 0;
    }
    var pong: u8[>..] = [];
    let rc = pump_match_reply_frame(body[..], req_id, max_bytes, p.allow_batch, resp_out, pong);
    if rc == 1 {
        let _ = send_post_accepted(reply_io, p.sid[..], true);
        return 1;
    }
    if rc == 2 {
        pump_send_json_pong(reply_io, pong[..]);
        return 0;
    }
    if rc < 0 {
        let _ = send_http_status(reply_io, 400, "Invalid JSON-RPC payload", true);
        return 0;
    }
    let _ = send_post_accepted(reply_io, p.sid[..], true);
    return 0;
}

fn pump_check_client_alive(client_fd: i64, ev_mask: u32) -> bool {
    if (ev_mask & (4 | 8)) != 0 {
        return false;
    }
    if (ev_mask & 1) != 0 {
        var probe: u8[1] = [0];
        var client_io = h1::TcpStream { fd: client_fd };
        let nr = h1::recv_slice(client_io, probe[..], 0);
        if nr == 0 || (nr < 0 && nr != -2) {
            return false;
        }
    }
    return true;
}

fn pump_drain_listener_replies(
    p:           const HttpSsePump&,
    req_id:      mcp_wire::RpcId,
    max_bytes:   i64,
    deadline_ms: i64,
    resp_out:    u8[>..]&,
) -> i32 {
    for _ in 64 {
        let cfd = native_mcp_tcp_accept_nonblocking(p.listener_fd);
        if cfd <= 0 {
            return 0;
        }
        let now_ms = ::time_ns() / 1000000;
        let rem = max(deadline_ms - now_ms, 100);
        let rem_u32 = min(rem, 60000) as u32;
        if pump_handle_reply_conn(p, cfd, req_id, max_bytes, rem_u32, resp_out) == 1 {
            return 1;
        }
    }
    return 0;
}

fn pump_send_s2c_event(p: HttpSsePump&, req_json: const u8[:]) -> bool {
    var client_io = h1::TcpStream { fd: p.client_fd };
    if !p.headers_sent {
        guard send_sse_stream_headers(client_io, p.sid[..], p.close_conn) else {
            return false;
        }
        p.headers_sent = true;
    }
    var ev_id: u8[..64] = [];
    format(ev_id, p.next_ev_seq);
    p.next_ev_seq += 1;
    return send_sse_chunk(client_io, "message", req_json, ev_id[..], 0);
}

fn pump_handle_epoll_event(
    p:           const HttpSsePump&,
    udata:       u64,
    ev_mask:     u32,
    req_id:      mcp_wire::RpcId,
    max_bytes:   i64,
    deadline_ms: i64,
    resp_out:    u8[>..]&,
) -> i32 {
    if udata == 1 {
        return if pump_check_client_alive(p.client_fd, ev_mask) { 0 } else { -1 };
    }
    if udata == 0 {
        return pump_drain_listener_replies(p, req_id, max_bytes, deadline_ms, resp_out);
    }
    return 0;
}

fn pump_poll_step(
    p:           const HttpSsePump&,
    epfd:        i64,
    req_id:      mcp_wire::RpcId,
    max_bytes:   i64,
    deadline_ms: i64,
    wait_ms:     i32,
    out_fds:     i64[8]&,
    out_udata:   u64[8]&,
    out_events:  u32[8]&,
    resp_out:    u8[>..]&,
) -> i32 {
    let n = native_mcp_epoll_wait_events(epfd, out_fds[..], out_udata[..], out_events[..], wait_ms) as i64;
    guard n > 0 && n <= 8 else { return 0; }
    for i in n {
        let rc = pump_handle_epoll_event(
            p, out_udata[i], out_events[i], req_id, max_bytes, deadline_ms, resp_out,
        );
        if rc != 0 { return rc; }
    }
    return 0;
}

fn pump_poll_until_reply(
    p:           const HttpSsePump&,
    epfd:        i64,
    req_id:      mcp_wire::RpcId,
    max_bytes:   i64,
    deadline_ms: i64,
    resp_out:    u8[>..]&,
) -> mcp_server::ServerReqStatus {
    var out_fds:    i64[8] = [0; 8];
    var out_udata:  u64[8] = [0; 8];
    var out_events: u32[8] = [0; 8];

    loop {
        let rem = deadline_ms - (::time_ns() / 1000000);
        if rem <= 0 { break; }
        let wait_ms = min(rem, 1000) as i32;
        let rc = pump_poll_step(
            p, epfd, req_id, max_bytes, deadline_ms, wait_ms, out_fds, out_udata, out_events, resp_out,
        );
        if rc == 1 { return mcp_server::ServerReqStatus.Ok; }
        if rc < 0 { return mcp_server::ServerReqStatus.TransportClosed; }
    }
    return mcp_server::ServerReqStatus.TransportClosed;
}

// Synchronous bidirectional server-to-client RPC pump over a live `POST /mcp` SSE stream.
fn pump_exchange(
    p:         HttpSsePump&,
    req_json:  const u8[:],
    req_id:    mcp_wire::RpcId,
    max_bytes: i64,
    resp_out:  u8[>..]&,
) -> mcp_server::ServerReqStatus {
    guard p.client_fd > 0 && p.listener_fd > 0 else {
        return mcp_server::ServerReqStatus.UnsupportedOnTransport;
    }
    guard pump_send_s2c_event(p, req_json) else {
        return mcp_server::ServerReqStatus.TransportClosed;
    }

    let epfd = native_mcp_epoll_create();
    guard epfd >= 0 else { return mcp_server::ServerReqStatus.TransportClosed; }
    defer native_mcp_epoll_close(epfd);
    let _ = native_mcp_epoll_add(epfd, p.listener_fd, 1, 0);
    let _ = native_mcp_epoll_add(epfd, p.client_fd, 1, 1);

    let timeout_i64: i64 = if p.timeout_ms > 0 { p.timeout_ms } else { 5000 };
    let deadline_ms = (::time_ns() / 1000000) + timeout_i64;
    return pump_poll_until_reply(p, epfd, req_id, max_bytes, deadline_ms, resp_out);
}

fn validate_post_session<Io>(
    io:         Io&,
    srv:        const mcp_server::Server&,
    state:      HttpServerState&,
    req:        const h1::RequestView&,
    is_init:    bool,
    now_ms:     i64,
    close_conn: bool,
) -> i64, bool {
    if srv.config.stateless || !state.config.require_session_id || is_init {
        let sid_hdr = h1::header(req, "mcp-session-id");
        if sid_hdr.len > 0 {
            let slot, ok = find_session(state.sessions, sid_hdr);
            if ok {
                let _ = touch_session(state.sessions, slot, now_ms);
                return slot, true;
            }
        }
        return -1, true;
    }

    let sid = h1::header(req, "mcp-session-id");
    if sid.len == 0 {
        let _ = send_http_status(io, 400, "Missing Mcp-Session-Id", close_conn);
        return -1, false;
    }
    let slot, found = find_session(state.sessions, sid);
    if !found {
        let _ = send_http_status(io, 404, "Session not found", close_conn);
        return -1, false;
    }
    let _ = touch_session(state.sessions, slot, now_ms);
    return slot, true;
}

// ---- Streamable HTTP Endpoint Handlers --------------------------------------

fn handle_well_known_resource<Io, Verifier>(
    io:         Io&,
    state:      HttpServerState&,
    verifier:   const Verifier&,
    req:        const h1::RequestView&,
    peer_ip:    const u8[:],
    now_ms:     i64,
    close_conn: bool,
) -> bool {
    guard run_http_security_gate(io, state, verifier, req, peer_ip, now_ms, close_conn, false) else {
        return true;
    }
    if req.method != "GET" && req.method != "HEAD" {
        return send_http_status(io, 405, "Method Not Allowed", close_conn, "Allow", "GET, HEAD");
    }
    var res = HttpResponseBuf { status_code: 200, close_conn: close_conn, .. };
    guard format_protected_resource_metadata(state.config.protected_resource, res.body) else {
        return send_http_status(io, 404, "Protected resource metadata not configured", close_conn);
    }
    return send_http_response(io, res, req.method == "HEAD");
}

fn send_outbox_sse_chunks<Io>(
    io:        Io&,
    state:     HttpServerState&,
    sess_slot: i64,
) -> bool {
    let n = mcp_server::frame_count(state.outbox);
    for i in n {
        let frame = mcp_server::frame_at(state.outbox, i);
        var ev_id: u8[..64] = [];
        if sess_slot >= 0 {
            let _ = push_replay_event(state.sessions, sess_slot, "message", frame, ev_id);
        }
        guard send_sse_chunk(io, "message", frame, ev_id[..], 0) else { return false; }
    }
    return send_http_chunk_end(io);
}

fn send_post_sse_frames<Io>(
    io:         Io&,
    state:      HttpServerState&,
    sess_slot:  i64,
    sid_copy:   const u8[:],
    close_conn: bool,
) -> bool {
    guard send_sse_stream_headers(io, sid_copy, close_conn) else { return false; }
    return send_outbox_sse_chunks(io, state, sess_slot);
}

fn send_post_json_frame<Io>(
    io:         Io&,
    state:      HttpServerState&,
    sid_copy:   const u8[:],
    close_conn: bool,
) -> bool {
    var res = HttpResponseBuf { status_code: 200, close_conn: close_conn, .. };
    if sid_copy.len > 0 {
        let _ = append_http_header(res, "Mcp-Session-Id", sid_copy);
    }
    res.body.append(mcp_server::frame_at(state.outbox, 0));
    return send_http_response(io, res);
}

fn send_post_accepted<Io>(io: Io&, sid_copy: const u8[:], close_conn: bool) -> bool {
    if sid_copy.len > 0 {
        return send_http_status(io, 202, "", close_conn, "Mcp-Session-Id", sid_copy);
    }
    return send_http_status(io, 202, "", close_conn);
}

fn maybe_create_post_session(
    srv:            const mcp_server::Server&,
    state:          HttpServerState&,
    is_init:        bool,
    prev_lifecycle: mcp_types::ServerLifecycleState,
    now_ms:         i64,
    sess_slot:      i64&,
    sid_out:        u8[..64]&,
) {
    if sess_slot >= 0 {
        let _ = sec_try_set_buf(sid_out, get_session_id(state.sessions, sess_slot));
        return;
    }
    guard is_init &&
        !srv.config.stateless &&
        prev_lifecycle == mcp_types::ServerLifecycleState.Uninitialized &&
        srv.lifecycle == mcp_types::ServerLifecycleState.Initializing else {
        return;
    }
    let ver_str = mcp_types::protocol_version_str(srv.negotiated_version);
    let new_slot, ok = create_session(state.sessions, ver_str, now_ms);
    if ok {
        sess_slot = new_slot;
        let _ = sec_try_set_buf(sid_out, get_session_id(state.sessions, new_slot));
    }
}

fn validate_post_headers<Io>(
    io:          Io&,
    state:       const HttpServerState&,
    req:         const h1::RequestView&,
    close_conn:  bool,
    accepts_sse: bool&,
) -> bool {
    let ok_json, ok_sse = parse_accept_header(h1::header(req, "accept"));
    accepts_sse = ok_sse;
    if !ok_json && !ok_sse {
        let _ = send_http_status(io, 406, "Not Acceptable", close_conn);
        return false;
    }
    if !is_json_content_type(h1::header(req, "content-type")) {
        let _ = send_http_status(io, 415, "Unsupported Media Type", close_conn);
        return false;
    }
    if !is_valid_mcp_protocol_header(req) {
        let _ = send_http_status(io, 400, "Unsupported MCP-Protocol-Version", close_conn);
        return false;
    }
    return true;
}

fn prepare_post_session_state(
    srv:       mcp_server::Server&,
    state:     const HttpServerState&,
    sess_slot: i64,
    is_init:   bool,
) -> SavedServerLifecycle, bool {
    let saved = snapshot_server_lifecycle(srv);
    if srv.config.stateless || srv.lifecycle == mcp_types::ServerLifecycleState.Closed {
        return saved, false;
    }
    if sess_slot >= 0 {
        load_session_lifecycle(state.sessions, sess_slot, srv);
        return saved, true;
    }
    if is_init {
        srv.lifecycle = mcp_types::ServerLifecycleState.Uninitialized;
        srv.version_negotiated = false;
        srv.negotiated_version = mcp_types::ProtocolVersion.V2025_11_25;
        srv.client_capabilities = mcp_types::ClientCapabilities { .. };
        return saved, true;
    }
    return saved, false;
}

fn finish_post_session_state(
    srv:            mcp_server::Server&,
    state:          HttpServerState&,
    is_init:        bool,
    is_inited:      bool,
    prev_lifecycle: mcp_types::ServerLifecycleState,
    now_ms:         i64,
    saved:          const SavedServerLifecycle&,
    restore_srv:    bool,
    sess_slot:      i64&,
    sid_copy:       u8[..64]&,
) {
    maybe_create_post_session(srv, state, is_init, prev_lifecycle, now_ms, sess_slot, sid_copy);
    if !srv.config.stateless && sess_slot >= 0 {
        save_session_lifecycle(state.sessions, sess_slot, srv);
        if is_inited || srv.lifecycle == mcp_types::ServerLifecycleState.Ready {
            let _ = set_session_initialized(state.sessions, sess_slot, true);
        }
    }
    // Invariant(session-isolation): restores Server lifecycle unless the handler closed the server.
    // Cost: removing this leaks one HTTP session lifecycle state into later requests on Server.
    if restore_srv && srv.lifecycle != mcp_types::ServerLifecycleState.Closed {
        restore_server_lifecycle(srv, saved);
    }
}

fn build_http_sse_pump(
    srv:        const mcp_server::Server&,
    state:      const HttpServerState&,
    sess_slot:  i64,
    close_conn: bool,
) -> HttpSsePump {
    var pump = HttpSsePump {
        client_fd:         state.active_client_fd,
        listener_fd:       state.active_listener_fd,
        sess_slot:         sess_slot,
        endpoint_path:     state.config.endpoint_path,
        close_conn:        close_conn,
        retry_ms:          state.config.sse_retry_ms,
        timeout_ms:        state.active_timeout_ms,
        stateless:         srv.config.stateless,
        require_sid:       state.config.require_session_id,
        allow_batch:       if srv.version_negotiated { mcp_types::supports_jsonrpc_batch(srv.negotiated_version) } else { srv.config.allow_legacy_batch },
        max_request_bytes: state.config.max_request_bytes,
        next_ev_seq:       if sess_slot >= 0 { get_session_next_seq(state.sessions, sess_slot) } else { 1 },
        ..
    };
    if sess_slot >= 0 {
        let _ = sec_try_set_buf(pump.sid, get_session_id(state.sessions, sess_slot));
    }
    return pump;
}

fn finish_post_reply<Io>(
    io:                Io&,
    state:             HttpServerState&,
    sess_slot:         i64,
    sid_copy:          const u8[:],
    accepts_sse:       bool,
    close_conn:        bool,
    ok_disp:           bool,
    pump_headers_sent: bool,
    pump_next_seq:     u64,
) -> bool {
    if pump_headers_sent {
        if sess_slot >= 0 {
            sync_session_next_seq(state.sessions, sess_slot, pump_next_seq);
        }
        guard ok_disp else {
            let _ = send_http_chunk_end(io);
            return false;
        }
        return send_outbox_sse_chunks(io, state, sess_slot);
    }
    guard ok_disp else {
        let _ = send_http_status(io, 500, "Server closed or aborted", true);
        return false;
    }
    let n_frames = mcp_server::frame_count(state.outbox);
    if n_frames == 0 {
        return send_post_accepted(io, sid_copy, close_conn);
    }
    if accepts_sse && (state.config.prefer_sse_response || n_frames > 1) {
        return send_post_sse_frames(io, state, sess_slot, sid_copy, close_conn);
    }
    return send_post_json_frame(io, state, sid_copy, close_conn);
}

// Handles Streamable HTTP `POST /mcp`.
fn handle_mcp_post<Io, Stage, Verifier, F>(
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
    // Defense(http-gate): runs Origin, Bearer, and rate-limit checks before reading POST bodies.
    // Cost: removing this lets unauthenticated or cross-origin payloads reach frame decoding.
    guard run_http_security_gate(io, state, verifier, req, peer_ip, now_ms, close_conn) else {
        return true;
    }
    var accepts_sse = false;
    guard validate_post_headers(io, state, req, close_conn, accepts_sse) else {
        return true;
    }

    var body_buf: u8[>..] = [];
    let body_err = decode_http_body(req, state.config.max_request_bytes, body_buf);
    if body_err != 0 {
        let _ = send_http_status(io, body_err, "Invalid request body", close_conn);
        return true;
    }

    let is_init, is_inited = inspect_incoming_rpc_packet(srv, state, req, body_buf[..]);
    var sess_slot, ok_sess = validate_post_session(io, srv, state, req, is_init, now_ms, close_conn);
    guard ok_sess else { return true; }

    mcp_server::set_now_ms(srv, now_ms);
    mcp_server::clear(state.outbox);
    let saved, restore_srv = prepare_post_session_state(srv, state, sess_slot, is_init);
    let prev_lifecycle = srv.lifecycle;

    var sse_pump = build_http_sse_pump(srv, state, sess_slot, close_conn);
    var ok_disp = false;
    // Quirk(http-sse-pump): bidirectional S2C pump requires live client and listener socket fds.
    // Cost: removing this passes invalid fd -1 into epoll setup and fails POST stream dispatch.
    if accepts_sse && state.active_client_fd > 0 && state.active_listener_fd > 0 {
        ok_disp = mcp_server::dispatch_frame<Stage, HttpSsePump>(
            srv, body_buf[..], stage, sse_pump, state.outbox,
        ) { ctx, ev => F(ctx, ev); };
    } else {
        var noop = mcp_server::NoOpPump {};
        ok_disp = mcp_server::dispatch_frame<Stage, mcp_server::NoOpPump>(
            srv, body_buf[..], stage, noop, state.outbox,
        ) { ctx, ev => F(ctx, ev); };
    }

    var sid_copy: u8[..64] = [];
    finish_post_session_state(
        srv, state, is_init, is_inited, prev_lifecycle, now_ms, saved, restore_srv, sess_slot, sid_copy,
    );
    return finish_post_reply(
        io, state, sess_slot, sid_copy[..], accepts_sse, close_conn, ok_disp,
        sse_pump.headers_sent, sse_pump.next_ev_seq,
    );
}

fn validate_session_required_header<Io>(
    io:         Io&,
    srv:        const mcp_server::Server&,
    state:      HttpServerState&,
    req:        const h1::RequestView&,
    now_ms:     i64,
    close_conn: bool,
) -> i64, bool {
    if srv.config.stateless || !state.config.require_session_id {
        let sid_hdr = h1::header(req, "mcp-session-id");
        if sid_hdr.len > 0 {
            let slot, ok = find_session(state.sessions, sid_hdr);
            if ok {
                let _ = touch_session(state.sessions, slot, now_ms);
                return slot, true;
            }
        }
        return -1, true;
    }
    let sid = h1::header(req, "mcp-session-id");
    if sid.len == 0 {
        let _ = send_http_status(io, 400, "Missing Mcp-Session-Id", close_conn);
        return -1, false;
    }
    let slot, ok = find_session(state.sessions, sid);
    if !ok {
        let _ = send_http_status(io, 404, "Session not found", close_conn);
        return -1, false;
    }
    let _ = touch_session(state.sessions, slot, now_ms);
    return slot, true;
}

fn flush_pending_sse_frames<Io>(
    io:        Io&,
    state:     HttpServerState&,
    sess_slot: i64,
) -> i64, bool {
    let pending_n = mcp_server::frame_count(state.pending_sse);
    for i in pending_n {
        let frame = mcp_server::frame_at(state.pending_sse, i);
        var ev_id: u8[..64] = [];
        if sess_slot >= 0 {
            let _ = push_replay_event(state.sessions, sess_slot, "message", frame, ev_id);
        }
        guard send_sse_chunk(io, "message", frame, ev_id[..], 0) else {
            return pending_n, false;
        }
    }
    mcp_server::clear(state.pending_sse);
    return pending_n, true;
}

fn finish_held_sse_upgrade<Io>(
    io:        Io&,
    state:     HttpServerState&,
    sess_slot: i64,
) -> bool {
    if state.hold_sse {
        state.last_sse_upgraded = true;
        state.last_sse_slot = sess_slot;
        let nseq = if sess_slot >= 0 { get_session_next_seq(state.sessions, sess_slot) } else { 1 };
        state.last_sse_seq = if nseq > 0 { nseq - 1 } else { 0 };
        return true;
    }
    return send_http_chunk_end(io);
}

fn flush_sse_replay_and_pending<Io>(
    io:            Io&,
    state:         HttpServerState&,
    sess_slot:     i64,
    last_event_id: const u8[:],
) -> bool {
    var stream_ok = true;
    var replayed: i64 = 0;
    if sess_slot >= 0 && last_event_id.len > 0 {
        let _ = replay_after(state.sessions, sess_slot, last_event_id) { ev =>
            if stream_ok {
                stream_ok = send_sse_chunk(io, ev.event, ev.data, ev.id, 0);
                replayed += 1;
            }
        };
    }
    guard stream_ok else { return false; }

    let pending_n, ok_pending = flush_pending_sse_frames(io, state, sess_slot);
    guard ok_pending else { return false; }

    if replayed == 0 && pending_n == 0 && sess_slot >= 0 {
        var prime_id: u8[..64] = [];
        if push_replay_event(state.sessions, sess_slot, "message", "", prime_id) {
            guard send_sse_chunk(io, "", "", prime_id[..], state.config.sse_retry_ms) else { return false; }
        }
    }
    return finish_held_sse_upgrade(io, state, sess_slot);
}

// Handles Streamable HTTP `GET /mcp` (SSE stream + `Last-Event-ID` replay + pending server frames).
fn handle_mcp_get<Io, Verifier>(
    io:         Io&,
    srv:        const mcp_server::Server&,
    state:      HttpServerState&,
    verifier:   const Verifier&,
    req:        const h1::RequestView&,
    peer_ip:    const u8[:],
    now_ms:     i64,
    close_conn: bool,
) -> bool {
    // Defense(http-gate-get): runs Origin, Bearer, and rate-limit checks before SSE upgrade or replay.
    // Cost: removing this lets unauthenticated callers open SSE streams or read replayed events.
    guard run_http_security_gate(io, state, verifier, req, peer_ip, now_ms, close_conn) else {
        return true;
    }
    let _, ok_sse = parse_accept_header(h1::header(req, "accept"));
    if !ok_sse {
        return send_http_status(io, 406, "Accept must include text/event-stream", close_conn);
    }
    if !is_valid_mcp_protocol_header(req) {
        return send_http_status(io, 400, "Unsupported MCP-Protocol-Version", close_conn);
    }

    let slot, ok_sess = validate_session_required_header(io, srv, state, req, now_ms, close_conn);
    guard ok_sess else { return true; }

    var sid_copy: u8[..64] = [];
    if slot >= 0 {
        let _ = sec_try_set_buf(sid_copy, get_session_id(state.sessions, slot));
    }
    guard send_sse_stream_headers(io, sid_copy[..], close_conn) else { return false; }
    return flush_sse_replay_and_pending(io, state, slot, h1::header(req, "last-event-id"));
}

// Handles Streamable HTTP `DELETE /mcp` (session termination).
fn handle_mcp_delete<Io, Verifier>(
    io:         Io&,
    srv:        const mcp_server::Server&,
    state:      HttpServerState&,
    verifier:   const Verifier&,
    req:        const h1::RequestView&,
    peer_ip:    const u8[:],
    now_ms:     i64,
    close_conn: bool,
) -> bool {
    // Defense(http-gate-delete): runs Origin, Bearer, and rate-limit checks before session teardown.
    // Cost: removing this lets unauthenticated or cross-origin DELETE requests close live sessions.
    guard run_http_security_gate(io, state, verifier, req, peer_ip, now_ms, close_conn) else {
        return true;
    }
    if srv.config.stateless || !state.config.require_session_id {
        return send_http_status(io, 200, "", close_conn);
    }
    let sid = h1::header(req, "mcp-session-id");
    if sid.len == 0 {
        return send_http_status(io, 400, "Missing Mcp-Session-Id", close_conn);
    }
    if !close_session(state.sessions, sid) {
        return send_http_status(io, 404, "Session not found", close_conn);
    }
    return send_http_status(io, 200, "", close_conn);
}
