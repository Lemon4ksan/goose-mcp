// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Stdlib-only unit test suite for mcp_http Wave 1 modules: sse, session, and security.
//
// RUN: goose build -o %t.exe %s
// RUN: %t.exe
import std;
import json;
import os;
import crypto from "SorinS/goose-crypto@v0.9.9";
import wing_h1 from "github.com/Lemon4ksan/goose-wing@v0.4.0";
import mcp_http from "..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";

namespace h1 = wing_h1;
namespace http = mcp_http;
namespace server = mcp_server;

struct CapturedSse {
    event:     u8[..64]  = [],
    id:        u8[..128] = [],
    retry_ms:  u32       = 0,
    has_retry: bool      = false,
    data:      u8[>..]   = [],
}

fn capture_sse_view(ev: const http::SseEventView&) -> CapturedSse {
    var c = CapturedSse {
        retry_ms:  ev.retry_ms,
        has_retry: ev.has_retry,
        ..
    };
    c.event.append(ev.event);
    c.id.append(ev.id);
    c.data.append(ev.data);
    return c;
}

struct TestPrefixAuthVerifier {
    prefix: const u8[:] = "mcp_",
}

fn mcp_http::verify_token(v: const TestPrefixAuthVerifier&, cfg: const http::AuthConfig&, token: const u8[:]) -> bool {
    let _ = cfg;
    return token.len > v.prefix.len && token[..v.prefix.len] == v.prefix;
}

// ---- 1. W3C SSE Encoder & Streaming Parser ----------------------------------

fn test_sse_encode_and_parse(t: lit::T&) {
    t.run("Encode & Parse Single, Multi-line, and Priming Events") { sub =>
        var wire: u8[>..] = [];
        sub.assert_true(http::sse_encode_event(wire, "message", "hello", "ev-1", 1500), "encode basic event");
        sub.assert_bytes_eq(wire[..], "retry: 1500\nid: ev-1\ndata: hello\n\n", "wire format omits default event");

        var multi: u8[>..] = [];
        sub.assert_true(
            http::sse_encode_event(multi, "endpoint", "line1\nline2\r\nline3\rline4", "ev-2"),
            "encode multi-line event",
        );

        var priming: u8[>..] = [];
        sub.assert_true(http::sse_encode_priming(priming, "prime-0", 2000), "encode priming event");

        var parser = http::new_sse_parser();
        var count = 0;
        var ev1 = CapturedSse { .. };
        var ev2 = CapturedSse { .. };
        var ev3 = CapturedSse { .. };

        var all_wire: u8[>..] = [];
        all_wire.append(wire);
        all_wire.append(multi);
        all_wire.append(priming);

        http::sse_feed(parser, all_wire[..]) { ev =>
            if count == 0 { ev1 = capture_sse_view(ev); }
            else if count == 1 { ev2 = capture_sse_view(ev); }
            else if count == 2 { ev3 = capture_sse_view(ev); }
            count += 1;
        };

        sub.assert_eq(count, 3, "3 events parsed");
        sub.assert_bytes_eq(ev1.event[..], "message", "default event type");
        sub.assert_bytes_eq(ev1.id[..], "ev-1", "ev1 id");
        sub.assert_bytes_eq(ev1.data[..], "hello", "ev1 data");
        sub.assert_true(ev1.has_retry && ev1.retry_ms == 1500, "ev1 retry");

        sub.assert_bytes_eq(ev2.event[..], "endpoint", "ev2 custom event");
        sub.assert_bytes_eq(ev2.id[..], "ev-2", "ev2 id");
        sub.assert_bytes_eq(ev2.data[..], "line1\nline2\nline3\nline4", "ev2 normalized multi-line data");

        sub.assert_bytes_eq(ev3.id[..], "prime-0", "priming id");
        sub.assert_bytes_eq(ev3.data[..], "", "priming empty data");
        sub.assert_true(ev3.has_retry && ev3.retry_ms == 2000, "priming retry");
    };

    t.run("Byte-by-Byte Streaming, BOM, Comments, CRLF/CR/LF, and Flush") { sub =>
        var stream: u8[>..] = [];
        stream.append("\xEF\xBB\xBF");
        stream.append(": keepalive comment\r\n");
        stream.append("id: bad\0id\n");
        stream.append("id: good-9\r");
        stream.append("retry: notanumber\n");
        stream.append("data: alpha\r\n");
        stream.append("data:beta\n");
        stream.append("\r\n");
        stream.append("id\n");
        stream.append("data:\n\n");
        stream.append("data: trailing-incomplete\n");

        var parser = http::new_sse_parser();
        var count = 0;
        var ev1 = CapturedSse { .. };
        var ev2 = CapturedSse { .. };

        for i in stream.len {
            http::sse_feed(parser, stream[i..i + 1]) { ev =>
                if count == 0 { ev1 = capture_sse_view(ev); }
                else if count == 1 { ev2 = capture_sse_view(ev); }
                count += 1;
            };
        }

        sub.assert_eq(count, 2, "incomplete trailing event not dispatched before blank line");
        sub.assert_bytes_eq(ev1.id[..], "good-9", "NUL id ignored, valid id kept");
        sub.assert_bytes_eq(ev1.data[..], "alpha\nbeta", "optional single space after colon stripped");
        sub.assert_false(ev1.has_retry, "non-numeric retry ignored");
        sub.assert_bytes_eq(ev2.id[..], "", "colon-less id field resets last_event_id");
        sub.assert_bytes_eq(ev2.data[..], "", "empty data line dispatches empty string");

        http::sse_flush(parser);
        var after_flush = 0;
        http::sse_feed(parser, "\n") { _ev => after_flush += 1; };
        sub.assert_eq(after_flush, 0, "flush discarded incomplete pending event");
    };

    t.run("Control-Byte Sanitization, Buffer Overflow Rollback, and Large Payload") { sub =>
        var out_small: u8[..24] = [];
        out_small.append("keep:");
        sub.assert_false(http::sse_encode_event(out_small, "message", "too-long-for-24-bytes"), "overflow returns false");
        sub.assert_bytes_eq(out_small[..], "keep:", "overflow rolls back out_small");

        var injected: u8[>..] = [];
        sub.assert_true(http::sse_encode_event(injected, "ok\r\nevil", "payload", "id1\nfake: 2"), "sanitized encode");
        sub.assert_bytes_eq(injected[..], "id: id1\nevent: ok\ndata: payload\n\n", "control chars truncated");

        var cmt: u8[>..] = [];
        sub.assert_true(http::sse_encode_comment(cmt, "ping\r\ndata: spoof"), "comment encode");
        sub.assert_bytes_eq(cmt[..], ": ping\n\n", "comment sanitized against CRLF injection");

        // Large payload (> 8 KiB) roundtrip
        var big: u8[>..] = [];
        for _ in 9000 { big.push('x'); }
        var wire: u8[>..] = [];
        sub.assert_true(http::sse_encode_event(wire, "message", big[..], "big-1"), "encode 9KB payload");

        var p = http::new_sse_parser();
        var got_len: i64 = 0;
        http::sse_feed(p, wire[..]) { ev => got_len = ev.data.len; };
        sub.assert_eq(got_len, 9000, "9KB payload parsed without truncation");

        // Oversized event > max_data_bytes is dropped cleanly without panic
        var p_cap = http::new_sse_parser(16);
        var dropped_count = 0;
        var ok_count = 0;
        http::sse_feed(p_cap, "data: 0123456789abcdef0123\n\ndata: ok\n\n") { ev =>
            if ev.data == "ok" { ok_count += 1; }
            dropped_count += 1;
        };
        sub.assert_eq(dropped_count, 1, "oversized event dropped, parser recovers");
        sub.assert_eq(ok_count, 1, "subsequent valid event delivered");
    };
}

// ---- 2. HTTP Session Registry & Replay Ring ---------------------------------

fn test_session_store_and_replay(t: lit::T&) {
    t.run("128-bit Hex Session ID, Capacity 64, Lifecycle, and Expiration") { sub =>
        var store = http::new_session_store();

        sub.assert_false(http::is_valid_session_id(""), "empty session id invalid");
        sub.assert_false(http::is_valid_session_id("abc def"), "space in session id invalid");
        sub.assert_false(http::is_valid_session_id("abc\ndef"), "newline in session id invalid");

        let s0, ok0 = http::create_session(store, "2025-11-25", 1000);
        sub.assert_true(ok0 && s0 >= 0, "create first session");
        let sid0 = http::get_session_id(store, s0);
        sub.assert_eq(sid0.len, 32, "128-bit hex session ID is 32 chars");
        sub.assert_true(http::is_valid_session_id(sid0), "generated session ID valid");
        sub.assert_bytes_eq(http::get_protocol_version(store, s0), "2025-11-25", "protocol version stored");

        var sid0_copy: u8[..64] = [];
        sid0_copy.append(sid0);

        let found_slot, found = http::find_session(store, sid0_copy[..]);
        sub.assert_true(found && found_slot == s0, "find_session locates active session");

        sub.assert_false(http::is_session_initialized(store, s0), "initially uninitialized");
        sub.assert_true(http::set_session_initialized(store, s0, true), "set initialized");
        sub.assert_true(http::is_session_initialized(store, s0), "now initialized");
        sub.assert_true(http::set_protocol_version(store, s0, "2025-06-18"), "update protocol version");
        sub.assert_bytes_eq(http::get_protocol_version(store, s0), "2025-06-18", "updated protocol version");

        // Fill remaining 63 slots
        for i in 1..http::MAX_HTTP_SESSIONS {
            let _, ok_n = http::create_session(store, "2025-11-25", 1000 + i);
            sub.assert_true(ok_n, "fill session slot");
        }
        sub.assert_eq(http::active_session_count(store), http::MAX_HTTP_SESSIONS, "64 sessions active");

        // 65th fails closed
        let _, ok_overflow = http::create_session(store, "2025-11-25", 2000);
        sub.assert_false(ok_overflow, "65th session rejected cleanly");

        // Touch slot 0 at t=5000, evict sessions idle >= 3500 at t=5000 (creates 63 evictions)
        sub.assert_true(http::touch_session(store, s0, 5000), "touch s0");
        let evicted = http::evict_expired_sessions(store, 5000, 3500);
        sub.assert_eq(evicted, 63, "expired 63 idle sessions, kept touched s0");
        sub.assert_eq(http::active_session_count(store), 1, "1 session remaining");

        // Close by session ID
        sub.assert_true(http::close_session(store, sid0_copy[..]), "close_session by id");
        sub.assert_eq(http::active_session_count(store), 0, "0 sessions remaining");
        let _, still_there = http::find_session(store, sid0_copy[..]);
        sub.assert_false(still_there, "closed session no longer found");
    };

    t.run("Circular MAX_SSE_REPLAY_EVENTS = 64 Last-Event-ID Replay Ring") { sub =>
        var store = http::new_session_store();
        let slot, ok = http::create_session(store, "2025-11-25", 100);
        sub.assert_true(ok, "create session for replay test");

        // Push 64 events (IDs "1".."64")
        for i in 1..(http::MAX_SSE_REPLAY_EVENTS + 1) {
            var ev_id:   u8[..64] = [];
            var payload: u8[..64] = [];
            format(payload, "msg-", i);
            sub.assert_true(
                http::push_replay_event(store, slot, "message", payload[..], ev_id),
                "push replay event",
            );
        }

        // Replay after "60" -> yields 61, 62, 63, 64
        var count1 = 0;
        var last_seen: u8[..64] = [];
        let st1 = http::replay_after(store, slot, "60") { ev =>
            count1 += 1;
            last_seen.clear();
            last_seen.append(ev.data);
        };
        sub.assert_true(st1 == http::ReplayStatus.Ok, "replay after 60 ok");
        sub.assert_eq(count1, 4, "4 events after 60");
        sub.assert_bytes_eq(last_seen[..], "msg-64", "last replayed event is msg-64");

        // Replay after latest ("64") -> 0 events, Ok
        var count_latest = 0;
        let st_latest = http::replay_after(store, slot, "64") { _ev => count_latest += 1; };
        sub.assert_true(st_latest == http::ReplayStatus.Ok && count_latest == 0, "replay after latest yields 0");

        // Wrap ring by pushing 10 more events ("65".."74"); "1".."10" are evicted
        for i in 65..75 {
            var ev_id:   u8[..64] = [];
            var payload: u8[..64] = [];
            format(payload, "msg-", i);
            sub.assert_true(
                http::push_replay_event(store, slot, "message", payload[..], ev_id),
                "push wrapped replay event",
            );
        }

        var count_evicted = 0;
        let st_evicted = http::replay_after(store, slot, "10") { _ev => count_evicted += 1; };
        sub.assert_true(st_evicted == http::ReplayStatus.NotFound && count_evicted == 0, "evicted ID 10 not found");

        var count_wrap = 0;
        var first_after_11: u8[..64] = [];
        var last_after_11:  u8[..64] = [];
        let st_wrap = http::replay_after(store, slot, "11") { ev =>
            if count_wrap == 0 {
                first_after_11.append(ev.data);
            }
            last_after_11.clear();
            last_after_11.append(ev.data);
            count_wrap += 1;
        };
        sub.assert_true(st_wrap == http::ReplayStatus.Ok, "oldest retained ID 11 still present");
        sub.assert_eq(count_wrap, 63, "63 events replayed after oldest retained ID");
        sub.assert_bytes_eq(first_after_11[..], "msg-12", "first replayed after 11 is msg-12");
        sub.assert_bytes_eq(last_after_11[..], "msg-74", "last replayed after 11 is msg-74");

        // Edge cases
        let st_empty = http::replay_after(store, slot, "") { _ev => };
        sub.assert_true(st_empty == http::ReplayStatus.EmptyLastEventId, "empty Last-Event-ID status");
        let st_bad_slot = http::replay_after(store, 99, "11") { _ev => };
        sub.assert_true(st_bad_slot == http::ReplayStatus.InvalidSession, "invalid slot status");

        // Trigger replay arena compaction (> 262144 bytes with dead overwritten slots)
        var big_chunk: u8[>..] = [];
        for _ in 4096 { big_chunk.push('Z'); }
        for _ in 80 {
            var ev_id: u8[..64] = [];
            sub.assert_true(
                http::push_replay_event(store, slot, "message", big_chunk[..], ev_id),
                "push 4KB replay event for compaction",
            );
        }
        var post_compact_count = 0;
        var post_compact_len: i64 = 0;
        let st_compact = http::replay_after(store, slot, "150") { ev =>
            post_compact_count += 1;
            post_compact_len = ev.data.len;
        };
        sub.assert_true(st_compact == http::ReplayStatus.Ok, "replay after compaction ok");
        sub.assert_eq(post_compact_count, 4, "4 events after 150 (151..154)");
        sub.assert_eq(post_compact_len, 4096, "compacted event data length preserved");
    };
}

// ---- 3. HTTP Security: Origin, Bearer Auth, RFC 9728, Rate Limiter ----------

fn test_security_controls(t: lit::T&) {
    t.run("Origin Allowlist Defaults and HTTP 403 Rejections") { sub =>
        let pol = http::new_origin_policy();

        sub.assert_eq(http::check_origin_status(pol, "", false), 0, "missing Origin allowed by default");
        sub.assert_eq(http::check_origin_status(pol, "http://localhost", true), 0, "localhost");
        sub.assert_eq(http::check_origin_status(pol, "http://localhost:3000", true), 0, "localhost:3000");
        sub.assert_eq(http::check_origin_status(pol, "HTTP://LOCALHOST:5173", true), 0, "case-folded localhost");
        sub.assert_eq(http::check_origin_status(pol, "http://127.0.0.1", true), 0, "127.0.0.1");
        sub.assert_eq(http::check_origin_status(pol, "http://127.0.0.1:8080", true), 0, "127.0.0.1:8080");
        sub.assert_eq(http::check_origin_status(pol, "http://[::1]", true), 0, "[::1]");
        sub.assert_eq(http::check_origin_status(pol, "http://[::1]:6274", true), 0, "[::1]:6274");

        sub.assert_eq(http::check_origin_status(pol, "null", true), 403, "null origin -> 403");
        sub.assert_eq(http::check_origin_status(pol, "", true), 403, "empty origin header -> 403");
        sub.assert_eq(http::check_origin_status(pol, "https://evil.com", true), 403, "evil.com -> 403");
        sub.assert_eq(http::check_origin_status(pol, "http://localhost.evil.com", true), 403, "prefix spoof -> 403");
        sub.assert_eq(http::check_origin_status(pol, "http://127.0.0.1.evil.com", true), 403, "ip spoof -> 403");
        sub.assert_eq(http::check_origin_status(pol, "http://localhost:3000/path", true), 403, "path in origin -> 403");
        sub.assert_eq(http::check_origin_status(pol, "http://localhost:99999", true), 403, "invalid port -> 403");
        sub.assert_eq(http::check_origin_status(pol, "http://localhost:", true), 403, "trailing colon -> 403");

        var custom = http::new_origin_policy(true, false, true);
        sub.assert_true(http::add_allowed_origin(custom, "https://app.example.com"), "add custom origin");
        sub.assert_eq(http::check_origin_status(custom, "", false), 403, "missing origin rejected when configured");
        sub.assert_eq(http::check_origin_status(custom, "HTTPS://APP.EXAMPLE.COM", true), 0, "custom origin allowed");
    };

    t.run("Constant-Time Bearer Auth, AuthVerifier Hook, and WWW-Authenticate") { sub =>
        sub.assert_true(http::ct_eq_bytes("secret-123", "secret-123"), "ct_eq equal");
        sub.assert_false(http::ct_eq_bytes("secret-123", "secret-124"), "ct_eq diff last byte");
        sub.assert_false(http::ct_eq_bytes("secret-12", "secret-123"), "ct_eq diff length");
        sub.assert_false(http::ct_eq_bytes("secret-1234", "secret-123"), "ct_eq longer actual");

        var cfg = http::AuthConfig { required: true, .. };
        sub.assert_true(http::set_bearer_token(cfg, "top-secret-token"), "set bearer token");
        sub.assert_true(
            http::set_resource_metadata_url(cfg, "https://mcp.example.com/.well-known/oauth-protected-resource"),
            "set metadata url",
        );
        sub.assert_true(http::set_auth_scope(cfg, "mcp:tools"), "set scope");

        sub.assert_true(http::verify_bearer_auth(cfg, "Bearer top-secret-token"), "valid Bearer");
        sub.assert_true(http::verify_bearer_auth(cfg, "bearer   top-secret-token "), "case-insensitive bearer + OWS");
        sub.assert_false(http::verify_bearer_auth(cfg, "Basic top-secret-token"), "wrong scheme rejected");
        sub.assert_false(http::verify_bearer_auth(cfg, "Bearer wrong-token"), "wrong token rejected");
        sub.assert_false(http::verify_bearer_auth(cfg, ""), "missing header rejected");

        let static_v = http::StaticBearerVerifier {};
        sub.assert_eq(http::check_auth_status(static_v, cfg, "Bearer wrong"), 401, "401 on wrong token");
        sub.assert_eq(http::check_auth_status(static_v, cfg, "Bearer top-secret-token"), 0, "0 on valid token");

        let custom_v = TestPrefixAuthVerifier { prefix: "mcp_" };
        sub.assert_eq(http::check_auth_status(custom_v, cfg, "Bearer mcp_abc"), 0, "custom compile-time hook accepts");
        sub.assert_eq(http::check_auth_status(custom_v, cfg, "Bearer other_abc"), 401, "custom compile-time hook rejects");

        var www: u8[>..] = [];
        sub.assert_true(http::format_www_authenticate(cfg, www), "format WWW-Authenticate");
        sub.assert_bytes_eq(
            www[..],
            "Bearer resource_metadata=\"https://mcp.example.com/.well-known/oauth-protected-resource\", scope=\"mcp:tools\"",
            "WWW-Authenticate matches RFC 9728",
        );
    };

    t.run("RFC 9728 /.well-known/oauth-protected-resource JSON Generator") { sub =>
        var meta, ok_m = http::new_protected_resource_metadata("https://mcp.example.com/mcp");
        sub.assert_true(ok_m, "create metadata");
        sub.assert_true(http::add_authorization_server(meta, "https://auth.example.com"), "add auth server");
        sub.assert_true(http::add_scope_supported(meta, "tools:read"), "add scope 1");
        sub.assert_true(http::add_scope_supported(meta, "tools:write"), "add scope 2");
        sub.assert_true(http::add_bearer_method(meta, "header"), "add bearer method");

        var json_out: u8[>..] = [];
        sub.assert_true(http::format_protected_resource_metadata(meta, json_out), "serialize RFC 9728 JSON");

        var doc:     json::Node[>..] = [];
        var decoded: u8[>..]         = [];
        let root, err = json::parse(json_out[..], doc, decoded);
        sub.assert_true(err.len == 0, "valid JSON produced");

        let res_str, ok_res = json::as_string(json::member(root, "resource"));
        sub.assert_true(ok_res, "resource is string");
        sub.assert_bytes_eq(res_str, "https://mcp.example.com/mcp", "resource field matches");

        let auth_arr = json::member(root, "authorization_servers");
        var auth_count = 0;
        var auth_first: u8[..64] = [];
        if auth_arr {
            json::each(auth_arr) { item =>
                let s, ok_s = json::as_string(item);
                sub.assert_true(ok_s, "auth server item is string");
                if auth_count == 0 { auth_first.append(s); }
                auth_count += 1;
            };
        }
        sub.assert_eq(auth_count, 1, "1 authorization_server");
        sub.assert_bytes_eq(auth_first[..], "https://auth.example.com", "auth server matches");

        let scopes_arr = json::member(root, "scopes_supported");
        var scope_count = 0;
        var scope_second: u8[..64] = [];
        if scopes_arr {
            json::each(scopes_arr) { item =>
                let s, ok_s = json::as_string(item);
                sub.assert_true(ok_s, "scope item is string");
                if scope_count == 1 { scope_second.append(s); }
                scope_count += 1;
            };
        }
        sub.assert_eq(scope_count, 2, "2 scopes_supported");
        sub.assert_bytes_eq(scope_second[..], "tools:write", "scope 2 matches");
    };

    t.run("Deterministic Per-IP Token-Bucket Rate Limiter (now_ms: i64)") { sub =>
        // Capacity = 3 tokens, refill = 2 tokens/sec (1 token every 500 ms)
        var lim = http::new_rate_limiter(3, 2, true);

        let v1 = http::check_rate_limit(lim, "192.0.2.10", 1000);
        sub.assert_true(v1.allowed && v1.remaining == 2 && v1.status_code == 0, "req 1 allowed, rem=2");
        let v2 = http::check_rate_limit(lim, "192.0.2.10", 1000);
        sub.assert_true(v2.allowed && v2.remaining == 1, "req 2 allowed, rem=1");
        let v3 = http::check_rate_limit(lim, "192.0.2.10", 1000);
        sub.assert_true(v3.allowed && v3.remaining == 0, "req 3 allowed, rem=0");

        let v4 = http::check_rate_limit(lim, "192.0.2.10", 1000);
        sub.assert_false(v4.allowed, "req 4 rejected");
        sub.assert_eq(v4.status_code, 429, "HTTP 429 on rejection");
        sub.assert_eq(v4.retry_after_ms, 500, "500ms until next token");
        sub.assert_eq(v4.retry_after_sec, 1, "Retry-After ceil to 1s");

        var ra_hdr: u8[>..] = [];
        sub.assert_true(http::format_retry_after(v4, ra_hdr), "format Retry-After");
        sub.assert_bytes_eq(ra_hdr[..], "1", "Retry-After header value");

        // Independent IP still has full burst
        let other = http::check_rate_limit(lim, "192.0.2.20", 1000);
        sub.assert_true(other.allowed && other.remaining == 2, "other IP unaffected");

        // Advance clock by 500 ms -> 1 token refilled
        let v5 = http::check_rate_limit(lim, "192.0.2.10", 1500);
        sub.assert_true(v5.allowed && v5.remaining == 0, "req 5 allowed after 500ms refill");

        // Clock regression must not fail or add tokens
        let v6 = http::check_rate_limit(lim, "192.0.2.10", 1200);
        sub.assert_false(v6.allowed, "clock regression does not refill");

        // Table saturation (> 256 IPs) evicts LRU cleanly
        for i in 300 {
            var ip: u8[..32] = [];
            format(ip, "10.0.", i / 250, ".", i % 250);
            let vr = http::check_rate_limit(lim, ip[..], 10000 + i);
            sub.assert_true(vr.allowed, "new IP admitted under LRU eviction");
        }
    };

    t.run("TCP Peer IP Fallback and Proxy Header Resolution (X-Forwarded-For / X-Real-IP)") { sub =>
        var ip_buf: u8[..64] = [];
        let fb = http::get_tcp_peer_ip(-1, ip_buf);
        sub.assert_bytes_eq(fb, "127.0.0.1", "invalid fd falls back to 127.0.0.1");

        let raw_xff = "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Forwarded-For: 198.51.100.7, 10.0.0.1\r\nX-Real-IP: 203.0.113.9\r\nContent-Length: 0\r\n\r\n";
        let req_xff, _, st1 = h1::parse_request_view(raw_xff);
        sub.assert_true(st1 == h1::ParseStatus.Complete, "parse XFF request");

        var cfg_untrusted = http::HttpServerConfig { trust_proxy_headers: false, .. };
        sub.assert_bytes_eq(
            http::resolve_client_ip(req_xff, cfg_untrusted, "192.0.2.50"),
            "192.0.2.50",
            "untrusted proxy headers ignored",
        );

        var cfg_trusted = http::HttpServerConfig { trust_proxy_headers: true, .. };
        sub.assert_bytes_eq(
            http::resolve_client_ip(req_xff, cfg_trusted, "192.0.2.50"),
            "198.51.100.7",
            "trusted X-Forwarded-For picks first client IP",
        );

        let raw_xrip = "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Real-IP: 203.0.113.9\r\nContent-Length: 0\r\n\r\n";
        let req_xrip, _, st2 = h1::parse_request_view(raw_xrip);
        sub.assert_true(st2 == h1::ParseStatus.Complete, "parse X-Real-IP request");
        sub.assert_bytes_eq(
            http::resolve_client_ip(req_xrip, cfg_trusted, "192.0.2.50"),
            "203.0.113.9",
            "trusted X-Real-IP resolved when X-Forwarded-For absent",
        );

        // Rate-limiting over MemoryStream honors trust_proxy_headers across distinct IPs
        var srv = server::new_server("proxy-rl", "0.1.0");
        srv.config.stateless = true;
        var rl_cfg = http::HttpServerConfig {
            trust_proxy_headers: true,
            rate_limit:          http::RateLimitConfig { enabled: true, capacity: 1, refill_per_sec: 1 },
            ..
        };
        var state = http::HttpServerState { .. };
        http::init_http_state(state, rl_cfg);

        let ping_a = "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: application/json\r\nContent-Type: application/json\r\nX-Forwarded-For: 198.51.100.11\r\nContent-Length: 39\r\nConnection: close\r\n\r\n{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}";
        let ping_b = "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: application/json\r\nContent-Type: application/json\r\nX-Real-IP: 198.51.100.22\r\nContent-Length: 39\r\nConnection: close\r\n\r\n{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}";
        var raw_out: u8[4096] = [0; 4096];

        var ms_a1 = h1::MemoryStream { .. };
        sub.assert_true(h1::feed_input(ms_a1, ping_a), "feed A1");
        let _ = http::serve_http_connection(ms_a1, srv, state, "127.0.0.1", 1000, 1000) { _ctx, _ev => };
        let na1 = h1::drain_output(ms_a1, raw_out[..]);
        let ra1, _, _ = h1::parse_response_view(raw_out[..na1], false);
        sub.assert_eq(ra1.status_code, 200, "IP A 1st req -> 200");

        var ms_a2 = h1::MemoryStream { .. };
        sub.assert_true(h1::feed_input(ms_a2, ping_a), "feed A2");
        let _ = http::serve_http_connection(ms_a2, srv, state, "127.0.0.1", 1000, 1000) { _ctx, _ev => };
        let na2 = h1::drain_output(ms_a2, raw_out[..]);
        let ra2, _, _ = h1::parse_response_view(raw_out[..na2], false);
        sub.assert_eq(ra2.status_code, 429, "IP A 2nd req -> 429");

        var ms_b1 = h1::MemoryStream { .. };
        sub.assert_true(h1::feed_input(ms_b1, ping_b), "feed B1");
        let _ = http::serve_http_connection(ms_b1, srv, state, "127.0.0.1", 1000, 1000) { _ctx, _ev => };
        let nb1 = h1::drain_output(ms_b1, raw_out[..]);
        let rb1, _, _ = h1::parse_response_view(raw_out[..nb1], false);
        sub.assert_eq(rb1.status_code, 200, "IP B independent bucket -> 200");
    };
}

fn main() {
    var runner = lit::new_runner("mcp_http Wave 1 Unit Suite", lit::Verbosity.Verbose);

    lit::run_case(runner, "1. W3C SSE Encoder & Streaming Parser", test_sse_encode_and_parse);
    lit::run_case(runner, "2. HTTP Session Registry & Replay Ring", test_session_store_and_replay);
    lit::run_case(runner, "3. HTTP Security Controls", test_security_controls);

    let ok = lit::finish(runner);
    assert(ok);
}
