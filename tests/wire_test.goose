// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Verification Suite: mcp_wire (JSON-RPC 2.0 codec, error codes, limits, batching).
//
// RUN: goose build -o %t.exe %s
// RUN: %t.exe
import std;
import json;
import codec from "../wire";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";

namespace w = mcp_wire;

fn has_line_break(s: const u8[:]) -> bool {
    for c in s {
        if c == '\n' || c == '\r' { return true; }
    }
    return false;
}

fn test_error_codes_and_ids(t: lit::T&) {
    t.run("RpcErrorCode mapping and messages") { sub =>
        sub.assert_eq(w::error_code_i64(w::RpcErrorCode.ParseError), -32700);
        sub.assert_eq(w::error_code_i64(w::RpcErrorCode.InvalidRequest), -32600);
        sub.assert_eq(w::error_code_i64(w::RpcErrorCode.MethodNotFound), -32601);
        sub.assert_eq(w::error_code_i64(w::RpcErrorCode.InvalidParams), -32602);
        sub.assert_eq(w::error_code_i64(w::RpcErrorCode.InternalError), -32603);
        sub.assert_eq(w::error_code_i64(w::RpcErrorCode.ResourceNotFound), -32002);
        sub.assert_eq(w::error_code_i64(w::RpcErrorCode.UrlElicitationRequired), -32042);

        let c1, ok1 = w::error_code_from_i64(-32042);
        sub.assert_true(ok1 && c1 == w::RpcErrorCode.UrlElicitationRequired);
        let _, ok_bad = w::error_code_from_i64(-32099);
        sub.assert_false(ok_bad);
        sub.assert_bytes_eq(w::error_default_message(w::RpcErrorCode.InvalidRequest), "Invalid Request");
    };

    t.run("RpcId construction, equality, and error coercion") { sub =>
        sub.assert_false(w::id_is_present(w::RpcId.None));
        sub.assert_true(w::id_is_present(w::RpcId.Null));
        sub.assert_true(w::id_is_present(w::RpcId.Int { v: 7 }));

        sub.assert_true(w::id_eq(w::id_for_error(w::RpcId.None), w::RpcId.Null));
        sub.assert_true(w::id_eq(w::id_for_error(w::RpcId.Int { v: 7 }), w::RpcId.Int { v: 7 }));

        var s128: u8[>..] = [];
        for i in 128 { s128.push('a'); }
        let id128, ok128 = w::id_str(s128[..]);
        sub.assert_true(ok128);

        var s129: u8[>..] = [];
        for i in 129 { s129.push('a'); }
        let _, ok129 = w::id_str(s129[..]);
        sub.assert_false(ok129);

        let sid_a, ok_a = w::id_str("req-1");
        let sid_b, ok_b = w::id_str("req-1");
        sub.assert_true(ok_a && ok_b);
        sub.assert_true(w::id_eq(sid_a, sid_b));
        sub.assert_false(w::id_eq(sid_a, id128));
        sub.assert_false(w::id_eq(w::RpcId.Int { v: 1 }, w::RpcId.Null));
    };

    t.run("WireConfig clamping and hard 16 MiB cap") { sub =>
        let def_cfg = w::WireConfig { .. };
        sub.assert_eq(w::effective_max_message_bytes(def_cfg), 4194304);
        sub.assert_eq(w::effective_max_json_depth(def_cfg), 64);

        let big_cfg = w::WireConfig { max_message_bytes: 32000000, max_json_depth: 200, .. };
        sub.assert_eq(w::effective_max_message_bytes(big_cfg), 16777216);
        sub.assert_eq(w::effective_max_json_depth(big_cfg), 64);

        let zero_cfg = w::WireConfig { max_message_bytes: 0, max_json_depth: 0, .. };
        sub.assert_eq(w::effective_max_message_bytes(zero_cfg), 4194304);
        sub.assert_eq(w::effective_max_json_depth(zero_cfg), 64);
    };
}

fn test_decode_valid_messages(t: lit::T&) {
    let cfg = w::WireConfig { .. };

    t.run("Request with int/str/null id and zero-copy params") { sub =>
        let raw_int = "{\"jsonrpc\":\"2.0\",\"id\":42,\"method\":\"tools/call\",\"params\":{\"name\":\"echo\",\"n\":1}}";
        let m1, _, ok1 = w::decode_single(raw_int, cfg);
        sub.assert_true(ok1);
        match m1 {
            Request r => {
                sub.assert_true(w::id_eq(r.id, w::RpcId.Int { v: 42 }));
                sub.assert_bytes_eq(r.method[..], "tools/call");
                sub.assert_bytes_eq(r.params, "{\"name\":\"echo\",\"n\":1}");
            },
            _ => { sub.assert_true(false, "expected Request"); },
        }

        // id: null MUST be treated as Request, never dropped as Notification.
        let raw_null = "{\"jsonrpc\":\"2.0\",\"id\":null,\"method\":\"ping\"}";
        let m2, _, ok2 = w::decode_single(raw_null, cfg);
        sub.assert_true(ok2);
        match m2 {
            Request r => {
                sub.assert_true(w::id_eq(r.id, w::RpcId.Null));
                sub.assert_bytes_eq(r.method[..], "ping");
                sub.assert_bytes_eq(r.params, "");
            },
            _ => { sub.assert_true(false, "id: null must be Request"); },
        }

        // Escaped string id whose decoded len <= 128 succeeds, and escaped keys work.
        let raw_esc = "{\"\\u006a\\u0073\\u006f\\u006e\\u0072\\u0070\\u0063\":\"2.0\",\"id\":\"a\\u0042c\",\"method\":\"tools/list\",\"params\":[1,2]}";
        let m3, _, ok3 = w::decode_single(raw_esc, cfg);
        sub.assert_true(ok3);
        let want_id, _ = w::id_str("aBc");
        match m3 {
            Request r => {
                sub.assert_true(w::id_eq(r.id, want_id));
                sub.assert_bytes_eq(r.params, "[1,2]");
            },
            _ => { sub.assert_true(false, "expected Request"); },
        }

        // Empty string id, negative int id, I64_MAX/I64_MIN ids, 64-byte method, and empty {} params.
        let raw_empty_id = "{\"jsonrpc\":\"2.0\",\"id\":\"\",\"method\":\"a\",\"params\":{}}";
        let m4, _, ok4 = w::decode_single(raw_empty_id, cfg);
        sub.assert_true(ok4);
        let empty_sid, _ = w::id_str("");
        match m4 {
            Request r => {
                sub.assert_true(w::id_eq(r.id, empty_sid));
                sub.assert_bytes_eq(r.params, "{}");
            },
            _ => { sub.assert_true(false, "expected Request"); },
        }

        let raw_min = "{\"jsonrpc\":\"2.0\",\"id\":-9223372036854775808,\"method\":\"m\",\"params\":[]}";
        let m5, _, ok5 = w::decode_single(raw_min, cfg);
        sub.assert_true(ok5);
        match m5 {
            Request r => {
                sub.assert_true(w::id_eq(r.id, w::RpcId.Int { v: -9223372036854775807 - 1 }));
                sub.assert_bytes_eq(r.params, "[]");
            },
            _ => { sub.assert_true(false, "expected Request"); },
        }

        var m64_json: u8[>..] = [];
        m64_json.append("{\"jsonrpc\":\"2.0\",\"id\":0,\"method\":\"");
        for i in 64 { m64_json.push('k'); }
        m64_json.append("\"}");
        let m6, _, ok6 = w::decode_single(m64_json[..], cfg);
        sub.assert_true(ok6);
        match m6 {
            Request r => {
                sub.assert_true(w::id_eq(r.id, w::RpcId.Int { v: 0 }));
                sub.assert_eq(r.method.len, 64);
            },
            _ => { sub.assert_true(false, "expected 64-byte method Request"); },
        }
    };

    t.run("Notification, Response, and ErrorResponse") { sub =>
        let raw_notif = "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}";
        let mn, _, okn = w::decode_single(raw_notif, cfg);
        sub.assert_true(okn);
        match mn {
            Notification n => {
                sub.assert_bytes_eq(n.method[..], "notifications/initialized");
                sub.assert_bytes_eq(n.params, "");
            },
            _ => { sub.assert_true(false, "expected Notification"); },
        }

        let raw_resp = "{\"jsonrpc\":\"2.0\",\"id\":\"r-9\",\"result\":{\"ok\":true}}";
        let mr, _, okr = w::decode_single(raw_resp, cfg);
        sub.assert_true(okr);
        let want_rid, _ = w::id_str("r-9");
        match mr {
            Response resp => {
                sub.assert_true(w::id_eq(resp.id, want_rid));
                sub.assert_bytes_eq(resp.result, "{\"ok\":true}");
            },
            _ => { sub.assert_true(false, "expected Response"); },
        }

        let raw_err = "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32002,\"message\":\"not found\",\"data\":{\"uri\":\"x\"}}}";
        let me, _, oke = w::decode_single(raw_err, cfg);
        sub.assert_true(oke);
        match me {
            ErrorResponse er => {
                sub.assert_true(w::id_eq(er.id, w::RpcId.Null));
                sub.assert_eq(er.code, -32002);
                sub.assert_bytes_eq(er.message, "not found");
                sub.assert_bytes_eq(er.data, "{\"uri\":\"x\"}");
            },
            _ => { sub.assert_true(false, "expected ErrorResponse"); },
        }
    };
}

fn test_decode_invalid_and_limits(t: lit::T&) {
    let cfg = w::WireConfig { .. };

    t.run("Malformed JSON yields -32700 ParseError without panics") { sub =>
        let bad_inputs: const u8[:][9] = [
            "",
            "   \t\n ",
            "{",
            "{\"jsonrpc\":\"2.0\",}",
            "{\"jsonrpc\":\"2.0\",\"method\":\"a\" \"id\":1}",
            "{\"jsonrpc\":\"2.0\",\"method\":\"\\x\"}",
            "{\"jsonrpc\":\"2.0\",\"method\":\"a\nb\"}",
            "{\"jsonrpc\":\"2.0\",\"method\":\"a\"} trailing",
            "{\"jsonrpc\":\"2.0\",\"id\":1e}",
        ];
        for raw in bad_inputs {
            let _, err, ok = w::decode_single(raw, cfg);
            sub.assert_false(ok);
            sub.assert_true(err == w::RpcErrorCode.ParseError);
        }
    };

    t.run("Invalid JSON-RPC semantics yield -32600 InvalidRequest") { sub =>
        let invalid_reqs: const u8[:][19] = [
            "123",
            "\"hello\"",
            "true",
            "null",
            "{}",
            "{\"method\":\"ping\",\"id\":1}",
            "{\"jsonrpc\":\"1.0\",\"method\":\"ping\",\"id\":1}",
            "{\"jsonrpc\":\"2.0\",\"method\":\"\",\"id\":1}",
            "{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":1.5}",
            "{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":1.0}",
            "{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":9223372036854775808}",
            "{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"params\":42,\"id\":1}",
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":1,\"error\":{\"code\":-32600,\"message\":\"x\"}}",
            "{\"jsonrpc\":\"2.0\",\"result\":{}}",
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":\"not_obj\"}",
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32600}}",
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"message\":\"x\"}}",
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32600.5,\"message\":\"x\"}}",
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32600,\"message\":123}}",
        ];
        for raw in invalid_reqs {
            let _, err, ok = w::decode_single(raw, cfg);
            sub.assert_false(ok);
            sub.assert_true(err == w::RpcErrorCode.InvalidRequest);
        }

        // 129-byte id rejected, 65-byte method rejected, duplicate keys rejected.
        var big_id: u8[>..] = [];
        big_id.append("{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":\"");
        for i in 129 { big_id.push('x'); }
        big_id.append("\"}");
        let _, err_id, ok_id = w::decode_single(big_id[..], cfg);
        sub.assert_false(ok_id);
        sub.assert_true(err_id == w::RpcErrorCode.InvalidRequest);

        var big_m: u8[>..] = [];
        big_m.append("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"");
        for i in 65 { big_m.push('m'); }
        big_m.append("\"}");
        let _, err_m, ok_m = w::decode_single(big_m[..], cfg);
        sub.assert_false(ok_m);
        sub.assert_true(err_m == w::RpcErrorCode.InvalidRequest);

        let dup = "{\"jsonrpc\":\"2.0\",\"id\":1,\"id\":2,\"method\":\"ping\"}";
        let _, err_dup, ok_dup = w::decode_single(dup, cfg);
        sub.assert_false(ok_dup);
        sub.assert_true(err_dup == w::RpcErrorCode.InvalidRequest);
    };

    t.run("Invalid Request preserves valid id in DecodedPacket") { sub =>
        var pkt = w::DecodedPacket { .. };
        let bad_ver = "{\"jsonrpc\":\"1.0\",\"id\":99,\"method\":\"ping\"}";
        sub.assert_false(w::decode_packet(bad_ver, cfg, pkt));
        sub.assert_true(pkt.fatal_error && pkt.fatal_code == w::RpcErrorCode.InvalidRequest);
        sub.assert_eq(pkt.items.len, 1);
        match pkt.items[0] {
            Err e => { sub.assert_true(w::id_eq(e.id, w::RpcId.Int { v: 99 })); },
            _ => { sub.assert_true(false, "expected Err item"); },
        }
    };

    t.run("JSON nesting depth limit 64") { sub =>
        // Build {"jsonrpc":"2.0","id":1,"method":"p","params":[[...]]}
        // Outer { is depth 1; 63 nested [ reach depth 64 (valid); 64 nested [ reach depth 65 (rejected).
        var d64: u8[>..] = [];
        d64.append("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"p\",\"params\":");
        for i in 63 { d64.push('['); }
        for i in 63 { d64.push(']'); }
        d64.push('}');
        let _, _, ok64 = w::decode_single(d64[..], cfg);
        sub.assert_true(ok64);

        var d65: u8[>..] = [];
        d65.append("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"p\",\"params\":");
        for i in 64 { d65.push('['); }
        for i in 64 { d65.push(']'); }
        d65.push('}');
        let _, err65, ok65 = w::decode_single(d65[..], cfg);
        sub.assert_false(ok65);
        sub.assert_true(err65 == w::RpcErrorCode.InvalidRequest);
    };

    t.run("Oversized payload rejected with -32600") { sub =>
        let small_cfg = w::WireConfig { max_message_bytes: 64, .. };
        var pkt = w::DecodedPacket { .. };
        let ok_msg = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}";
        sub.assert_true(ok_msg.len <= 64);
        sub.assert_true(w::decode_packet(ok_msg, small_cfg, pkt));

        var big_msg: u8[>..] = [];
        big_msg.append("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"params\":{\"k\":\"1234567890123456\"}}");
        sub.assert_gt(big_msg.len, 64);
        sub.assert_false(w::decode_packet(big_msg[..], small_cfg, pkt));
        sub.assert_true(pkt.fatal_error && pkt.fatal_code == w::RpcErrorCode.InvalidRequest);
    };
}

fn test_batch_version_gating(t: lit::T&) {
    t.run("Batch rejected when allow_batch=false (>= 2025-06-18)") { sub =>
        let cfg = w::WireConfig { allow_batch: false, .. };
        var pkt = w::DecodedPacket { .. };
        let batch = "[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}]";
        sub.assert_false(w::decode_packet(batch, cfg, pkt));
        sub.assert_true(pkt.fatal_error && pkt.fatal_code == w::RpcErrorCode.InvalidRequest);
    };

    t.run("Batch accepted when allow_batch=true (2024-11-05 / 2025-03-26)") { sub =>
        let cfg = w::WireConfig { allow_batch: true, .. };
        var pkt = w::DecodedPacket { .. };

        // Empty batch [] must fail with -32600.
        sub.assert_false(w::decode_packet("[]", cfg, pkt));
        sub.assert_true(pkt.fatal_error && pkt.fatal_code == w::RpcErrorCode.InvalidRequest);

        // Mixed batch: Request, Notification, non-object item, invalid-version item.
        let mixed = "[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"},{\"jsonrpc\":\"2.0\",\"method\":\"n\"},42,{\"jsonrpc\":\"1.0\",\"id\":9,\"method\":\"x\"}]";
        sub.assert_true(w::decode_packet(mixed, cfg, pkt));
        sub.assert_true(pkt.kind == w::PacketKind.Batch);
        sub.assert_eq(pkt.items.len, 4);

        match pkt.items[0] {
            Ok m => match m.msg {
                Request r => { sub.assert_bytes_eq(r.method[..], "ping"); },
                _ => { sub.assert_true(false, "expected Request"); },
            },
            _ => { sub.assert_true(false, "expected Ok at 0"); },
        }
        match pkt.items[1] {
            Ok m => match m.msg {
                Notification n => { sub.assert_bytes_eq(n.method[..], "n"); },
                _ => { sub.assert_true(false, "expected Notification"); },
            },
            _ => { sub.assert_true(false, "expected Ok at 1"); },
        }
        match pkt.items[2] {
            Err e => {
                sub.assert_true(e.code == w::RpcErrorCode.InvalidRequest);
                sub.assert_true(w::id_eq(e.id, w::RpcId.Null));
            },
            _ => { sub.assert_true(false, "expected Err at 2"); },
        }
        match pkt.items[3] {
            Err e => {
                sub.assert_true(e.code == w::RpcErrorCode.InvalidRequest);
                sub.assert_true(w::id_eq(e.id, w::RpcId.Int { v: 9 }));
            },
            _ => { sub.assert_true(false, "expected Err at 3"); },
        }
    };

    t.run("MAX_BATCH_SIZE = 64 boundary") { sub =>
        let cfg = w::WireConfig { allow_batch: true, .. };
        var pkt = w::DecodedPacket { .. };

        var b64: u8[>..] = [];
        b64.push('[');
        for i in 64 {
            if i > 0 { b64.push(','); }
            b64.append("{\"jsonrpc\":\"2.0\",\"method\":\"p\"}");
        }
        b64.push(']');
        sub.assert_true(w::decode_packet(b64[..], cfg, pkt));
        sub.assert_eq(pkt.items.len, 64);

        var b65: u8[>..] = [];
        b65.push('[');
        for i in 65 {
            if i > 0 { b65.push(','); }
            b65.append("{\"jsonrpc\":\"2.0\",\"method\":\"p\"}");
        }
        b65.push(']');
        sub.assert_false(w::decode_packet(b65[..], cfg, pkt));
        sub.assert_true(pkt.fatal_error && pkt.fatal_code == w::RpcErrorCode.InvalidRequest);
    };
}

fn test_encoders_and_roundtrips(t: lit::T&) {
    let cfg = w::WireConfig { .. };

    t.run("Single-line encoders strip/escape newlines and roundtrip") { sub =>
        var out: u8[>..] = [];
        let req_id, _ = w::id_str("id\n1");
        w::encode_request(out, req_id, "tools/call", "{\n  \"text\": \"a\nb\"\r\n}");
        sub.assert_false(has_line_break(out[..]));
        let m_req, _, ok_req = w::decode_single(out[..], cfg);
        sub.assert_true(ok_req);
        match m_req {
            Request r => {
                sub.assert_true(w::id_eq(r.id, req_id));
                sub.assert_bytes_eq(r.method[..], "tools/call");
            },
            _ => { sub.assert_true(false, "expected Request"); },
        }

        out.clear();
        w::encode_notification(out, "notifications/progress", "{\"progress\":50}");
        sub.assert_false(has_line_break(out[..]));
        let m_not, _, ok_not = w::decode_single(out[..], cfg);
        sub.assert_true(ok_not);
        match m_not {
            Notification n => {
                sub.assert_bytes_eq(n.method[..], "notifications/progress");
                sub.assert_bytes_eq(n.params, "{\"progress\":50}");
            },
            _ => { sub.assert_true(false, "expected Notification"); },
        }

        out.clear();
        w::encode_result(out, w::RpcId.Int { v: 7 }, "{\"tools\":[]}");
        sub.assert_false(has_line_break(out[..]));
        let m_res, _, ok_res = w::decode_single(out[..], cfg);
        sub.assert_true(ok_res);
        match m_res {
            Response resp => {
                sub.assert_true(w::id_eq(resp.id, w::RpcId.Int { v: 7 }));
                sub.assert_bytes_eq(resp.result, "{\"tools\":[]}");
            },
            _ => { sub.assert_true(false, "expected Response"); },
        }

        out.clear();
        w::encode_error(out, w::RpcId.None, w::RpcErrorCode.InvalidParams, "bad\nparam", "{\"field\":\"x\"}");
        sub.assert_false(has_line_break(out[..]));
        let m_err, _, ok_err = w::decode_single(out[..], cfg);
        sub.assert_true(ok_err);
        match m_err {
            ErrorResponse er => {
                sub.assert_true(w::id_eq(er.id, w::RpcId.Null));
                sub.assert_eq(er.code, -32602);
                sub.assert_bytes_eq(er.data, "{\"field\":\"x\"}");
            },
            _ => { sub.assert_true(false, "expected ErrorResponse"); },
        }

        // 4-arg encode_error, encode_error_code, empty result, and empty params.
        out.clear();
        w::encode_error(out, w::RpcId.Int { v: 3 }, w::RpcErrorCode.MethodNotFound, "missing");
        sub.assert_bytes_eq(out[..], "{\"jsonrpc\":\"2.0\",\"id\":3,\"error\":{\"code\":-32601,\"message\":\"missing\"}}");

        out.clear();
        w::encode_error_code(out, w::RpcId.Null, -32099, "custom", "");
        sub.assert_bytes_eq(out[..], "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32099,\"message\":\"custom\"}}");

        out.clear();
        w::encode_result(out, w::RpcId.Int { v: 4 }, "");
        sub.assert_bytes_eq(out[..], "{\"jsonrpc\":\"2.0\",\"id\":4,\"result\":null}");

        out.clear();
        w::encode_request(out, w::RpcId.Int { v: 5 }, "ping", "");
        sub.assert_bytes_eq(out[..], "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"ping\"}");
    };
}

fn main() {
    let runner = lit::new_runner("mcp_wire JSON-RPC 2.0 Verification Suite");
    lit::run_case(runner, "1. Error Codes, RpcId, and WireConfig", test_error_codes_and_ids);
    lit::run_case(runner, "2. Valid Message Decoding", test_decode_valid_messages);
    lit::run_case(runner, "3. Invalid Inputs, Depth 64, and Size Caps", test_decode_invalid_and_limits);
    lit::run_case(runner, "4. Version-Gated Batch Decoding", test_batch_version_gating);
    lit::run_case(runner, "5. Single-Line Encoders & Roundtrips", test_encoders_and_roundtrips);
    assert(lit::finish(runner));
}
