// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// JSON-RPC 2.0 single & batch wire decoder and single-line encoders.
namespace mcp_wire;

import std;
import json;
import .error;
import .jsonrpc;

// --- JSON syntax and depth validation ----------------------------------------

fn skip_ws(text: const u8[:], pos: i64) -> i64 {
    guard pos >= 0 else { return -1; }
    var p = pos;
    let end = text.len;
    while p < end && (text[p] == ' ' || text[p] == '\t' || text[p] == '\n' || text[p] == '\r') {
        p++;
    }
    return p;
}

inline fn scan_json_str(text: const u8[:], quote_pos: i64) -> i64 {
    let start = quote_pos + 1;
    let end, escaped = json::scan_string(text, start);
    guard end >= start && end < text.len else { return -1; }
    if escaped && !json::valid_escapes(text, start, end) { return -1; }
    return end + 1;
}

inline fn scan_json_lit(text: const u8[:], pos: i64, lit: const u8[:]) -> i64 {
    guard pos >= 0 && pos <= text.len else { return -1; }
    let tail = text[pos..];
    guard tail.len >= lit.len && tail[..lit.len] == lit else { return -1; }
    return pos + lit.len;
}

fn skip_digits(text: const u8[:], start: i64, end: i64) -> i64 {
    guard start >= 0 && end >= start && end <= text.len else { return start; }
    var p = start;
    while p < end && text[p] - '0' < 10 { p++; }
    return p;
}

fn scan_json_frac(text: const u8[:], pos: i64, end: i64) -> i64 {
    guard pos >= 0 && pos < end && text[pos] == '.' else { return pos; }
    let d_end = skip_digits(text, pos + 1, end);
    return if d_end > pos + 1 { d_end } else { -1 };
}

fn scan_json_exp(text: const u8[:], pos: i64, end: i64) -> i64 {
    guard pos >= 0 && pos < end && (text[pos] == 'e' || text[pos] == 'E') else { return pos; }
    var p = pos + 1;
    if p < end && (text[p] == '+' || text[p] == '-') { p++; }
    let e_end = skip_digits(text, p, end);
    return if e_end > p { e_end } else { -1 };
}

fn scan_json_num(text: const u8[:], pos: i64) -> i64 {
    let end = text.len;
    guard pos >= 0 && pos < end else { return -1; }
    var p = pos;
    if text[p] == '-' { p++; }
    guard p < end else { return -1; }
    if text[p] == '0' {
        p++;
    } else if text[p] - '1' < 9 {
        p = skip_digits(text, p + 1, end);
    } else {
        return -1;
    }
    p = scan_json_frac(text, p, end);
    guard p >= 0 else { return -1; }
    return scan_json_exp(text, p, end);
}

fn scan_json_atom(text: const u8[:], pos: i64) -> i64 {
    guard pos >= 0 && pos < text.len else { return -1; }
    match text[pos] {
        '"' => scan_json_str(text, pos),
        't' => scan_json_lit(text, pos, "true"),
        'f' => scan_json_lit(text, pos, "false"),
        'n' => scan_json_lit(text, pos, "null"),
        '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9' => scan_json_num(text, pos),
        _ => -1,
    }
}

fn scan_member_key(text: const u8[:], pos: i64) -> i64 {
    var p = skip_ws(text, pos);
    guard p >= 0 && p < text.len && text[p] == '"' else { return -1; }
    p = scan_json_str(text, p);
    guard p >= 0 else { return -1; }
    p = skip_ws(text, p);
    guard p >= 0 && p < text.len && text[p] == ':' else { return -1; }
    return skip_ws(text, p + 1);
}

inline fn step_close_container(text: const u8[:], pos: i64&, in_obj: bool) -> i64 {
    let p = skip_ws(text, pos);
    guard p >= 0 && p < text.len else { return -1; }
    let d = text[p];
    if d == ',' {
        pos = skip_ws(text, p + 1);
        return if in_obj { 2 } else { 1 };
    }
    let expect = if in_obj { '}' } else { ']' };
    guard d == expect else { return -1; }
    pos = p + 1;
    return 0;
}

fn close_containers(
    text:  const u8[:],
    pos:   i64&,
    stack: const bool[64]&,
    depth: i64&,
) -> i64 {
    while depth > 0 {
        let top = depth - 1;
        guard top >= 0 && top < 64 else { return -1; }
        let step = step_close_container(text, pos, stack[top]);
        guard step >= 0 else { return -1; }
        if step > 0 { return step; }
        depth = top;
    }
    return 0;
}

// Returns 0 if a non-empty container was opened, 1 if an empty {} / [] closed immediately,
// -1 on syntax error, or -2 if nesting depth exceeds limit.
fn open_container(
    text:  const u8[:],
    pos:   i64&,
    limit: i64,
    stack: bool[64]&,
    depth: i64&,
) -> i64 {
    let d = depth;
    guard d >= 0 && d < limit && d < 64 else { return -2; }
    let p0 = pos;
    guard p0 >= 0 && p0 < text.len else { return -1; }
    let is_obj = text[p0] == '{';
    stack[d] = is_obj;
    let p1 = skip_ws(text, p0 + 1);
    guard p1 >= 0 && p1 < text.len else { return -1; }
    if text[p1] != (if is_obj { '}' } else { ']' }) {
        pos = p1;
        depth = d + 1;
        return 0;
    }
    pos = p1 + 1;
    return 1;
}

fn step_json_value(
    text:   const u8[:],
    pos:    i64&,
    limit:  i64,
    stack:  bool[64]&,
    depth:  i64&,
    member: bool&,
) -> i64 {
    var p = pos;
    if member {
        p = scan_member_key(text, p);
        guard p >= 0 else { return -1; }
    }
    guard p >= 0 && p < text.len else { return -1; }
    pos = p;
    let c = text[p];
    if c == '{' || c == '[' {
        let rc = open_container(text, pos, limit, stack, depth);
        if rc == 0 {
            member = c == '{';
            return 1;
        }
        if rc == 1 { return 0; }
        return rc;
    }
    p = scan_json_atom(text, p);
    guard p >= 0 else { return -1; }
    pos = p;
    return 0;
}

fn json_depth_err(st: i64) -> RpcErrorCode {
    return if st == -2 { RpcErrorCode.InvalidRequest } else { RpcErrorCode.ParseError };
}

// Validates RFC 8259 JSON syntax and enforces container nesting depth <= max_depth (capped at 64).
fn validate_json_depth(text: const u8[:], max_depth: i64) -> bool, RpcErrorCode {
    let limit = if max_depth <= 0 { MAX_JSON_DEPTH } else { min(max_depth, MAX_JSON_DEPTH) };
    var stack: bool[64] = [false; 64];
    var depth: i64      = 0;
    var member = false;
    var pos = skip_ws(text, 0);
    loop {
        let st = step_json_value(text, pos, limit, stack, depth, member);
        guard st >= 0 else { return false, json_depth_err(st); }
        if st == 1 { continue; }
        let step = close_containers(text, pos, stack, depth);
        guard step >= 0 else { return false, RpcErrorCode.ParseError; }
        if step == 0 { break; }
        member = step == 2;
    }
    pos = skip_ws(text, pos);
    guard pos == text.len else { return false, RpcErrorCode.ParseError; }
    return true, RpcErrorCode.ParseError;
}

// --- JSON-RPC 2.0 object decoders --------------------------------------------

struct ObjectScan {
    has_jsonrpc:   bool        = false,
    jsonrpc_ok:    bool        = false,
    has_id:        bool        = false,
    id_ok:         bool        = false,
    id:            RpcId       = RpcId.None,
    has_method:    bool        = false,
    method_ok:     bool        = false,
    method:        u8[..64]    = [],
    has_params:    bool        = false,
    params_ok:     bool        = false,
    params:        const u8[:] = "",
    has_result:    bool        = false,
    result:        const u8[:] = "",
    has_error:     bool        = false,
    error_ok:      bool        = false,
    error_code:    i64         = 0,
    error_msg:     const u8[:] = "",
    error_data:    const u8[:] = "",
    duplicate_key: bool        = false,
}

struct ErrorScan {
    has_code: bool        = false,
    code_ok:  bool        = false,
    code:     i64         = 0,
    has_msg:  bool        = false,
    msg_ok:   bool        = false,
    msg:      const u8[:] = "",
    has_data: bool        = false,
    data:     const u8[:] = "",
    dup:      bool        = false,
}

fn has_backslash(s: const u8[:]) -> bool {
    for c in s {
        if c == '\\' { return true; }
    }
    return false;
}

fn decode_short_key(raw_key: const u8[:], buf: u8[..32]&) -> const u8[:] {
    if !has_backslash(raw_key) { return raw_key; }
    guard raw_key.len <= 192 else { return ""; }
    var tmp: u8[>..] = [];
    let dec, ok = json::decode_string(raw_key, 0, raw_key.len, tmp);
    guard ok && dec.len <= 32 else { return ""; }
    buf.clear();
    buf.append(dec);
    return buf[..];
}

fn read_escaped_bounded_str(
    text:    const u8[:],
    start:   i64,
    end:     i64,
    max_len: i64,
    out:     u8[..128]&,
) -> bool {
    let span = end - start;
    guard span >= 0 && span <= max_len * 6 else { return false; }
    var tmp: u8[>..] = [];
    let dec, ok = json::decode_string(text, start, end, tmp);
    guard ok && dec.len <= max_len && dec.len <= 128 else { return false; }
    out.clear();
    out.append(dec);
    return true;
}

fn read_bounded_str(r: json::Reader&, max_len: i64, out: u8[..128]&) -> bool {
    guard r.peek() == '"' else { r.skip(); return false; }
    let text = r.text;
    let start = r.pos + 1;
    guard start >= 0 && start <= text.len else { r.fail("bad string"); return false; }
    let end, escaped = json::scan_string(text, start);
    guard end >= start && end < text.len else { r.fail("bad string"); return false; }
    r.pos = end + 1;
    if escaped { return read_escaped_bounded_str(text, start, end, max_len, out); }
    let raw = text[start..end];
    guard raw.len <= max_len && raw.len <= 128 else { return false; }
    out.clear();
    out.append(raw);
    return true;
}

fn read_exact_json_str(r: json::Reader&, expected: const u8[:]) -> bool {
    var buf: u8[..128] = [];
    guard read_bounded_str(r, expected.len, buf) else { return false; }
    return buf[..] == expected;
}

fn read_method_str(r: json::Reader&, out: u8[..64]&) -> bool {
    var buf: u8[..128] = [];
    guard read_bounded_str(r, MAX_METHOD_BYTES, buf) else { return false; }
    guard buf.len > 0 && buf.len <= 64 else { return false; }
    out.clear();
    out.append(buf[..]);
    return true;
}

fn read_strict_int(r: json::Reader&) -> i64, bool {
    let c = r.peek();
    if c != '-' && c - '0' >= 10 {
        r.skip();
        return 0, false;
    }
    let n = json::scan_number(r.text, r.pos);
    guard n.end > r.pos else { r.fail("bad number"); return 0, false; }
    r.pos = n.end;
    return n.int, n.is_int;
}

fn read_rpc_id(r: json::Reader&) -> RpcId, bool {
    match r.peek() {
        'n' => { r.skip(); return RpcId.Null, true; },
        '"' => {
            var buf: u8[..128] = [];
            guard read_bounded_str(r, MAX_RPC_ID_BYTES, buf) else { return RpcId.None, false; }
            return RpcId.Str { s: buf }, true;
        },
        '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9' => {
            let v, ok = read_strict_int(r);
            guard ok else { return RpcId.None, false; }
            return RpcId.Int { v: v }, true;
        },
        _ => { r.skip(); return RpcId.None, false; },
    }
}

fn slice_span(src: const u8[:], start: i64, end: i64) -> const u8[:] {
    guard start >= 0 && end >= start && end <= src.len else { return ""; }
    return src[start..end];
}

fn read_value_span(r: json::Reader&) -> i64, i64 {
    r.peek();
    let start = r.pos;
    r.skip();
    guard start >= 0 && r.pos >= start && r.pos <= r.text.len else { return 0, 0; }
    return start, r.pos;
}

fn read_structured_span(r: json::Reader&) -> i64, i64, bool {
    let c = r.peek();
    let start, end = read_value_span(r);
    if c != '{' && c != '[' { return 0, 0, false; }
    return start, end, end - start >= 2;
}

fn read_str_body_span(r: json::Reader&) -> i64, i64, bool {
    guard r.peek() == '"' else { r.skip(); return 0, 0, false; }
    let text = r.text;
    let start = r.pos + 1;
    guard start >= 0 && start <= text.len else { r.fail("bad string"); return 0, 0, false; }
    let end, _ = json::scan_string(text, start);
    guard end >= start && end < text.len else { r.fail("bad string"); return 0, 0, false; }
    r.pos = end + 1;
    return start, end, true;
}

inline fn claim_member(r: json::Reader&, seen: bool&, dup: bool&) -> bool {
    if seen { dup = true; r.skip(); return false; }
    seen = true;
    return true;
}

fn apply_error_member(
    src:   const u8[:],
    r:     json::Reader&,
    raw_k: const u8[:],
    es:    ErrorScan&,
) {
    var kbuf: u8[..32] = [];
    let k = decode_short_key(raw_k, kbuf);
    if k == "code" {
        if claim_member(r, es.has_code, es.dup) { es.code, es.code_ok = read_strict_int(r); }
        return;
    }
    if k == "message" {
        if claim_member(r, es.has_msg, es.dup) {
            let s0, s1, ok = read_str_body_span(r);
            es.msg_ok = ok;
            if ok { es.msg = slice_span(src, s0, s1); }
        }
        return;
    }
    if k == "data" {
        if claim_member(r, es.has_data, es.dup) {
            let s0, s1 = read_value_span(r);
            es.data = slice_span(src, s0, s1);
        }
        return;
    }
    r.skip();
}

fn read_error_object(src: const u8[:], r: json::Reader&) -> i64, const u8[:], const u8[:], bool {
    guard r.peek() == '{' else { r.skip(); return 0, "", "", false; }
    var es = ErrorScan { .. };
    r.each_member() { raw_k =>
        apply_error_member(src, r, raw_k, es);
    };
    guard r.error.len == 0 && !es.dup && es.has_code && es.code_ok && es.has_msg && es.msg_ok else {
        return 0, "", "", false;
    }
    return es.code, es.msg, es.data, true;
}

fn apply_rpc_head_member(r: json::Reader&, k: const u8[:], s: ObjectScan&) -> bool {
    if k == "jsonrpc" {
        if claim_member(r, s.has_jsonrpc, s.duplicate_key) {
            s.jsonrpc_ok = read_exact_json_str(r, JSONRPC_VERSION);
        }
        return true;
    }
    if k == "id" {
        if claim_member(r, s.has_id, s.duplicate_key) {
            s.id, s.id_ok = read_rpc_id(r);
        }
        return true;
    }
    if k == "method" {
        if claim_member(r, s.has_method, s.duplicate_key) {
            s.method_ok = read_method_str(r, s.method);
        }
        return true;
    }
    return false;
}

fn apply_rpc_body_member(
    src: const u8[:],
    r:   json::Reader&,
    k:   const u8[:],
    s:   ObjectScan&,
) -> bool {
    if k == "params" {
        if claim_member(r, s.has_params, s.duplicate_key) {
            let p0, p1, ok = read_structured_span(r);
            s.params_ok = ok;
            if ok { s.params = slice_span(src, p0, p1); }
        }
        return true;
    }
    if k == "result" {
        if claim_member(r, s.has_result, s.duplicate_key) {
            let r0, r1 = read_value_span(r);
            s.result = slice_span(src, r0, r1);
        }
        return true;
    }
    if k == "error" {
        if claim_member(r, s.has_error, s.duplicate_key) {
            s.error_code, s.error_msg, s.error_data, s.error_ok = read_error_object(src, r);
        }
        return true;
    }
    return false;
}

fn apply_rpc_member(src: const u8[:], r: json::Reader&, raw_k: const u8[:], s: ObjectScan&) {
    var kbuf: u8[..32] = [];
    let k = decode_short_key(raw_k, kbuf);
    if apply_rpc_head_member(r, k, s) { return; }
    if apply_rpc_body_member(src, r, k, s) { return; }
    r.skip();
}

inline fn invalid_item(id: RpcId, reason: const u8[:]) -> DecodedItem {
    return DecodedItem.Err { id: id, code: RpcErrorCode.InvalidRequest, reason: reason };
}

fn finalize_rpc_request(s: ObjectScan, err_id: RpcId) -> DecodedItem {
    guard !s.has_result && !s.has_error else {
        return invalid_item(err_id, "method cannot coexist with result or error");
    }
    guard s.method_ok else { return invalid_item(err_id, "invalid method"); }
    guard !s.has_params || s.params_ok else {
        return invalid_item(err_id, "params must be object or array");
    }
    if s.has_id {
        return DecodedItem.Ok { msg: RpcMessage.Request { id: s.id, method: s.method, params: s.params } };
    }
    return DecodedItem.Ok { msg: RpcMessage.Notification { method: s.method, params: s.params } };
}

fn finalize_rpc_response(s: ObjectScan, err_id: RpcId) -> DecodedItem {
    guard !s.has_params else { return invalid_item(err_id, "response cannot have params"); }
    guard s.has_id else { return invalid_item(RpcId.Null, "response missing id"); }
    guard s.has_result != s.has_error else {
        return invalid_item(err_id, "response must have result or error");
    }
    if s.has_result {
        return DecodedItem.Ok { msg: RpcMessage.Response { id: s.id, result: s.result } };
    }
    guard s.error_ok else { return invalid_item(err_id, "invalid error object"); }
    return DecodedItem.Ok {
        msg: RpcMessage.ErrorResponse { id: err_id, code: s.error_code, message: s.error_msg, data: s.error_data },
    };
}

fn finalize_rpc_object(s: ObjectScan) -> DecodedItem {
    let err_id = if s.has_id && s.id_ok { s.id } else { RpcId.Null };
    guard !s.duplicate_key else { return invalid_item(err_id, "duplicate json-rpc key"); }
    guard s.has_jsonrpc && s.jsonrpc_ok else {
        return invalid_item(err_id, "missing or invalid jsonrpc version");
    }
    guard !s.has_id || s.id_ok else { return invalid_item(RpcId.Null, "invalid rpc id"); }
    if s.has_method { return finalize_rpc_request(s, err_id); }
    return finalize_rpc_response(s, err_id);
}

fn decode_rpc_object(obj_slice: const u8[:]) -> DecodedItem {
    var s = ObjectScan { .. };
    var r = json::reader(obj_slice);
    r.each_member() { raw_k =>
        apply_rpc_member(obj_slice, r, raw_k, s);
    };
    guard r.finish() else {
        return DecodedItem.Err { id: RpcId.Null, code: RpcErrorCode.ParseError, reason: "malformed json object" };
    }
    return finalize_rpc_object(s);
}

fn decode_batch_item(
    raw:      const u8[:],
    r:        json::Reader&,
    pkt:      DecodedPacket&,
    too_many: bool&,
) {
    if pkt.items.len >= MAX_BATCH_SIZE {
        too_many = true;
        r.fail("batch exceeds MAX_BATCH_SIZE");
        return;
    }
    let c = r.peek();
    let e0, e1 = read_value_span(r);
    if c != '{' {
        pkt.items.push(invalid_item(RpcId.Null, "batch item must be an object"));
        return;
    }
    pkt.items.push(decode_rpc_object(slice_span(raw, e0, e1)));
}

fn decode_batch(raw: const u8[:], pkt: DecodedPacket&) -> bool {
    var r = json::reader(raw);
    var too_many = false;
    r.each_element() {
        decode_batch_item(raw, r, pkt, too_many);
    };
    if too_many {
        pkt.items.clear();
        return fail_packet(pkt, RpcErrorCode.InvalidRequest, "batch exceeds MAX_BATCH_SIZE");
    }
    guard pkt.items.len > 0 else {
        return fail_packet(pkt, RpcErrorCode.InvalidRequest, "empty batch");
    }
    pkt.kind = PacketKind.Batch;
    return true;
}

fn reset_packet(pkt: DecodedPacket&) {
    pkt = DecodedPacket { .. };
}

fn fail_packet(pkt: DecodedPacket&, code: RpcErrorCode, reason: const u8[:]) -> bool {
    pkt.fatal_error = true;
    pkt.fatal_code = code;
    pkt.fatal_reason = reason;
    return false;
}

fn decode_top_value(raw_from_start: const u8[:], cfg: WireConfig, pkt: DecodedPacket&) -> bool {
    let first = raw_from_start[0];
    if first == '{' {
        let item = decode_rpc_object(raw_from_start);
        pkt.items.push(item);
        match item {
            Ok => { return true; },
            Err e => { return fail_packet(pkt, e.code, e.reason); },
        }
    }
    if first == '[' {
        guard cfg.allow_batch else {
            return fail_packet(pkt, RpcErrorCode.InvalidRequest, "batch requests not allowed for this protocol version");
        }
        return decode_batch(raw_from_start, pkt);
    }
    return fail_packet(pkt, RpcErrorCode.InvalidRequest, "top-level value must be an object");
}

// Decodes a single JSON-RPC 2.0 object or batch array into pkt.
fn decode_packet(raw: const u8[:], cfg: WireConfig, pkt: DecodedPacket&) -> bool {
    reset_packet(pkt);
    guard raw.len <= effective_max_message_bytes(cfg) else {
        return fail_packet(pkt, RpcErrorCode.InvalidRequest, "message exceeds max_message_bytes");
    }
    let ok_syntax, syntax_err = validate_json_depth(raw, effective_max_json_depth(cfg));
    guard ok_syntax else {
        let reason = if syntax_err == RpcErrorCode.InvalidRequest { "json depth exceeds max_json_depth" } else { "malformed json" };
        return fail_packet(pkt, syntax_err, reason);
    }
    let start = skip_ws(raw, 0);
    guard start >= 0 && start < raw.len else {
        return fail_packet(pkt, RpcErrorCode.ParseError, "empty json input");
    }
    return decode_top_value(raw[start..], cfg, pkt);
}

// Decodes a single JSON-RPC 2.0 object without batch array overhead.
fn decode_single(raw: const u8[:], cfg: WireConfig) -> RpcMessage, RpcErrorCode, bool {
    let fallback = RpcMessage.Notification { method: [], params: "" };
    guard raw.len <= effective_max_message_bytes(cfg) else {
        return fallback, RpcErrorCode.InvalidRequest, false;
    }
    let ok_syntax, syntax_err = validate_json_depth(raw, effective_max_json_depth(cfg));
    guard ok_syntax else { return fallback, syntax_err, false; }
    let start = skip_ws(raw, 0);
    guard start >= 0 && start < raw.len && raw[start] == '{' else {
        return fallback, RpcErrorCode.InvalidRequest, false;
    }
    match decode_rpc_object(raw[start..]) {
        Ok m => { return m.msg, RpcErrorCode.ParseError, true; },
        Err e => { return fallback, e.code, false; },
    }
}

// --- Single-line JSON encoders -----------------------------------------------

fn has_newline(s: const u8[:]) -> bool {
    for c in s {
        if c == '\n' || c == '\r' { return true; }
    }
    return false;
}

inline fn step_json_str_char(out: u8[>..]&, c: u8, in_str: bool&, esc: bool&) {
    if esc { esc = false; out.push(c); return; }
    if c == '\\' { esc = true; out.push(c); return; }
    if c == '"' { in_str = false; out.push(c); return; }
    if c == '\n' { out.append("\\n"); return; }
    if c == '\r' { out.append("\\r"); return; }
    out.push(c);
}

inline fn step_json_plain_char(out: u8[>..]&, c: u8, in_str: bool&) {
    if c == '"' { in_str = true; }
    if c != '\n' && c != '\r' { out.push(c); }
}

fn append_single_line_json_slow(out: u8[>..]&, raw_json: const u8[:]) {
    var in_str = false;
    var esc = false;
    for c in raw_json {
        if in_str {
            step_json_str_char(out, c, in_str, esc);
        } else {
            step_json_plain_char(out, c, in_str);
        }
    }
}

fn append_single_line_json(out: u8[>..]&, raw_json: const u8[:]) {
    if !has_newline(raw_json) {
        out.append(raw_json);
        return;
    }
    append_single_line_json_slow(out, raw_json);
}

// Appends a single-line JSON-RPC 2.0 success response into out.
fn encode_result(out: u8[>..]&, id: RpcId, result_json: const u8[:]) {
    out.append("{\"jsonrpc\":\"2.0\",\"id\":");
    format_id(out, id_for_error(id));
    out.append(",\"result\":");
    if result_json.len == 0 {
        out.append("null");
    } else {
        append_single_line_json(out, result_json);
    }
    out.push('}');
}

// Appends a single-line JSON-RPC 2.0 error response with numeric code and optional data JSON.
fn encode_error_code(
    out:       u8[>..]&,
    id:        RpcId,
    code:      i64,
    message:   const u8[:],
    data_json: const u8[:],
) {
    out.append("{\"jsonrpc\":\"2.0\",\"id\":");
    format_id(out, id_for_error(id));
    out.append(",\"error\":{\"code\":");
    json::format_int(out, code);
    out.append(",\"message\":");
    write_json_str(out, message);
    if data_json.len > 0 {
        out.append(",\"data\":");
        append_single_line_json(out, data_json);
    }
    out.append("}}");
}

// Appends a single-line JSON-RPC 2.0 error response with optional data JSON.
fn encode_error(
    out:       u8[>..]&,
    id:        RpcId,
    code:      RpcErrorCode,
    message:   const u8[:],
    data_json: const u8[:],
) {
    encode_error_code(out, id, error_code_i64(code), message, data_json);
}

// Appends a single-line JSON-RPC 2.0 error response without a data member.
fn encode_error(out: u8[>..]&, id: RpcId, code: RpcErrorCode, message: const u8[:]) {
    encode_error_code(out, id, error_code_i64(code), message, "");
}

// Appends a single-line JSON-RPC 2.0 request into out.
fn encode_request(
    out:         u8[>..]&,
    id:          RpcId,
    method:      const u8[:],
    params_json: const u8[:],
) {
    out.append("{\"jsonrpc\":\"2.0\",\"id\":");
    format_id(out, id_for_error(id));
    out.append(",\"method\":");
    write_json_str(out, method);
    if params_json.len > 0 {
        out.append(",\"params\":");
        append_single_line_json(out, params_json);
    }
    out.push('}');
}

// Appends a single-line JSON-RPC 2.0 notification into out.
fn encode_notification(out: u8[>..]&, method: const u8[:], params_json: const u8[:]) {
    out.append("{\"jsonrpc\":\"2.0\",\"method\":");
    write_json_str(out, method);
    if params_json.len > 0 {
        out.append(",\"params\":");
        append_single_line_json(out, params_json);
    }
    out.push('}');
}
