// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Zero-allocation JSON argument cursor for MCP tool and prompt handlers.
namespace mcp_server;

import std;
import json;

// Thread-local/module scratch buffer used only when decoding escaped JSON string values
// for the 2-argument `get_string` convenience API.
var args_decode_scratch: u8[>..] = [];

// Lightweight zero-BCE JSON helpers (kept local so standalone `../server` targets compile without `wire`).
fn json_skip_space(text: const u8[:], pos: i64) -> i64 {
    guard pos >= 0 && pos <= text.len else { return text.len; }
    for b, off in text[pos..] {
        if b != ' ' && b != '\t' && b != '\r' && b != '\n' { return pos + off; }
    }
    return text.len;
}

fn json_peek(r: json::Reader&) -> u8 {
    let p = json_skip_space(r.text, r.pos);
    r.pos = p;
    guard p >= 0 && p < r.text.len else { return 0; }
    return r.text[p];
}

fn json_scan_member_key(r: json::Reader&) -> i64, i64, bool {
    if json_peek(r) != '"' { r.fail("expected a key"); return 0, 0, false; }
    let start = r.pos + 1;
    let end, escaped = json::scan_string(r.text, start);
    if end < 0 || (escaped && !json::valid_escapes(r.text, start, end)) {
        r.fail("bad string");
        return 0, 0, false;
    }
    guard start >= 0 && end >= start && end < r.text.len else {
        r.fail("bad string");
        return 0, 0, false;
    }
    r.pos = end + 1;
    if json_peek(r) != ':' { r.fail("expected ':'"); return 0, 0, false; }
    r.pos += 1;
    return start, end, true;
}

fn json_each_member<F>(r: json::Reader&) {
    if json_peek(r) != '{' { r.fail("expected '{'"); return; }
    r.pos += 1;
    if json_peek(r) == '}' { r.pos += 1; return; }
    loop {
        let start, end, ok = json_scan_member_key(r);
        guard ok && start >= 0 && end >= start && end <= r.text.len else { return; }
        F(r.text[start..end]);
        let c = json_peek(r);
        if c == ',' { r.pos += 1; continue; }
        if c == '}' { r.pos += 1; } else { r.fail("expected ',' or '}'"); }
        return;
    }
}

fn json_read_int(r: json::Reader&) -> i64 {
    let at = json_skip_space(r.text, r.pos);
    let n = json::scan_number(r.text, at);
    r.pos = at;
    if n.end == at || !n.is_int {
        r.fail("expected an integer");
        return 0;
    }
    r.pos = n.end;
    return n.int;
}

fn json_hex_digit(n: u8) -> u8 {
    let d = n & 15;
    return if d < 10 { '0' + d } else { 'a' + (d - 10) };
}

fn json_is_plain(s: const u8[:]) -> bool {
    for c in s { if c < 0x20 || c == '"' || c == '\\' { return false; } }
    return true;
}

fn json_write_escaped_char(out: u8[>..]&, c: u8) {
    if c == '"' || c == '\\' { out.push('\\'); out.push(c); return; }
    if c == '\n' { out.append("\\n"); return; }
    if c == '\r' { out.append("\\r"); return; }
    if c == '\t' { out.append("\\t"); return; }
    if c == 8 { out.append("\\b"); return; }
    if c == 12 { out.append("\\f"); return; }
    out.append("\\u00");
    out.push(json_hex_digit(c >> 4));
    out.push(json_hex_digit(c));
}

fn json_write_string(out: u8[>..]&, s: const u8[:]) {
    out.push('"');
    if json_is_plain(s) {
        out.append(s);
    } else {
        for c in s {
            if c >= 0x20 && c != '"' && c != '\\' { out.push(c); } else { json_write_escaped_char(out, c); }
        }
    }
    out.push('"');
}

fn json_write_key(out: u8[>..]&, key: const u8[:]) {
    json_write_string(out, key);
    out.push(':');
}

// Lightweight read-only cursor over a JSON object slice (`arguments` in tools/call or prompts/get).
struct ArgsReader {
    raw: const u8[:] = "{}",
}

fn args_reader(raw_json: const u8[:]) -> ArgsReader {
    if raw_json.len == 0 {
        return ArgsReader { raw: "{}" };
    }
    return ArgsReader { raw: raw_json };
}

fn args_has_backslash(s: const u8[:]) -> bool {
    for c in s {
        if c == '\\' { return true; }
    }
    return false;
}

fn args_key_eq(raw_k: const u8[:], target: const u8[:]) -> bool {
    if !args_has_backslash(raw_k) {
        return raw_k == target;
    }
    guard raw_k.len <= target.len * 6 + 12 else { return false; }
    var tmp: u8[>..] = [];
    let dec, ok = json::decode_string(raw_k, 0, raw_k.len, tmp);
    return ok && dec == target;
}

// Finds the raw byte span `(start, end, found)` for the value of `key` in `a.raw`.
fn find_arg_span(a: const ArgsReader&, key: const u8[:]) -> i64, i64, bool {
    var r = json::reader(a.raw);
    guard json_peek(r) == '{' else { return 0, 0, false; }
    var val_start: i64  = 0;
    var val_end:   i64  = 0;
    var found:     bool = false;
    json_each_member(r) { raw_k =>
        if !found && args_key_eq(raw_k, key) {
            let _ = json_peek(r);
            let s0 = r.pos;
            r.skip();
            if r.error.len == 0 && s0 >= 0 && r.pos >= s0 && r.pos <= r.text.len {
                val_start = s0;
                val_end = r.pos;
                found = true;
            }
        } else {
            r.skip();
        }
    };
    guard r.finish() else { return 0, 0, false; }
    return val_start, val_end, found;
}

// Returns true when `key` is present in the JSON object.
fn has_key(a: const ArgsReader&, key: const u8[:]) -> bool {
    let _, _, ok = find_arg_span(a, key);
    return ok;
}

// Returns the raw JSON value slice for `key`, or `("", false)` if absent or malformed.
fn raw_slice(a: const ArgsReader&, key: const u8[:]) -> const u8[:], bool {
    let s0, s1, ok = find_arg_span(a, key);
    guard ok && s0 >= 0 && s1 >= s0 && s1 <= a.raw.len else { return "", false; }
    return a.raw[s0..s1], true;
}

// Reads a string value for `key`, decoding any JSON escapes into `scratch`.
fn get_string(a: const ArgsReader&, key: const u8[:], scratch: u8[>..]&) -> const u8[:], bool {
    let s0, s1, ok = find_arg_span(a, key);
    guard ok && s0 >= 0 && s0 < s1 && s1 <= a.raw.len else { return "", false; }
    guard s1 - s0 >= 2 else { return "", false; }
    guard a.raw[s0] == '"' else { return "", false; }
    let start = s0 + 1;
    let end, escaped = json::scan_string(a.raw, start);
    guard end >= start && end < s1 && s1 - end == 1 else { return "", false; }
    if !escaped {
        return a.raw[start..end], true;
    }
    let val, ok_dec = json::decode_string(a.raw, start, end, scratch);
    guard ok_dec else { return "", false; }
    return val, true;
}

// Reads a string value for `key` (zero-copy when unescaped).
fn get_string(a: const ArgsReader&, key: const u8[:]) -> const u8[:], bool {
    return get_string(a, key, args_decode_scratch);
}

// Reads an integer value for `key`.
fn get_int(a: const ArgsReader&, key: const u8[:]) -> i64, bool {
    let slice, ok = raw_slice(a, key);
    guard ok && slice.len > 0 else { return 0, false; }
    var r = json::reader(slice);
    let val = json_read_int(r);
    guard r.finish() else { return 0, false; }
    return val, true;
}

// Reads a floating-point number value for `key` (accepting integer literals as float).
fn get_float(a: const ArgsReader&, key: const u8[:]) -> f64, bool {
    let slice, ok = raw_slice(a, key);
    guard ok && slice.len > 0 else { return 0.0, false; }
    var r = json::reader(slice);
    let val = r.read_number();
    guard r.finish() else { return 0.0, false; }
    return val, true;
}

// Reads a boolean value for `key`.
fn get_bool(a: const ArgsReader&, key: const u8[:]) -> bool, bool {
    let slice, ok = raw_slice(a, key);
    guard ok && slice.len > 0 else { return false, false; }
    var r = json::reader(slice);
    let val = r.read_bool();
    guard r.finish() else { return false, false; }
    return val, true;
}
