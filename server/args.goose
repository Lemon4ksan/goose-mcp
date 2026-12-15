// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Zero-allocation JSON argument cursor for MCP tool and prompt handlers.
namespace mcp_server;

import std;
import json;

// Thread-local/module scratch buffer used only when decoding escaped JSON string values
// for the 2-argument `get_string` convenience API.
var args_decode_scratch: u8[>..] = [];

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
    guard r.peek() == '{' else { return 0, 0, false; }
    var val_start: i64  = 0;
    var val_end:   i64  = 0;
    var found:     bool = false;
    r.each_member() { raw_k =>
        if !found && args_key_eq(raw_k, key) {
            r.peek();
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
    guard ok && s0 >= 0 && s1 >= s0 + 2 && s1 <= a.raw.len else { return "", false; }
    guard a.raw[s0] == '"' else { return "", false; }
    let start = s0 + 1;
    let end, escaped = json::scan_string(a.raw, start);
    guard end >= start && end + 1 == s1 else { return "", false; }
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
    let val = r.read_int();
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
