// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Shared 0-BCE JSON reading, scanning, and escaping helpers for mcp_* packages.
namespace mcp_wire;

import std;
import json;

fn json_hex_digit(n: u8) -> u8 {
    let d = n & 15;
    return if d < 10 { '0' + d } else { 'a' + (d - 10) };
}

fn is_plain_json_str(s: const u8[:]) -> bool {
    for c in s {
        if c < 0x20 || c == '"' || c == '\\' { return false; }
    }
    return true;
}

fn write_json_escaped_char(out: u8[>..]&, c: u8) {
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

fn write_json_str_escaped(out: u8[>..]&, s: const u8[:]) {
    for c in s {
        if c >= 0x20 && c != '"' && c != '\\' {
            out.push(c);
        } else {
            write_json_escaped_char(out, c);
        }
    }
}

// Appends s as a quoted, RFC 8259 escaped JSON string into out.
fn write_json_str(out: u8[>..]&, s: const u8[:]) {
    out.push('"');
    if is_plain_json_str(s) { out.append(s); } else { write_json_str_escaped(out, s); }
    out.push('"');
}

// Appends key as a quoted, escaped JSON object key followed by ':'.
fn write_json_key(out: u8[>..]&, key: const u8[:]) {
    write_json_str(out, key);
    out.push(':');
}

// Skips ASCII JSON whitespace starting at pos; returns -1 if pos < 0.
fn json_skip_ws(text: const u8[:], pos: i64) -> i64 {
    guard pos >= 0 && pos <= text.len else {
        return if pos < 0 { -1 } else { text.len };
    }
    for b, off in text[pos..] {
        if b != ' ' && b != '\t' && b != '\r' && b != '\n' {
            return pos + off;
        }
    }
    return text.len;
}

// Advances r.pos past ASCII JSON whitespace.
fn json_skip_ws(r: json::Reader&) {
    let p = json_skip_ws(r.text, r.pos);
    if p >= 0 { r.pos = p; }
}

// Skips JSON whitespace on r and returns the next byte, or 0 at EOF.
fn json_peek(r: json::Reader&) -> u8 {
    json_skip_ws(r);
    let p = r.pos;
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

// Iterates JSON object members, invoking F with each raw (unquoted) member key slice.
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

// Reads a JSON string value, returning a zero-copy slice when unescaped or decoding into scratch.
fn json_read_string(r: json::Reader&, scratch: u8[>..]&) -> const u8[:] {
    if json_peek(r) != '"' { r.fail("expected a string"); return ""; }
    let start = r.pos + 1;
    let end, escaped = json::scan_string(r.text, start);
    guard start >= 0 && end >= start && end < r.text.len else {
        r.fail("bad string");
        return "";
    }
    r.pos = end + 1;
    if !escaped { return r.text[start..end]; }
    let s, ok = json::decode_string(r.text, start, end, scratch);
    if !ok {
        r.pos = start - 1;
        r.fail("bad escape");
    }
    return s;
}

// Reads a strict JSON integer value without stdlib inlined bounds checks.
fn json_read_int(r: json::Reader&) -> i64 {
    let at = json_skip_ws(r.text, r.pos);
    guard at >= 0 else { r.fail("expected an integer"); return 0; }
    let n = json::scan_number(r.text, at);
    r.pos = at;
    if n.end == at || !n.is_int {
        r.fail("expected an integer");
        return 0;
    }
    r.pos = n.end;
    return n.int;
}

fn has_backslash(s: const u8[:]) -> bool {
    for c in s {
        if c == '\\' { return true; }
    }
    return false;
}

// Decodes an escaped JSON object key into buf, or returns raw_k zero-copy if unescaped.
fn json_decode_key<B>(raw_k: const u8[:], buf: B&) -> const u8[:] {
    if !has_backslash(raw_k) { return raw_k; }
    guard raw_k.len <= buf.cap * 6 else { return ""; }
    var tmp: u8[>..] = [];
    let dec, ok = json::decode_string(raw_k, 0, raw_k.len, tmp);
    guard ok && dec.len <= buf.cap else { return ""; }
    buf.clear();
    buf.append(dec);
    return buf[..];
}

// Reads a JSON string value, appends it to scratch, and returns (offset, len, ok).
fn json_read_str_span(r: json::Reader&, scratch: u8[>..]&) -> i64, i64, bool {
    var tmp: u8[>..] = [];
    let s = json_read_string(r, tmp);
    guard r.error.len == 0 else { return 0, 0, false; }
    let off = scratch.len;
    scratch.append(s);
    return off, s.len, true;
}

// Returns scratch[off..off+len], or "" if out of bounds or empty.
fn json_span_slice(scratch: const u8[:], off: i64, len: i64) -> const u8[:] {
    let end = off + len;
    guard len > 0 && off >= 0 && end >= off && end <= scratch.len else { return ""; }
    return scratch[off..end];
}
