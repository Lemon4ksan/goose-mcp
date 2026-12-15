// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// JSON-RPC 2.0 wire types, limits, and zero-copy message representations.
namespace mcp_wire;

import std;
import json;
import .error;

let JSONRPC_VERSION = "2.0";
let MAX_RPC_ID_BYTES:          i64 = 128;
let MAX_METHOD_BYTES:          i64 = 64;
let MAX_BATCH_SIZE:            i64 = 64;
let MAX_JSON_DEPTH:            i64 = 64;
let DEFAULT_MAX_MESSAGE_BYTES: i64 = 4194304;
let HARD_MAX_MESSAGE_BYTES:    i64 = 16777216;

// JSON-RPC 2.0 request/response identifier.
// None marks an absent "id" field (notification); Null marks `"id": null`.
enum RpcId {
    None,
    Null,
    Int { v: i64 },
    Str { s: u8[..128] },
}

// Constructs a string RpcId if s fits within MAX_RPC_ID_BYTES.
fn id_str(s: const u8[:]) -> RpcId, bool {
    guard s.len <= MAX_RPC_ID_BYTES else { return RpcId.None, false; }
    var buf: u8[..128] = [];
    buf.append(s);
    return RpcId.Str { s: buf }, true;
}

// Returns true when id is present (Null, Int, or Str).
fn id_is_present(id: RpcId) -> bool {
    match id {
        None => false,
        _ => true,
    }
}

// Returns id for error responses, coercing None to Null per JSON-RPC 2.0 Section 5.
fn id_for_error(id: RpcId) -> RpcId {
    match id {
        None => RpcId.Null,
        Null => RpcId.Null,
        Int n => RpcId.Int { v: n.v },
        Str s => RpcId.Str { s: s.s },
    }
}

inline fn id_is_none(b: RpcId) -> bool {
    match b {
        None => true,
        _ => false,
    }
}

inline fn id_is_null(b: RpcId) -> bool {
    match b {
        Null => true,
        _ => false,
    }
}

inline fn id_eq_int(b: RpcId, v: i64) -> bool {
    match b {
        Int bi => bi.v == v,
        _ => false,
    }
}

inline fn id_eq_str(b: RpcId, s: const u8[:]) -> bool {
    match b {
        Str bs => bs.s[..] == s,
        _ => false,
    }
}

// Compares two RpcId values for equality.
fn id_eq(a: RpcId, b: RpcId) -> bool {
    match a {
        None => id_is_none(b),
        Null => id_is_null(b),
        Int ai => id_eq_int(b, ai.v),
        Str as_ => id_eq_str(b, as_.s[..]),
    }
}

fn hex_digit(n: u8) -> u8 {
    let d = n & 15;
    return if d < 10 { '0' + d } else { 'a' + (d - 10) };
}

fn is_plain_json_str(s: const u8[:]) -> bool {
    for c in s {
        if c < 0x20 || c == '"' || c == '\\' { return false; }
    }
    return true;
}

fn write_json_str_escaped(out: u8[>..]&, s: const u8[:]) {
    for c in s {
        if c >= 0x20 && c != '"' && c != '\\' { out.push(c); continue; }
        if c == '"' || c == '\\' { out.push('\\'); out.push(c); }
        else if c == '\n' { out.append("\\n"); }
        else if c == '\r' { out.append("\\r"); }
        else if c == '\t' { out.append("\\t"); }
        else if c == 8 { out.append("\\b"); }
        else if c == 12 { out.append("\\f"); }
        else {
            out.append("\\u00");
            out.push(hex_digit(c >> 4));
            out.push(hex_digit(c));
        }
    }
}

// Appends s as a quoted, RFC 8259 escaped JSON string into out.
fn write_json_str(out: u8[>..]&, s: const u8[:]) {
    out.push('"');
    if is_plain_json_str(s) { out.append(s); } else { write_json_str_escaped(out, s); }
    out.push('"');
}

// Appends id as a JSON literal into out (no-op for None).
fn format_id(out: u8[>..]&, id: RpcId) {
    match id {
        None => {},
        Null => { out.append("null"); },
        Int n => { json::format_int(out, n.v); },
        Str s => { write_json_str(out, s.s[..]); },
    }
}

// Wire framing limits and protocol-version-gated options.
struct WireConfig {
    max_message_bytes: i64  = 4194304,
    max_json_depth:    i64  = 64,
    allow_batch:       bool = false,
}

// Clamps configured message limit to [1, HARD_MAX_MESSAGE_BYTES], defaulting non-positive to 4 MiB.
fn effective_max_message_bytes(cfg: WireConfig) -> i64 {
    if cfg.max_message_bytes <= 0 { return DEFAULT_MAX_MESSAGE_BYTES; }
    return min(cfg.max_message_bytes, HARD_MAX_MESSAGE_BYTES);
}

// Clamps configured JSON nesting depth to [1, MAX_JSON_DEPTH].
fn effective_max_json_depth(cfg: WireConfig) -> i64 {
    if cfg.max_json_depth <= 0 { return MAX_JSON_DEPTH; }
    return min(cfg.max_json_depth, MAX_JSON_DEPTH);
}

// Zero-copy decoded JSON-RPC 2.0 message referencing slices of the input frame.
enum RpcMessage {
    Request { id: RpcId, method: u8[..64], params: const u8[:] },
    Notification { method: u8[..64], params: const u8[:] },
    Response { id: RpcId, result: const u8[:] },
    ErrorResponse { id: RpcId, code: i64, message: const u8[:], data: const u8[:] },
}

// Whether a decoded packet arrived as a single JSON object or a JSON-RPC batch array.
enum PacketKind {
    Single,
    Batch,
}

// Single decoded item inside a DecodedPacket.
enum DecodedItem {
    Ok { msg: RpcMessage },
    Err { id: RpcId, code: RpcErrorCode, reason: const u8[:] },
}

// Decoded single or batch JSON-RPC 2.0 packet.
struct DecodedPacket {
    kind:         PacketKind        = PacketKind.Single,
    items:        DecodedItem[..64] = [],
    fatal_error:  bool              = false,
    fatal_code:   RpcErrorCode      = RpcErrorCode.InvalidRequest,
    fatal_reason: const u8[:]       = "",
}
