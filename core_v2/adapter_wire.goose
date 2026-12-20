// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Pure stdlib adapter translating mcp_wire decoded frames into flat mcp_v2 WireEnvelope records.
// Zero changes to wire/*.goose, zero heap allocs, zero http/ or wing_h1 imports.
namespace mcp_v2;

import std;
import json;
import wire.error;
import wire.json_util;
import wire.jsonrpc;
import wire.codec;
import .ir;

fn parse_last_event_id_u64(raw: const u8[:]) -> u64, bool {
    guard raw.len > 0 else { return 0, false; }
    var val: u64 = 0;
    let max_div10: u64 = 1844674407370955161;
    for b in raw {
        guard b >= '0' && b <= '9' else { return 0, false; }
        let digit = (b - '0') as u64;
        if val > max_div10 || (val == max_div10 && digit > 5) {
            return 0, false;
        }
        val = val * 10 + digit;
    }
    return val, true;
}

fn read_params_span(raw: const u8[:], obj_start: i64, slice: const u8[:], r: json::Reader&) -> MsgSpan {
    mcp_wire::json_skip_ws(r);
    let p0 = r.pos;
    r.skip();
    guard r.error.len == 0 && p0 >= 0 && r.pos >= p0 && r.pos <= slice.len else {
        return MsgSpan { .. };
    }
    let abs_off = obj_start + p0;
    let plen = r.pos - p0;
    guard abs_off >= 0 && plen >= 0 && abs_off <= 0xFFFFFFFF && plen <= 0xFFFFFFFF else {
        return MsgSpan { .. };
    }
    return MsgSpan { off: abs_off as u32, len: plen as u32 };
}

fn find_params_span_in_object(raw: const u8[:], obj_start: i64, obj_end: i64) -> MsgSpan {
    guard obj_start >= 0 && obj_end >= obj_start && obj_end <= raw.len else {
        return MsgSpan { .. };
    }
    let slice = raw[obj_start..obj_end];
    var r = json::reader(slice);
    guard mcp_wire::json_peek(r) == '{' else { return MsgSpan { .. }; }
    var found = MsgSpan { .. };
    mcp_wire::json_each_member(r) { raw_k =>
        var kb: u8[..32] = [];
        let k = mcp_wire::json_decode_key(raw_k, kb);
        if k == "params" {
            found = read_params_span(raw, obj_start, slice, r);
        } else {
            r.skip();
        }
    };
    return found;
}

fn scan_object_spans(raw: const u8[:], out_spans: MsgSpan[:]) -> i64 {
    let start = mcp_wire::json_skip_ws(raw, 0);
    guard start >= 0 && start < raw.len else { return 0; }
    if raw[start] == '{' {
        guard out_spans.len > 0 else { return 0; }
        out_spans[0] = find_params_span_in_object(raw, start, raw.len);
        return 1;
    }
    if raw[start] != '[' { return 0; }
    var r = json::reader(raw[start..]);
    var idx: i64 = 0;
    r.each_element() {
        mcp_wire::json_skip_ws(r);
        let e0 = r.pos;
        r.skip();
        let e1 = r.pos;
        if idx >= 0 && idx < out_spans.len && r.error.len == 0 && e0 >= 0 && e1 >= e0 {
            out_spans[idx] = find_params_span_in_object(raw, start + e0, start + e1);
        }
        idx += 1;
    };
    return idx;
}

fn rpc_id_to_i64(id: mcp_wire::RpcId) -> i64, bool {
    match id {
        None => { return 0, false; },
        Null => { return 0, false; },
        Int n => { return n.v, true; },
        Str s => { return fnv1a_u64(s.s[..]) as! i64, true; },
    }
}

fn map_rpc_msg(
    msg:       const mcp_wire::RpcMessage&,
    params:    MsgSpan,
    batch_idx: u16,
    is_batch:  bool,
) -> WireEnvelope, bool {
    match msg {
        Request req => {
            let rid, has_id = rpc_id_to_i64(req.id);
            return WireEnvelope {
                rpc_id:    rid,
                has_id:    has_id,
                is_batch:  is_batch,
                batch_idx: batch_idx,
                method:    parse_method_token(req.method[..]),
                params:    params,
                ..
            }, true;
        },
        Notification n => {
            return WireEnvelope {
                rpc_id:    0,
                has_id:    false,
                is_batch:  is_batch,
                batch_idx: batch_idx,
                method:    parse_method_token(n.method[..]),
                params:    params,
                ..
            }, true;
        },
        Response => { return WireEnvelope { .. }, false; },
        ErrorResponse => { return WireEnvelope { .. }, false; },
    }
}

fn map_rpc_item(
    item:      const mcp_wire::DecodedItem&,
    params:    MsgSpan,
    batch_idx: u16,
    is_batch:  bool,
) -> WireEnvelope, bool {
    match item {
        Err => { return WireEnvelope { .. }, false; },
        Ok ok_item => { return map_rpc_msg(ok_item.msg, params, batch_idx, is_batch); },
    }
}

// Decodes a single or batch JSON-RPC 2.0 frame into caller-owned WireEnvelope slots.
// Returns (written_count, error_code, ok).
fn decode_packet_envelopes(
    raw:      const u8[:],
    cfg:      mcp_wire::WireConfig,
    out_envs: WireEnvelope[:],
) -> i64, mcp_wire::RpcErrorCode, bool {
    var pkt = mcp_wire::DecodedPacket { .. };
    guard mcp_wire::decode_packet(raw, cfg, pkt) else {
        return 0, pkt.fatal_code, false;
    }
    var spans: MsgSpan[64] = [MsgSpan { .. }; 64];
    let _ = scan_object_spans(raw, spans[..]);
    let is_batch = pkt.kind == mcp_wire::PacketKind.Batch;
    var written: i64 = 0;
    for i in pkt.items.len {
        guard i >= 0 && i < pkt.items.len && i < spans.len else {
            return written, mcp_wire::RpcErrorCode.InvalidRequest, false;
        }
        let env, ok_env = map_rpc_item(pkt.items[i], spans[i], i as! u16, is_batch);
        if ok_env {
            guard written >= 0 && written < out_envs.len else {
                return written, mcp_wire::RpcErrorCode.InvalidRequest, false;
            }
            out_envs[written] = env;
            written += 1;
        }
    }
    return written, mcp_wire::RpcErrorCode.ParseError, true;
}
