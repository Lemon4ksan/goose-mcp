// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RequestCtx<Pump>, ResultWriter reply helpers, NoOpPump, and synchronous server-to-client RPCs.
namespace mcp_server;

import std;
import json;
import base64;
import wire.error;
import wire.jsonrpc;
import wire.codec;
import types.protocol;
import types.content;
import types.resources;
import types.prompts;
import types.client_reqs;
import .args;
import .server;

// Outcome of a synchronous server-to-client request (`roots/list`, `sampling/createMessage`, `elicitation/create`, `ping`).
enum ServerReqStatus {
    Ok,
    UnsupportedOnTransport,
    TransportClosed,
    RpcError,
    ParseError,
}

// Compile-time pump for Sans-IO and request-only HTTP POST where server-to-client requests are unavailable.
struct NoOpPump {}

enum RequestKind {
    ToolCall,
    ResourceRead,
    PromptGet,
    Complete,
    Other,
}

// Per-request reply builder and bidirectional pump handle passed into user dispatch blocks.
root struct RequestCtx<Pump> {
    kind:              RequestKind                   = RequestKind.Other,
    req_id:            mcp_wire::RpcId               = mcp_wire::RpcId.None,
    protocol_version:  mcp_types::ProtocolVersion    = mcp_types::ProtocolVersion.V2025_11_25,
    progress_token:    mcp_types::ProgressToken      = mcp_types::ProgressToken.None,
    is_task:           bool                          = false,
    task_id:           u8[..64]                      = [],
    task_deferred:     bool                          = false,
    task_status_msg:   u8[..256]                     = [],
    replied:           bool                          = false,
    is_tool_error:     bool                          = false,
    has_rpc_error:     bool                          = false,
    rpc_error_code:    mcp_wire::RpcErrorCode        = mcp_wire::RpcErrorCode.InternalError,
    rpc_error_msg:     u8[..256]                     = [],
    has_structured:    bool                          = false,
    blocks_json:       u8[>..]                       = [],
    block_count:       i64                           = 0,
    structured_json:   u8[>..]                       = [],
    prompt_desc:       u8[..256]                     = [],
    comp_values_json:  u8[>..]                       = [],
    comp_count:        i64                           = 0,
    comp_has_total:    bool                          = false,
    comp_total:        i64                           = 0,
    comp_has_more:     bool                          = false,
    next_s2c_id:       i64                           = 1,
    max_message_bytes: i64                           = 4194304,
    client_caps:       mcp_types::ClientCapabilities = mcp_types::ClientCapabilities { .. },
    resp_buf:          u8[>..]                       = [],
    resp_decoded:      u8[>..]                       = [],
    pump:              Pump,
}

fn init_request_ctx<Pump>(
    ctx:   RequestCtx<Pump>&,
    srv:   const Server&,
    kind:  RequestKind,
    id:    mcp_wire::RpcId,
    token: mcp_types::ProgressToken,
    pump:  Pump,
) {
    ctx.kind = kind;
    ctx.req_id = id;
    ctx.protocol_version = srv.negotiated_version;
    ctx.progress_token = token;
    ctx.next_s2c_id = srv.next_server_req_id;
    ctx.max_message_bytes = srv.config.max_message_bytes;
    ctx.client_caps = srv.client_capabilities;
    ctx.pump = pump;
}

// --- ResultWriter helpers on RequestCtx<Pump> --------------------------------

fn append_block_json<Pump>(ctx: RequestCtx<Pump>&, blk: mcp_types::ContentBlock) {
    if ctx.block_count > 0 { ctx.blocks_json.push(','); }
    write_content_block_json(blk, ctx.blocks_json);
    ctx.block_count += 1;
    ctx.replied = true;
}

fn reply_text<Pump>(ctx: RequestCtx<Pump>&, text: const u8[:]) {
    append_block_json(ctx, mcp_types::text_block(text));
}

fn reply_json<Pump>(ctx: RequestCtx<Pump>&, raw_json: const u8[:]) {
    append_block_json(ctx, mcp_types::text_block(raw_json));
}

fn reply_structured<Pump>(ctx: RequestCtx<Pump>&, raw_json: const u8[:]) {
    ctx.structured_json.clear();
    ctx.structured_json.append(raw_json);
    ctx.has_structured = true;
    if ctx.block_count == 0 {
        append_block_json(ctx, mcp_types::text_block(raw_json));
    }
    ctx.replied = true;
}

fn reply_image<Pump>(ctx: RequestCtx<Pump>&, base64_data: const u8[:], mime_type: const u8[:]) {
    append_block_json(ctx, mcp_types::image_block(base64_data, mime_type));
}

fn reply_image_bytes<Pump>(ctx: RequestCtx<Pump>&, raw_bytes: const u8[:], mime_type: const u8[:]) {
    var b64: u8[>..] = [];
    base64::encode(b64, raw_bytes);
    append_block_json(ctx, mcp_types::image_block(b64[..], mime_type));
}

fn reply_audio<Pump>(ctx: RequestCtx<Pump>&, base64_data: const u8[:], mime_type: const u8[:]) {
    append_block_json(ctx, mcp_types::audio_block(base64_data, mime_type));
}

fn reply_audio_bytes<Pump>(ctx: RequestCtx<Pump>&, raw_bytes: const u8[:], mime_type: const u8[:]) {
    var b64: u8[>..] = [];
    base64::encode(b64, raw_bytes);
    append_block_json(ctx, mcp_types::audio_block(b64[..], mime_type));
}

fn reply_resource_link<Pump>(
    ctx:       RequestCtx<Pump>&,
    uri:       const u8[:],
    name:      const u8[:],
    mime_type: const u8[:],
) {
    append_block_json(ctx, mcp_types::resource_link_block(uri, name, mime_type));
}

fn reply_resource<Pump>(ctx: RequestCtx<Pump>&, res: mcp_types::ResourceContent) {
    if ctx.kind == RequestKind.ResourceRead {
        if ctx.block_count > 0 { ctx.blocks_json.push(','); }
        write_resource_body_fields(res.uri, res.mime_type, res.body, ctx.blocks_json);
        ctx.block_count += 1;
        ctx.replied = true;
        return;
    }
    let blk = match res.body {
        Text t => mcp_types::embedded_text_block(res.uri, res.mime_type, t.text),
        Blob b => mcp_types::embedded_blob_block(res.uri, res.mime_type, b.blob),
    };
    append_block_json(ctx, blk);
}

fn reply_resource_text<Pump>(
    ctx:       RequestCtx<Pump>&,
    uri:       const u8[:],
    mime_type: const u8[:],
    text:      const u8[:],
) {
    reply_resource(ctx, mcp_types::text_resource_content(uri, mime_type, text));
}

fn reply_resource_blob<Pump>(
    ctx:         RequestCtx<Pump>&,
    uri:         const u8[:],
    mime_type:   const u8[:],
    base64_blob: const u8[:],
) {
    reply_resource(ctx, mcp_types::blob_resource_content(uri, mime_type, base64_blob));
}

fn reply_rpc_error<Pump>(
    ctx:     RequestCtx<Pump>&,
    code:    mcp_wire::RpcErrorCode,
    message: const u8[:],
) {
    ctx.has_rpc_error = true;
    ctx.rpc_error_code = code;
    ctx.rpc_error_msg.clear();
    let take = min(message.len, 256);
    if take > 0 { ctx.rpc_error_msg.append(message[..take]); }
    ctx.replied = true;
}

fn reply_error<Pump>(ctx: RequestCtx<Pump>&, message: const u8[:]) {
    if ctx.kind == RequestKind.ToolCall {
        ctx.is_tool_error = true;
        append_block_json(ctx, mcp_types::text_block(message));
        return;
    }
    reply_rpc_error(ctx, mcp_wire::RpcErrorCode.InvalidParams, message);
}

fn reply_prompt_block<Pump>(
    ctx:  RequestCtx<Pump>&,
    role: mcp_types::Role,
    blk:  mcp_types::ContentBlock,
) {
    if ctx.block_count > 0 { ctx.blocks_json.push(','); }
    ctx.blocks_json.append("{\"role\":");
    json_write_string(ctx.blocks_json, mcp_types::role_str(role));
    ctx.blocks_json.append(",\"content\":");
    write_content_block_json(blk, ctx.blocks_json);
    ctx.blocks_json.push('}');
    ctx.block_count += 1;
    ctx.replied = true;
}

fn reply_prompt_message<Pump>(
    ctx:  RequestCtx<Pump>&,
    role: mcp_types::Role,
    text: const u8[:],
) {
    reply_prompt_block(ctx, role, mcp_types::text_block(text));
}

fn reply_prompt<Pump>(
    ctx:         RequestCtx<Pump>&,
    description: const u8[:],
    messages:    const mcp_types::PromptMessage[:],
) {
    ctx.prompt_desc.clear();
    let take = min(description.len, 256);
    if take > 0 { ctx.prompt_desc.append(description[..take]); }
    for &m in messages {
        reply_prompt_block(ctx, m.role, m.content);
    }
    ctx.replied = true;
}

fn reply_completion<Pump>(
    ctx:       RequestCtx<Pump>&,
    values:    const u8[:][:],
    has_total: bool = false,
    total:     i64  = 0,
    has_more:  bool = false,
) {
    ctx.comp_values_json.clear();
    ctx.comp_count = 0;
    let limit = min(values.len, mcp_types::MAX_COMPLETION_VALUES);
    for i in limit {
        if i > 0 { ctx.comp_values_json.push(','); }
        json_write_string(ctx.comp_values_json, values[i]);
        ctx.comp_count += 1;
    }
    ctx.comp_has_total = has_total;
    ctx.comp_total = total;
    ctx.comp_has_more = has_more;
    ctx.replied = true;
}

fn reply_completion_result<Pump>(
    ctx: RequestCtx<Pump>&,
    res: const mcp_types::CompletionResult&,
) {
    ctx.comp_values_json.clear();
    ctx.comp_count = 0;
    for i in res.values.len {
        if i > 0 { ctx.comp_values_json.push(','); }
        json_write_string(ctx.comp_values_json, res.values[i]);
        ctx.comp_count += 1;
    }
    ctx.comp_has_total = res.has_total;
    ctx.comp_total = res.total;
    ctx.comp_has_more = res.has_more;
    ctx.replied = true;
}

fn reply_task_created<Pump>(ctx: RequestCtx<Pump>&, status_message: const u8[:] = "") {
    ctx.task_deferred = true;
    ctx.task_status_msg.clear();
    let take = min(status_message.len, 256);
    if take > 0 { ctx.task_status_msg.append(status_message[..take]); }
    ctx.replied = true;
}

// --- Pump contract and synchronous bidirectional server-to-client RPCs -------

// Default NoOpPump rejects server-to-client requests with UnsupportedOnTransport.
fn pump_exchange(
    _p:         NoOpPump&,
    _req_json:  const u8[:],
    _req_id:    mcp_wire::RpcId,
    _max_bytes: i64,
    _resp_out:  u8[>..]&,
) -> ServerReqStatus {
    return ServerReqStatus.UnsupportedOnTransport;
}

// Helper for bidirectional pumps to handle an interleaved incoming `ping` request directly.
fn try_reply_interleaved_ping(
    frame:     const u8[:],
    max_bytes: i64,
    pong_out:  u8[>..]&,
) -> bool {
    pong_out.clear();
    let cfg = mcp_wire::WireConfig { max_message_bytes: max_bytes, .. };
    let msg, _, ok = mcp_wire::decode_single(frame, cfg);
    guard ok else { return false; }
    match msg {
        Request req => {
            guard req.method[..] == "ping" else { return false; }
            mcp_wire::encode_result(pong_out, req.id, "{}");
            return true;
        },
        _ => { return false; },
    }
}

fn ctx_next_s2c_id<Pump>(ctx: RequestCtx<Pump>&) -> mcp_wire::RpcId {
    let id = make_server_req_id(ctx.next_s2c_id);
    ctx.next_s2c_id += 1;
    return id;
}

fn ctx_decode_matched_response<Pump>(
    ctx:       RequestCtx<Pump>&,
    raw_frame: const u8[:],
    req_id:    mcp_wire::RpcId,
    out_off:   i64&,
    out_len:   i64&,
) -> ServerReqStatus {
    let cfg = mcp_wire::WireConfig { max_message_bytes: ctx.max_message_bytes, .. };
    let msg, _, ok = mcp_wire::decode_single(raw_frame, cfg);
    guard ok else { return ServerReqStatus.ParseError; }
    match msg {
        Response resp => {
            guard mcp_wire::id_eq(resp.id, req_id) else { return ServerReqStatus.ParseError; }
            out_off = ctx.resp_buf.len;
            ctx.resp_buf.append(resp.result);
            out_len = resp.result.len;
            return ServerReqStatus.Ok;
        },
        ErrorResponse err => {
            guard mcp_wire::id_eq(err.id, req_id) else { return ServerReqStatus.ParseError; }
            return ServerReqStatus.RpcError;
        },
        _ => { return ServerReqStatus.ParseError; },
    }
}

fn ctx_exchange_request<Pump>(
    ctx:     RequestCtx<Pump>&,
    method:  const u8[:],
    params:  const u8[:],
    out_off: i64&,
    out_len: i64&,
) -> ServerReqStatus {
    let req_id = ctx_next_s2c_id(ctx);
    var req_frame: u8[>..] = [];
    mcp_wire::encode_request(req_frame, req_id, method, params);
    var raw_resp: u8[>..] = [];
    let st = ctx.pump.pump_exchange(req_frame[..], req_id, ctx.max_message_bytes, raw_resp);
    guard st == ServerReqStatus.Ok else { return st; }
    return ctx_decode_matched_response(ctx, raw_resp[..], req_id, out_off, out_len);
}

fn ping_client<Pump>(ctx: RequestCtx<Pump>&) -> ServerReqStatus {
    var off: i64 = 0;
    var len: i64 = 0;
    return ctx_exchange_request(ctx, "ping", "", off, len);
}

fn ctx_decode_key(raw_k: const u8[:], buf: u8[..32]&) -> const u8[:] {
    var has_bs = false;
    for c in raw_k { if c == '\\' { has_bs = true; break; } }
    if !has_bs { return raw_k; }
    var tmp: u8[>..] = [];
    let dec, ok = json::decode_string(raw_k, 0, raw_k.len, tmp);
    guard ok && dec.len <= 32 else { return ""; }
    buf.clear();
    buf.append(dec);
    return buf[..];
}

fn read_str_span_into(r: json::Reader&, scratch: u8[>..]&) -> i64, i64, bool {
    var tmp: u8[>..] = [];
    let s = json_read_string(r, tmp);
    guard r.error.len == 0 else { return 0, 0, false; }
    let off = scratch.len;
    scratch.append(s);
    return off, s.len, true;
}

fn span_slice(scratch: const u8[:], off: i64, len: i64) -> const u8[:] {
    let end = off + len;
    guard len > 0 && off >= 0 && end >= off && end <= scratch.len else { return ""; }
    return scratch[off..end];
}

fn parse_single_root(r: json::Reader&, scratch: u8[>..]&, out_roots: mcp_types::Root[>..]&) -> bool {
    guard json_peek(r) == '{' else { r.skip(); return false; }
    var u_off: i64 = 0;
    var u_len: i64 = 0;
    var n_off: i64 = 0;
    var n_len: i64 = 0;
    json_each_member(r) { raw_k =>
        var kb: u8[..32] = [];
        let k = ctx_decode_key(raw_k, kb);
        if k == "uri" {
            let o, l, ok = read_str_span_into(r, scratch);
            if ok { u_off = o; u_len = l; }
        } else if k == "name" {
            let o, l, ok = read_str_span_into(r, scratch);
            if ok { n_off = o; n_len = l; }
        } else {
            r.skip();
        }
    };
    let uri = span_slice(scratch[..], u_off, u_len);
    let name = span_slice(scratch[..], n_off, n_len);
    guard r.error.len == 0 && uri.len > 0 else { return false; }
    let root, ok = mcp_types::make_root(uri, name);
    guard ok else { return false; }
    out_roots.push(root);
    return true;
}

fn parse_roots_result(
    raw:       const u8[:],
    scratch:   u8[>..]&,
    out_roots: mcp_types::Root[>..]&,
) -> bool {
    var r = json::reader(raw);
    guard json_peek(r) == '{' else { return false; }
    var saw_roots = false;
    json_each_member(r) { raw_k =>
        var kb: u8[..32] = [];
        let k = ctx_decode_key(raw_k, kb);
        if k == "roots" {
            saw_roots = true;
            r.each_element() {
                let _ = parse_single_root(r, scratch, out_roots);
            };
        } else {
            r.skip();
        }
    };
    return r.finish() && saw_roots;
}

fn request_roots<Pump>(
    ctx:       RequestCtx<Pump>&,
    out_roots: mcp_types::Root[>..]&,
) -> ServerReqStatus {
    var off: i64 = 0;
    var len: i64 = 0;
    let st = ctx_exchange_request(ctx, "roots/list", "", off, len);
    guard st == ServerReqStatus.Ok else { return st; }
    let end = off + len;
    guard off >= 0 && len >= 0 && end >= off && end <= ctx.resp_buf.len else {
        return ServerReqStatus.ParseError;
    }
    guard parse_roots_result(ctx.resp_buf[off..end], ctx.resp_decoded, out_roots) else {
        return ServerReqStatus.ParseError;
    }
    return ServerReqStatus.Ok;
}

struct SamplingContentSpans {
    k_off: i64 = 0,
    k_len: i64 = 0,
    t_off: i64 = 0,
    t_len: i64 = 0,
    d_off: i64 = 0,
    d_len: i64 = 0,
    m_off: i64 = 0,
    m_len: i64 = 0,
}

fn apply_sampling_content_member(
    r:       json::Reader&,
    raw_k:   const u8[:],
    scratch: u8[>..]&,
    sp:      SamplingContentSpans&,
) {
    var kb: u8[..32] = [];
    let k = ctx_decode_key(raw_k, kb);
    if k == "type" {
        let o, l, ok = read_str_span_into(r, scratch);
        if ok { sp.k_off = o; sp.k_len = l; }
    } else if k == "text" {
        let o, l, ok = read_str_span_into(r, scratch);
        if ok { sp.t_off = o; sp.t_len = l; }
    } else if k == "data" {
        let o, l, ok = read_str_span_into(r, scratch);
        if ok { sp.d_off = o; sp.d_len = l; }
    } else if k == "mimeType" {
        let o, l, ok = read_str_span_into(r, scratch);
        if ok { sp.m_off = o; sp.m_len = l; }
    } else {
        r.skip();
    }
}

fn parse_sampling_content(
    r:       json::Reader&,
    scratch: u8[>..]&,
    out_blk: mcp_types::ContentBlock&,
) -> bool {
    guard json_peek(r) == '{' else { r.skip(); return false; }
    var sp = SamplingContentSpans { .. };
    json_each_member(r) { raw_k =>
        apply_sampling_content_member(r, raw_k, scratch, sp);
    };
    guard r.error.len == 0 else { return false; }
    let kind = span_slice(scratch[..], sp.k_off, sp.k_len);
    let text = span_slice(scratch[..], sp.t_off, sp.t_len);
    let data = span_slice(scratch[..], sp.d_off, sp.d_len);
    let mime = span_slice(scratch[..], sp.m_off, sp.m_len);
    if kind == "text" { out_blk = mcp_types::text_block(text); return true; }
    if kind == "image" { out_blk = mcp_types::image_block(data, mime); return true; }
    if kind == "audio" { out_blk = mcp_types::audio_block(data, mime); return true; }
    return false;
}

struct SamplingResultScan {
    role:        mcp_types::Role         = mcp_types::Role.Assistant,
    has_content: bool                    = false,
    content:     mcp_types::ContentBlock = mcp_types::text_block(""),
    has_model:   bool                    = false,
    mod_off:     i64                     = 0,
    mod_len:     i64                     = 0,
    stop_off:    i64                     = 0,
    stop_len:    i64                     = 0,
}

fn apply_sampling_result_member(
    r:       json::Reader&,
    raw_k:   const u8[:],
    scratch: u8[>..]&,
    sc:      SamplingResultScan&,
) {
    var kb: u8[..32] = [];
    let k = ctx_decode_key(raw_k, kb);
    if k == "role" {
        var tmp: u8[>..] = [];
        let role_s = json_read_string(r, tmp);
        let parsed_r, ok_r = mcp_types::parse_role(role_s);
        if ok_r { sc.role = parsed_r; } else { r.fail("bad role"); }
    } else if k == "content" {
        sc.has_content = parse_sampling_content(r, scratch, sc.content);
    } else if k == "model" {
        let o, l, ok = read_str_span_into(r, scratch);
        if ok { sc.mod_off = o; sc.mod_len = l; sc.has_model = true; }
    } else if k == "stopReason" {
        let o, l, ok = read_str_span_into(r, scratch);
        if ok { sc.stop_off = o; sc.stop_len = l; }
    } else {
        r.skip();
    }
}

fn parse_sampling_result(
    raw:     const u8[:],
    scratch: u8[>..]&,
    out_res: mcp_types::SamplingResult&,
) -> bool {
    var r = json::reader(raw);
    guard json_peek(r) == '{' else { return false; }
    var sc = SamplingResultScan { .. };
    json_each_member(r) { raw_k =>
        apply_sampling_result_member(r, raw_k, scratch, sc);
    };
    guard r.finish() && sc.has_content && sc.has_model else { return false; }
    out_res = mcp_types::SamplingResult {
        role:        sc.role,
        content:     sc.content,
        model:       span_slice(scratch[..], sc.mod_off, sc.mod_len),
        stop_reason: span_slice(scratch[..], sc.stop_off, sc.stop_len),
    };
    return true;
}

fn request_sampling<Pump>(
    ctx:     RequestCtx<Pump>&,
    req:     const mcp_types::SamplingRequest&,
    out_res: mcp_types::SamplingResult&,
) -> ServerReqStatus {
    var params: u8[>..] = [];
    encode_sampling_params(req, params);
    var off: i64 = 0;
    var len: i64 = 0;
    let st = ctx_exchange_request(ctx, "sampling/createMessage", params[..], off, len);
    guard st == ServerReqStatus.Ok else { return st; }
    let end = off + len;
    guard off >= 0 && len >= 0 && end >= off && end <= ctx.resp_buf.len else {
        return ServerReqStatus.ParseError;
    }
    guard parse_sampling_result(ctx.resp_buf[off..end], ctx.resp_decoded, out_res) else {
        return ServerReqStatus.ParseError;
    }
    return ServerReqStatus.Ok;
}

struct ElicitationScan {
    act_off:     i64  = 0,
    act_len:     i64  = 0,
    has_action:  bool = false,
    c_start:     i64  = 0,
    c_end:       i64  = 0,
    has_content: bool = false,
}

fn apply_elicitation_member(
    r:       json::Reader&,
    raw_k:   const u8[:],
    scratch: u8[>..]&,
    sc:      ElicitationScan&,
) {
    var kb: u8[..32] = [];
    let k = ctx_decode_key(raw_k, kb);
    if k == "action" {
        let o, l, ok = read_str_span_into(r, scratch);
        if ok { sc.act_off = o; sc.act_len = l; sc.has_action = true; }
    } else if k == "content" {
        r.peek();
        let s0 = r.pos;
        r.skip();
        if r.error.len == 0 && s0 >= 0 && r.pos >= s0 && r.pos <= r.text.len {
            sc.c_start = s0;
            sc.c_end = r.pos;
            sc.has_content = true;
        }
    } else {
        r.skip();
    }
}

fn parse_elicitation_result(
    raw:     const u8[:],
    scratch: u8[>..]&,
    out_res: mcp_types::ElicitationResult&,
) -> bool {
    var r = json::reader(raw);
    guard json_peek(r) == '{' else { return false; }
    var sc = ElicitationScan { .. };
    json_each_member(r) { raw_k =>
        apply_elicitation_member(r, raw_k, scratch, sc);
    };
    guard r.finish() && sc.has_action else { return false; }
    let action_s = span_slice(scratch[..], sc.act_off, sc.act_len);
    let act, ok_act = mcp_types::parse_elicitation_action(action_s);
    guard ok_act else { return false; }
    let cs = if sc.has_content { sc.c_start } else { 0 };
    let ce = if sc.has_content { sc.c_end } else { 0 };
    guard cs >= 0 && ce >= cs && ce <= raw.len else { return false; }
    let content_slice = if sc.has_content { raw[cs..ce] } else { "{}" };
    match act {
        Accept => { out_res = mcp_types::ElicitationResult.Accept { content: content_slice }; },
        Decline => { out_res = mcp_types::ElicitationResult.Decline; },
        Cancel => { out_res = mcp_types::ElicitationResult.Cancel; },
    };
    return true;
}

fn request_elicitation<Pump>(
    ctx:     RequestCtx<Pump>&,
    req:     const mcp_types::ElicitationRequest&,
    out_res: mcp_types::ElicitationResult&,
) -> ServerReqStatus {
    var params: u8[>..] = [];
    encode_elicitation_params(req, params);
    var off: i64 = 0;
    var len: i64 = 0;
    let st = ctx_exchange_request(ctx, "elicitation/create", params[..], off, len);
    guard st == ServerReqStatus.Ok else { return st; }
    let end = off + len;
    guard off >= 0 && len >= 0 && end >= off && end <= ctx.resp_buf.len else {
        return ServerReqStatus.ParseError;
    }
    guard parse_elicitation_result(ctx.resp_buf[off..end], ctx.resp_decoded, out_res) else {
        return ServerReqStatus.ParseError;
    }
    return ServerReqStatus.Ok;
}
