// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// MCP Server configuration, state, Outbox, startup registration, subscriptions, and server-initiated notifications/requests.
namespace mcp_server;

import std;
import json;
import wire.error;
import wire.jsonrpc;
import wire.codec;
import schema.emit;
import types.protocol;
import types.content;
import types.tools;
import types.resources;
import types.prompts;
import types.client_reqs;
import types.tasks;
import .registry;
import .tasks;

const MAX_ACTIVE_REQUESTS:     i64 = 64;
const MAX_PENDING_SERVER_REQS: i64 = 64;
const MAX_SUBSCRIPTIONS:       i64 = 256;

// Server configuration initialized before serving.
struct ServerConfig {
    name:                            const u8[:]         = "goose-mcp",
    title:                           const u8[:]         = "",
    version:                         const u8[:]         = "0.1.0",
    website_url:                     const u8[:]         = "",
    instructions:                    const u8[:]         = "",
    stateless:                       bool                = false,
    allow_legacy_batch:              bool                = true,
    max_message_bytes:               i64                 = 4194304,
    page_size:                       i64                 = 0,
    task_ttl_ms:                     i64                 = 300000,
    task_poll_interval_ms:           i64                 = 1000,
    strict_schema_validation:        bool                = true,
    invalid_tool_args_as_tool_error: bool                = false,
    log_min_level:                   mcp_types::LogLevel = mcp_types::LogLevel.Info,
    enable_list_changed:             bool                = true,
    enable_subscriptions:            bool                = true,
    enable_logging:                  bool                = true,
    enable_completions:              bool                = true,
    enable_tasks:                    bool                = true,
}

// Buffered outgoing JSON-RPC frames stored as length-prefixed `[u32 len][frame]` records in `buf`.
struct Outbox {
    count: i64     = 0,
    buf:   u8[>..] = [],
}

fn outbox_new() -> Outbox {
    return Outbox { .. };
}

fn clear(o: Outbox&) {
    o.count = 0;
    o.buf.clear();
}

fn frame_count(o: const Outbox&) -> i64 {
    return o.count;
}

fn outbox_write_u32_le(buf: u8[>..]&, off: i64, val: i64) {
    guard off >= 0 && off + 4 <= buf.len else { return; }
    buf[off] = (val & 0xFF) as! u8;
    buf[off + 1] = ((val >> 8) & 0xFF) as! u8;
    buf[off + 2] = ((val >> 16) & 0xFF) as! u8;
    buf[off + 3] = ((val >> 24) & 0xFF) as! u8;
}

fn outbox_read_u32_le(buf: const u8[:], off: i64) -> i64 {
    guard off >= 0 && off + 4 <= buf.len else { return -1; }
    let b0: i64 = buf[off];
    let b1: i64 = buf[off + 1];
    let b2: i64 = buf[off + 2];
    let b3: i64 = buf[off + 3];
    return b0 | (b1 << 8) | (b2 << 16) | (b3 << 24);
}

fn frame_at(o: const Outbox&, idx: i64) -> const u8[:] {
    guard idx >= 0 && idx < o.count else { return ""; }
    var pos: i64 = 0;
    var cur: i64 = 0;
    while cur <= idx && pos + 4 <= o.buf.len {
        let flen = outbox_read_u32_le(o.buf[..], pos);
        guard flen >= 0 && pos + 4 + flen <= o.buf.len else { return ""; }
        if cur == idx {
            return o.buf[pos + 4..pos + 4 + flen];
        }
        pos += 4 + flen;
        cur += 1;
    }
    return "";
}

fn push_frame(o: Outbox&, frame: const u8[:]) {
    let hdr_off = o.buf.len;
    o.buf.push(0);
    o.buf.push(0);
    o.buf.push(0);
    o.buf.push(0);
    outbox_write_u32_le(o.buf, hdr_off, frame.len);
    o.buf.append(frame);
    o.count += 1;
}

// Active client->server request slot used for `notifications/cancelled`.
struct ActiveRequestSlot {
    active:        bool            = false,
    id:            mcp_wire::RpcId = mcp_wire::RpcId.None,
    cancelled:     bool            = false,
    cancel_reason: u8[..128]       = [],
}

// Kind of outgoing server->client request tracked in `PendingServerReqSlot`.
enum ServerReqKind {
    Ping,
    RootsList,
    SamplingCreate,
    ElicitationCreate,
}

struct PendingServerReqSlot {
    active: bool            = false,
    id:     mcp_wire::RpcId = mcp_wire::RpcId.None,
    kind:   ServerReqKind   = ServerReqKind.Ping,
}

struct ClientInfoSpan {
    name_off:    i64 = 0,
    name_len:    i64 = 0,
    title_off:   i64 = 0,
    title_len:   i64 = 0,
    version_off: i64 = 0,
    version_len: i64 = 0,
    web_off:     i64 = 0,
    web_len:     i64 = 0,
}

root struct ServerClientInfoArena {
    spans: ClientInfoSpan[>..] = [],
    data:  u8[>..]             = [],
}

var server_client_info_arena = ServerClientInfoArena { .. };

// Complete Sans-IO MCP Server state (single resizable tail inside `tasks`).
struct Server {
    config:              ServerConfig                         = ServerConfig { .. },
    lifecycle:           mcp_types::ServerLifecycleState      = mcp_types::ServerLifecycleState.Uninitialized,
    negotiated_version:  mcp_types::ProtocolVersion           = mcp_types::ProtocolVersion.V2025_11_25,
    version_negotiated:  bool                                 = false,
    client_capabilities: mcp_types::ClientCapabilities        = mcp_types::ClientCapabilities { .. },
    client_info:         mcp_types::Implementation            = mcp_types::Implementation { .. },
    client_info_slot:    i32                                  = -1,
    log_level:           mcp_types::LogLevel                  = mcp_types::LogLevel.Info,
    registry:            ServerRegistry                       = ServerRegistry { .. },
    subscriptions:       mcp_types::ResourceSubscription[256] = [mcp_types::ResourceSubscription { .. }; 256],
    subscription_count:  i64                                  = 0,
    active_requests:     ActiveRequestSlot[64]                = [ActiveRequestSlot { .. }; 64],
    pending_server_reqs: PendingServerReqSlot[64]             = [PendingServerReqSlot { .. }; 64],
    next_server_req_id:  i64                                  = 1,
    now_ms:              i64                                  = 0,
    tasks:               TaskRegistry                         = TaskRegistry { .. },
}

fn new_server(name: const u8[:], version: const u8[:]) -> Server {
    let cfg = ServerConfig { name: name, version: version, .. };
    return new_server(cfg);
}

fn new_server(cfg: ServerConfig) -> Server {
    let info_slot = server_client_info_arena.spans.len as! i32;
    server_client_info_arena.spans.push(ClientInfoSpan { .. });
    return Server {
        config: cfg,
        negotiated_version: if cfg.stateless {
            mcp_types::ProtocolVersion.V2026_07_28_Stateless
        } else {
            mcp_types::ProtocolVersion.V2025_11_25
        },
        client_info_slot: info_slot,
        log_level:        cfg.log_min_level,
        registry:         new_server_registry(),
        tasks:            new_task_registry(cfg.task_ttl_ms, cfg.task_poll_interval_ms),
        ..
    };
}

fn close_server(srv: Server&) {
    srv.lifecycle = mcp_types::ServerLifecycleState.Closed;
}

fn set_now_ms(srv: Server&, now_ms: i64) {
    srv.now_ms = now_ms;
}

// --- Startup registration (UFCS) ---------------------------------------------

fn add_tool(
    srv:          Server&,
    name:         const u8[:],
    desc:         const u8[:],
    input_schema: mcp_schema::Schema,
) -> i32 {
    return reg_add_tool(srv.registry, name, desc, input_schema);
}

fn add_tool_ex(srv: Server&, def: mcp_types::ToolDef) -> i32 {
    return reg_add_tool_ex(srv.registry, def);
}

fn add_resource(
    srv:       Server&,
    uri:       const u8[:],
    name:      const u8[:],
    desc:      const u8[:],
    mime_type: const u8[:],
) -> i32 {
    return reg_add_resource(srv.registry, uri, name, desc, mime_type);
}

fn add_resource_ex(srv: Server&, def: mcp_types::ResourceDef) -> i32 {
    return reg_add_resource_ex(srv.registry, def);
}

fn add_resource_template(
    srv:          Server&,
    uri_template: const u8[:],
    name:         const u8[:],
    desc:         const u8[:],
    mime_type:    const u8[:],
) -> i32 {
    return reg_add_resource_template(srv.registry, uri_template, name, desc, mime_type);
}

fn add_prompt(
    srv:  Server&,
    name: const u8[:],
    desc: const u8[:],
    args: const mcp_types::PromptArg[:],
) -> i32 {
    return reg_add_prompt(srv.registry, name, desc, args);
}

fn add_completion(srv: Server&, target: mcp_types::CompletionRef) -> i32 {
    return reg_add_completion(srv.registry, target);
}

// --- Active request & cancellation tracking ----------------------------------

fn track_active_request(srv: Server&, id: mcp_wire::RpcId) -> i64 {
    guard mcp_wire::id_is_present(id) else { return -1; }
    for i in MAX_ACTIVE_REQUESTS {
        if !srv.active_requests[i].active {
            srv.active_requests[i] = ActiveRequestSlot {
                active:        true,
                id:            id,
                cancelled:     false,
                cancel_reason: [],
            };
            return i;
        }
    }
    return -1;
}

fn finish_active_request(srv: Server&, slot: i64) -> bool {
    guard slot >= 0 && slot < MAX_ACTIVE_REQUESTS else { return false; }
    let was_cancelled = srv.active_requests[slot].cancelled;
    srv.active_requests[slot] = ActiveRequestSlot { .. };
    return was_cancelled;
}

fn mark_request_cancelled(srv: Server&, id: mcp_wire::RpcId, reason: const u8[:]) -> bool {
    guard mcp_wire::id_is_present(id) else { return false; }
    for i in MAX_ACTIVE_REQUESTS {
        if srv.active_requests[i].active && mcp_wire::id_eq(srv.active_requests[i].id, id) {
            srv.active_requests[i].cancelled = true;
            srv.active_requests[i].cancel_reason.clear();
            let take = if reason.len <= 128 { reason.len } else { 128 };
            if take > 0 { srv.active_requests[i].cancel_reason.append(reason[..take]); }
            return true;
        }
    }
    return false;
}

// --- Resource subscriptions --------------------------------------------------

fn find_subscription_slot(srv: const Server&, uri: const u8[:]) -> i64 {
    for i in MAX_SUBSCRIPTIONS {
        if srv.subscriptions[i].active && srv.subscriptions[i].uri[..] == uri {
            return i;
        }
    }
    return -1;
}

fn is_subscribed(srv: const Server&, uri: const u8[:]) -> bool {
    return find_subscription_slot(srv, uri) >= 0;
}

fn subscribe_resource(srv: Server&, uri: const u8[:]) -> bool {
    guard uri.len > 0 && uri.len <= mcp_types::MAX_URI_LEN else { return false; }
    if find_subscription_slot(srv, uri) >= 0 { return true; }
    for i in MAX_SUBSCRIPTIONS {
        if !srv.subscriptions[i].active {
            srv.subscriptions[i].active = true;
            let _ = mcp_types::copy_bounded(srv.subscriptions[i].uri, uri);
            srv.subscription_count += 1;
            return true;
        }
    }
    return false;
}

fn unsubscribe_resource(srv: Server&, uri: const u8[:]) -> bool {
    let slot = find_subscription_slot(srv, uri);
    guard slot >= 0 && slot < MAX_SUBSCRIPTIONS else { return false; }
    srv.subscriptions[slot] = mcp_types::ResourceSubscription { .. };
    if srv.subscription_count > 0 { srv.subscription_count -= 1; }
    return true;
}

// --- Server-to-client notifications ------------------------------------------

fn notify_tools_changed(_srv: const Server&, outbox: Outbox&) {
    var frame: u8[>..] = [];
    mcp_wire::encode_notification(frame, "notifications/tools/list_changed", "");
    push_frame(outbox, frame[..]);
}

fn notify_resources_changed(_srv: const Server&, outbox: Outbox&) {
    var frame: u8[>..] = [];
    mcp_wire::encode_notification(frame, "notifications/resources/list_changed", "");
    push_frame(outbox, frame[..]);
}

fn notify_prompts_changed(_srv: const Server&, outbox: Outbox&) {
    var frame: u8[>..] = [];
    mcp_wire::encode_notification(frame, "notifications/prompts/list_changed", "");
    push_frame(outbox, frame[..]);
}

// Emits `notifications/resources/updated` only when `uri` has an active subscription.
fn notify_resource_updated(srv: const Server&, uri: const u8[:], outbox: Outbox&) -> bool {
    guard is_subscribed(srv, uri) else { return false; }
    var params: u8[>..] = [];
    params.append("{\"uri\":");
    json::format_string(params, uri);
    params.push('}');
    var frame: u8[>..] = [];
    mcp_wire::encode_notification(frame, "notifications/resources/updated", params[..]);
    push_frame(outbox, frame[..]);
    return true;
}

fn send_log(
    srv:       const Server&,
    level:     mcp_types::LogLevel,
    logger:    const u8[:],
    data_json: const u8[:],
    outbox:    Outbox&,
) -> bool {
    guard srv.config.enable_logging else { return false; }
    guard mcp_types::log_level_severity(level) >= mcp_types::log_level_severity(srv.log_level) else {
        return false;
    }
    var params: u8[>..] = [];
    params.append("{\"level\":");
    json::format_string(params, mcp_types::log_level_str(level));
    if logger.len > 0 {
        params.append(",\"logger\":");
        json::format_string(params, logger);
    }
    params.append(",\"data\":");
    params.append(if data_json.len > 0 { data_json } else { "null" });
    params.push('}');
    var frame: u8[>..] = [];
    mcp_wire::encode_notification(frame, "notifications/message", params[..]);
    push_frame(outbox, frame[..]);
    return true;
}

fn send_log_text(
    srv:    const Server&,
    level:  mcp_types::LogLevel,
    logger: const u8[:],
    msg:    const u8[:],
    outbox: Outbox&,
) -> bool {
    var data: u8[>..] = [];
    json::format_string(data, msg);
    return send_log(srv, level, logger, data[..], outbox);
}

fn format_progress_token(out: u8[>..]&, token: mcp_types::ProgressToken) -> bool {
    match token {
        None => { return false; },
        Int t => { json::format_int(out, t.val); return true; },
        Str t => { json::format_string(out, t.val[..]); return true; },
    }
}

fn send_progress(
    _srv:      const Server&,
    token:     mcp_types::ProgressToken,
    progress:  f64,
    has_total: bool,
    total:     f64,
    message:   const u8[:],
    outbox:    Outbox&,
) -> bool {
    var tok_buf: u8[>..] = [];
    guard format_progress_token(tok_buf, token) else { return false; }
    var params: u8[>..] = [];
    params.append("{\"progressToken\":");
    params.append(tok_buf[..]);
    params.append(",\"progress\":");
    json::format_number(params, progress);
    if has_total {
        params.append(",\"total\":");
        json::format_number(params, total);
    }
    if message.len > 0 {
        params.append(",\"message\":");
        json::format_string(params, message);
    }
    params.push('}');
    var frame: u8[>..] = [];
    mcp_wire::encode_notification(frame, "notifications/progress", params[..]);
    push_frame(outbox, frame[..]);
    return true;
}

fn notify_task_status(_srv: const Server&, rec: const mcp_types::TaskRecord&, outbox: Outbox&) {
    var params: u8[>..] = [];
    write_task_json(rec, params);
    var frame: u8[>..] = [];
    mcp_wire::encode_notification(frame, "notifications/tasks/status", params[..]);
    push_frame(outbox, frame[..]);
}

// --- JSON encoding for ContentBlock & server-to-client requests --------------

fn write_annotations_field(has_ann: bool, ann: const mcp_types::Annotations&, out: u8[>..]&) {
    guard has_ann else { return; }
    out.append(",\"annotations\":{");
    var first = true;
    if ann.has_audience {
        out.append("\"audience\":[");
        var af = true;
        if ann.audience_user { out.append("\"user\""); af = false; }
        if ann.audience_assistant {
            if !af { out.push(','); }
            out.append("\"assistant\"");
        }
        out.push(']');
        first = false;
    }
    if ann.has_priority {
        if !first { out.push(','); }
        out.append("\"priority\":");
        json::format_number(out, ann.priority);
        first = false;
    }
    if ann.last_modified.len > 0 {
        if !first { out.push(','); }
        out.append("\"lastModified\":");
        json::format_string(out, ann.last_modified);
    }
    out.push('}');
}

fn write_resource_body_fields(
    uri:       const u8[:],
    mime_type: const u8[:],
    body:      const mcp_types::ResourceBody&,
    out:       u8[>..]&,
) {
    out.append("{\"uri\":");
    json::format_string(out, uri);
    if mime_type.len > 0 {
        out.append(",\"mimeType\":");
        json::format_string(out, mime_type);
    }
    match body {
        Text t => {
            out.append(",\"text\":");
            json::format_string(out, t.text);
        },
        Blob b => {
            out.append(",\"blob\":");
            json::format_string(out, b.blob);
        },
    };
    out.push('}');
}

fn write_content_block_json(blk: mcp_types::ContentBlock, out: u8[>..]&) {
    match blk {
        Text t => {
            out.append("{\"type\":\"text\",\"text\":");
            json::format_string(out, t.text.text);
            write_annotations_field(t.text.has_annotations, t.text.annotations, out);
            out.push('}');
        },
        Image im => {
            out.append("{\"type\":\"image\",\"data\":");
            json::format_string(out, im.image.data);
            out.append(",\"mimeType\":");
            json::format_string(out, im.image.mime_type);
            write_annotations_field(im.image.has_annotations, im.image.annotations, out);
            out.push('}');
        },
        Audio au => {
            out.append("{\"type\":\"audio\",\"data\":");
            json::format_string(out, au.audio.data);
            out.append(",\"mimeType\":");
            json::format_string(out, au.audio.mime_type);
            write_annotations_field(au.audio.has_annotations, au.audio.annotations, out);
            out.push('}');
        },
        ResourceLink rl => {
            out.append("{\"type\":\"resource_link\",\"uri\":");
            json::format_string(out, rl.link.uri);
            out.append(",\"name\":");
            json::format_string(out, rl.link.name);
            if rl.link.title.len > 0 { out.append(",\"title\":"); json::format_string(out, rl.link.title); }
            if rl.link.description.len > 0 {
                out.append(",\"description\":");
                json::format_string(out, rl.link.description);
            }
            if rl.link.mime_type.len > 0 {
                out.append(",\"mimeType\":");
                json::format_string(out, rl.link.mime_type);
            }
            if rl.link.has_size { out.append(",\"size\":"); json::format_int(out, rl.link.size); }
            write_annotations_field(rl.link.has_annotations, rl.link.annotations, out);
            out.push('}');
        },
        EmbeddedResource er => {
            out.append("{\"type\":\"resource\",\"resource\":");
            write_resource_body_fields(
                er.resource.uri,
                er.resource.mime_type,
                er.resource.body,
                out,
            );
            write_annotations_field(er.resource.has_annotations, er.resource.annotations, out);
            out.push('}');
        },
    }
}

fn write_sampling_hints_json(req: const mcp_types::SamplingRequest&, out: u8[>..]&) {
    out.append("\"hints\":[");
    for i in req.model_hints.len {
        if i > 0 { out.push(','); }
        out.append("{\"name\":");
        json::format_string(out, req.model_hints[i].name);
        out.push('}');
    }
    out.push(']');
}

fn write_sampling_prefs_json(req: const mcp_types::SamplingRequest&, out: u8[>..]&) {
    let has_prefs = req.model_hints.len > 0 || req.has_cost_priority || req.has_speed_priority || req.has_intelligence_priority;
    guard has_prefs else { return; }
    out.append(",\"modelPreferences\":{");
    var first = true;
    if req.model_hints.len > 0 {
        write_sampling_hints_json(req, out);
        first = false;
    }
    if req.has_cost_priority {
        if !first { out.push(','); }
        out.append("\"costPriority\":");
        json::format_number(out, req.cost_priority);
        first = false;
    }
    if req.has_speed_priority {
        if !first { out.push(','); }
        out.append("\"speedPriority\":");
        json::format_number(out, req.speed_priority);
        first = false;
    }
    if req.has_intelligence_priority {
        if !first { out.push(','); }
        out.append("\"intelligencePriority\":");
        json::format_number(out, req.intelligence_priority);
    }
    out.push('}');
}

fn write_sampling_tools_json(req: const mcp_types::SamplingRequest&, out: u8[>..]&) {
    if req.tools.len > 0 {
        out.append(",\"tools\":[");
        for i in req.tools.len {
            if i > 0 { out.push(','); }
            out.append("{\"name\":");
            json::format_string(out, req.tools[i].name[..]);
            if req.tools[i].description.len > 0 {
                out.append(",\"description\":");
                json::format_string(out, req.tools[i].description);
            }
            out.append(",\"inputSchema\":");
            mcp_schema::emit_json(req.tools[i].input_schema, out);
            out.push('}');
        }
        out.push(']');
    }
    if req.has_tool_choice && req.tool_choice.has_mode {
        out.append(",\"toolChoice\":{\"mode\":");
        json::format_string(out, mcp_types::tool_choice_mode_str(req.tool_choice.mode));
        out.push('}');
    }
}

fn encode_sampling_params(req: const mcp_types::SamplingRequest&, out: u8[>..]&) {
    out.append("{\"messages\":[");
    for i in req.messages.len {
        if i > 0 { out.push(','); }
        out.append("{\"role\":");
        json::format_string(out, mcp_types::role_str(req.messages[i].role));
        out.append(",\"content\":");
        write_content_block_json(req.messages[i].content, out);
        out.push('}');
    }
    out.push(']');
    write_sampling_prefs_json(req, out);
    if req.system_prompt.len > 0 {
        out.append(",\"systemPrompt\":");
        json::format_string(out, req.system_prompt);
    }
    if req.include_context != mcp_types::IncludeContext.None {
        out.append(",\"includeContext\":");
        json::format_string(out, mcp_types::include_context_str(req.include_context));
    }
    if req.has_temperature {
        out.append(",\"temperature\":");
        json::format_number(out, req.temperature);
    }
    out.append(",\"maxTokens\":");
    json::format_int(out, req.max_tokens);
    if req.stop_sequences.len > 0 {
        out.append(",\"stopSequences\":[");
        for i in req.stop_sequences.len {
            if i > 0 { out.push(','); }
            json::format_string(out, req.stop_sequences[i]);
        }
        out.push(']');
    }
    write_sampling_tools_json(req, out);
    out.push('}');
}

fn encode_elicitation_params(req: const mcp_types::ElicitationRequest&, out: u8[>..]&) {
    match req {
        Form f => {
            out.append("{\"mode\":\"form\",\"message\":");
            json::format_string(out, f.message);
            out.append(",\"requestedSchema\":");
            mcp_schema::emit_json(f.requested_schema, out);
            out.push('}');
        },
        Url u => {
            out.append("{\"mode\":\"url\",\"message\":");
            json::format_string(out, u.message);
            out.append(",\"url\":");
            json::format_string(out, u.url);
            out.append(",\"elicitationId\":");
            json::format_string(out, u.elicitation_id[..]);
            out.push('}');
        },
    }
}

// --- Sans-IO server-to-client request queuing --------------------------------

fn make_server_req_id(seq: i64) -> mcp_wire::RpcId {
    var buf: u8[..128] = [];
    buf.append("srv-");
    format(buf, seq);
    return mcp_wire::RpcId.Str { s: buf };
}

fn alloc_pending_server_req(srv: Server&, kind: ServerReqKind) -> mcp_wire::RpcId, bool {
    for i in MAX_PENDING_SERVER_REQS {
        if !srv.pending_server_reqs[i].active {
            let id = make_server_req_id(srv.next_server_req_id);
            srv.next_server_req_id += 1;
            srv.pending_server_reqs[i] = PendingServerReqSlot {
                active: true,
                id:     id,
                kind:   kind,
            };
            return id, true;
        }
    }
    return mcp_wire::RpcId.None, false;
}

fn resolve_pending_server_req(srv: Server&, id: mcp_wire::RpcId) -> ServerReqKind, bool {
    for i in MAX_PENDING_SERVER_REQS {
        if srv.pending_server_reqs[i].active && mcp_wire::id_eq(srv.pending_server_reqs[i].id, id) {
            let k = srv.pending_server_reqs[i].kind;
            srv.pending_server_reqs[i] = PendingServerReqSlot { .. };
            return k, true;
        }
    }
    return ServerReqKind.Ping, false;
}

fn queue_ping_client(srv: Server&, outbox: Outbox&) -> mcp_wire::RpcId, bool {
    let id, ok = alloc_pending_server_req(srv, ServerReqKind.Ping);
    guard ok else { return mcp_wire::RpcId.None, false; }
    var frame: u8[>..] = [];
    mcp_wire::encode_request(frame, id, "ping", "");
    push_frame(outbox, frame[..]);
    return id, true;
}

fn queue_roots_request(srv: Server&, outbox: Outbox&) -> mcp_wire::RpcId, bool {
    let id, ok = alloc_pending_server_req(srv, ServerReqKind.RootsList);
    guard ok else { return mcp_wire::RpcId.None, false; }
    var frame: u8[>..] = [];
    mcp_wire::encode_request(frame, id, "roots/list", "");
    push_frame(outbox, frame[..]);
    return id, true;
}

fn queue_sampling_request(
    srv:    Server&,
    req:    const mcp_types::SamplingRequest&,
    outbox: Outbox&,
) -> mcp_wire::RpcId, bool {
    let id, ok = alloc_pending_server_req(srv, ServerReqKind.SamplingCreate);
    guard ok else { return mcp_wire::RpcId.None, false; }
    var params: u8[>..] = [];
    encode_sampling_params(req, params);
    var frame: u8[>..] = [];
    mcp_wire::encode_request(frame, id, "sampling/createMessage", params[..]);
    push_frame(outbox, frame[..]);
    return id, true;
}

fn queue_elicitation_request(
    srv:    Server&,
    req:    const mcp_types::ElicitationRequest&,
    outbox: Outbox&,
) -> mcp_wire::RpcId, bool {
    let id, ok = alloc_pending_server_req(srv, ServerReqKind.ElicitationCreate);
    guard ok else { return mcp_wire::RpcId.None, false; }
    var params: u8[>..] = [];
    encode_elicitation_params(req, params);
    var frame: u8[>..] = [];
    mcp_wire::encode_request(frame, id, "elicitation/create", params[..]);
    push_frame(outbox, frame[..]);
    return id, true;
}
