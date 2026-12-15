// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Sans-IO MCP client state machine, pending call correlation, and JSON-RPC request/reply builders.
namespace mcp_client;

import std;
import json;
import wire.error;
import wire.jsonrpc;
import wire.codec;
import schema.builder;
import schema.emit;
import types.protocol;
import types.content;
import types.tools;
import types.resources;
import types.prompts;
import types.client_reqs;
import types.tasks;

const MAX_PENDING_CALLS: i64 = 64;

// Expected response kind for an in-flight JSON-RPC request.
enum CallKind {
    Initialize,
    Ping,
    ListTools,
    CallTool,
    ListResources,
    ReadResource,
    ListResourceTemplates,
    Subscribe,
    Unsubscribe,
    ListPrompts,
    GetPrompt,
    Complete,
    SetLogLevel,
    ListTasks,
    GetTask,
    TaskResult,
    CancelTask,
}

// Single slot in the fixed-capacity PendingCall[64] correlation table.
struct PendingCall {
    active:       bool            = false,
    id:           mcp_wire::RpcId = mcp_wire::RpcId.None,
    kind:         CallKind        = CallKind.Ping,
    is_task_call: bool            = false,
}

// Buffered outgoing JSON-RPC frames stored as length-prefixed `[u32 len][frame]` records in `buf`.
struct Outbox {
    count: i64     = 0,
    buf:   u8[>..] = [],
}

fn new_outbox() -> Outbox {
    return Outbox { .. };
}

fn outbox_count(ob: const Outbox&) -> i64 {
    return ob.count;
}

fn outbox_write_u32_le(buf: u8[>..]&, off: i64, val: i64) {
    guard off >= 0 && off <= buf.len - 4 else { return; }
    buf[off] = (val & 0xFF) as! u8;
    buf[off + 1] = ((val >> 8) & 0xFF) as! u8;
    buf[off + 2] = ((val >> 16) & 0xFF) as! u8;
    buf[off + 3] = ((val >> 24) & 0xFF) as! u8;
}

fn outbox_read_u32_le(buf: const u8[:], off: i64) -> i64 {
    guard off >= 0 && off <= buf.len - 4 else { return -1; }
    let b0: i64 = buf[off];
    let b1: i64 = buf[off + 1];
    let b2: i64 = buf[off + 2];
    let b3: i64 = buf[off + 3];
    return b0 | (b1 << 8) | (b2 << 16) | (b3 << 24);
}

fn outbox_frame(ob: const Outbox&, idx: i64) -> const u8[:] {
    guard idx >= 0 && idx < ob.count else { return ""; }
    let buf = ob.buf[..];
    var pos: i64 = 0;
    var cur: i64 = 0;
    while cur <= idx && pos <= buf.len - 4 {
        let flen = outbox_read_u32_le(buf, pos);
        guard pos >= 0 && pos <= buf.len - 4 else { return ""; }
        let start = pos + 4;
        guard flen >= 0 && start <= buf.len && flen <= buf.len - start else { return ""; }
        let end = start + flen;
        guard start >= 0 && end >= start && end <= buf.len else { return ""; }
        if cur == idx {
            return buf[start..end];
        }
        pos = end;
        cur += 1;
    }
    return "";
}

fn outbox_clear(ob: Outbox&) {
    ob.count = 0;
    ob.buf.clear();
}

fn outbox_begin(ob: Outbox&) -> i64 {
    let hdr_off = ob.buf.len;
    ob.buf.push(0);
    ob.buf.push(0);
    ob.buf.push(0);
    ob.buf.push(0);
    return hdr_off;
}

fn outbox_commit(ob: Outbox&, hdr_off: i64) {
    guard hdr_off >= 0 && hdr_off <= ob.buf.len - 4 else { return; }
    let flen = ob.buf.len - (hdr_off + 4);
    outbox_write_u32_le(ob.buf, hdr_off, flen);
    ob.count += 1;
}

fn outbox_push(ob: Outbox&, frame: const u8[:]) {
    let hdr_off = outbox_begin(ob);
    ob.buf.append(frame);
    outbox_commit(ob, hdr_off);
}

// Configuration for an mcp_client::Client instance.
struct ClientConfig {
    name:              const u8[:]                   = "goose-mcp-client",
    title:             const u8[:]                   = "",
    version:           const u8[:]                   = "0.1.0",
    website_url:       const u8[:]                   = "",
    protocol_version:  mcp_types::ProtocolVersion    = mcp_types::ProtocolVersion.V2025_11_25,
    capabilities:      mcp_types::ClientCapabilities = mcp_types::ClientCapabilities { .. },
    max_message_bytes: i64                           = 4194304,
    max_json_depth:    i64                           = 64,
    stateless:         bool                          = false,
    auto_reply_ping:   bool                          = true,
}

// Sans-IO MCP client state machine and in-flight call tracker.
struct Client {
    config:              ClientConfig                    = ClientConfig { .. },
    state:               mcp_types::ClientLifecycleState = mcp_types::ClientLifecycleState.Uninitialized,
    negotiated_version:  mcp_types::ProtocolVersion      = mcp_types::ProtocolVersion.V2025_11_25,
    server_name:         u8[..128]                       = [],
    server_title:        u8[..128]                       = [],
    server_version:      u8[..64]                        = [],
    server_capabilities: mcp_types::ServerCapabilities   = mcp_types::ServerCapabilities { .. },
    next_req_id:         i64                             = 1,
    pending:             PendingCall[64]                 = [PendingCall { .. }; 64],
    pending_count:       i64                             = 0,
    server_instructions: u8[..512]                       = [],
}

fn new_client(name: const u8[:], version: const u8[:]) -> Client {
    var cfg = ClientConfig { name: name, version: version, .. };
    return new_client_with_config(cfg);
}

fn new_client_with_config(cfg: ClientConfig) -> Client {
    return Client {
        config:             cfg,
        negotiated_version: cfg.protocol_version,
        ..
    };
}

fn client_state(c: const Client&) -> mcp_types::ClientLifecycleState {
    return c.state;
}

fn client_is_ready(c: const Client&) -> bool {
    return c.state == mcp_types::ClientLifecycleState.Ready;
}

fn client_negotiated_version(c: const Client&) -> mcp_types::ProtocolVersion {
    return c.negotiated_version;
}

fn client_pending_count(c: const Client&) -> i64 {
    return c.pending_count;
}

fn client_close(c: Client&) {
    c.state = mcp_types::ClientLifecycleState.Closed;
    for i in 64 {
        let slot .= c.pending[i];
        slot = PendingCall { .. };
    }
    c.pending_count = 0;
}

// Allocates the next monotonic integer RpcId.
fn alloc_req_id(c: Client&) -> mcp_wire::RpcId {
    let id = mcp_wire::RpcId.Int { v: c.next_req_id };
    c.next_req_id += 1;
    return id;
}

// Records an in-flight request ID and expected CallKind in the PendingCall[64] table.
fn register_pending(c: Client&, id: mcp_wire::RpcId, kind: CallKind, is_task_call: bool = false) -> bool {
    guard c.pending_count < MAX_PENDING_CALLS else { return false; }
    for i in 64 {
        let slot .= c.pending[i];
        if !slot.active {
            slot = PendingCall {
                active:       true,
                id:           id,
                kind:         kind,
                is_task_call: is_task_call,
            };
            c.pending_count += 1;
            return true;
        }
    }
    return false;
}

// Removes and returns the PendingCall matching id if present.
fn take_pending(c: Client&, id: mcp_wire::RpcId) -> PendingCall, bool {
    for i in 64 {
        let slot .= c.pending[i];
        if slot.active && mcp_wire::id_eq(slot.id, id) {
            let entry = copy(slot);
            slot = PendingCall { .. };
            if c.pending_count > 0 { c.pending_count -= 1; }
            return entry, true;
        }
    }
    return PendingCall { .. }, false;
}

// Removes an in-flight pending call by id without waiting for a response.
fn cancel_pending(c: Client&, id: mcp_wire::RpcId) -> bool {
    let _, ok = take_pending(c, id);
    return ok;
}

// --- Internal encoding helpers -----------------------------------------------

fn can_send_operational(c: const Client&) -> bool {
    if c.state == mcp_types::ClientLifecycleState.Closed { return false; }
    if c.config.stateless { return true; }
    return c.state == mcp_types::ClientLifecycleState.Ready;
}

fn push_request(
    c:            Client&,
    out:          Outbox&,
    kind:         CallKind,
    method:       const u8[:],
    params_json:  const u8[:],
    is_task_call: bool = false,
) -> mcp_wire::RpcId, bool {
    let id = alloc_req_id(c);
    guard register_pending(c, id, kind, is_task_call) else {
        return mcp_wire::RpcId.None, false;
    }
    let start = outbox_begin(out);
    mcp_wire::encode_request(out.buf, id, method, params_json);
    outbox_commit(out, start);
    return id, true;
}

fn push_notification(out: Outbox&, method: const u8[:], params_json: const u8[:]) {
    let start = outbox_begin(out);
    mcp_wire::encode_notification(out.buf, method, params_json);
    outbox_commit(out, start);
}

const JSON_HEX: u8[16] = [
    '0', '1', '2', '3', '4', '5', '6', '7',
    '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
];

fn write_json_escape(out: u8[>..]&, c: u8) {
    if c == '"' || c == '\\' { out.push('\\'); out.push(c); return; }
    if c == '\n' { out.append("\\n"); return; }
    if c == '\r' { out.append("\\r"); return; }
    if c == '\t' { out.append("\\t"); return; }
    if c == 8 { out.append("\\b"); return; }
    if c == 12 { out.append("\\f"); return; }
    out.append("\\u00");
    out.push(JSON_HEX[(c >> 4) & 15]);
    out.push(JSON_HEX[c & 15]);
}

fn write_json_string(out: u8[>..]&, s: const u8[:]) {
    out.push('"');
    var start: i64 = 0;
    for c, i in s {
        if c >= 0x20 && c != '"' && c != '\\' { continue; }
        if i > start && start >= 0 && i <= s.len {
            out.append(s[start..i]);
        }
        start = i + 1;
        write_json_escape(out, c);
    }
    if start >= 0 && start < s.len {
        out.append(s[start..]);
    }
    out.push('"');
}

fn append_comma(out: u8[>..]&, first: bool&) {
    if !first { out.push(','); }
    first = false;
}

fn encode_roots_cap(caps: const mcp_types::RootsCapability&, out: u8[>..]&, first: bool&) {
    guard caps.enabled else { return; }
    append_comma(out, first);
    out.append("\"roots\":{");
    if caps.list_changed { out.append("\"listChanged\":true"); }
    out.push('}');
}

fn encode_sampling_cap(caps: const mcp_types::SamplingCapability&, out: u8[>..]&, first: bool&) {
    guard caps.enabled else { return; }
    append_comma(out, first);
    out.append("\"sampling\":{");
    var sub_first = true;
    if caps.tools {
        append_comma(out, sub_first);
        out.append("\"tools\":{}");
    }
    if caps.context {
        append_comma(out, sub_first);
        out.append("\"context\":{}");
    }
    out.push('}');
}

fn encode_elicitation_cap(caps: const mcp_types::ElicitationCapability&, out: u8[>..]&, first: bool&) {
    guard caps.enabled else { return; }
    append_comma(out, first);
    out.append("\"elicitation\":{");
    var sub_first = true;
    if caps.form {
        append_comma(out, sub_first);
        out.append("\"form\":{}");
    }
    if caps.url {
        append_comma(out, sub_first);
        out.append("\"url\":{}");
    }
    out.push('}');
}

fn encode_tasks_cap(caps: const mcp_types::TasksCapability&, out: u8[>..]&, first: bool&) {
    guard caps.enabled else { return; }
    append_comma(out, first);
    out.append("\"tasks\":{");
    var sub_first = true;
    if caps.list {
        append_comma(out, sub_first);
        out.append("\"list\":{}");
    }
    if caps.cancel {
        append_comma(out, sub_first);
        out.append("\"cancel\":{}");
    }
    if caps.sampling || caps.elicitation {
        append_comma(out, sub_first);
        out.append("\"requests\":{");
        var req_first = true;
        if caps.sampling {
            append_comma(out, req_first);
            out.append("\"sampling\":{\"createMessage\":{}}");
        }
        if caps.elicitation {
            append_comma(out, req_first);
            out.append("\"elicitation\":{\"create\":{}}");
        }
        out.push('}');
    }
    out.push('}');
}

fn encode_client_capabilities(caps: const mcp_types::ClientCapabilities&, out: u8[>..]&) {
    out.push('{');
    var first = true;
    encode_roots_cap(caps.roots, out, first);
    encode_sampling_cap(caps.sampling, out, first);
    encode_elicitation_cap(caps.elicitation, out, first);
    encode_tasks_cap(caps.tasks, out, first);
    out.push('}');
}

fn encode_client_info(cfg: const ClientConfig&, out: u8[>..]&) {
    out.append("{\"name\":");
    write_json_string(out, cfg.name);
    if cfg.title.len > 0 {
        out.append(",\"title\":");
        write_json_string(out, cfg.title);
    }
    out.append(",\"version\":");
    write_json_string(out, cfg.version);
    if cfg.website_url.len > 0 {
        out.append(",\"websiteUrl\":");
        write_json_string(out, cfg.website_url);
    }
    out.push('}');
}

fn build_cursor_list(
    c:      Client&,
    out:    Outbox&,
    kind:   CallKind,
    method: const u8[:],
    cursor: const u8[:],
) -> mcp_wire::RpcId, bool {
    guard can_send_operational(c) else { return mcp_wire::RpcId.None, false; }
    var params: u8[>..] = [];
    if cursor.len > 0 {
        params.append("{\"cursor\":");
        write_json_string(params, cursor);
        params.push('}');
    } else {
        params.append("{}");
    }
    return push_request(c, out, kind, method, params[..]);
}

fn build_uri_req(
    c:      Client&,
    out:    Outbox&,
    kind:   CallKind,
    method: const u8[:],
    uri:    const u8[:],
) -> mcp_wire::RpcId, bool {
    guard can_send_operational(c) && uri.len > 0 else { return mcp_wire::RpcId.None, false; }
    var params: u8[>..] = [];
    params.append("{\"uri\":");
    write_json_string(params, uri);
    params.push('}');
    return push_request(c, out, kind, method, params[..]);
}

fn build_task_id_req(
    c:       Client&,
    out:     Outbox&,
    kind:    CallKind,
    method:  const u8[:],
    task_id: const u8[:],
) -> mcp_wire::RpcId, bool {
    guard can_send_operational(c) && task_id.len > 0 else { return mcp_wire::RpcId.None, false; }
    var params: u8[>..] = [];
    params.append("{\"taskId\":");
    write_json_string(params, task_id);
    params.push('}');
    return push_request(c, out, kind, method, params[..]);
}

fn encode_annotations(ann: const mcp_types::Annotations&, out: u8[>..]&) {
    out.push('{');
    var first = true;
    if ann.has_audience {
        append_comma(out, first);
        out.append("\"audience\":[");
        var af = true;
        if ann.audience_user { append_comma(out, af); out.append("\"user\""); }
        if ann.audience_assistant { append_comma(out, af); out.append("\"assistant\""); }
        out.push(']');
    }
    if ann.has_priority {
        append_comma(out, first);
        out.append("\"priority\":");
        json::format_number(out, ann.priority);
    }
    if ann.last_modified.len > 0 {
        append_comma(out, first);
        out.append("\"lastModified\":");
        write_json_string(out, ann.last_modified);
    }
    out.push('}');
}

fn encode_embedded_resource(res: const mcp_types::EmbeddedResourceContent&, out: u8[>..]&) {
    out.append("{\"type\":\"resource\",\"resource\":{\"uri\":");
    write_json_string(out, res.uri);
    if res.mime_type.len > 0 {
        out.append(",\"mimeType\":");
        write_json_string(out, res.mime_type);
    }
    match res.body {
        Text t => {
            out.append(",\"text\":");
            write_json_string(out, t.text);
        },
        Blob b => {
            out.append(",\"blob\":");
            write_json_string(out, b.blob);
        },
    }
    out.push('}');
    if res.has_annotations {
        out.append(",\"annotations\":");
        encode_annotations(res.annotations, out);
    }
    out.push('}');
}

fn encode_resource_link(lnk: const mcp_types::ResourceLinkContent&, out: u8[>..]&) {
    out.append("{\"type\":\"resource_link\",\"uri\":");
    write_json_string(out, lnk.uri);
    out.append(",\"name\":");
    write_json_string(out, lnk.name);
    if lnk.title.len > 0 {
        out.append(",\"title\":");
        write_json_string(out, lnk.title);
    }
    if lnk.description.len > 0 {
        out.append(",\"description\":");
        write_json_string(out, lnk.description);
    }
    if lnk.mime_type.len > 0 {
        out.append(",\"mimeType\":");
        write_json_string(out, lnk.mime_type);
    }
    if lnk.has_size {
        out.append(",\"size\":");
        json::format_int(out, lnk.size);
    }
    if lnk.has_annotations {
        out.append(",\"annotations\":");
        encode_annotations(lnk.annotations, out);
    }
    out.push('}');
}

fn encode_media_block(
    kind:      const u8[:],
    data:      const u8[:],
    mime_type: const u8[:],
    has_ann:   bool,
    ann:       const mcp_types::Annotations&,
    out:       u8[>..]&,
) {
    out.append("{\"type\":");
    write_json_string(out, kind);
    out.append(",\"data\":");
    write_json_string(out, data);
    out.append(",\"mimeType\":");
    write_json_string(out, mime_type);
    if has_ann {
        out.append(",\"annotations\":");
        encode_annotations(ann, out);
    }
    out.push('}');
}

fn encode_content_block(blk: const mcp_types::ContentBlock&, out: u8[>..]&) {
    match blk {
        Text t => {
            out.append("{\"type\":\"text\",\"text\":");
            write_json_string(out, t.text.text);
            if t.text.has_annotations {
                out.append(",\"annotations\":");
                encode_annotations(t.text.annotations, out);
            }
            out.push('}');
        },
        Image img => {
            encode_media_block("image", img.image.data, img.image.mime_type, img.image.has_annotations, img.image.annotations, out);
        },
        Audio aud => {
            encode_media_block("audio", aud.audio.data, aud.audio.mime_type, aud.audio.has_annotations, aud.audio.annotations, out);
        },
        ResourceLink lnk => { encode_resource_link(lnk.link, out); },
        EmbeddedResource res => { encode_embedded_resource(res.resource, out); },
    }
}

// --- Outgoing MCP request & notification builders ----------------------------

// Enqueues an `initialize` request and moves Client into Initializing (unless stateless).
fn build_initialize(c: Client&, out: Outbox&) -> mcp_wire::RpcId, bool {
    guard c.state != mcp_types::ClientLifecycleState.Closed else {
        return mcp_wire::RpcId.None, false;
    }
    if !c.config.stateless {
        guard c.state == mcp_types::ClientLifecycleState.Uninitialized else {
            return mcp_wire::RpcId.None, false;
        }
    }
    var params: u8[>..] = [];
    params.append("{\"protocolVersion\":");
    write_json_string(params, mcp_types::protocol_version_str(c.config.protocol_version));
    params.append(",\"capabilities\":");
    encode_client_capabilities(c.config.capabilities, params);
    params.append(",\"clientInfo\":");
    encode_client_info(c.config, params);
    params.push('}');

    let id, ok = push_request(c, out, CallKind.Initialize, "initialize", params[..]);
    guard ok else { return mcp_wire::RpcId.None, false; }
    if !c.config.stateless && c.state == mcp_types::ClientLifecycleState.Uninitialized {
        c.state = mcp_types::ClientLifecycleState.Initializing;
    }
    return id, true;
}

// Enqueues `notifications/initialized`.
fn build_initialized_notification(c: Client&, out: Outbox&) -> bool {
    guard c.state != mcp_types::ClientLifecycleState.Closed else { return false; }
    if !c.config.stateless {
        guard c.state == mcp_types::ClientLifecycleState.Initializing ||
              c.state == mcp_types::ClientLifecycleState.Ready else {
            return false;
        }
    }
    push_notification(out, "notifications/initialized", "");
    return true;
}

// Enqueues a `ping` request.
fn build_ping(c: Client&, out: Outbox&) -> mcp_wire::RpcId, bool {
    guard c.state != mcp_types::ClientLifecycleState.Closed else {
        return mcp_wire::RpcId.None, false;
    }
    return push_request(c, out, CallKind.Ping, "ping", "{}");
}

// Enqueues `tools/list` with optional pagination cursor.
fn build_list_tools(c: Client&, out: Outbox&, cursor: const u8[:] = "") -> mcp_wire::RpcId, bool {
    return build_cursor_list(c, out, CallKind.ListTools, "tools/list", cursor);
}

fn build_named_args_req(
    c:         Client&,
    out:       Outbox&,
    kind:      CallKind,
    method:    const u8[:],
    name:      const u8[:],
    args_json: const u8[:],
) -> mcp_wire::RpcId, bool {
    guard can_send_operational(c) && name.len > 0 else {
        return mcp_wire::RpcId.None, false;
    }
    var params: u8[>..] = [];
    params.append("{\"name\":");
    write_json_string(params, name);
    if args_json.len > 0 {
        params.append(",\"arguments\":");
        params.append(args_json);
    }
    params.push('}');
    return push_request(c, out, kind, method, params[..]);
}

// Enqueues `tools/call` with optional JSON arguments object.
fn build_call_tool(
    c:         Client&,
    out:       Outbox&,
    name:      const u8[:],
    args_json: const u8[:] = "{}",
) -> mcp_wire::RpcId, bool {
    return build_named_args_req(c, out, CallKind.CallTool, "tools/call", name, args_json);
}

// Enqueues a task-augmented `tools/call` (`2025-11-25`).
fn build_call_tool_task(
    c:         Client&,
    out:       Outbox&,
    name:      const u8[:],
    args_json: const u8[:],
    task:      mcp_types::TaskParams,
) -> mcp_wire::RpcId, bool {
    guard can_send_operational(c) && name.len > 0 else {
        return mcp_wire::RpcId.None, false;
    }
    var params: u8[>..] = [];
    params.append("{\"name\":");
    write_json_string(params, name);
    if args_json.len > 0 {
        params.append(",\"arguments\":");
        params.append(args_json);
    }
    params.append(",\"task\":{");
    if task.has_ttl {
        params.append("\"ttl\":");
        json::format_int(params, task.ttl_ms);
    }
    params.append("}}");
    return push_request(c, out, CallKind.CallTool, "tools/call", params[..], true);
}

// Enqueues `resources/list` with optional pagination cursor.
fn build_list_resources(c: Client&, out: Outbox&, cursor: const u8[:] = "") -> mcp_wire::RpcId, bool {
    return build_cursor_list(c, out, CallKind.ListResources, "resources/list", cursor);
}

// Enqueues `resources/read`.
fn build_read_resource(c: Client&, out: Outbox&, uri: const u8[:]) -> mcp_wire::RpcId, bool {
    return build_uri_req(c, out, CallKind.ReadResource, "resources/read", uri);
}

// Enqueues `resources/templates/list` with optional pagination cursor.
fn build_list_resource_templates(c: Client&, out: Outbox&, cursor: const u8[:] = "") -> mcp_wire::RpcId, bool {
    return build_cursor_list(c, out, CallKind.ListResourceTemplates, "resources/templates/list", cursor);
}

// Enqueues `resources/subscribe`.
fn build_subscribe(c: Client&, out: Outbox&, uri: const u8[:]) -> mcp_wire::RpcId, bool {
    return build_uri_req(c, out, CallKind.Subscribe, "resources/subscribe", uri);
}

// Enqueues `resources/unsubscribe`.
fn build_unsubscribe(c: Client&, out: Outbox&, uri: const u8[:]) -> mcp_wire::RpcId, bool {
    return build_uri_req(c, out, CallKind.Unsubscribe, "resources/unsubscribe", uri);
}

// Enqueues `prompts/list` with optional pagination cursor.
fn build_list_prompts(c: Client&, out: Outbox&, cursor: const u8[:] = "") -> mcp_wire::RpcId, bool {
    return build_cursor_list(c, out, CallKind.ListPrompts, "prompts/list", cursor);
}

// Enqueues `prompts/get` with optional string-valued JSON arguments object.
fn build_get_prompt(
    c:         Client&,
    out:       Outbox&,
    name:      const u8[:],
    args_json: const u8[:] = "",
) -> mcp_wire::RpcId, bool {
    return build_named_args_req(c, out, CallKind.GetPrompt, "prompts/get", name, args_json);
}

// Enqueues `completion/complete` for a prompt or resource template argument.
fn build_complete(
    c:                 Client&,
    out:               Outbox&,
    target:            mcp_types::CompletionRef,
    arg_name:          const u8[:],
    arg_value:         const u8[:],
    context_args_json: const u8[:] = "",
) -> mcp_wire::RpcId, bool {
    guard can_send_operational(c) && arg_name.len > 0 else {
        return mcp_wire::RpcId.None, false;
    }
    var params: u8[>..] = [];
    params.append("{\"ref\":");
    match target {
        PromptRef pr => {
            params.append("{\"type\":\"ref/prompt\",\"name\":");
            write_json_string(params, pr.name[..]);
            params.push('}');
        },
        ResourceTemplateRef rr => {
            params.append("{\"type\":\"ref/resource\",\"uri\":");
            write_json_string(params, rr.uri[..]);
            params.push('}');
        },
    }
    params.append(",\"argument\":{\"name\":");
    write_json_string(params, arg_name);
    params.append(",\"value\":");
    write_json_string(params, arg_value);
    params.push('}');
    if context_args_json.len > 0 {
        params.append(",\"context\":{\"arguments\":");
        params.append(context_args_json);
        params.push('}');
    }
    params.push('}');
    return push_request(c, out, CallKind.Complete, "completion/complete", params[..]);
}

// Enqueues `logging/setLevel`.
fn build_set_log_level(c: Client&, out: Outbox&, level: mcp_types::LogLevel) -> mcp_wire::RpcId, bool {
    guard can_send_operational(c) else { return mcp_wire::RpcId.None, false; }
    var params: u8[>..] = [];
    params.append("{\"level\":");
    write_json_string(params, mcp_types::log_level_str(level));
    params.push('}');
    return push_request(c, out, CallKind.SetLogLevel, "logging/setLevel", params[..]);
}

// Enqueues `tasks/list` with optional pagination cursor.
fn build_list_tasks(c: Client&, out: Outbox&, cursor: const u8[:] = "") -> mcp_wire::RpcId, bool {
    return build_cursor_list(c, out, CallKind.ListTasks, "tasks/list", cursor);
}

// Enqueues `tasks/get`.
fn build_get_task(c: Client&, out: Outbox&, task_id: const u8[:]) -> mcp_wire::RpcId, bool {
    return build_task_id_req(c, out, CallKind.GetTask, "tasks/get", task_id);
}

// Enqueues `tasks/result`.
fn build_task_result(c: Client&, out: Outbox&, task_id: const u8[:]) -> mcp_wire::RpcId, bool {
    return build_task_id_req(c, out, CallKind.TaskResult, "tasks/result", task_id);
}

// Enqueues `tasks/cancel`.
fn build_cancel_task(c: Client&, out: Outbox&, task_id: const u8[:]) -> mcp_wire::RpcId, bool {
    return build_task_id_req(c, out, CallKind.CancelTask, "tasks/cancel", task_id);
}

// Enqueues a client-to-server `notifications/progress` frame.
fn build_progress(
    c:         Client&,
    out:       Outbox&,
    token:     mcp_types::ProgressToken,
    progress:  f64,
    has_total: bool        = false,
    total:     f64         = 0.0,
    message:   const u8[:] = "",
) -> bool {
    guard c.state != mcp_types::ClientLifecycleState.Closed else { return false; }
    var params: u8[>..] = [];
    params.append("{\"progressToken\":");
    match token {
        None => { return false; },
        Int iv => { json::format_int(params, iv.val); },
        Str sv => { write_json_string(params, sv.val[..]); },
    }
    params.append(",\"progress\":");
    json::format_number(params, progress);
    if has_total {
        params.append(",\"total\":");
        json::format_number(params, total);
    }
    if message.len > 0 {
        params.append(",\"message\":");
        write_json_string(params, message);
    }
    params.push('}');
    push_notification(out, "notifications/progress", params[..]);
    return true;
}

// Enqueues a client-to-server `notifications/cancelled` frame.
fn build_cancelled(
    c:      Client&,
    out:    Outbox&,
    req_id: mcp_wire::RpcId,
    reason: const u8[:] = "",
) -> bool {
    guard c.state != mcp_types::ClientLifecycleState.Closed else { return false; }
    guard mcp_wire::id_is_present(req_id) else { return false; }
    var params: u8[>..] = [];
    params.append("{\"requestId\":");
    mcp_wire::format_id(params, req_id);
    if reason.len > 0 {
        params.append(",\"reason\":");
        write_json_string(params, reason);
    }
    params.push('}');
    push_notification(out, "notifications/cancelled", params[..]);
    return true;
}

// Packs all frames from src into a single JSON-RPC batch array frame in dst.
// Returns false when negotiated_version does not support batching (2025-06-18+) or count is invalid.
fn build_batch(c: const Client&, src: const Outbox&, dst: Outbox&) -> bool {
    guard c.state != mcp_types::ClientLifecycleState.Closed else { return false; }
    guard mcp_types::supports_jsonrpc_batch(c.negotiated_version) else { return false; }
    let count = outbox_count(src);
    guard count > 0 && count <= mcp_wire::MAX_BATCH_SIZE else { return false; }

    let start = outbox_begin(dst);
    dst.buf.push('[');
    for i in count {
        if i > 0 { dst.buf.push(','); }
        dst.buf.append(outbox_frame(src, i));
    }
    dst.buf.push(']');
    outbox_commit(dst, start);
    return true;
}

// --- Response builders for server-initiated requests -------------------------

fn reply_ping(out: Outbox&, id: mcp_wire::RpcId) {
    let start = outbox_begin(out);
    mcp_wire::encode_result(out.buf, id, "{}");
    outbox_commit(out, start);
}

fn reply_roots(out: Outbox&, id: mcp_wire::RpcId, roots: const mcp_types::Root[:]) {
    var result: u8[>..] = [];
    result.append("{\"roots\":[");
    for &root, i in roots {
        if i > 0 { result.push(','); }
        result.append("{\"uri\":");
        write_json_string(result, root.uri[..]);
        if root.name.len > 0 {
            result.append(",\"name\":");
            write_json_string(result, root.name);
        }
        result.push('}');
    }
    result.append("]}");
    let start = outbox_begin(out);
    mcp_wire::encode_result(out.buf, id, result[..]);
    outbox_commit(out, start);
}

fn reply_sampling(out: Outbox&, id: mcp_wire::RpcId, res: const mcp_types::SamplingResult&) {
    var result: u8[>..] = [];
    result.append("{\"role\":");
    write_json_string(result, mcp_types::role_str(res.role));
    result.append(",\"content\":");
    encode_content_block(res.content, result);
    result.append(",\"model\":");
    write_json_string(result, res.model);
    if res.stop_reason.len > 0 {
        result.append(",\"stopReason\":");
        write_json_string(result, res.stop_reason);
    }
    result.push('}');
    let start = outbox_begin(out);
    mcp_wire::encode_result(out.buf, id, result[..]);
    outbox_commit(out, start);
}

fn reply_elicitation(out: Outbox&, id: mcp_wire::RpcId, res: const mcp_types::ElicitationResult&) {
    var result: u8[>..] = [];
    match res {
        Accept a => {
            result.append("{\"action\":\"accept\",\"content\":");
            if a.content.len > 0 {
                result.append(a.content);
            } else {
                result.append("{}");
            }
            result.push('}');
        },
        Decline => { result.append("{\"action\":\"decline\"}"); },
        Cancel => { result.append("{\"action\":\"cancel\"}"); },
    }
    let start = outbox_begin(out);
    mcp_wire::encode_result(out.buf, id, result[..]);
    outbox_commit(out, start);
}

fn reply_error(out: Outbox&, id: mcp_wire::RpcId, code: mcp_wire::RpcErrorCode, message: const u8[:]) {
    let start = outbox_begin(out);
    mcp_wire::encode_error(out.buf, id, code, message);
    outbox_commit(out, start);
}
