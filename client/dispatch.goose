// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Sans-IO MCP client incoming frame decoder and event dispatcher (`feed_frame`).
namespace mcp_client;

import std;
import json;
import wire.error;
import wire.jsonrpc;
import wire.codec;
import types.protocol;
import types.content;
import types.tools;
import types.resources;
import types.prompts;
import types.client_reqs;
import types.tasks;
import .client;

// --- Public Event & Result Payloads ------------------------------------------

struct ToolInfo {
    name:               u8[..128]                  = [],
    title:              const u8[:]                = "",
    description:        const u8[:]                = "",
    input_schema_json:  const u8[:]                = "",
    has_output_schema:  bool                       = false,
    output_schema_json: const u8[:]                = "",
    has_annotations:    bool                       = false,
    annotations:        mcp_types::ToolAnnotations = mcp_types::ToolAnnotations { .. },
    task_support:       mcp_types::TaskSupport     = mcp_types::TaskSupport.Forbidden,
}

struct ListToolsResult {
    id:              mcp_wire::RpcId = mcp_wire::RpcId.None,
    has_next_cursor: bool            = false,
    next_cursor:     u8[..32]        = [],
    tools:           const ToolInfo[:],
}

struct CallToolEvent {
    id:       mcp_wire::RpcId           = mcp_wire::RpcId.None,
    result:   mcp_types::CallToolResult = mcp_types::CallToolResult { .. },
    raw_json: const u8[:]               = "",
}

struct ResourceInfo {
    uri:         u8[..512]   = [],
    name:        u8[..128]   = [],
    title:       const u8[:] = "",
    description: const u8[:] = "",
    mime_type:   const u8[:] = "",
    has_size:    bool        = false,
    size:        i64         = 0,
}

struct ListResourcesResult {
    id:              mcp_wire::RpcId = mcp_wire::RpcId.None,
    has_next_cursor: bool            = false,
    next_cursor:     u8[..32]        = [],
    resources:       const ResourceInfo[:],
}

struct ReadResourceResult {
    id:       mcp_wire::RpcId = mcp_wire::RpcId.None,
    contents: const mcp_types::ResourceContent[:],
}

struct ResourceTemplateInfo {
    uri_template: u8[..512]   = [],
    name:         u8[..128]   = [],
    title:        const u8[:] = "",
    description:  const u8[:] = "",
    mime_type:    const u8[:] = "",
}

struct ListResourceTemplatesResult {
    id:              mcp_wire::RpcId = mcp_wire::RpcId.None,
    has_next_cursor: bool            = false,
    next_cursor:     u8[..32]        = [],
    templates:       const ResourceTemplateInfo[:],
}

struct PromptInfo {
    name:        u8[..128]                  = [],
    title:       const u8[:]                = "",
    description: const u8[:]                = "",
    args:        mcp_types::PromptArg[..16] = [],
}

struct ListPromptsResult {
    id:              mcp_wire::RpcId = mcp_wire::RpcId.None,
    has_next_cursor: bool            = false,
    next_cursor:     u8[..32]        = [],
    prompts:         const PromptInfo[:],
}

struct GetPromptResult {
    id:          mcp_wire::RpcId = mcp_wire::RpcId.None,
    description: const u8[:]     = "",
    messages:    const mcp_types::PromptMessage[:],
}

struct CompleteResultEvent {
    id:         mcp_wire::RpcId             = mcp_wire::RpcId.None,
    completion: mcp_types::CompletionResult = mcp_types::CompletionResult { .. },
}

struct TaskInfo {
    task_id:           u8[..64]              = [],
    status:            mcp_types::TaskStatus = mcp_types::TaskStatus.Working,
    status_message:    u8[..256]             = [],
    created_at:        u8[..64]              = [],
    last_updated_at:   u8[..64]              = [],
    has_ttl:           bool                  = false,
    ttl_ms:            i64                   = 0,
    has_poll_interval: bool                  = false,
    poll_interval_ms:  i64                   = 0,
}

struct ListTasksResult {
    id:              mcp_wire::RpcId = mcp_wire::RpcId.None,
    has_next_cursor: bool            = false,
    next_cursor:     u8[..32]        = [],
    tasks:           const TaskInfo[:],
}

struct TaskResultEvent {
    id:              mcp_wire::RpcId           = mcp_wire::RpcId.None,
    raw_json:        const u8[:]               = "",
    has_tool_result: bool                      = false,
    tool_result:     mcp_types::CallToolResult = mcp_types::CallToolResult { .. },
}

struct LogMessageEvent {
    level:     mcp_types::LogLevel = mcp_types::LogLevel.Info,
    logger:    const u8[:]         = "",
    data_json: const u8[:]         = "",
}

struct CancelledEvent {
    request_id: mcp_wire::RpcId = mcp_wire::RpcId.None,
    reason:     const u8[:]     = "",
}

struct SamplingToolView {
    name:              u8[..128]   = [],
    description:       const u8[:] = "",
    input_schema_json: const u8[:] = "",
}

struct SamplingReqEvent {
    id:                        mcp_wire::RpcId                  = mcp_wire::RpcId.None,
    messages:                  mcp_types::SamplingMessage[..16] = [],
    model_hints:               mcp_types::ModelHint[..8]        = [],
    has_cost_priority:         bool                             = false,
    cost_priority:             f64                              = 0.0,
    has_speed_priority:        bool                             = false,
    speed_priority:            f64                              = 0.0,
    has_intelligence_priority: bool                             = false,
    intelligence_priority:     f64                              = 0.0,
    system_prompt:             const u8[:]                      = "",
    include_context:           mcp_types::IncludeContext        = mcp_types::IncludeContext.None,
    has_temperature:           bool                             = false,
    temperature:               f64                              = 0.0,
    max_tokens:                i64                              = 1024,
    stop_sequences:            const u8[:][..8]                 = [],
    tools:                     SamplingToolView[..16]           = [],
    has_tool_choice:           bool                             = false,
    tool_choice:               mcp_types::SamplingToolChoice    = mcp_types::SamplingToolChoice { .. },
}

enum ElicitationMode {
    Form,
    Url,
}

struct ElicitationReqEvent {
    id:                    mcp_wire::RpcId = mcp_wire::RpcId.None,
    mode:                  ElicitationMode = ElicitationMode.Form,
    message:               const u8[:]     = "",
    requested_schema_json: const u8[:]     = "",
    url:                   const u8[:]     = "",
    elicitation_id:        u8[..128]       = [],
}

struct RpcErrorEvent {
    id:      mcp_wire::RpcId = mcp_wire::RpcId.None,
    matched: bool            = false,
    kind:    CallKind        = CallKind.Ping,
    code:    i64             = 0,
    message: const u8[:]     = "",
    data:    const u8[:]     = "",
}

// Dispatched event produced by feed_frame for responses, notifications, and server requests.
enum ClientEvent {
    InitializeOk { id: mcp_wire::RpcId, result: mcp_types::InitializeResult },
    Pong { id: mcp_wire::RpcId },
    ListToolsOk { res: ListToolsResult },
    CallToolOk { res: CallToolEvent },
    TaskCreated { id: mcp_wire::RpcId, task: TaskInfo },
    ListResourcesOk { res: ListResourcesResult },
    ReadResourceOk { res: ReadResourceResult },
    ListResourceTemplatesOk { res: ListResourceTemplatesResult },
    SubscribeOk { id: mcp_wire::RpcId },
    UnsubscribeOk { id: mcp_wire::RpcId },
    ListPromptsOk { res: ListPromptsResult },
    GetPromptOk { res: GetPromptResult },
    CompleteOk { res: CompleteResultEvent },
    SetLogLevelOk { id: mcp_wire::RpcId },
    ListTasksOk { res: ListTasksResult },
    GetTaskOk { id: mcp_wire::RpcId, task: TaskInfo },
    TaskResultOk { res: TaskResultEvent },
    CancelTaskOk { id: mcp_wire::RpcId, task: TaskInfo },
    Progress { notif: mcp_types::ProgressNotification },
    LogMessage { notif: LogMessageEvent },
    ResourceUpdated { uri: const u8[:] },
    ToolsListChanged,
    ResourcesListChanged,
    PromptsListChanged,
    TaskStatus { task: TaskInfo },
    Cancelled { notif: CancelledEvent },
    UnknownNotification { method: u8[..64], params: const u8[:] },
    ServerPing { id: mcp_wire::RpcId },
    RootsListRequest { id: mcp_wire::RpcId },
    SamplingRequest { req: SamplingReqEvent },
    ElicitationRequest { req: ElicitationReqEvent },
    UnknownRequest { id: mcp_wire::RpcId, method: u8[..64], params: const u8[:] },
    RpcError { err: RpcErrorEvent },
    UnmatchedResponse { id: mcp_wire::RpcId, result_json: const u8[:] },
    WireError { id: mcp_wire::RpcId, code: mcp_wire::RpcErrorCode, reason: const u8[:] },
}

fn emit_wire_err<F: fn(ClientEvent)>(id: mcp_wire::RpcId, code: mcp_wire::RpcErrorCode, reason: const u8[:]) {
    let ev: ClientEvent = ClientEvent.WireError { id: id, code: code, reason: reason };
    F(ev);
}

// --- Zero-dangle string span & JSON reader helpers ---------------------------

struct StrRef {
    is_scratch: bool = false,
    start:      i64  = 0,
    end:        i64  = 0,
}

fn resolve_ref(sr: StrRef, src: const u8[:], scratch: const u8[:]) -> const u8[:] {
    if sr.end <= sr.start { return ""; }
    if sr.is_scratch {
        guard sr.start >= 0 && sr.end <= scratch.len else { return ""; }
        return scratch[sr.start..sr.end];
    }
    guard sr.start >= 0 && sr.end <= src.len else { return ""; }
    return src[sr.start..sr.end];
}

fn has_backslash(s: const u8[:]) -> bool {
    for c in s {
        if c == '\\' { return true; }
    }
    return false;
}

fn decode_key(raw_k: const u8[:], buf: u8[..64]&) -> const u8[:] {
    if !has_backslash(raw_k) { return raw_k; }
    guard raw_k.len <= 256 else { return ""; }
    var tmp: u8[>..] = [];
    let dec, ok = json::decode_string(raw_k, 0, raw_k.len, tmp);
    guard ok && dec.len <= 64 else { return ""; }
    buf.clear();
    buf.append(dec);
    return buf[..];
}

fn read_str_ref(r: json::Reader&, scratch: u8[>..]&) -> StrRef, bool {
    guard r.peek() == '"' else { r.skip(); return StrRef { .. }, false; }
    let start = r.pos + 1;
    let end, escaped = json::scan_string(r.text, start);
    guard end >= start && end < r.text.len else { r.fail("bad string"); return StrRef { .. }, false; }
    r.pos = end + 1;
    if !escaped {
        return StrRef { is_scratch: false, start: start, end: end }, true;
    }
    let off = scratch.len;
    let _, ok = json::decode_string(r.text, start, end, scratch);
    guard ok else { r.fail("bad escape"); return StrRef { .. }, false; }
    return StrRef { is_scratch: true, start: off, end: scratch.len }, true;
}

fn read_str_into_ref(r: json::Reader&, scratch: u8[>..]&, dst: StrRef&) {
    let sr, ok = read_str_ref(r, scratch);
    if ok { dst = sr; }
}

fn read_bounded_into<B>(r: json::Reader&, dst: B&) -> bool {
    guard r.peek() == '"' else { r.skip(); return false; }
    let start = r.pos + 1;
    let end, escaped = json::scan_string(r.text, start);
    guard end >= start && end < r.text.len else { r.fail("bad string"); return false; }
    r.pos = end + 1;
    if !escaped {
        return mcp_types::copy_bounded(dst, r.text[start..end]);
    }
    var tmp: u8[>..] = [];
    let dec, ok = json::decode_string(r.text, start, end, tmp);
    guard ok else { r.fail("bad escape"); return false; }
    return mcp_types::copy_bounded(dst, dec);
}

fn read_raw_offsets(r: json::Reader&) -> i64, i64, bool {
    r.peek();
    let start = r.pos;
    r.skip();
    guard r.error.len == 0 && start >= 0 && r.pos >= start && r.pos <= r.text.len else {
        return 0, 0, false;
    }
    return start, r.pos, true;
}

fn read_raw_value(r: json::Reader&) -> const u8[:] {
    let s0, s1, ok = read_raw_offsets(r);
    guard ok else { return ""; }
    return r.text[s0..s1];
}

fn read_int_ok(r: json::Reader&) -> i64, bool {
    let before = r.error.len;
    let v = r.read_int();
    return v, r.error.len == before;
}

fn read_num_ok(r: json::Reader&) -> f64, bool {
    let before = r.error.len;
    let v = r.read_number();
    return v, r.error.len == before;
}

fn read_bool_ok(r: json::Reader&) -> bool, bool {
    let before = r.error.len;
    let v = r.read_bool();
    return v, r.error.len == before;
}

fn read_progress_token(r: json::Reader&) -> mcp_types::ProgressToken, bool {
    let c = r.peek();
    if c == '"' {
        var buf: u8[..128] = [];
        guard read_bounded_into(r, buf) else { return mcp_types::ProgressToken.None, false; }
        return mcp_types::ProgressToken.Str { val: buf }, true;
    }
    let v, ok = read_int_ok(r);
    guard ok else { return mcp_types::ProgressToken.None, false; }
    return mcp_types::ProgressToken.Int { val: v }, true;
}

fn read_progress_token_into(r: json::Reader&, dst: mcp_types::ProgressToken&) {
    let tok, ok = read_progress_token(r);
    if ok { dst = tok; }
}

fn read_rpc_id_val(r: json::Reader&) -> mcp_wire::RpcId, bool {
    let c = r.peek();
    if c == 'n' { r.skip(); return mcp_wire::RpcId.Null, true; }
    if c == '"' {
        var buf: u8[..128] = [];
        guard read_bounded_into(r, buf) else { return mcp_wire::RpcId.None, false; }
        return mcp_wire::RpcId.Str { s: buf }, true;
    }
    let v, ok = read_int_ok(r);
    guard ok else { return mcp_wire::RpcId.None, false; }
    return mcp_wire::RpcId.Int { v: v }, true;
}

fn read_rpc_id_into(r: json::Reader&, dst: mcp_wire::RpcId&) {
    let id, ok = read_rpc_id_val(r);
    if ok { dst = id; }
}

// --- Shared ContentBlock & TaskInfo parsers ----------------------------------

struct AnnSpans {
    has:           bool   = false,
    has_audience:  bool   = false,
    aud_user:      bool   = false,
    aud_assistant: bool   = false,
    has_priority:  bool   = false,
    priority:      f64    = 0.0,
    last_modified: StrRef = StrRef { .. },
}

fn parse_audience_arr(r: json::Reader&, ann: AnnSpans&) {
    guard r.peek() == '[' else { r.skip(); return; }
    ann.has_audience = true;
    r.each_element() {
        var rbuf: u8[..32] = [];
        if read_bounded_into(r, rbuf) {
            if rbuf[..] == "user" { ann.aud_user = true; }
            else if rbuf[..] == "assistant" { ann.aud_assistant = true; }
        }
    };
}

fn apply_annotations_member(r: json::Reader&, scratch: u8[>..]&, k: const u8[:], ann: AnnSpans&) {
    if k == "audience" { parse_audience_arr(r, ann); return; }
    if k == "priority" {
        let p, ok = read_num_ok(r);
        if ok { ann.has_priority = true; ann.priority = p; }
        return;
    }
    if k == "lastModified" { read_str_into_ref(r, scratch, ann.last_modified); return; }
    r.skip();
}

fn parse_annotations(r: json::Reader&, scratch: u8[>..]&) -> AnnSpans {
    var ann = AnnSpans { has: true, .. };
    guard r.peek() == '{' else { r.skip(); ann.has = false; return ann; }
    r.each_member() { raw_k =>
        var kbuf: u8[..64] = [];
        apply_annotations_member(r, scratch, decode_key(raw_k, kbuf), ann);
    };
    return ann;
}

fn resolve_annotations(a: AnnSpans, src: const u8[:], scratch: const u8[:]) -> mcp_types::Annotations {
    return mcp_types::Annotations {
        has_audience:       a.has_audience,
        audience_user:      a.aud_user,
        audience_assistant: a.aud_assistant,
        has_priority:       a.has_priority,
        priority:           a.priority,
        last_modified:      resolve_ref(a.last_modified, src, scratch),
    };
}

struct ContentBlockSpan {
    kind:         u8       = 0, // 0=text, 1=image, 2=audio, 3=resource_link, 4=resource
    text_or_data: StrRef   = StrRef { .. },
    mime:         StrRef   = StrRef { .. },
    uri:          StrRef   = StrRef { .. },
    name:         StrRef   = StrRef { .. },
    title:        StrRef   = StrRef { .. },
    desc:         StrRef   = StrRef { .. },
    is_blob:      bool     = false,
    has_size:     bool     = false,
    size:         i64      = 0,
    ann:          AnnSpans = AnnSpans { .. },
}

fn parse_embedded_res_obj(r: json::Reader&, scratch: u8[>..]&, sp: ContentBlockSpan&) {
    guard r.peek() == '{' else { r.skip(); return; }
    r.each_member() { raw_k =>
        var kbuf: u8[..64] = [];
        let k = decode_key(raw_k, kbuf);
        if k == "uri" { read_str_into_ref(r, scratch, sp.uri); }
        else if k == "mimeType" { read_str_into_ref(r, scratch, sp.mime); }
        else if k == "text" { sp.is_blob = false; read_str_into_ref(r, scratch, sp.text_or_data); }
        else if k == "blob" { sp.is_blob = true; read_str_into_ref(r, scratch, sp.text_or_data); }
        else { r.skip(); }
    };
}

fn parse_content_type_str(r: json::Reader&, sp: ContentBlockSpan&) {
    var tbuf: u8[..32] = [];
    guard read_bounded_into(r, tbuf) else { return; }
    let t = tbuf[..];
    if t == "image" { sp.kind = 1; return; }
    if t == "audio" { sp.kind = 2; return; }
    if t == "resource_link" { sp.kind = 3; return; }
    if t == "resource" { sp.kind = 4; return; }
    sp.kind = 0;
}

fn apply_content_member(r: json::Reader&, scratch: u8[>..]&, k: const u8[:], sp: ContentBlockSpan&) {
    if k == "type" { parse_content_type_str(r, sp); return; }
    if k == "text" || k == "data" { read_str_into_ref(r, scratch, sp.text_or_data); return; }
    if k == "mimeType" { read_str_into_ref(r, scratch, sp.mime); return; }
    if k == "uri" { read_str_into_ref(r, scratch, sp.uri); return; }
    if k == "name" { read_str_into_ref(r, scratch, sp.name); return; }
    if k == "title" { read_str_into_ref(r, scratch, sp.title); return; }
    if k == "description" { read_str_into_ref(r, scratch, sp.desc); return; }
    if k == "size" {
        let sz, ok = read_int_ok(r);
        if ok { sp.has_size = true; sp.size = sz; }
        return;
    }
    if k == "resource" { parse_embedded_res_obj(r, scratch, sp); return; }
    if k == "annotations" { sp.ann = parse_annotations(r, scratch); return; }
    r.skip();
}

fn parse_content_span(r: json::Reader&, scratch: u8[>..]&) -> ContentBlockSpan, bool {
    var sp = ContentBlockSpan { .. };
    guard r.peek() == '{' else { r.skip(); return sp, false; }
    r.each_member() { raw_k =>
        var kbuf: u8[..64] = [];
        apply_content_member(r, scratch, decode_key(raw_k, kbuf), sp);
    };
    return sp, r.error.len == 0;
}

fn resolve_content_block(sp: ContentBlockSpan, src: const u8[:], scratch: const u8[:]) -> mcp_types::ContentBlock {
    let ann = resolve_annotations(sp.ann, src, scratch);
    let td = resolve_ref(sp.text_or_data, src, scratch);
    let mime = resolve_ref(sp.mime, src, scratch);
    if sp.kind == 1 {
        return mcp_types::ContentBlock.Image {
            image: mcp_types::ImageContent { data: td, mime_type: mime, has_annotations: sp.ann.has, annotations: ann },
        };
    }
    if sp.kind == 2 {
        return mcp_types::ContentBlock.Audio {
            audio: mcp_types::AudioContent { data: td, mime_type: mime, has_annotations: sp.ann.has, annotations: ann },
        };
    }
    if sp.kind == 3 {
        return mcp_types::ContentBlock.ResourceLink {
            link: mcp_types::ResourceLinkContent {
                uri:             resolve_ref(sp.uri, src, scratch),
                name:            resolve_ref(sp.name, src, scratch),
                title:           resolve_ref(sp.title, src, scratch),
                description:     resolve_ref(sp.desc, src, scratch),
                mime_type:       mime,
                has_size:        sp.has_size,
                size:            sp.size,
                has_annotations: sp.ann.has,
                annotations:     ann,
            },
        };
    }
    if sp.kind == 4 {
        var body: mcp_types::ResourceBody = mcp_types::ResourceBody.Text { text: td };
        if sp.is_blob { body = mcp_types::ResourceBody.Blob { blob: td }; }
        return mcp_types::ContentBlock.EmbeddedResource {
            resource: mcp_types::EmbeddedResourceContent {
                uri:             resolve_ref(sp.uri, src, scratch),
                mime_type:       mime,
                body:            body,
                has_annotations: sp.ann.has,
                annotations:     ann,
            },
        };
    }
    return mcp_types::ContentBlock.Text {
        text: mcp_types::TextContent { text: td, has_annotations: sp.ann.has, annotations: ann },
    };
}

fn read_task_status_field(r: json::Reader&, st_out: mcp_types::TaskStatus&) {
    var sbuf: u8[..32] = [];
    guard read_bounded_into(r, sbuf) else { return; }
    let st, ok = mcp_types::parse_task_status(sbuf[..]);
    if ok { st_out = st; }
}

fn apply_task_member(r: json::Reader&, k: const u8[:], info: TaskInfo&) {
    if k == "taskId" { read_bounded_into(r, info.task_id); return; }
    if k == "status" { read_task_status_field(r, info.status); return; }
    if k == "statusMessage" { read_bounded_into(r, info.status_message); return; }
    if k == "createdAt" { read_bounded_into(r, info.created_at); return; }
    if k == "lastUpdatedAt" { read_bounded_into(r, info.last_updated_at); return; }
    if k == "ttl" {
        let v, ok = read_int_ok(r);
        if ok { info.has_ttl = true; info.ttl_ms = v; }
        return;
    }
    if k == "pollInterval" {
        let v, ok = read_int_ok(r);
        if ok { info.has_poll_interval = true; info.poll_interval_ms = v; }
        return;
    }
    r.skip();
}

fn parse_task_obj(r: json::Reader&) -> TaskInfo, bool {
    var info = TaskInfo { .. };
    guard r.peek() == '{' else { r.skip(); return info, false; }
    r.each_member() { raw_k =>
        var kbuf: u8[..64] = [];
        apply_task_member(r, decode_key(raw_k, kbuf), info);
    };
    return info, r.error.len == 0;
}

// --- InitializeResult parser -------------------------------------------------

fn parse_bool_flag_obj(r: json::Reader&, key: const u8[:], flag: bool&) {
    guard r.peek() == '{' else { r.skip(); return; }
    r.each_member() { raw_k =>
        var kbuf: u8[..64] = [];
        if decode_key(raw_k, kbuf) == key {
            let v, ok = read_bool_ok(r);
            if ok { flag = v; }
        } else {
            r.skip();
        }
    };
}

fn parse_resources_cap(r: json::Reader&, cap: mcp_types::ResourcesCapability&) {
    cap.enabled = true;
    guard r.peek() == '{' else { r.skip(); return; }
    r.each_member() { raw_k =>
        var kbuf: u8[..64] = [];
        let k = decode_key(raw_k, kbuf);
        if k == "subscribe" {
            let v, ok = read_bool_ok(r);
            if ok { cap.subscribe = v; }
        } else if k == "listChanged" {
            let v, ok = read_bool_ok(r);
            if ok { cap.list_changed = v; }
        } else {
            r.skip();
        }
    };
}

fn parse_server_tasks_cap(r: json::Reader&, cap: mcp_types::TasksCapability&) {
    cap.enabled = true;
    guard r.peek() == '{' else { r.skip(); return; }
    r.each_member() { raw_k =>
        var kbuf: u8[..64] = [];
        let k = decode_key(raw_k, kbuf);
        if k == "list" { cap.list = true; r.skip(); }
        else if k == "cancel" { cap.cancel = true; r.skip(); }
        else if k == "requests" && r.peek() == '{' {
            r.each_member() { sub_k =>
                var sk: u8[..64] = [];
                let dk = decode_key(sub_k, sk);
                if dk == "tools" { cap.tool_call = true; }
                r.skip();
            };
        } else {
            r.skip();
        }
    };
}

fn parse_server_caps(r: json::Reader&, caps: mcp_types::ServerCapabilities&) {
    guard r.peek() == '{' else { r.skip(); return; }
    r.each_member() { raw_k =>
        var kbuf: u8[..64] = [];
        let k = decode_key(raw_k, kbuf);
        if k == "tools" {
            caps.tools.enabled = true;
            parse_bool_flag_obj(r, "listChanged", caps.tools.list_changed);
        } else if k == "resources" {
            parse_resources_cap(r, caps.resources);
        } else if k == "prompts" {
            caps.prompts.enabled = true;
            parse_bool_flag_obj(r, "listChanged", caps.prompts.list_changed);
        } else if k == "logging" {
            caps.logging.enabled = true;
            r.skip();
        } else if k == "completions" {
            caps.completions.enabled = true;
            r.skip();
        } else if k == "tasks" {
            parse_server_tasks_cap(r, caps.tasks);
        } else {
            r.skip();
        }
    };
}

fn parse_server_info(c: Client&, r: json::Reader&, scratch: u8[>..]&, website_sr: StrRef&) {
    guard r.peek() == '{' else { r.skip(); return; }
    r.each_member() { raw_k =>
        var kbuf: u8[..64] = [];
        let k = decode_key(raw_k, kbuf);
        if k == "name" { read_bounded_into(r, c.server_name); }
        else if k == "title" { read_bounded_into(r, c.server_title); }
        else if k == "version" { read_bounded_into(r, c.server_version); }
        else if k == "websiteUrl" { read_str_into_ref(r, scratch, website_sr); }
        else { r.skip(); }
    };
}

fn handle_initialize_resp<F: fn(ClientEvent)>(
    c:    Client&,
    id:   mcp_wire::RpcId,
    json: const u8[:],
) {
    var r = json::reader(json);
    var scratch: u8[>..] = [];
    var has_ver = false;
    var ver_ok = false;
    var ver = c.config.protocol_version;
    var caps = mcp_types::ServerCapabilities { .. };
    var website_sr = StrRef { .. };
    var instr_sr = StrRef { .. };

    c.server_name.clear();
    c.server_title.clear();
    c.server_version.clear();
    c.server_instructions.clear();

    if r.peek() == '{' {
        r.each_member() { raw_k =>
            var kbuf: u8[..64] = [];
            let k = decode_key(raw_k, kbuf);
            if k == "protocolVersion" {
                var vbuf: u8[..32] = [];
                has_ver = read_bounded_into(r, vbuf);
                if has_ver { ver, ver_ok = mcp_types::parse_protocol_version(vbuf[..]); }
            } else if k == "capabilities" {
                parse_server_caps(r, caps);
            } else if k == "serverInfo" {
                parse_server_info(c, r, scratch, website_sr);
            } else if k == "instructions" {
                read_str_into_ref(r, scratch, instr_sr);
            } else {
                r.skip();
            }
        };
    }

    guard r.finish() && has_ver && ver_ok else {
        emit_wire_err(id, mcp_wire::RpcErrorCode.InvalidParams, "invalid initialize result") { e => F(e); };
        return;
    }

    c.negotiated_version = ver;
    c.server_capabilities = caps;
    let instr = resolve_ref(instr_sr, json, scratch[..]);
    let _ = mcp_types::copy_bounded(c.server_instructions, instr);
    if !c.config.stateless {
        c.state = mcp_types::ClientLifecycleState.Ready;
    }

    let res = mcp_types::InitializeResult {
        protocol_version: ver,
        capabilities:     caps,
        server_info: mcp_types::Implementation {
            name:        c.server_name[..],
            title:       c.server_title[..],
            version:     c.server_version[..],
            website_url: resolve_ref(website_sr, json, scratch[..]),
            ..
        },
        instructions: instr,
    };
    let ev: ClientEvent = ClientEvent.InitializeOk { id: id, result: res };
    F(ev);
}

// --- Tool list & call parsers ------------------------------------------------

struct ToolItemSpan {
    info:      ToolInfo = ToolInfo { .. },
    title:     StrRef   = StrRef { .. },
    desc:      StrRef   = StrRef { .. },
    ann_title: StrRef   = StrRef { .. },
}

fn apply_tool_ann_member(
    r:         json::Reader&,
    scratch:   u8[>..]&,
    k:         const u8[:],
    ann:       mcp_types::ToolAnnotations&,
    ann_title: StrRef&,
) {
    if k == "title" { read_str_into_ref(r, scratch, ann_title); return; }
    if k == "readOnlyHint" {
        let v, ok = read_bool_ok(r);
        if ok { ann.has_read_only_hint = true; ann.read_only_hint = v; }
        return;
    }
    if k == "destructiveHint" {
        let v, ok = read_bool_ok(r);
        if ok { ann.has_destructive_hint = true; ann.destructive_hint = v; }
        return;
    }
    if k == "idempotentHint" {
        let v, ok = read_bool_ok(r);
        if ok { ann.has_idempotent_hint = true; ann.idempotent_hint = v; }
        return;
    }
    if k == "openWorldHint" {
        let v, ok = read_bool_ok(r);
        if ok { ann.has_open_world_hint = true; ann.open_world_hint = v; }
        return;
    }
    r.skip();
}

fn parse_tool_annotations(
    r:         json::Reader&,
    scratch:   u8[>..]&,
    ann:       mcp_types::ToolAnnotations&,
    ann_title: StrRef&,
) {
    guard r.peek() == '{' else { r.skip(); return; }
    r.each_member() { raw_k =>
        var kbuf: u8[..64] = [];
        apply_tool_ann_member(r, scratch, decode_key(raw_k, kbuf), ann, ann_title);
    };
}

fn read_task_support_field(r: json::Reader&, ts: mcp_types::TaskSupport&) {
    var sbuf: u8[..32] = [];
    guard read_bounded_into(r, sbuf) else { return; }
    let parsed, ok = mcp_types::parse_task_support(sbuf[..]);
    if ok { ts = parsed; }
}

fn parse_tool_execution(r: json::Reader&, ts: mcp_types::TaskSupport&) {
    guard r.peek() == '{' else { r.skip(); return; }
    r.each_member() { raw_k =>
        var kbuf: u8[..64] = [];
        if decode_key(raw_k, kbuf) == "taskSupport" {
            read_task_support_field(r, ts);
        } else {
            r.skip();
        }
    };
}

fn apply_tool_item_member(r: json::Reader&, scratch: u8[>..]&, k: const u8[:], sp: ToolItemSpan&) {
    if k == "name" { read_bounded_into(r, sp.info.name); return; }
    if k == "title" { read_str_into_ref(r, scratch, sp.title); return; }
    if k == "description" { read_str_into_ref(r, scratch, sp.desc); return; }
    if k == "inputSchema" { sp.info.input_schema_json = read_raw_value(r); return; }
    if k == "outputSchema" {
        sp.info.has_output_schema = true;
        sp.info.output_schema_json = read_raw_value(r);
        return;
    }
    if k == "annotations" {
        sp.info.has_annotations = true;
        parse_tool_annotations(r, scratch, sp.info.annotations, sp.ann_title);
        return;
    }
    if k == "execution" { parse_tool_execution(r, sp.info.task_support); return; }
    if k == "taskSupport" { read_task_support_field(r, sp.info.task_support); return; }
    r.skip();
}

fn parse_tool_item(r: json::Reader&, scratch: u8[>..]&) -> ToolItemSpan {
    var sp = ToolItemSpan { .. };
    guard r.peek() == '{' else { r.skip(); return sp; }
    r.each_member() { raw_k =>
        var kbuf: u8[..64] = [];
        apply_tool_item_member(r, scratch, decode_key(raw_k, kbuf), sp);
    };
    return sp;
}

fn handle_list_tools_resp<F: fn(ClientEvent)>(id: mcp_wire::RpcId, json: const u8[:]) {
    var r = json::reader(json);
    var scratch: u8[>..]           = [];
    var spans:   ToolItemSpan[>..] = [];
    var has_next = false;
    var next_cur: u8[..32] = [];

    if r.peek() == '{' {
        r.each_member() { raw_k =>
            var kbuf: u8[..64] = [];
            let k = decode_key(raw_k, kbuf);
            if k == "tools" && r.peek() == '[' {
                r.each_element() {
                    spans.push(parse_tool_item(r, scratch));
                };
            } else if k == "nextCursor" {
                has_next = read_bounded_into(r, next_cur);
            } else {
                r.skip();
            }
        };
    }

    guard r.finish() else {
        emit_wire_err(id, mcp_wire::RpcErrorCode.InvalidParams, "invalid tools/list") { e => F(e); };
        return;
    }

    var tools_vec: ToolInfo[>..] = [];
    for &sp in spans {
        var info = sp.info;
        info.title = resolve_ref(sp.title, json, scratch[..]);
        info.description = resolve_ref(sp.desc, json, scratch[..]);
        info.annotations.title = resolve_ref(sp.ann_title, json, scratch[..]);
        tools_vec.push(info);
    }
    let res = ListToolsResult {
        id:              id,
        has_next_cursor: has_next,
        next_cursor:     next_cur,
        tools:           tools_vec[..],
    };
    let ev: ClientEvent = ClientEvent.ListToolsOk { res: res };
    F(ev);
}

fn parse_content_array(
    r:         json::Reader&,
    scratch:   u8[>..]&,
    blk_spans: ContentBlockSpan[..16]&,
) {
    guard r.peek() == '[' else { r.skip(); return; }
    r.each_element() {
        if blk_spans.len < mcp_types::MAX_CALL_RESULT_BLOCKS {
            let sp, ok = parse_content_span(r, scratch);
            if ok { blk_spans.push(sp); }
        } else {
            r.skip();
        }
    };
}

fn apply_call_tool_member(
    r:              json::Reader&,
    scratch:        u8[>..]&,
    k:              const u8[:],
    blk_spans:      ContentBlockSpan[..16]&,
    out:            mcp_types::CallToolResult&,
    struct_s0:      i64&,
    struct_s1:      i64&,
    saw_tool_field: bool&,
) {
    if k == "content" {
        saw_tool_field = true;
        parse_content_array(r, scratch, blk_spans);
        return;
    }
    if k == "structuredContent" {
        saw_tool_field = true;
        let s0, s1, ok = read_raw_offsets(r);
        if ok {
            out.has_structured_content = true;
            struct_s0 = s0;
            struct_s1 = s1;
        }
        return;
    }
    if k == "isError" {
        saw_tool_field = true;
        let v, ok = read_bool_ok(r);
        if ok { out.is_error = v; }
        return;
    }
    r.skip();
}

fn parse_call_tool_result(
    json:    const u8[:],
    out:     mcp_types::CallToolResult&,
    scratch: u8[>..]&,
) -> bool, bool {
    var r = json::reader(json);
    var blk_spans: ContentBlockSpan[..16] = [];
    var saw_tool_field = false;
    var struct_s0: i64 = 0;
    var struct_s1: i64 = 0;

    guard r.peek() == '{' else { return false, false; }
    r.each_member() { raw_k =>
        var kbuf: u8[..64] = [];
        apply_call_tool_member(
            r,
            scratch,
            decode_key(raw_k, kbuf),
            blk_spans,
            out,
            struct_s0,
            struct_s1,
            saw_tool_field,
        );
    };

    guard r.finish() else { return false, false; }
    if out.has_structured_content && struct_s0 >= 0 && struct_s1 >= struct_s0 && struct_s1 <= json.len {
        out.structured_content = json[struct_s0..struct_s1];
    }
    for &sp in blk_spans {
        out.content.push(resolve_content_block(copy(sp), json, scratch[..]));
    }
    return true, saw_tool_field;
}

fn try_extract_task_wrapper(json: const u8[:], task_out: TaskInfo&) -> bool {
    var r = json::reader(json);
    var found = false;
    var ok_task = false;
    guard r.peek() == '{' else { return false; }
    r.each_member() { raw_k =>
        var kbuf: u8[..64] = [];
        if decode_key(raw_k, kbuf) == "task" {
            found = true;
            task_out, ok_task = parse_task_obj(r);
        } else {
            r.skip();
        }
    };
    return r.finish() && found && ok_task;
}

fn handle_call_tool_resp<F: fn(ClientEvent)>(id: mcp_wire::RpcId, json: const u8[:]) {
    var task_info = TaskInfo { .. };
    if try_extract_task_wrapper(json, task_info) {
        let tev: ClientEvent = ClientEvent.TaskCreated { id: id, task: task_info };
        F(tev);
        return;
    }

    var scratch: u8[>..] = [];
    var call_res = mcp_types::CallToolResult { .. };
    let ok, _ = parse_call_tool_result(json, call_res, scratch);
    guard ok else {
        emit_wire_err(id, mcp_wire::RpcErrorCode.InvalidParams, "invalid tools/call") { e => F(e); };
        return;
    }
    let ev: ClientEvent = ClientEvent.CallToolOk {
        res: CallToolEvent { id: id, result: call_res, raw_json: json },
    };
    F(ev);
}

// --- Resources, Templates, Prompts, Completions parsers ----------------------

struct ResItemSpan {
    info:  ResourceInfo = ResourceInfo { .. },
    title: StrRef       = StrRef { .. },
    desc:  StrRef       = StrRef { .. },
    mime:  StrRef       = StrRef { .. },
}

fn parse_resource_item(r: json::Reader&, scratch: u8[>..]&) -> ResItemSpan {
    var sp = ResItemSpan { .. };
    guard r.peek() == '{' else { r.skip(); return sp; }
    r.each_member() { raw_k =>
        var kbuf: u8[..64] = [];
        let k = decode_key(raw_k, kbuf);
        if k == "uri" { read_bounded_into(r, sp.info.uri); }
        else if k == "name" { read_bounded_into(r, sp.info.name); }
        else if k == "title" { read_str_into_ref(r, scratch, sp.title); }
        else if k == "description" { read_str_into_ref(r, scratch, sp.desc); }
        else if k == "mimeType" { read_str_into_ref(r, scratch, sp.mime); }
        else if k == "size" {
            let sz, ok = read_int_ok(r);
            if ok { sp.info.has_size = true; sp.info.size = sz; }
        } else {
            r.skip();
        }
    };
    return sp;
}

fn handle_list_resources_resp<F: fn(ClientEvent)>(id: mcp_wire::RpcId, json: const u8[:]) {
    var r = json::reader(json);
    var scratch: u8[>..]          = [];
    var spans:   ResItemSpan[>..] = [];
    var has_next = false;
    var next_cur: u8[..32] = [];

    if r.peek() == '{' {
        r.each_member() { raw_k =>
            var kbuf: u8[..64] = [];
            let k = decode_key(raw_k, kbuf);
            if k == "resources" && r.peek() == '[' {
                r.each_element() { spans.push(parse_resource_item(r, scratch)); };
            } else if k == "nextCursor" {
                has_next = read_bounded_into(r, next_cur);
            } else {
                r.skip();
            }
        };
    }

    guard r.finish() else {
        emit_wire_err(id, mcp_wire::RpcErrorCode.InvalidParams, "invalid resources/list") { e => F(e); };
        return;
    }

    var resources_vec: ResourceInfo[>..] = [];
    for &sp in spans {
        var info = sp.info;
        info.title = resolve_ref(sp.title, json, scratch[..]);
        info.description = resolve_ref(sp.desc, json, scratch[..]);
        info.mime_type = resolve_ref(sp.mime, json, scratch[..]);
        resources_vec.push(info);
    }
    let res = ListResourcesResult {
        id:              id,
        has_next_cursor: has_next,
        next_cursor:     next_cur,
        resources:       resources_vec[..],
    };
    let ev: ClientEvent = ClientEvent.ListResourcesOk { res: res };
    F(ev);
}

struct ResContentSpan {
    uri:     StrRef = StrRef { .. },
    mime:    StrRef = StrRef { .. },
    body:    StrRef = StrRef { .. },
    is_blob: bool   = false,
}

fn parse_res_content_item(r: json::Reader&, scratch: u8[>..]&) -> ResContentSpan {
    var sp = ResContentSpan { .. };
    guard r.peek() == '{' else { r.skip(); return sp; }
    r.each_member() { raw_k =>
        var kbuf: u8[..64] = [];
        let k = decode_key(raw_k, kbuf);
        if k == "uri" { read_str_into_ref(r, scratch, sp.uri); }
        else if k == "mimeType" { read_str_into_ref(r, scratch, sp.mime); }
        else if k == "text" { sp.is_blob = false; read_str_into_ref(r, scratch, sp.body); }
        else if k == "blob" { sp.is_blob = true; read_str_into_ref(r, scratch, sp.body); }
        else { r.skip(); }
    };
    return sp;
}

fn handle_read_resource_resp<F: fn(ClientEvent)>(id: mcp_wire::RpcId, json: const u8[:]) {
    var r = json::reader(json);
    var scratch: u8[>..]             = [];
    var spans:   ResContentSpan[>..] = [];

    if r.peek() == '{' {
        r.each_member() { raw_k =>
            var kbuf: u8[..64] = [];
            if decode_key(raw_k, kbuf) == "contents" && r.peek() == '[' {
                r.each_element() { spans.push(parse_res_content_item(r, scratch)); };
            } else {
                r.skip();
            }
        };
    }

    guard r.finish() else {
        emit_wire_err(id, mcp_wire::RpcErrorCode.InvalidParams, "invalid resources/read") { e => F(e); };
        return;
    }

    var contents_vec: mcp_types::ResourceContent[>..] = [];
    for &sp in spans {
        let uri = resolve_ref(sp.uri, json, scratch[..]);
        let mime = resolve_ref(sp.mime, json, scratch[..]);
        let body = resolve_ref(sp.body, json, scratch[..]);
        if sp.is_blob {
            contents_vec.push(mcp_types::blob_resource_content(uri, mime, body));
        } else {
            contents_vec.push(mcp_types::text_resource_content(uri, mime, body));
        }
    }
    let res = ReadResourceResult { id: id, contents: contents_vec[..] };
    let ev: ClientEvent = ClientEvent.ReadResourceOk { res: res };
    F(ev);
}

struct TmplItemSpan {
    info:  ResourceTemplateInfo = ResourceTemplateInfo { .. },
    title: StrRef               = StrRef { .. },
    desc:  StrRef               = StrRef { .. },
    mime:  StrRef               = StrRef { .. },
}

fn parse_template_item(r: json::Reader&, scratch: u8[>..]&) -> TmplItemSpan {
    var sp = TmplItemSpan { .. };
    guard r.peek() == '{' else { r.skip(); return sp; }
    r.each_member() { raw_k =>
        var kbuf: u8[..64] = [];
        let k = decode_key(raw_k, kbuf);
        if k == "uriTemplate" { read_bounded_into(r, sp.info.uri_template); }
        else if k == "name" { read_bounded_into(r, sp.info.name); }
        else if k == "title" { read_str_into_ref(r, scratch, sp.title); }
        else if k == "description" { read_str_into_ref(r, scratch, sp.desc); }
        else if k == "mimeType" { read_str_into_ref(r, scratch, sp.mime); }
        else { r.skip(); }
    };
    return sp;
}

fn handle_list_templates_resp<F: fn(ClientEvent)>(id: mcp_wire::RpcId, json: const u8[:]) {
    var r = json::reader(json);
    var scratch: u8[>..]           = [];
    var spans:   TmplItemSpan[>..] = [];
    var has_next = false;
    var next_cur: u8[..32] = [];

    if r.peek() == '{' {
        r.each_member() { raw_k =>
            var kbuf: u8[..64] = [];
            let k = decode_key(raw_k, kbuf);
            if k == "resourceTemplates" && r.peek() == '[' {
                r.each_element() { spans.push(parse_template_item(r, scratch)); };
            } else if k == "nextCursor" {
                has_next = read_bounded_into(r, next_cur);
            } else {
                r.skip();
            }
        };
    }

    guard r.finish() else {
        emit_wire_err(
            id,
            mcp_wire::RpcErrorCode.InvalidParams,
            "invalid resources/templates/list",
        ) { e => F(e); };
        return;
    }

    var tmpls_vec: ResourceTemplateInfo[>..] = [];
    for &sp in spans {
        var info = sp.info;
        info.title = resolve_ref(sp.title, json, scratch[..]);
        info.description = resolve_ref(sp.desc, json, scratch[..]);
        info.mime_type = resolve_ref(sp.mime, json, scratch[..]);
        tmpls_vec.push(info);
    }
    let res = ListResourceTemplatesResult {
        id:              id,
        has_next_cursor: has_next,
        next_cursor:     next_cur,
        templates:       tmpls_vec[..],
    };
    let ev: ClientEvent = ClientEvent.ListResourceTemplatesOk { res: res };
    F(ev);
}

struct PromptArgSpan {
    name:     u8[..128] = [],
    title:    StrRef    = StrRef { .. },
    desc:     StrRef    = StrRef { .. },
    required: bool      = false,
}

struct PromptItemSpan {
    name:  u8[..128]           = [],
    title: StrRef              = StrRef { .. },
    desc:  StrRef              = StrRef { .. },
    args:  PromptArgSpan[..16] = [],
}

fn parse_prompt_arg(r: json::Reader&, scratch: u8[>..]&) -> PromptArgSpan {
    var sp = PromptArgSpan { .. };
    guard r.peek() == '{' else { r.skip(); return sp; }
    r.each_member() { raw_k =>
        var kbuf: u8[..64] = [];
        let k = decode_key(raw_k, kbuf);
        if k == "name" { read_bounded_into(r, sp.name); }
        else if k == "title" { read_str_into_ref(r, scratch, sp.title); }
        else if k == "description" { read_str_into_ref(r, scratch, sp.desc); }
        else if k == "required" {
            let v, ok = read_bool_ok(r);
            if ok { sp.required = v; }
        } else {
            r.skip();
        }
    };
    return sp;
}

fn parse_prompt_item(r: json::Reader&, scratch: u8[>..]&) -> PromptItemSpan {
    var sp = PromptItemSpan { .. };
    guard r.peek() == '{' else { r.skip(); return sp; }
    r.each_member() { raw_k =>
        var kbuf: u8[..64] = [];
        let k = decode_key(raw_k, kbuf);
        if k == "name" { read_bounded_into(r, sp.name); }
        else if k == "title" { read_str_into_ref(r, scratch, sp.title); }
        else if k == "description" { read_str_into_ref(r, scratch, sp.desc); }
        else if k == "arguments" && r.peek() == '[' {
            r.each_element() {
                if sp.args.len < mcp_types::MAX_PROMPT_ARGS {
                    sp.args.push(parse_prompt_arg(r, scratch));
                } else {
                    r.skip();
                }
            };
        } else {
            r.skip();
        }
    };
    return sp;
}

fn resolve_prompt_item(sp: const PromptItemSpan&, json: const u8[:], scratch: const u8[:]) -> PromptInfo {
    var info = PromptInfo {
        name:        sp.name,
        title:       resolve_ref(sp.title, json, scratch),
        description: resolve_ref(sp.desc, json, scratch),
        ..
    };
    for &a in sp.args {
        info.args.push(mcp_types::PromptArg {
            name:        a.name,
            title:       resolve_ref(a.title, json, scratch),
            description: resolve_ref(a.desc, json, scratch),
            required:    a.required,
        });
    }
    return info;
}

fn handle_list_prompts_resp<F: fn(ClientEvent)>(id: mcp_wire::RpcId, json: const u8[:]) {
    var r = json::reader(json);
    var scratch: u8[>..]             = [];
    var spans:   PromptItemSpan[>..] = [];
    var has_next = false;
    var next_cur: u8[..32] = [];

    if r.peek() == '{' {
        r.each_member() { raw_k =>
            var kbuf: u8[..64] = [];
            let k = decode_key(raw_k, kbuf);
            if k == "prompts" && r.peek() == '[' {
                r.each_element() { spans.push(parse_prompt_item(r, scratch)); };
            } else if k == "nextCursor" {
                has_next = read_bounded_into(r, next_cur);
            } else {
                r.skip();
            }
        };
    }

    guard r.finish() else {
        emit_wire_err(id, mcp_wire::RpcErrorCode.InvalidParams, "invalid prompts/list") { e => F(e); };
        return;
    }

    var prompts_vec: PromptInfo[>..] = [];
    for &sp in spans {
        prompts_vec.push(resolve_prompt_item(sp, json, scratch[..]));
    }
    let res = ListPromptsResult {
        id:              id,
        has_next_cursor: has_next,
        next_cursor:     next_cur,
        prompts:         prompts_vec[..],
    };
    let ev: ClientEvent = ClientEvent.ListPromptsOk { res: res };
    F(ev);
}

struct PromptMsgSpan {
    role:    mcp_types::Role  = mcp_types::Role.User,
    content: ContentBlockSpan = ContentBlockSpan { .. },
}

fn parse_prompt_msg(r: json::Reader&, scratch: u8[>..]&) -> PromptMsgSpan {
    var sp = PromptMsgSpan { .. };
    guard r.peek() == '{' else { r.skip(); return sp; }
    r.each_member() { raw_k =>
        var kbuf: u8[..64] = [];
        let k = decode_key(raw_k, kbuf);
        if k == "role" {
            var rbuf: u8[..32] = [];
            if read_bounded_into(r, rbuf) {
                let role, ok = mcp_types::parse_role(rbuf[..]);
                if ok { sp.role = role; }
            }
        } else if k == "content" {
            let cblk, ok_c = parse_content_span(r, scratch); if ok_c { sp.content = cblk; };
        } else {
            r.skip();
        }
    };
    return sp;
}

fn handle_get_prompt_resp<F: fn(ClientEvent)>(id: mcp_wire::RpcId, json: const u8[:]) {
    var r = json::reader(json);
    var scratch: u8[>..] = [];
    var desc_sr = StrRef { .. };
    var msg_spans: PromptMsgSpan[>..] = [];

    if r.peek() == '{' {
        r.each_member() { raw_k =>
            var kbuf: u8[..64] = [];
            let k = decode_key(raw_k, kbuf);
            if k == "description" { read_str_into_ref(r, scratch, desc_sr); }
            else if k == "messages" && r.peek() == '[' {
                r.each_element() { msg_spans.push(parse_prompt_msg(r, scratch)); };
            } else {
                r.skip();
            }
        };
    }

    guard r.finish() else {
        emit_wire_err(id, mcp_wire::RpcErrorCode.InvalidParams, "invalid prompts/get") { e => F(e); };
        return;
    }

    var msgs_vec: mcp_types::PromptMessage[>..] = [];
    for &ms in msg_spans {
        msgs_vec.push(mcp_types::PromptMessage {
            role:    ms.role,
            content: resolve_content_block(copy(ms.content), json, scratch[..]),
        });
    }
    let res = GetPromptResult {
        id:          id,
        description: resolve_ref(desc_sr, json, scratch[..]),
        messages:    msgs_vec[..],
    };
    let ev: ClientEvent = ClientEvent.GetPromptOk { res: res };
    F(ev);
}

fn parse_completion_values(r: json::Reader&, scratch: u8[>..]&, val_refs: StrRef[..100]&) {
    guard r.peek() == '[' else { r.skip(); return; }
    r.each_element() {
        if val_refs.len < mcp_types::MAX_COMPLETION_VALUES {
            let sr, ok = read_str_ref(r, scratch);
            if ok { val_refs.push(sr); }
        } else {
            r.skip();
        }
    };
}

fn apply_completion_member(
    r:         json::Reader&,
    scratch:   u8[>..]&,
    k:         const u8[:],
    val_refs:  StrRef[..100]&,
    has_total: bool&,
    total:     i64&,
    has_more:  bool&,
) {
    if k == "values" { parse_completion_values(r, scratch, val_refs); return; }
    if k == "total" {
        let v, ok = read_int_ok(r);
        if ok { has_total = true; total = v; }
        return;
    }
    if k == "hasMore" {
        let v, ok = read_bool_ok(r);
        if ok { has_more = v; }
        return;
    }
    r.skip();
}

fn parse_completion_obj(
    r:         json::Reader&,
    scratch:   u8[>..]&,
    val_refs:  StrRef[..100]&,
    has_total: bool&,
    total:     i64&,
    has_more:  bool&,
) {
    guard r.peek() == '{' else { r.skip(); return; }
    r.each_member() { raw_k =>
        var kbuf: u8[..64] = [];
        apply_completion_member(r, scratch, decode_key(raw_k, kbuf), val_refs, has_total, total, has_more);
    };
}

fn handle_complete_resp<F: fn(ClientEvent)>(id: mcp_wire::RpcId, json: const u8[:]) {
    var r = json::reader(json);
    var scratch:  u8[>..]       = [];
    var val_refs: StrRef[..100] = [];
    var has_total = false;
    var total: i64 = 0;
    var has_more = false;

    if r.peek() == '{' {
        r.each_member() { raw_k =>
            var kbuf: u8[..64] = [];
            if decode_key(raw_k, kbuf) == "completion" {
                parse_completion_obj(r, scratch, val_refs, has_total, total, has_more);
            } else {
                r.skip();
            }
        };
    }

    guard r.finish() else {
        emit_wire_err(id, mcp_wire::RpcErrorCode.InvalidParams, "invalid completion/complete") { e => F(e); };
        return;
    }

    var comp = mcp_types::CompletionResult { has_total: has_total, total: total, has_more: has_more, .. };
    for &sr in val_refs {
        comp.values.push(resolve_ref(copy(sr), json, scratch[..]));
    }
    let ev: ClientEvent = ClientEvent.CompleteOk { res: CompleteResultEvent { id: id, completion: comp } };
    F(ev);
}

// --- Tasks response parsers --------------------------------------------------

fn handle_list_tasks_resp<F: fn(ClientEvent)>(id: mcp_wire::RpcId, json: const u8[:]) {
    var r = json::reader(json);
    var has_next = false;
    var next_cur:  u8[..32]      = [];
    var tasks_vec: TaskInfo[>..] = [];

    if r.peek() == '{' {
        r.each_member() { raw_k =>
            var kbuf: u8[..64] = [];
            let k = decode_key(raw_k, kbuf);
            if k == "tasks" && r.peek() == '[' {
                r.each_element() {
                    let info, ok_t = parse_task_obj(r);
                    if ok_t { tasks_vec.push(info); }
                };
            } else if k == "nextCursor" {
                has_next = read_bounded_into(r, next_cur);
            } else {
                r.skip();
            }
        };
    }

    guard r.finish() else {
        emit_wire_err(id, mcp_wire::RpcErrorCode.InvalidParams, "invalid tasks/list") { e => F(e); };
        return;
    }

    let res = ListTasksResult {
        id:              id,
        has_next_cursor: has_next,
        next_cursor:     next_cur,
        tasks:           tasks_vec[..],
    };
    let ev: ClientEvent = ClientEvent.ListTasksOk { res: res };
    F(ev);
}

fn parse_single_task_resp(json: const u8[:]) -> TaskInfo, bool {
    var wrapped = TaskInfo { .. };
    if try_extract_task_wrapper(json, wrapped) {
        return wrapped, true;
    }
    var r = json::reader(json);
    let info, ok = parse_task_obj(r);
    guard ok && r.finish() else { return TaskInfo { .. }, false; }
    return info, true;
}

fn handle_task_result_resp<F: fn(ClientEvent)>(id: mcp_wire::RpcId, json: const u8[:]) {
    var scratch: u8[>..] = [];
    var tool_res = mcp_types::CallToolResult { .. };
    let ok, saw = parse_call_tool_result(json, tool_res, scratch);
    let ev: ClientEvent = ClientEvent.TaskResultOk {
        res: TaskResultEvent {
            id:              id,
            raw_json:        json,
            has_tool_result: ok && saw,
            tool_result:     tool_res,
        },
    };
    F(ev);
}

// --- Response & Error dispatch -----------------------------------------------

fn dispatch_response_kind<F: fn(ClientEvent)>(
    c:    Client&,
    pc:   PendingCall,
    json: const u8[:],
) {
    match pc.kind {
        Initialize => { handle_initialize_resp(c, pc.id, json) { ev => F(ev); }; },
        Ping => { let ev: ClientEvent = ClientEvent.Pong { id: pc.id }; F(ev); },
        ListTools => { handle_list_tools_resp(pc.id, json) { ev => F(ev); }; },
        CallTool => { handle_call_tool_resp(pc.id, json) { ev => F(ev); }; },
        ListResources => { handle_list_resources_resp(pc.id, json) { ev => F(ev); }; },
        ReadResource => { handle_read_resource_resp(pc.id, json) { ev => F(ev); }; },
        ListResourceTemplates => { handle_list_templates_resp(pc.id, json) { ev => F(ev); }; },
        Subscribe => { let ev: ClientEvent = ClientEvent.SubscribeOk { id: pc.id }; F(ev); },
        Unsubscribe => { let ev: ClientEvent = ClientEvent.UnsubscribeOk { id: pc.id }; F(ev); },
        ListPrompts => { handle_list_prompts_resp(pc.id, json) { ev => F(ev); }; },
        GetPrompt => { handle_get_prompt_resp(pc.id, json) { ev => F(ev); }; },
        Complete => { handle_complete_resp(pc.id, json) { ev => F(ev); }; },
        SetLogLevel => { let ev: ClientEvent = ClientEvent.SetLogLevelOk { id: pc.id }; F(ev); },
        ListTasks => { handle_list_tasks_resp(pc.id, json) { ev => F(ev); }; },
        GetTask => {
            let info, ok = parse_single_task_resp(json);
            if ok {
                let ev: ClientEvent = ClientEvent.GetTaskOk { id: pc.id, task: info };
                F(ev);
            } else {
                emit_wire_err(pc.id, mcp_wire::RpcErrorCode.InvalidParams, "invalid tasks/get") { e => F(e); };
            }
        },
        TaskResult => { handle_task_result_resp(pc.id, json) { ev => F(ev); }; },
        CancelTask => {
            let info, ok = parse_single_task_resp(json);
            if ok {
                let ev: ClientEvent = ClientEvent.CancelTaskOk { id: pc.id, task: info };
                F(ev);
            } else {
                emit_wire_err(pc.id, mcp_wire::RpcErrorCode.InvalidParams, "invalid tasks/cancel") { e => F(e); };
            }
        },
    }
}

fn dispatch_error_response<F: fn(ClientEvent)>(
    c:    Client&,
    id:   mcp_wire::RpcId,
    code: i64,
    msg:  const u8[:],
    data: const u8[:],
) {
    let pc, found = take_pending(c, id);
    if found && pc.kind == CallKind.Initialize && c.state == mcp_types::ClientLifecycleState.Initializing {
        c.state = mcp_types::ClientLifecycleState.Uninitialized;
    }
    var scratch: u8[>..] = [];
    if has_backslash(msg) {
        let dec, ok = json::decode_string(msg, 0, msg.len, scratch);
        if ok {
            let ev: ClientEvent = ClientEvent.RpcError {
                err: RpcErrorEvent {
                    id:      id,
                    matched: found,
                    kind:    pc.kind,
                    code:    code,
                    message: dec,
                    data:    data,
                },
            };
            F(ev);
            return;
        }
    }
    let ev: ClientEvent = ClientEvent.RpcError {
        err: RpcErrorEvent {
            id:      id,
            matched: found,
            kind:    pc.kind,
            code:    code,
            message: msg,
            data:    data,
        },
    };
    F(ev);
}

// --- Server Notification parsers ---------------------------------------------

fn apply_progress_member(
    r:       json::Reader&,
    scratch: u8[>..]&,
    k:       const u8[:],
    notif:   mcp_types::ProgressNotification&,
    msg_sr:  StrRef&,
) {
    if k == "progressToken" { read_progress_token_into(r, notif.token); return; }
    if k == "progress" {
        let v, ok = read_num_ok(r);
        if ok { notif.progress = v; }
        return;
    }
    if k == "total" {
        let v, ok = read_num_ok(r);
        if ok { notif.has_total = true; notif.total = v; }
        return;
    }
    if k == "message" { read_str_into_ref(r, scratch, msg_sr); return; }
    r.skip();
}

fn handle_progress_notif<F: fn(ClientEvent)>(params: const u8[:]) {
    var r = json::reader(params);
    var scratch: u8[>..] = [];
    var notif = mcp_types::ProgressNotification { .. };
    var msg_sr = StrRef { .. };

    if r.peek() == '{' {
        r.each_member() { raw_k =>
            var kbuf: u8[..64] = [];
            apply_progress_member(r, scratch, decode_key(raw_k, kbuf), notif, msg_sr);
        };
    }

    guard r.finish() else { return; }
    notif.message = resolve_ref(msg_sr, params, scratch[..]);
    let ev: ClientEvent = ClientEvent.Progress { notif: notif };
    F(ev);
}

fn apply_log_member(
    r:         json::Reader&,
    scratch:   u8[>..]&,
    k:         const u8[:],
    ev:        LogMessageEvent&,
    logger_sr: StrRef&,
) {
    if k == "level" {
        var lbuf: u8[..32] = [];
        if read_bounded_into(r, lbuf) {
            let lvl, ok = mcp_types::parse_log_level(lbuf[..]);
            if ok { ev.level = lvl; }
        }
        return;
    }
    if k == "logger" { read_str_into_ref(r, scratch, logger_sr); return; }
    if k == "data" { ev.data_json = read_raw_value(r); return; }
    r.skip();
}

fn handle_log_notif<F: fn(ClientEvent)>(params: const u8[:]) {
    var r = json::reader(params);
    var scratch: u8[>..] = [];
    var ev = LogMessageEvent { .. };
    var logger_sr = StrRef { .. };

    if r.peek() == '{' {
        r.each_member() { raw_k =>
            var kbuf: u8[..64] = [];
            apply_log_member(r, scratch, decode_key(raw_k, kbuf), ev, logger_sr);
        };
    }

    guard r.finish() else { return; }
    ev.logger = resolve_ref(logger_sr, params, scratch[..]);
    let out_ev: ClientEvent = ClientEvent.LogMessage { notif: ev };
    F(out_ev);
}

fn handle_resource_updated_notif<F: fn(ClientEvent)>(params: const u8[:]) {
    var r = json::reader(params);
    var scratch: u8[>..] = [];
    var uri_sr = StrRef { .. };

    if r.peek() == '{' {
        r.each_member() { raw_k =>
            var kbuf: u8[..64] = [];
            if decode_key(raw_k, kbuf) == "uri" {
                read_str_into_ref(r, scratch, uri_sr);
            } else {
                r.skip();
            }
        };
    }

    guard r.finish() else { return; }
    let ev: ClientEvent = ClientEvent.ResourceUpdated { uri: resolve_ref(uri_sr, params, scratch[..]) };
    F(ev);
}

fn handle_cancelled_notif<F: fn(ClientEvent)>(params: const u8[:]) {
    var r = json::reader(params);
    var scratch: u8[>..] = [];
    var ev = CancelledEvent { .. };
    var reason_sr = StrRef { .. };

    if r.peek() == '{' {
        r.each_member() { raw_k =>
            var kbuf: u8[..64] = [];
            let k = decode_key(raw_k, kbuf);
            if k == "requestId" { read_rpc_id_into(r, ev.request_id); }
            else if k == "reason" { read_str_into_ref(r, scratch, reason_sr); }
            else { r.skip(); }
        };
    }

    guard r.finish() else { return; }
    ev.reason = resolve_ref(reason_sr, params, scratch[..]);
    let out_ev: ClientEvent = ClientEvent.Cancelled { notif: ev };
    F(out_ev);
}

fn dispatch_notification<F: fn(ClientEvent)>(method: u8[..64], params: const u8[:]) {
    let m = method[..];
    if m == "notifications/progress" { handle_progress_notif(params) { ev => F(ev); }; return; }
    if m == "notifications/message" { handle_log_notif(params) { ev => F(ev); }; return; }
    if m == "notifications/resources/updated" { handle_resource_updated_notif(params) { ev => F(ev); }; return; }
    if m == "notifications/tools/list_changed" {
        let ev: ClientEvent = ClientEvent.ToolsListChanged;
        F(ev);
        return;
    }
    if m == "notifications/resources/list_changed" {
        let ev: ClientEvent = ClientEvent.ResourcesListChanged;
        F(ev);
        return;
    }
    if m == "notifications/prompts/list_changed" {
        let ev: ClientEvent = ClientEvent.PromptsListChanged;
        F(ev);
        return;
    }
    if m == "notifications/tasks/status" {
        let info, ok = parse_single_task_resp(params);
        if ok {
            let ev: ClientEvent = ClientEvent.TaskStatus { task: info };
            F(ev);
        }
        return;
    }
    if m == "notifications/cancelled" { handle_cancelled_notif(params) { ev => F(ev); }; return; }
    let ev: ClientEvent = ClientEvent.UnknownNotification { method: method, params: params };
    F(ev);
}

// --- Server-initiated Request parsers ----------------------------------------

struct SamplingMsgSpan {
    role:    mcp_types::Role  = mcp_types::Role.User,
    content: ContentBlockSpan = ContentBlockSpan { .. },
}

struct SamplingToolSpan {
    name:              u8[..128]   = [],
    desc:              StrRef      = StrRef { .. },
    input_schema_json: const u8[:] = "",
}

struct SamplingSpans {
    req:        SamplingReqEvent       = SamplingReqEvent { .. },
    msgs:       SamplingMsgSpan[..16]  = [],
    hints:      StrRef[..8]            = [],
    stops:      StrRef[..8]            = [],
    tools:      SamplingToolSpan[..16] = [],
    sys_prompt: StrRef                 = StrRef { .. },
}

fn parse_sampling_msg(r: json::Reader&, scratch: u8[>..]&) -> SamplingMsgSpan {
    var sp = SamplingMsgSpan { .. };
    guard r.peek() == '{' else { r.skip(); return sp; }
    r.each_member() { raw_k =>
        var kbuf: u8[..64] = [];
        let k = decode_key(raw_k, kbuf);
        if k == "role" {
            var rbuf: u8[..32] = [];
            if read_bounded_into(r, rbuf) {
                let role, ok = mcp_types::parse_role(rbuf[..]);
                if ok { sp.role = role; }
            }
        } else if k == "content" {
            let cblk, ok_c = parse_content_span(r, scratch); if ok_c { sp.content = cblk; };
        } else {
            r.skip();
        }
    };
    return sp;
}

fn parse_sampling_tool(r: json::Reader&, scratch: u8[>..]&) -> SamplingToolSpan {
    var sp = SamplingToolSpan { .. };
    guard r.peek() == '{' else { r.skip(); return sp; }
    r.each_member() { raw_k =>
        var kbuf: u8[..64] = [];
        let k = decode_key(raw_k, kbuf);
        if k == "name" { read_bounded_into(r, sp.name); }
        else if k == "description" { read_str_into_ref(r, scratch, sp.desc); }
        else if k == "inputSchema" { sp.input_schema_json = read_raw_value(r); }
        else { r.skip(); }
    };
    return sp;
}

fn parse_model_hint_item(r: json::Reader&, scratch: u8[>..]&, hints: StrRef[..8]&) {
    guard r.peek() == '{' else { r.skip(); return; }
    r.each_member() { hk =>
        var hkb: u8[..64] = [];
        if decode_key(hk, hkb) == "name" && hints.len < mcp_types::MAX_SAMPLING_HINTS {
            let sr, ok = read_str_ref(r, scratch);
            if ok { hints.push(sr); }
        } else {
            r.skip();
        }
    };
}

fn parse_model_hints_arr(r: json::Reader&, scratch: u8[>..]&, hints: StrRef[..8]&) {
    guard r.peek() == '[' else { r.skip(); return; }
    r.each_element() { parse_model_hint_item(r, scratch, hints); };
}

fn apply_model_prefs_member(
    r:       json::Reader&,
    scratch: u8[>..]&,
    k:       const u8[:],
    sp:      SamplingSpans&,
) {
    if k == "hints" { parse_model_hints_arr(r, scratch, sp.hints); return; }
    if k == "costPriority" {
        let v, ok = read_num_ok(r);
        if ok { sp.req.has_cost_priority = true; sp.req.cost_priority = v; }
        return;
    }
    if k == "speedPriority" {
        let v, ok = read_num_ok(r);
        if ok { sp.req.has_speed_priority = true; sp.req.speed_priority = v; }
        return;
    }
    if k == "intelligencePriority" {
        let v, ok = read_num_ok(r);
        if ok { sp.req.has_intelligence_priority = true; sp.req.intelligence_priority = v; }
        return;
    }
    r.skip();
}

fn parse_model_prefs(r: json::Reader&, scratch: u8[>..]&, sp: SamplingSpans&) {
    guard r.peek() == '{' else { r.skip(); return; }
    r.each_member() { raw_k =>
        var kbuf: u8[..64] = [];
        apply_model_prefs_member(r, scratch, decode_key(raw_k, kbuf), sp);
    };
}

fn parse_tool_choice(r: json::Reader&, sp: SamplingSpans&) {
    guard r.peek() == '{' else { r.skip(); return; }
    sp.req.has_tool_choice = true;
    r.each_member() { raw_k =>
        var kbuf: u8[..64] = [];
        if decode_key(raw_k, kbuf) == "mode" {
            var mbuf: u8[..32] = [];
            if read_bounded_into(r, mbuf) {
                sp.req.tool_choice.has_mode = true;
                if mbuf[..] == "required" { sp.req.tool_choice.mode = mcp_types::ToolChoiceMode.Required; }
                else if mbuf[..] == "none" { sp.req.tool_choice.mode = mcp_types::ToolChoiceMode.None; }
                else { sp.req.tool_choice.mode = mcp_types::ToolChoiceMode.Auto; }
            }
        } else {
            r.skip();
        }
    };
}

fn parse_sampling_messages_arr(r: json::Reader&, scratch: u8[>..]&, sp: SamplingSpans&) {
    guard r.peek() == '[' else { r.skip(); return; }
    r.each_element() {
        if sp.msgs.len < mcp_types::MAX_SAMPLING_MESSAGES {
            sp.msgs.push(parse_sampling_msg(r, scratch));
        } else {
            r.skip();
        }
    };
}

fn parse_sampling_stops_arr(r: json::Reader&, scratch: u8[>..]&, sp: SamplingSpans&) {
    guard r.peek() == '[' else { r.skip(); return; }
    r.each_element() {
        if sp.stops.len < mcp_types::MAX_SAMPLING_STOPS {
            let sr, ok = read_str_ref(r, scratch);
            if ok { sp.stops.push(sr); }
        } else {
            r.skip();
        }
    };
}

fn parse_sampling_tools_arr(r: json::Reader&, scratch: u8[>..]&, sp: SamplingSpans&) {
    guard r.peek() == '[' else { r.skip(); return; }
    r.each_element() {
        if sp.tools.len < mcp_types::MAX_SAMPLING_TOOLS {
            sp.tools.push(parse_sampling_tool(r, scratch));
        } else {
            r.skip();
        }
    };
}

fn parse_include_context(r: json::Reader&, sp: SamplingSpans&) {
    var cbuf: u8[..32] = [];
    guard read_bounded_into(r, cbuf) else { return; }
    if cbuf[..] == "thisServer" { sp.req.include_context = mcp_types::IncludeContext.ThisServer; return; }
    if cbuf[..] == "allServers" { sp.req.include_context = mcp_types::IncludeContext.AllServers; return; }
    sp.req.include_context = mcp_types::IncludeContext.None;
}

fn apply_sampling_member(
    r:       json::Reader&,
    scratch: u8[>..]&,
    k:       const u8[:],
    sp:      SamplingSpans&,
) {
    if k == "messages" { parse_sampling_messages_arr(r, scratch, sp); return; }
    if k == "modelPreferences" { parse_model_prefs(r, scratch, sp); return; }
    if k == "systemPrompt" { read_str_into_ref(r, scratch, sp.sys_prompt); return; }
    if k == "includeContext" { parse_include_context(r, sp); return; }
    if k == "temperature" {
        let v, ok = read_num_ok(r);
        if ok { sp.req.has_temperature = true; sp.req.temperature = v; }
        return;
    }
    if k == "maxTokens" {
        let v, ok = read_int_ok(r);
        if ok { sp.req.max_tokens = v; }
        return;
    }
    if k == "stopSequences" { parse_sampling_stops_arr(r, scratch, sp); return; }
    if k == "tools" { parse_sampling_tools_arr(r, scratch, sp); return; }
    if k == "toolChoice" { parse_tool_choice(r, sp); return; }
    r.skip();
}

fn handle_sampling_req<F: fn(ClientEvent)>(
    id:     mcp_wire::RpcId,
    params: const u8[:],
    outbox: Outbox&,
) {
    var r = json::reader(params);
    var scratch: u8[>..] = [];
    var sp = SamplingSpans { .. };
    sp.req.id = id;

    if r.peek() == '{' {
        r.each_member() { raw_k =>
            var kbuf: u8[..64] = [];
            apply_sampling_member(r, scratch, decode_key(raw_k, kbuf), sp);
        };
    }

    guard r.finish() else {
        reply_error(outbox, id, mcp_wire::RpcErrorCode.InvalidParams, "invalid sampling/createMessage params");
        return;
    }

    let sc = scratch[..];
    sp.req.system_prompt = resolve_ref(sp.sys_prompt, params, sc);
    for &ms in sp.msgs {
        sp.req.messages.push(mcp_types::SamplingMessage {
            role:    ms.role,
            content: resolve_content_block(copy(ms.content), params, sc),
        });
    }
    for &h in sp.hints {
        sp.req.model_hints.push(mcp_types::ModelHint { name: resolve_ref(copy(h), params, sc) });
    }
    for &st in sp.stops {
        sp.req.stop_sequences.push(resolve_ref(copy(st), params, sc));
    }
    for &tl in sp.tools {
        sp.req.tools.push(SamplingToolView {
            name:              tl.name,
            description:       resolve_ref(tl.desc, params, sc),
            input_schema_json: tl.input_schema_json,
        });
    }
    let ev: ClientEvent = ClientEvent.SamplingRequest { req: sp.req };
    F(ev);
}

fn apply_elicitation_member(
    r:       json::Reader&,
    scratch: u8[>..]&,
    k:       const u8[:],
    req:     ElicitationReqEvent&,
    msg_sr:  StrRef&,
    url_sr:  StrRef&,
) {
    if k == "mode" {
        var mbuf: u8[..32] = [];
        if read_bounded_into(r, mbuf) {
            if mbuf[..] == "url" { req.mode = ElicitationMode.Url; }
            else { req.mode = ElicitationMode.Form; }
        }
        return;
    }
    if k == "message" { read_str_into_ref(r, scratch, msg_sr); return; }
    if k == "requestedSchema" { req.requested_schema_json = read_raw_value(r); return; }
    if k == "url" { read_str_into_ref(r, scratch, url_sr); return; }
    if k == "elicitationId" { read_bounded_into(r, req.elicitation_id); return; }
    r.skip();
}

fn handle_elicitation_req<F: fn(ClientEvent)>(
    id:     mcp_wire::RpcId,
    params: const u8[:],
    outbox: Outbox&,
) {
    var r = json::reader(params);
    var scratch: u8[>..] = [];
    var req = ElicitationReqEvent { id: id, .. };
    var msg_sr = StrRef { .. };
    var url_sr = StrRef { .. };

    if r.peek() == '{' {
        r.each_member() { raw_k =>
            var kbuf: u8[..64] = [];
            apply_elicitation_member(r, scratch, decode_key(raw_k, kbuf), req, msg_sr, url_sr);
        };
    }

    guard r.finish() else {
        reply_error(outbox, id, mcp_wire::RpcErrorCode.InvalidParams, "invalid elicitation/create params");
        return;
    }

    req.message = resolve_ref(msg_sr, params, scratch[..]);
    req.url = resolve_ref(url_sr, params, scratch[..]);
    let ev: ClientEvent = ClientEvent.ElicitationRequest { req: req };
    F(ev);
}

fn dispatch_server_request<F: fn(ClientEvent)>(
    c:      const Client&,
    id:     mcp_wire::RpcId,
    method: u8[..64],
    params: const u8[:],
    outbox: Outbox&,
) {
    let m = method[..];
    if m == "ping" {
        if c.config.auto_reply_ping { reply_ping(outbox, id); }
        let ev: ClientEvent = ClientEvent.ServerPing { id: id };
        F(ev);
        return;
    }
    if m == "roots/list" {
        let ev: ClientEvent = ClientEvent.RootsListRequest { id: id };
        F(ev);
        return;
    }
    if m == "sampling/createMessage" {
        handle_sampling_req(id, params, outbox) { ev => F(ev); };
        return;
    }
    if m == "elicitation/create" {
        handle_elicitation_req(id, params, outbox) { ev => F(ev); };
        return;
    }
    reply_error(outbox, id, mcp_wire::RpcErrorCode.MethodNotFound, "Method not found");
    let ev: ClientEvent = ClientEvent.UnknownRequest { id: id, method: method, params: params };
    F(ev);
}

// --- Top-level frame entry point ---------------------------------------------

fn dispatch_decoded_item<F: fn(ClientEvent)>(
    c:      Client&,
    item:   mcp_wire::DecodedItem,
    outbox: Outbox&,
) {
    match item {
        Err e => {
            emit_wire_err(e.id, e.code, e.reason) { ev => F(ev); };
        },
        Ok ok_item => {
            match ok_item.msg {
                Response resp => {
                    let pc, found = take_pending(c, resp.id);
                    if !found {
                        let ev: ClientEvent = ClientEvent.UnmatchedResponse { id: resp.id, result_json: resp.result };
                        F(ev);
                        return;
                    }
                    dispatch_response_kind(c, pc, resp.result) { ev => F(ev); };
                },
                ErrorResponse err => {
                    dispatch_error_response(c, err.id, err.code, err.message, err.data) { ev => F(ev); };
                },
                Notification notif => {
                    dispatch_notification(notif.method, notif.params) { ev => F(ev); };
                },
                Request req => {
                    dispatch_server_request(c, req.id, req.method, req.params, outbox) { ev => F(ev); };
                },
            }
        },
    }
}

// Decodes an incoming JSON-RPC single or batch frame and dispatches ClientEvents to F.
// Returns false if Client is Closed or packet decoding encountered a fatal wire error.
fn feed_frame<F: fn(ClientEvent)>(
    c:         Client&,
    raw_bytes: const u8[:],
    outbox:    Outbox&,
) -> bool {
    guard c.state != mcp_types::ClientLifecycleState.Closed else { return false; }

    let cfg = mcp_wire::WireConfig {
        max_message_bytes: c.config.max_message_bytes,
        max_json_depth:    c.config.max_json_depth,
        allow_batch:       mcp_types::supports_jsonrpc_batch(c.negotiated_version),
    };
    var pkt = mcp_wire::DecodedPacket { .. };
    let ok = mcp_wire::decode_packet(raw_bytes, cfg, pkt);
    guard ok else {
        emit_wire_err(mcp_wire::RpcId.Null, pkt.fatal_code, pkt.fatal_reason) { ev => F(ev); };
        return false;
    }

    for &item in pkt.items {
        dispatch_decoded_item(c, copy(item), outbox) { ev => F(ev); };
    }
    return true;
}
