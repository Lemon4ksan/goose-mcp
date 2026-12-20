// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Sans-IO JSON-RPC 2.0 frame dispatcher for mcp_server (`dispatch_frame<Stage, Pump, F>`).
namespace mcp_server;

import std;
import json;
import wire.error;
import wire.json_util;
import wire.jsonrpc;
import wire.codec;
import schema.emit;
import schema.validate;
import types.protocol;
import types.content;
import types.tools;
import types.resources;
import types.prompts;
import types.client_reqs;
import types.tasks;
import .uri_template;
import .pagination;
import .args;
import .stage;
import .tasks;
import .registry;
import .server;
import .result;

// --- ServerEvent definitions -------------------------------------------------

enum ServerEvent {
    ToolCall {
        handler_id: i32,
        name:       const u8[:],
        args:       ArgsReader,
        raw_params: const u8[:],
    },
    ResourceRead {
        handler_id:  i32,
        uri:         const u8[:],
        is_template: bool,
        params:      UriParams,
    },
    PromptGet {
        handler_id: i32,
        name:       const u8[:],
        args:       ArgsReader,
    },
    Complete {
        handler_id:   i32,
        target:       mcp_types::CompletionRef,
        arg_name:     const u8[:],
        arg_value:    const u8[:],
        context_args: ArgsReader,
    },
    TaskCancel { task_id: u8[..64] },
    Initialized {
        client_info:      mcp_types::Implementation,
        protocol_version: mcp_types::ProtocolVersion,
    },
    Cancelled { request_id: mcp_wire::RpcId, reason: const u8[:] },
}

// --- JSON scanning & key decoding helpers ------------------------------------

fn disp_read_span_offsets(r: json::Reader&) -> i64, i64, bool {
    mcp_wire::json_skip_ws(r);
    let s0 = r.pos;
    r.skip();
    guard r.error.len == 0 && s0 >= 0 && r.pos >= s0 && r.pos <= r.text.len else {
        return 0, 0, false;
    }
    return s0, r.pos, true;
}

fn disp_read_rpc_id(r: json::Reader&) -> mcp_wire::RpcId, bool {
    let c = mcp_wire::json_peek(r);
    if c == '"' {
        var scratch: u8[>..] = [];
        let s = mcp_wire::json_read_string(r, scratch);
        guard r.error.len == 0 else { return mcp_wire::RpcId.None, false; }
        return mcp_wire::id_str(s);
    }
    if c == '-' || (c >= '0' && c <= '9') {
        let v = mcp_wire::json_read_int(r);
        guard r.error.len == 0 else { return mcp_wire::RpcId.None, false; }
        return mcp_wire::RpcId.Int { v: v }, true;
    }
    r.skip();
    return mcp_wire::RpcId.None, false;
}

fn disp_read_progress_token(r: json::Reader&) -> mcp_types::ProgressToken {
    let c = mcp_wire::json_peek(r);
    if c == '"' {
        var scratch: u8[>..] = [];
        let s = mcp_wire::json_read_string(r, scratch);
        guard r.error.len == 0 && s.len <= 128 else { return mcp_types::ProgressToken.None; }
        var buf: u8[..128] = [];
        buf.append(s);
        return mcp_types::ProgressToken.Str { val: buf };
    }
    if c == '-' || (c >= '0' && c <= '9') {
        let v = mcp_wire::json_read_int(r);
        guard r.error.len == 0 else { return mcp_types::ProgressToken.None; }
        return mcp_types::ProgressToken.Int { val: v };
    }
    r.skip();
    return mcp_types::ProgressToken.None;
}

fn disp_read_meta_progress_token(r: json::Reader&) -> mcp_types::ProgressToken {
    guard mcp_wire::json_peek(r) == '{' else { r.skip(); return mcp_types::ProgressToken.None; }
    var tok = mcp_types::ProgressToken.None;
    mcp_wire::json_each_member(r) { raw_k =>
        var kb: u8[..32] = [];
        let k = mcp_wire::json_decode_key(raw_k, kb);
        if k == "progressToken" {
            tok = disp_read_progress_token(r);
        } else {
            r.skip();
        }
    };
    return tok;
}

fn apply_cursor_member(
    r:          json::Reader&,
    raw_k:      const u8[:],
    cursor:     u8[..32]&,
    has_cursor: bool&,
    valid:      bool&,
) {
    var kb: u8[..32] = [];
    guard mcp_wire::json_decode_key(raw_k, kb) == "cursor" else { r.skip(); return; }
    let c = mcp_wire::json_peek(r);
    if c == 'n' { r.skip(); return; }
    if c != '"' { r.skip(); valid = false; return; }
    var scratch: u8[>..] = [];
    let s = mcp_wire::json_read_string(r, scratch);
    if r.error.len == 0 && s.len <= 32 {
        cursor.clear();
        cursor.append(s);
        has_cursor = true;
    } else {
        valid = false;
    }
}

fn parse_cursor_param(params: const u8[:]) -> u8[..32], bool, bool {
    var cursor: u8[..32] = [];
    if params.len == 0 { return cursor, false, true; }
    var r = json::reader(params);
    guard mcp_wire::json_peek(r) == '{' else { return cursor, false, false; }
    var has_cursor = false;
    var valid = true;
    mcp_wire::json_each_member(r) { raw_k =>
        apply_cursor_member(r, raw_k, cursor, has_cursor, valid);
    };
    guard r.finish() && valid else { return cursor, false, false; }
    return cursor, has_cursor, true;
}

// --- Initialize parsing and result encoding ----------------------------------

fn parse_roots_cap(r: json::Reader&, caps: mcp_types::RootsCapability&) {
    caps.enabled = true;
    guard mcp_wire::json_peek(r) == '{' else { r.skip(); return; }
    mcp_wire::json_each_member(r) { raw_k =>
        var kb: u8[..32] = [];
        if mcp_wire::json_decode_key(raw_k, kb) == "listChanged" {
            caps.list_changed = r.read_bool();
        } else {
            r.skip();
        }
    };
}

fn parse_sampling_cap(r: json::Reader&, caps: mcp_types::SamplingCapability&) {
    caps.enabled = true;
    guard mcp_wire::json_peek(r) == '{' else { r.skip(); return; }
    mcp_wire::json_each_member(r) { raw_k =>
        var kb: u8[..32] = [];
        let k = mcp_wire::json_decode_key(raw_k, kb);
        if k == "tools" { r.skip(); caps.tools = true; }
        else if k == "context" { r.skip(); caps.context = true; }
        else { r.skip(); }
    };
}

fn parse_elicitation_cap(r: json::Reader&, caps: mcp_types::ElicitationCapability&) {
    caps.enabled = true;
    guard mcp_wire::json_peek(r) == '{' else { r.skip(); return; }
    mcp_wire::json_each_member(r) { raw_k =>
        var kb: u8[..32] = [];
        let k = mcp_wire::json_decode_key(raw_k, kb);
        if k == "form" { r.skip(); caps.form = true; }
        else if k == "url" { r.skip(); caps.url = true; }
        else { r.skip(); }
    };
}

fn parse_client_capabilities(r: json::Reader&, caps: mcp_types::ClientCapabilities&) {
    guard mcp_wire::json_peek(r) == '{' else { r.skip(); return; }
    mcp_wire::json_each_member(r) { raw_k =>
        var kb: u8[..32] = [];
        let k = mcp_wire::json_decode_key(raw_k, kb);
        if k == "roots" { parse_roots_cap(r, caps.roots); }
        else if k == "sampling" { parse_sampling_cap(r, caps.sampling); }
        else if k == "elicitation" { parse_elicitation_cap(r, caps.elicitation); }
        else if k == "tasks" { r.skip(); caps.tasks.enabled = true; }
        else { r.skip(); }
    };
}

struct ClientInfoOffsets {
    name_off:    i64 = 0,
    name_len:    i64 = 0,
    title_off:   i64 = 0,
    title_len:   i64 = 0,
    version_off: i64 = 0,
    version_len: i64 = 0,
    web_off:     i64 = 0,
    web_len:     i64 = 0,
}

fn apply_client_info_member(
    r:       json::Reader&,
    raw_k:   const u8[:],
    scratch: u8[>..]&,
    info:    ClientInfoOffsets&,
) {
    var kb: u8[..32] = [];
    let k = mcp_wire::json_decode_key(raw_k, kb);
    if k == "name" {
        let o, l, ok = mcp_wire::json_read_str_span(r, scratch);
        if ok { info.name_off = o; info.name_len = l; }
    } else if k == "title" {
        let o, l, ok = mcp_wire::json_read_str_span(r, scratch);
        if ok { info.title_off = o; info.title_len = l; }
    } else if k == "version" {
        let o, l, ok = mcp_wire::json_read_str_span(r, scratch);
        if ok { info.version_off = o; info.version_len = l; }
    } else if k == "websiteUrl" {
        let o, l, ok = mcp_wire::json_read_str_span(r, scratch);
        if ok { info.web_off = o; info.web_len = l; }
    } else {
        r.skip();
    }
}

fn parse_client_info(
    r:       json::Reader&,
    scratch: u8[>..]&,
    info:    ClientInfoOffsets&,
) {
    guard mcp_wire::json_peek(r) == '{' else { r.skip(); return; }
    mcp_wire::json_each_member(r) { raw_k =>
        apply_client_info_member(r, raw_k, scratch, info);
    };
}

fn store_client_info_str(s: const u8[:]) -> i64, i64 {
    guard s.len > 0 else { return 0, 0; }
    let off = server_client_info_arena.data.len;
    server_client_info_arena.data.append(s);
    return off, s.len;
}

fn slice_client_info_str(off: i64, len: i64) -> const u8[:] {
    let end = off + len;
    guard len > 0 && off >= 0 && end >= off && end <= server_client_info_arena.data.len else {
        return "";
    }
    return server_client_info_arena.data[off..end];
}

fn parse_initialize_params(
    srv:     Server&,
    params:  const u8[:],
    ver_out: u8[..32]&,
    caps:    mcp_types::ClientCapabilities&,
) -> bool {
    guard params.len > 0 else { return false; }
    var scratch: u8[>..] = [];
    var r = json::reader(params);
    guard mcp_wire::json_peek(r) == '{' else { return false; }

    var has_ver = false;
    var cinfo = ClientInfoOffsets { .. };

    mcp_wire::json_each_member(r) { raw_k =>
        var kb: u8[..32] = [];
        let k = mcp_wire::json_decode_key(raw_k, kb);
        if k == "protocolVersion" {
            var tmp: u8[>..] = [];
            let vs = mcp_wire::json_read_string(r, tmp);
            if r.error.len == 0 && vs.len > 0 && vs.len <= 32 {
                ver_out.clear();
                ver_out.append(vs);
                has_ver = true;
            }
        } else if k == "capabilities" {
            parse_client_capabilities(r, caps);
        } else if k == "clientInfo" {
            parse_client_info(r, scratch, cinfo);
        } else {
            r.skip();
        }
    };
    guard r.finish() && has_ver else { return false; }

    let cname = mcp_wire::json_span_slice(scratch[..], cinfo.name_off, cinfo.name_len);
    let ctitle = mcp_wire::json_span_slice(scratch[..], cinfo.title_off, cinfo.title_len);
    let cver = mcp_wire::json_span_slice(scratch[..], cinfo.version_off, cinfo.version_len);
    let cweb = mcp_wire::json_span_slice(scratch[..], cinfo.web_off, cinfo.web_len);

    let n_o, n_l = store_client_info_str(cname);
    let t_o, t_l = store_client_info_str(ctitle);
    let v_o, v_l = store_client_info_str(cver);
    let w_o, w_l = store_client_info_str(cweb);
    let slot = srv.client_info_slot as i64;
    if slot >= 0 && slot < server_client_info_arena.spans.len {
        let span_ref .= server_client_info_arena.spans[slot];
        span_ref = ClientInfoSpan {
            name_off:    n_o,
            name_len:    n_l,
            title_off:   t_o,
            title_len:   t_l,
            version_off: v_o,
            version_len: v_l,
            web_off:     w_o,
            web_len:     w_l,
        };
    }
    srv.client_info = mcp_types::Implementation {
        name:        slice_client_info_str(n_o, n_l),
        title:       slice_client_info_str(t_o, t_l),
        version:     slice_client_info_str(v_o, v_l),
        website_url: slice_client_info_str(w_o, w_l),
        ..
    };
    return true;
}

fn write_srv_cap_entry(first: bool&, out: u8[>..]&, body: const u8[:]) {
    if !first { out.push(','); }
    out.append(body);
    first = false;
}

fn write_server_capabilities_json(srv: const Server&, out: u8[>..]&) {
    out.append("\"capabilities\":{");
    var first = true;
    if reg_tool_count(srv.registry) > 0 {
        out.append("\"tools\":{\"listChanged\":");
        json::format_bool(out, srv.config.enable_list_changed);
        out.push('}');
        first = false;
    }
    if reg_resource_count(srv.registry) > 0 || reg_template_count(srv.registry) > 0 || srv.config.enable_subscriptions {
        if !first { out.push(','); }
        out.append("\"resources\":{\"subscribe\":");
        json::format_bool(out, srv.config.enable_subscriptions);
        out.append(",\"listChanged\":");
        json::format_bool(out, srv.config.enable_list_changed);
        out.push('}');
        first = false;
    }
    if reg_prompt_count(srv.registry) > 0 {
        if !first { out.push(','); }
        out.append("\"prompts\":{\"listChanged\":");
        json::format_bool(out, srv.config.enable_list_changed);
        out.push('}');
        first = false;
    }
    if srv.config.enable_logging { write_srv_cap_entry(first, out, "\"logging\":{}"); }
    if srv.config.enable_completions { write_srv_cap_entry(first, out, "\"completions\":{}"); }
    if srv.config.enable_tasks && mcp_types::supports_tasks(srv.negotiated_version) {
        write_srv_cap_entry(first, out, "\"tasks\":{\"list\":{},\"cancel\":{},\"requests\":{\"tools\":{\"call\":{}}}}");
    }
    out.push('}');
}

fn write_initialize_result_json(srv: const Server&, out: u8[>..]&) {
    out.append("{\"protocolVersion\":");
    mcp_wire::write_json_str(out, mcp_types::protocol_version_str(srv.negotiated_version));
    out.push(',');
    write_server_capabilities_json(srv, out);
    out.append(",\"serverInfo\":{\"name\":");
    mcp_wire::write_json_str(out, srv.config.name);
    if srv.config.title.len > 0 {
        out.append(",\"title\":");
        mcp_wire::write_json_str(out, srv.config.title);
    }
    out.append(",\"version\":");
    mcp_wire::write_json_str(out, srv.config.version);
    if srv.config.website_url.len > 0 {
        out.append(",\"websiteUrl\":");
        mcp_wire::write_json_str(out, srv.config.website_url);
    }
    out.push('}');
    if srv.config.instructions.len > 0 {
        out.append(",\"instructions\":");
        mcp_wire::write_json_str(out, srv.config.instructions);
    }
    out.push('}');
}

fn handle_initialize(
    srv:    Server&,
    id:     mcp_wire::RpcId,
    params: const u8[:],
    out:    u8[>..]&,
) {
    if !srv.config.stateless && srv.lifecycle != mcp_types::ServerLifecycleState.Uninitialized {
        mcp_wire::encode_error(out, id, mcp_wire::RpcErrorCode.InvalidRequest, "Server already initialized");
        return;
    }
    var raw_ver: u8[..32] = [];
    var caps = mcp_types::ClientCapabilities { .. };
    guard parse_initialize_params(srv, params, raw_ver, caps) else {
        mcp_wire::encode_error(out, id, mcp_wire::RpcErrorCode.InvalidParams, "Invalid initialize params");
        return;
    }
    srv.negotiated_version = mcp_types::negotiate_protocol_version(raw_ver[..], srv.config.stateless);
    srv.version_negotiated = true;
    srv.client_capabilities = caps;
    if !srv.config.stateless {
        srv.lifecycle = mcp_types::ServerLifecycleState.Initializing;
    }
    var res: u8[>..] = [];
    write_initialize_result_json(srv, res);
    mcp_wire::encode_result(out, id, res[..]);
}

// --- List endpoints (tools, resources, templates, prompts) -------------------

fn write_tool_annotations_json(ann: const StoredToolAnnotations&, out: u8[>..]&) {
    out.append(",\"annotations\":{");
    var first = true;
    let t = reg_str(ann.title);
    if t.len > 0 {
        mcp_wire::write_json_key(out, "title");
        mcp_wire::write_json_str(out, t);
        first = false;
    }
    if ann.has_read_only_hint {
        if !first { out.push(','); }
        out.append("\"readOnlyHint\":");
        json::format_bool(out, ann.read_only_hint);
        first = false;
    }
    if ann.has_destructive_hint {
        if !first { out.push(','); }
        out.append("\"destructiveHint\":");
        json::format_bool(out, ann.destructive_hint);
        first = false;
    }
    if ann.has_idempotent_hint {
        if !first { out.push(','); }
        out.append("\"idempotentHint\":");
        json::format_bool(out, ann.idempotent_hint);
        first = false;
    }
    if ann.has_open_world_hint {
        if !first { out.push(','); }
        out.append("\"openWorldHint\":");
        json::format_bool(out, ann.open_world_hint);
    }
    out.push('}');
}

fn write_tool_def_json(srv: const Server&, t: const ToolSlot&, out: u8[>..]&) {
    out.append("{\"name\":");
    mcp_wire::write_json_str(out, t.name[..]);
    let title = reg_str(t.title);
    if title.len > 0 {
        out.append(",\"title\":");
        mcp_wire::write_json_str(out, title);
    }
    let desc = reg_str(t.desc);
    if desc.len > 0 {
        out.append(",\"description\":");
        mcp_wire::write_json_str(out, desc);
    }
    out.append(",\"inputSchema\":");
    mcp_schema::emit_json(t.input_schema, out);
    if t.has_output_schema && mcp_types::supports_structured_output(srv.negotiated_version) {
        out.append(",\"outputSchema\":");
        mcp_schema::emit_json(t.output_schema, out);
    }
    if t.annotations.has_annotations {
        write_tool_annotations_json(t.annotations, out);
    }
    if mcp_types::supports_tasks(srv.negotiated_version) && t.task_support != mcp_types::TaskSupport.Forbidden {
        out.append(",\"execution\":{\"taskSupport\":");
        mcp_wire::write_json_str(out, mcp_types::task_support_str(t.task_support));
        out.push('}');
    }
    out.push('}');
}

fn handle_tools_list(
    srv:    const Server&,
    id:     mcp_wire::RpcId,
    params: const u8[:],
    out:    u8[>..]&,
) {
    let cursor, has_cursor, ok_p = parse_cursor_param(params);
    guard ok_p else {
        mcp_wire::encode_error(out, id, mcp_wire::RpcErrorCode.InvalidParams, "Invalid cursor parameter");
        return;
    }
    var indices: i64[>..] = [];
    collect_reg_tool_indices(srv.registry, indices);
    let page, st = compute_page(indices.len, srv.config.page_size, cursor[..], has_cursor);
    guard st == CursorStatus.Ok else {
        mcp_wire::encode_error(out, id, mcp_wire::RpcErrorCode.InvalidParams, "Invalid pagination cursor");
        return;
    }
    var res: u8[>..] = [];
    res.append("{\"tools\":[");
    var first = true;
    let lo = page.start;
    let hi = min(page.end, indices.len);
    if lo >= 0 && lo < hi && hi <= indices.len {
        for tidx in indices[lo..hi] {
            if tidx >= 0 && tidx < reg_arena.tools.len {
                if !first { res.push(','); }
                first = false;
                write_tool_def_json(srv, reg_arena.tools[tidx], res);
            }
        }
    }
    res.push(']');
    write_next_cursor_field(page, res);
    res.push('}');
    mcp_wire::encode_result(out, id, res[..]);
}

fn write_resource_def_json(rdef: const ResourceSlot&, out: u8[>..]&) {
    out.append("{\"uri\":");
    mcp_wire::write_json_str(out, rdef.uri[..]);
    out.append(",\"name\":");
    mcp_wire::write_json_str(out, rdef.name[..]);
    let title = reg_str(rdef.title);
    let desc = reg_str(rdef.desc);
    let mime = reg_str(rdef.mime_type);
    if title.len > 0 { out.append(",\"title\":"); mcp_wire::write_json_str(out, title); }
    if desc.len > 0 { out.append(",\"description\":"); mcp_wire::write_json_str(out, desc); }
    if mime.len > 0 { out.append(",\"mimeType\":"); mcp_wire::write_json_str(out, mime); }
    if rdef.has_size { out.append(",\"size\":"); json::format_int(out, rdef.size); }
    let has_ann, ann = load_annotations(rdef.annotations);
    write_annotations_field(has_ann, ann, out);
    out.push('}');
}

fn handle_resources_list(
    srv:    const Server&,
    id:     mcp_wire::RpcId,
    params: const u8[:],
    out:    u8[>..]&,
) {
    let cursor, has_cursor, ok_p = parse_cursor_param(params);
    guard ok_p else {
        mcp_wire::encode_error(out, id, mcp_wire::RpcErrorCode.InvalidParams, "Invalid cursor parameter");
        return;
    }
    var indices: i64[>..] = [];
    collect_reg_resource_indices(srv.registry, indices);
    let page, st = compute_page(indices.len, srv.config.page_size, cursor[..], has_cursor);
    guard st == CursorStatus.Ok else {
        mcp_wire::encode_error(out, id, mcp_wire::RpcErrorCode.InvalidParams, "Invalid pagination cursor");
        return;
    }
    var res: u8[>..] = [];
    res.append("{\"resources\":[");
    var first = true;
    let lo = page.start;
    let hi = min(page.end, indices.len);
    if lo >= 0 && lo < hi && hi <= indices.len {
        for ridx in indices[lo..hi] {
            if ridx >= 0 && ridx < reg_arena.resources.len {
                if !first { res.push(','); }
                first = false;
                write_resource_def_json(reg_arena.resources[ridx], res);
            }
        }
    }
    res.push(']');
    write_next_cursor_field(page, res);
    res.push('}');
    mcp_wire::encode_result(out, id, res[..]);
}

fn write_resource_template_def_json(tdef: const TemplateSlot&, out: u8[>..]&) {
    out.append("{\"uriTemplate\":");
    mcp_wire::write_json_str(out, tdef.uri_template[..]);
    out.append(",\"name\":");
    mcp_wire::write_json_str(out, tdef.name[..]);
    let title = reg_str(tdef.title);
    let desc = reg_str(tdef.desc);
    let mime = reg_str(tdef.mime_type);
    if title.len > 0 { out.append(",\"title\":"); mcp_wire::write_json_str(out, title); }
    if desc.len > 0 { out.append(",\"description\":"); mcp_wire::write_json_str(out, desc); }
    if mime.len > 0 { out.append(",\"mimeType\":"); mcp_wire::write_json_str(out, mime); }
    let has_ann, ann = load_annotations(tdef.annotations);
    write_annotations_field(has_ann, ann, out);
    out.push('}');
}

fn handle_resource_templates_list(
    srv:    const Server&,
    id:     mcp_wire::RpcId,
    params: const u8[:],
    out:    u8[>..]&,
) {
    let cursor, has_cursor, ok_p = parse_cursor_param(params);
    guard ok_p else {
        mcp_wire::encode_error(out, id, mcp_wire::RpcErrorCode.InvalidParams, "Invalid cursor parameter");
        return;
    }
    var indices: i64[>..] = [];
    collect_reg_template_indices(srv.registry, indices);
    let page, st = compute_page(
        indices.len,
        srv.config.page_size,
        cursor[..],
        has_cursor,
    );
    guard st == CursorStatus.Ok else {
        mcp_wire::encode_error(out, id, mcp_wire::RpcErrorCode.InvalidParams, "Invalid pagination cursor");
        return;
    }
    var res: u8[>..] = [];
    res.append("{\"resourceTemplates\":[");
    var first = true;
    let lo = page.start;
    let hi = min(page.end, indices.len);
    if lo >= 0 && lo < hi && hi <= indices.len {
        for tidx in indices[lo..hi] {
            if tidx >= 0 && tidx < reg_arena.templates.len {
                if !first { res.push(','); }
                first = false;
                write_resource_template_def_json(reg_arena.templates[tidx], res);
            }
        }
    }
    res.push(']');
    write_next_cursor_field(page, res);
    res.push('}');
    mcp_wire::encode_result(out, id, res[..]);
}

fn write_prompt_def_json(pdef: const PromptSlot&, out: u8[>..]&) {
    out.append("{\"name\":");
    mcp_wire::write_json_str(out, pdef.name[..]);
    let title = reg_str(pdef.title);
    let desc = reg_str(pdef.desc);
    if title.len > 0 { out.append(",\"title\":"); mcp_wire::write_json_str(out, title); }
    if desc.len > 0 { out.append(",\"description\":"); mcp_wire::write_json_str(out, desc); }
    if pdef.args.len > 0 {
        out.append(",\"arguments\":[");
        for &arg, j in pdef.args {
            if j > 0 { out.push(','); }
            out.append("{\"name\":");
            mcp_wire::write_json_str(out, arg.name[..]);
            let adesc = reg_str(arg.desc);
            if adesc.len > 0 {
                out.append(",\"description\":");
                mcp_wire::write_json_str(out, adesc);
            }
            out.append(",\"required\":");
            json::format_bool(out, arg.required);
            out.push('}');
        }
        out.push(']');
    }
    out.push('}');
}

fn handle_prompts_list(
    srv:    const Server&,
    id:     mcp_wire::RpcId,
    params: const u8[:],
    out:    u8[>..]&,
) {
    let cursor, has_cursor, ok_p = parse_cursor_param(params);
    guard ok_p else {
        mcp_wire::encode_error(out, id, mcp_wire::RpcErrorCode.InvalidParams, "Invalid cursor parameter");
        return;
    }
    var indices: i64[>..] = [];
    collect_reg_prompt_indices(srv.registry, indices);
    let page, st = compute_page(indices.len, srv.config.page_size, cursor[..], has_cursor);
    guard st == CursorStatus.Ok else {
        mcp_wire::encode_error(out, id, mcp_wire::RpcErrorCode.InvalidParams, "Invalid pagination cursor");
        return;
    }
    var res: u8[>..] = [];
    res.append("{\"prompts\":[");
    var first = true;
    let lo = page.start;
    let hi = min(page.end, indices.len);
    if lo >= 0 && lo < hi && hi <= indices.len {
        for pidx in indices[lo..hi] {
            if pidx >= 0 && pidx < reg_arena.prompts.len {
                if !first { res.push(','); }
                first = false;
                write_prompt_def_json(reg_arena.prompts[pidx], res);
            }
        }
    }
    res.push(']');
    write_next_cursor_field(page, res);
    res.push('}');
    mcp_wire::encode_result(out, id, res[..]);
}

// --- tools/call --------------------------------------------------------------

struct ToolCallParsed {
    name:           const u8[:]              = "",
    has_name:       bool                     = false,
    args_raw:       const u8[:]              = "{}",
    args_ok:        bool                     = true,
    has_task:       bool                     = false,
    task_params:    mcp_types::TaskParams    = mcp_types::TaskParams { .. },
    progress_token: mcp_types::ProgressToken = mcp_types::ProgressToken.None,
}

fn parse_task_meta(r: json::Reader&, tp: mcp_types::TaskParams&) -> bool {
    guard mcp_wire::json_peek(r) == '{' else { r.skip(); return false; }
    var ok = true;
    mcp_wire::json_each_member(r) { raw_k =>
        var kb: u8[..32] = [];
        if mcp_wire::json_decode_key(raw_k, kb) == "ttl" {
            if mcp_wire::json_peek(r) == 'n' {
                r.skip();
            } else {
                let v = mcp_wire::json_read_int(r);
                if r.error.len == 0 && v >= 0 {
                    tp.has_ttl = true;
                    tp.ttl_ms = v;
                } else {
                    ok = false;
                }
            }
        } else {
            r.skip();
        }
    };
    return ok && r.error.len == 0;
}

struct ToolCallScan {
    n_off:          i64                      = 0,
    n_len:          i64                      = 0,
    has_name:       bool                     = false,
    a_start:        i64                      = 0,
    a_end:          i64                      = 0,
    has_args:       bool                     = false,
    args_ok:        bool                     = true,
    has_task:       bool                     = false,
    task_params:    mcp_types::TaskParams    = mcp_types::TaskParams { .. },
    task_ok:        bool                     = true,
    progress_token: mcp_types::ProgressToken = mcp_types::ProgressToken.None,
}

fn apply_tool_call_member(
    r:       json::Reader&,
    raw_k:   const u8[:],
    scratch: u8[>..]&,
    sc:      ToolCallScan&,
) {
    var kb: u8[..32] = [];
    let k = mcp_wire::json_decode_key(raw_k, kb);
    if k == "name" {
        let o, l, ok = mcp_wire::json_read_str_span(r, scratch);
        if ok && l > 0 { sc.n_off = o; sc.n_len = l; sc.has_name = true; }
    } else if k == "arguments" {
        if mcp_wire::json_peek(r) == '{' {
            let s0, s1, ok_sp = disp_read_span_offsets(r);
            if ok_sp { sc.a_start = s0; sc.a_end = s1; sc.has_args = true; }
            else { sc.args_ok = false; }
        } else {
            r.skip();
            sc.args_ok = false;
        }
    } else if k == "task" {
        sc.has_task = true;
        sc.task_ok = parse_task_meta(r, sc.task_params);
    } else if k == "_meta" {
        sc.progress_token = disp_read_meta_progress_token(r);
    } else {
        r.skip();
    }
}

fn parse_tool_call_params(params: const u8[:], scratch: u8[>..]&) -> ToolCallParsed, bool {
    var out = ToolCallParsed { .. };
    guard params.len > 0 else { return out, false; }
    scratch.clear();
    var r = json::reader(params);
    guard mcp_wire::json_peek(r) == '{' else { return out, false; }
    var sc = ToolCallScan { .. };
    mcp_wire::json_each_member(r) { raw_k =>
        apply_tool_call_member(r, raw_k, scratch, sc);
    };
    guard r.finish() && sc.has_name && sc.args_ok && sc.task_ok else { return out, false; }
    out.name = mcp_wire::json_span_slice(scratch[..], sc.n_off, sc.n_len);
    out.has_name = true;
    out.has_task = sc.has_task;
    out.task_params = sc.task_params;
    out.progress_token = sc.progress_token;
    let a0 = sc.a_start;
    let a1 = sc.a_end;
    if sc.has_args {
        if a0 >= 0 && a1 >= a0 && a1 <= params.len {
            out.args_raw = params[a0..a1];
        }
    }
    return out, true;
}

fn serialize_call_tool_result<Pump>(
    srv: const Server&,
    ctx: const RequestCtx<Pump>&,
    out: u8[>..]&,
) {
    out.append("{\"content\":[");
    out.append(ctx.blocks_json[..]);
    out.push(']');
    if ctx.has_structured && mcp_types::supports_structured_output(srv.negotiated_version) {
        out.append(",\"structuredContent\":");
        out.append(ctx.structured_json[..]);
    }
    if ctx.is_tool_error {
        out.append(",\"isError\":true");
    }
    out.push('}');
}

fn encode_tool_error_result(out: u8[>..]&, id: mcp_wire::RpcId, msg: const u8[:]) {
    var res: u8[>..] = [];
    res.append("{\"content\":[{\"type\":\"text\",\"text\":");
    mcp_wire::write_json_str(res, msg);
    res.append("}],\"isError\":true}");
    mcp_wire::encode_result(out, id, res[..]);
}

fn validate_tool_call_entry(
    srv:    const Server&,
    id:     mcp_wire::RpcId,
    parsed: const ToolCallParsed&,
    tool:   const ToolSlot&,
    out:    u8[>..]&,
) -> bool {
    if srv.config.strict_schema_validation {
        var val_err: u8[>..] = [];
        if !mcp_schema::validate(tool.input_schema, parsed.args_raw, val_err) {
            if srv.config.invalid_tool_args_as_tool_error {
                encode_tool_error_result(out, id, val_err[..]);
            } else {
                mcp_wire::encode_error(out, id, mcp_wire::RpcErrorCode.InvalidParams, val_err[..]);
            }
            return false;
        }
    }
    if tool.task_support == mcp_types::TaskSupport.Required && !parsed.has_task {
        mcp_wire::encode_error(out, id, mcp_wire::RpcErrorCode.InvalidParams, "Tool requires task execution");
        return false;
    }
    if tool.task_support == mcp_types::TaskSupport.Forbidden && parsed.has_task {
        mcp_wire::encode_error(out, id, mcp_wire::RpcErrorCode.InvalidParams, "Tool does not support task execution");
        return false;
    }
    if parsed.has_task && (!srv.config.enable_tasks || !mcp_types::supports_tasks(srv.negotiated_version)) {
        mcp_wire::encode_error(out, id, mcp_wire::RpcErrorCode.InvalidParams, "Tasks not supported for negotiated protocol version");
        return false;
    }
    return true;
}

fn finalize_tool_call_reply<Pump>(
    srv:            Server&,
    id:             mcp_wire::RpcId,
    has_out_schema: bool,
    out_schema:     mcp_schema::Schema,
    ctx:            const RequestCtx<Pump>&,
    out:            u8[>..]&,
) {
    if ctx.has_rpc_error {
        mcp_wire::encode_error(out, id, ctx.rpc_error_code, ctx.rpc_error_msg[..]);
        return;
    }
    if ctx.is_task {
        if !ctx.task_deferred && ctx.replied {
            var res_json: u8[>..] = [];
            serialize_call_tool_result(srv, ctx, res_json);
            let _ = complete_task(
                srv.tasks,
                ctx.task_id[..],
                res_json[..],
                ctx.is_tool_error,
                ctx.task_status_msg[..],
                srv.now_ms,
            );
        } else if ctx.task_status_msg.len > 0 {
            let _ = set_task_status(
                srv.tasks,
                ctx.task_id[..],
                mcp_types::TaskStatus.Working,
                ctx.task_status_msg[..],
                srv.now_ms,
            );
        }
        let rec, ok_rec = get_task(srv.tasks, ctx.task_id[..], srv.now_ms);
        guard ok_rec else {
            mcp_wire::encode_error(out, id, mcp_wire::RpcErrorCode.InternalError, "Task missing after creation");
            return;
        }
        var task_res: u8[>..] = [];
        task_res.append("{\"task\":");
        write_task_json(rec, task_res);
        task_res.push('}');
        mcp_wire::encode_result(out, id, task_res[..]);
        return;
    }

    if has_out_schema && srv.config.strict_schema_validation && ctx.has_structured && !ctx.is_tool_error {
        var out_err: u8[>..] = [];
        if !mcp_schema::validate(out_schema, ctx.structured_json[..], out_err) {
            mcp_wire::encode_error(out, id, mcp_wire::RpcErrorCode.InternalError, out_err[..]);
            return;
        }
    }
    var res_json: u8[>..] = [];
    serialize_call_tool_result(srv, ctx, res_json);
    mcp_wire::encode_result(out, id, res_json[..]);
}

fn handle_tools_call<Pump, F>(
    srv:    Server&,
    id:     mcp_wire::RpcId,
    params: const u8[:],
    pump:   Pump&,
    out:    u8[>..]&,
) {
    var scratch: u8[>..] = [];
    let parsed, ok_p = parse_tool_call_params(params, scratch);
    guard ok_p else {
        mcp_wire::encode_error(out, id, mcp_wire::RpcErrorCode.InvalidParams, "Invalid tools/call params");
        return;
    }
    let idx = find_tool_by_name(srv.registry, parsed.name);
    guard idx >= 0 && idx < reg_arena.tools.len else {
        mcp_wire::encode_error(out, id, mcp_wire::RpcErrorCode.InvalidParams, "Unknown tool");
        return;
    }
    let tool .= reg_arena.tools[idx];
    let hid = tool.handler_id;
    let has_out_schema = tool.has_output_schema;
    let out_schema = tool.output_schema;
    guard validate_tool_call_entry(srv, id, parsed, tool, out) else { return; }

    var ctx = RequestCtx<Pump> { .. };
    init_request_ctx(ctx, srv, RequestKind.ToolCall, id, parsed.progress_token, pump);
    if parsed.has_task {
        let rec, ok_t = create_task(
            srv.tasks,
            parsed.task_params.ttl_ms,
            parsed.task_params.has_ttl,
            srv.now_ms,
        );
        guard ok_t else {
            pump = ctx.pump;
            mcp_wire::encode_error(out, id, mcp_wire::RpcErrorCode.InternalError, "Task registry full");
            return;
        }
        ctx.is_task = true;
        ctx.task_id = rec.task_id;
    }

    let req_slot = track_active_request(srv, id);
    let ev: ServerEvent = ServerEvent.ToolCall {
        handler_id: hid,
        name:       parsed.name,
        args:       args_reader(parsed.args_raw),
        raw_params: params,
    };
    F(ctx, ev);
    pump = ctx.pump;
    srv.next_server_req_id = ctx.next_s2c_id;
    let was_cancelled = finish_active_request(srv, req_slot);
    if was_cancelled && !ctx.is_task {
        return;
    }
    finalize_tool_call_reply(srv, id, has_out_schema, out_schema, ctx, out);
}

// --- resources/read, subscribe, unsubscribe ----------------------------------

fn parse_uri_param(params: const u8[:], scratch: u8[>..]&) -> const u8[:], bool {
    guard params.len > 0 else { return "", false; }
    scratch.clear();
    var r = json::reader(params);
    guard mcp_wire::json_peek(r) == '{' else { return "", false; }
    var u_off: i64 = 0;
    var u_len: i64 = 0;
    var has_uri = false;
    mcp_wire::json_each_member(r) { raw_k =>
        var kb: u8[..32] = [];
        if mcp_wire::json_decode_key(raw_k, kb) == "uri" {
            let o, l, ok = mcp_wire::json_read_str_span(r, scratch);
            if ok && l > 0 { u_off = o; u_len = l; has_uri = true; }
        } else {
            r.skip();
        }
    };
    guard r.finish() && has_uri else { return "", false; }
    return mcp_wire::json_span_slice(scratch[..], u_off, u_len), true;
}

fn encode_resource_not_found(out: u8[>..]&, id: mcp_wire::RpcId, uri: const u8[:]) {
    var data: u8[>..] = [];
    data.append("{\"uri\":");
    mcp_wire::write_json_str(data, uri);
    data.push('}');
    mcp_wire::encode_error(out, id, mcp_wire::RpcErrorCode.ResourceNotFound, "Resource not found", data[..]);
}

fn handle_resources_read<Pump, F>(
    srv:    Server&,
    id:     mcp_wire::RpcId,
    params: const u8[:],
    pump:   Pump&,
    out:    u8[>..]&,
) {
    var scratch: u8[>..] = [];
    let uri, ok_u = parse_uri_param(params, scratch);
    guard ok_u else {
        mcp_wire::encode_error(out, id, mcp_wire::RpcErrorCode.InvalidParams, "Invalid resources/read params");
        return;
    }
    var hid: i32 = -1;
    var is_tmpl = false;
    var tmpl_params = UriParams { .. };

    let static_idx = find_resource_by_uri(srv.registry, uri);
    if static_idx >= 0 && static_idx < reg_arena.resources.len {
        hid = reg_arena.resources[static_idx].handler_id;
    } else {
        let tidx, tp, ok_m = match_resource_template(srv.registry, uri);
        if ok_m && tidx >= 0 && tidx < reg_arena.templates.len {
            hid = reg_arena.templates[tidx].handler_id;
            is_tmpl = true;
            tmpl_params = tp;
        }
    }
    guard hid >= 0 else {
        encode_resource_not_found(out, id, uri);
        return;
    }

    var ctx = RequestCtx<Pump> { .. };
    init_request_ctx(ctx, srv, RequestKind.ResourceRead, id, mcp_types::ProgressToken.None, pump);
    let req_slot = track_active_request(srv, id);
    let ev: ServerEvent = ServerEvent.ResourceRead {
        handler_id:  hid,
        uri:         uri,
        is_template: is_tmpl,
        params:      tmpl_params,
    };
    F(ctx, ev);
    pump = ctx.pump;
    srv.next_server_req_id = ctx.next_s2c_id;
    let was_cancelled = finish_active_request(srv, req_slot);
    if was_cancelled { return; }

    if ctx.has_rpc_error {
        mcp_wire::encode_error(out, id, ctx.rpc_error_code, ctx.rpc_error_msg[..]);
        return;
    }
    if !ctx.replied {
        encode_resource_not_found(out, id, uri);
        return;
    }
    var res: u8[>..] = [];
    res.append("{\"contents\":[");
    res.append(ctx.blocks_json[..]);
    res.push(']');
    res.push('}');
    mcp_wire::encode_result(out, id, res[..]);
}

fn handle_resources_subscribe(
    srv:    Server&,
    id:     mcp_wire::RpcId,
    params: const u8[:],
    out:    u8[>..]&,
) {
    guard srv.config.enable_subscriptions else {
        mcp_wire::encode_error(out, id, mcp_wire::RpcErrorCode.MethodNotFound, "Subscriptions not supported");
        return;
    }
    var scratch: u8[>..] = [];
    let uri, ok_u = parse_uri_param(params, scratch);
    guard ok_u else {
        mcp_wire::encode_error(out, id, mcp_wire::RpcErrorCode.InvalidParams, "Invalid subscribe params");
        return;
    }
    guard subscribe_resource(srv, uri) else {
        mcp_wire::encode_error(out, id, mcp_wire::RpcErrorCode.InternalError, "Subscription table full");
        return;
    }
    mcp_wire::encode_result(out, id, "{}");
}

fn handle_resources_unsubscribe(
    srv:    Server&,
    id:     mcp_wire::RpcId,
    params: const u8[:],
    out:    u8[>..]&,
) {
    guard srv.config.enable_subscriptions else {
        mcp_wire::encode_error(out, id, mcp_wire::RpcErrorCode.MethodNotFound, "Subscriptions not supported");
        return;
    }
    var scratch: u8[>..] = [];
    let uri, ok_u = parse_uri_param(params, scratch);
    guard ok_u else {
        mcp_wire::encode_error(out, id, mcp_wire::RpcErrorCode.InvalidParams, "Invalid unsubscribe params");
        return;
    }
    let _ = unsubscribe_resource(srv, uri);
    mcp_wire::encode_result(out, id, "{}");
}

// --- prompts/get & completion/complete & logging/setLevel --------------------

struct PromptGetScan {
    n_off:    i64  = 0,
    n_len:    i64  = 0,
    has_name: bool = false,
    a_start:  i64  = 0,
    a_end:    i64  = 0,
    has_args: bool = false,
    args_ok:  bool = true,
}

fn apply_prompt_get_member(
    r:       json::Reader&,
    raw_k:   const u8[:],
    scratch: u8[>..]&,
    sc:      PromptGetScan&,
) {
    var kb: u8[..32] = [];
    let k = mcp_wire::json_decode_key(raw_k, kb);
    if k == "name" {
        let o, l, ok = mcp_wire::json_read_str_span(r, scratch);
        if ok && l > 0 { sc.n_off = o; sc.n_len = l; sc.has_name = true; }
    } else if k == "arguments" {
        if mcp_wire::json_peek(r) == '{' {
            let s0, s1, ok_sp = disp_read_span_offsets(r);
            if ok_sp { sc.a_start = s0; sc.a_end = s1; sc.has_args = true; }
            else { sc.args_ok = false; }
        } else {
            r.skip();
            sc.args_ok = false;
        }
    } else {
        r.skip();
    }
}

fn parse_prompt_get_params(
    params:   const u8[:],
    scratch:  u8[>..]&,
    n_off:    i64&,
    n_len:    i64&,
    a_start:  i64&,
    a_end:    i64&,
    has_args: bool&,
) -> bool {
    guard params.len > 0 else { return false; }
    scratch.clear();
    var r = json::reader(params);
    guard mcp_wire::json_peek(r) == '{' else { return false; }
    var sc = PromptGetScan { .. };
    mcp_wire::json_each_member(r) { raw_k =>
        apply_prompt_get_member(r, raw_k, scratch, sc);
    };
    n_off = sc.n_off;
    n_len = sc.n_len;
    a_start = sc.a_start;
    a_end = sc.a_end;
    has_args = sc.has_args;
    return r.finish() && sc.has_name && sc.args_ok;
}

fn validate_prompt_required_args(pdef: const PromptSlot&, args: const ArgsReader&) -> bool {
    for &arg in pdef.args {
        if arg.required {
            if !has_key(args, arg.name[..]) {
                return false;
            }
        }
    }
    return true;
}

fn handle_prompts_get<Pump, F>(
    srv:    Server&,
    id:     mcp_wire::RpcId,
    params: const u8[:],
    pump:   Pump&,
    out:    u8[>..]&,
) {
    var scratch: u8[>..] = [];
    var n_off:   i64     = 0;
    var n_len:   i64     = 0;
    var a_start: i64     = 0;
    var a_end:   i64     = 0;
    var has_args = false;
    guard parse_prompt_get_params(params, scratch, n_off, n_len, a_start, a_end, has_args) else {
        mcp_wire::encode_error(out, id, mcp_wire::RpcErrorCode.InvalidParams, "Invalid prompts/get params");
        return;
    }
    let pname = mcp_wire::json_span_slice(scratch[..], n_off, n_len);
    if !has_args {
        a_start = 0;
        a_end = 0;
    }
    guard a_start >= 0 && a_end >= a_start && a_end <= params.len else {
        mcp_wire::encode_error(out, id, mcp_wire::RpcErrorCode.InvalidParams, "Invalid prompts/get params");
        return;
    }
    let args_raw = if has_args { params[a_start..a_end] } else { "{}" };
    let idx = find_prompt_by_name(srv.registry, pname);
    guard idx >= 0 && idx < reg_arena.prompts.len else {
        mcp_wire::encode_error(out, id, mcp_wire::RpcErrorCode.InvalidParams, "Unknown prompt");
        return;
    }
    let pdef .= reg_arena.prompts[idx];
    let reader = args_reader(args_raw);
    guard validate_prompt_required_args(pdef, reader) else {
        mcp_wire::encode_error(out, id, mcp_wire::RpcErrorCode.InvalidParams, "Missing required prompt argument");
        return;
    }

    var ctx = RequestCtx<Pump> { .. };
    init_request_ctx(ctx, srv, RequestKind.PromptGet, id, mcp_types::ProgressToken.None, pump);
    let req_slot = track_active_request(srv, id);
    let ev: ServerEvent = ServerEvent.PromptGet {
        handler_id: pdef.handler_id,
        name:       pname,
        args:       reader,
    };
    F(ctx, ev);
    pump = ctx.pump;
    srv.next_server_req_id = ctx.next_s2c_id;
    let was_cancelled = finish_active_request(srv, req_slot);
    if was_cancelled { return; }

    if ctx.has_rpc_error {
        mcp_wire::encode_error(out, id, ctx.rpc_error_code, ctx.rpc_error_msg[..]);
        return;
    }
    var res: u8[>..] = [];
    res.push('{');
    let desc = if ctx.prompt_desc.len > 0 { ctx.prompt_desc[..] } else { reg_str(pdef.desc) };
    var first = true;
    if desc.len > 0 {
        res.append("\"description\":");
        mcp_wire::write_json_str(res, desc);
        first = false;
    }
    if !first { res.push(','); }
    res.append("\"messages\":[");
    res.append(ctx.blocks_json[..]);
    res.append("]}");
    mcp_wire::encode_result(out, id, res[..]);
}

struct CompleteParamsParsed {
    has_ref:      bool                     = false,
    target:       mcp_types::CompletionRef = mcp_types::CompletionRef.PromptRef { name: [] },
    has_arg:      bool                     = false,
    arg_name:     const u8[:]              = "",
    arg_value:    const u8[:]              = "",
    context_args: const u8[:]              = "{}",
}

struct CompRefSpans {
    rt_o: i64 = 0,
    rt_l: i64 = 0,
    rn_o: i64 = 0,
    rn_l: i64 = 0,
    ru_o: i64 = 0,
    ru_l: i64 = 0,
}

fn apply_completion_ref_member(
    r:       json::Reader&,
    raw_k:   const u8[:],
    scratch: u8[>..]&,
    sp:      CompRefSpans&,
) {
    var kb: u8[..32] = [];
    let k = mcp_wire::json_decode_key(raw_k, kb);
    if k == "type" {
        let o, l, ok = mcp_wire::json_read_str_span(r, scratch);
        if ok { sp.rt_o = o; sp.rt_l = l; }
    } else if k == "name" {
        let o, l, ok = mcp_wire::json_read_str_span(r, scratch);
        if ok { sp.rn_o = o; sp.rn_l = l; }
    } else if k == "uri" {
        let o, l, ok = mcp_wire::json_read_str_span(r, scratch);
        if ok { sp.ru_o = o; sp.ru_l = l; }
    } else {
        r.skip();
    }
}

fn parse_completion_ref(r: json::Reader&, scratch: u8[>..]&, out_ref: mcp_types::CompletionRef&) -> bool {
    guard mcp_wire::json_peek(r) == '{' else { r.skip(); return false; }
    var sp = CompRefSpans { .. };
    mcp_wire::json_each_member(r) { raw_k =>
        apply_completion_ref_member(r, raw_k, scratch, sp);
    };
    guard r.error.len == 0 else { return false; }
    let rtype = mcp_wire::json_span_slice(scratch[..], sp.rt_o, sp.rt_l);
    let rname = mcp_wire::json_span_slice(scratch[..], sp.rn_o, sp.rn_l);
    let ruri = mcp_wire::json_span_slice(scratch[..], sp.ru_o, sp.ru_l);
    if rtype == "ref/prompt" && rname.len > 0 {
        let ref_v, ok = mcp_types::prompt_completion_ref(rname);
        out_ref = ref_v;
        return ok;
    }
    if rtype == "ref/resource" && ruri.len > 0 {
        let ref_v, ok = mcp_types::resource_completion_ref(ruri);
        out_ref = ref_v;
        return ok;
    }
    return false;
}

fn parse_completion_arg(
    r:       json::Reader&,
    scratch: u8[>..]&,
    an_o:    i64&,
    an_l:    i64&,
    av_o:    i64&,
    av_l:    i64&,
) -> bool {
    guard mcp_wire::json_peek(r) == '{' else { r.skip(); return false; }
    var got_name = false;
    mcp_wire::json_each_member(r) { raw_k =>
        var kb: u8[..32] = [];
        let k = mcp_wire::json_decode_key(raw_k, kb);
        if k == "name" {
            let o, l, ok = mcp_wire::json_read_str_span(r, scratch);
            if ok && l > 0 { an_o = o; an_l = l; got_name = true; }
        } else if k == "value" {
            let o, l, ok = mcp_wire::json_read_str_span(r, scratch);
            if ok { av_o = o; av_l = l; }
        } else {
            r.skip();
        }
    };
    return r.error.len == 0 && got_name;
}

fn parse_completion_context(r: json::Reader&, c_start: i64&, c_end: i64&, has_ctx: bool&) {
    guard mcp_wire::json_peek(r) == '{' else { r.skip(); return; }
    mcp_wire::json_each_member(r) { raw_k =>
        var kb: u8[..32] = [];
        if mcp_wire::json_decode_key(raw_k, kb) == "arguments" && mcp_wire::json_peek(r) == '{' {
            let s0, s1, ok_sp = disp_read_span_offsets(r);
            if ok_sp { c_start = s0; c_end = s1; has_ctx = true; }
        } else {
            r.skip();
        }
    };
}

fn parse_complete_params(params: const u8[:], scratch: u8[>..]&) -> CompleteParamsParsed, bool {
    var out = CompleteParamsParsed { .. };
    guard params.len > 0 else { return out, false; }
    scratch.clear();
    var r = json::reader(params);
    guard mcp_wire::json_peek(r) == '{' else { return out, false; }
    var an_o:    i64 = 0;
    var an_l:    i64 = 0;
    var av_o:    i64 = 0;
    var av_l:    i64 = 0;
    var c_start: i64 = 0;
    var c_end:   i64 = 0;
    var has_ctx = false;
    mcp_wire::json_each_member(r) { raw_k =>
        var kb: u8[..32] = [];
        let k = mcp_wire::json_decode_key(raw_k, kb);
        if k == "ref" {
            out.has_ref = parse_completion_ref(r, scratch, out.target);
        } else if k == "argument" {
            out.has_arg = parse_completion_arg(r, scratch, an_o, an_l, av_o, av_l);
        } else if k == "context" {
            parse_completion_context(r, c_start, c_end, has_ctx);
        } else {
            r.skip();
        }
    };
    guard r.finish() && out.has_ref && out.has_arg else { return out, false; }
    out.arg_name = mcp_wire::json_span_slice(scratch[..], an_o, an_l);
    out.arg_value = mcp_wire::json_span_slice(scratch[..], av_o, av_l);
    if has_ctx {
        if c_start >= 0 && c_end >= c_start && c_end <= params.len {
            out.context_args = params[c_start..c_end];
        }
    }
    return out, true;
}

fn handle_completion_complete<Pump, F>(
    srv:    Server&,
    id:     mcp_wire::RpcId,
    params: const u8[:],
    pump:   Pump&,
    out:    u8[>..]&,
) {
    guard srv.config.enable_completions else {
        mcp_wire::encode_error(out, id, mcp_wire::RpcErrorCode.MethodNotFound, "Completions not supported");
        return;
    }
    var scratch: u8[>..] = [];
    let parsed, ok_p = parse_complete_params(params, scratch);
    guard ok_p else {
        mcp_wire::encode_error(out, id, mcp_wire::RpcErrorCode.InvalidParams, "Invalid completion/complete params");
        return;
    }
    let idx = find_completion(srv.registry, parsed.target);
    guard idx >= 0 && idx < reg_arena.completions.len else {
        mcp_wire::encode_result(out, id, "{\"completion\":{\"values\":[],\"hasMore\":false}}");
        return;
    }
    let entry .= reg_arena.completions[idx].entry;
    var ctx = RequestCtx<Pump> { .. };
    init_request_ctx(ctx, srv, RequestKind.Complete, id, mcp_types::ProgressToken.None, pump);
    let req_slot = track_active_request(srv, id);
    let ev: ServerEvent = ServerEvent.Complete {
        handler_id:   entry.handler_id,
        target:       parsed.target,
        arg_name:     parsed.arg_name,
        arg_value:    parsed.arg_value,
        context_args: args_reader(parsed.context_args),
    };
    F(ctx, ev);
    pump = ctx.pump;
    srv.next_server_req_id = ctx.next_s2c_id;
    let was_cancelled = finish_active_request(srv, req_slot);
    if was_cancelled { return; }

    if ctx.has_rpc_error {
        mcp_wire::encode_error(out, id, ctx.rpc_error_code, ctx.rpc_error_msg[..]);
        return;
    }
    var res: u8[>..] = [];
    res.append("{\"completion\":{\"values\":[");
    res.append(ctx.comp_values_json[..]);
    res.push(']');
    if ctx.comp_has_total {
        res.append(",\"total\":");
        json::format_int(res, ctx.comp_total);
    }
    res.append(",\"hasMore\":");
    json::format_bool(res, ctx.comp_has_more);
    res.append("}}");
    mcp_wire::encode_result(out, id, res[..]);
}

fn handle_logging_set_level(
    srv:    Server&,
    id:     mcp_wire::RpcId,
    params: const u8[:],
    out:    u8[>..]&,
) {
    guard srv.config.enable_logging else {
        mcp_wire::encode_error(out, id, mcp_wire::RpcErrorCode.MethodNotFound, "Logging not supported");
        return;
    }
    var scratch: u8[>..] = [];
    var r = json::reader(params);
    guard params.len > 0 && mcp_wire::json_peek(r) == '{' else {
        mcp_wire::encode_error(out, id, mcp_wire::RpcErrorCode.InvalidParams, "Invalid logging/setLevel params");
        return;
    }
    var l_off: i64 = 0;
    var l_len: i64 = 0;
    mcp_wire::json_each_member(r) { raw_k =>
        var kb: u8[..32] = [];
        if mcp_wire::json_decode_key(raw_k, kb) == "level" {
            let o, l, ok = mcp_wire::json_read_str_span(r, scratch);
            if ok { l_off = o; l_len = l; }
        } else {
            r.skip();
        }
    };
    guard r.finish() else {
        mcp_wire::encode_error(out, id, mcp_wire::RpcErrorCode.InvalidParams, "Invalid logging/setLevel params");
        return;
    }
    let lvl_s = mcp_wire::json_span_slice(scratch[..], l_off, l_len);
    let lvl, ok_l = mcp_types::parse_log_level(lvl_s);
    guard ok_l else {
        mcp_wire::encode_error(out, id, mcp_wire::RpcErrorCode.InvalidParams, "Invalid log level");
        return;
    }
    srv.log_level = lvl;
    mcp_wire::encode_result(out, id, "{}");
}

// --- tasks/* endpoints -------------------------------------------------------

fn parse_task_id_param(params: const u8[:], task_id_out: u8[..64]&) -> bool {
    guard params.len > 0 else { return false; }
    var scratch: u8[>..] = [];
    var r = json::reader(params);
    guard mcp_wire::json_peek(r) == '{' else { return false; }
    var ok = false;
    mcp_wire::json_each_member(r) { raw_k =>
        var kb: u8[..32] = [];
        if mcp_wire::json_decode_key(raw_k, kb) == "taskId" {
            let s = mcp_wire::json_read_string(r, scratch);
            if r.error.len == 0 && s.len > 0 && s.len <= 64 {
                task_id_out.clear();
                task_id_out.append(s);
                ok = true;
            }
        } else {
            r.skip();
        }
    };
    return r.finish() && ok;
}

fn handle_tasks_get(srv: Server&, id: mcp_wire::RpcId, params: const u8[:], out: u8[>..]&) {
    var tid: u8[..64] = [];
    guard parse_task_id_param(params, tid) else {
        mcp_wire::encode_error(out, id, mcp_wire::RpcErrorCode.InvalidParams, "Missing taskId");
        return;
    }
    let rec, ok = get_task(srv.tasks, tid[..], srv.now_ms);
    guard ok else {
        mcp_wire::encode_error(out, id, mcp_wire::RpcErrorCode.InvalidParams, "Unknown or expired taskId");
        return;
    }
    var res: u8[>..] = [];
    write_task_json(rec, res);
    mcp_wire::encode_result(out, id, res[..]);
}

fn handle_tasks_list(srv: Server&, id: mcp_wire::RpcId, params: const u8[:], out: u8[>..]&) {
    let cursor, has_cursor, ok_p = parse_cursor_param(params);
    guard ok_p else {
        mcp_wire::encode_error(out, id, mcp_wire::RpcErrorCode.InvalidParams, "Invalid cursor parameter");
        return;
    }
    var indices: i64[>..] = [];
    var page = PageSlice { .. };
    let st = list_tasks(srv.tasks, srv.config.page_size, cursor[..], has_cursor, srv.now_ms, indices, page);
    guard st == CursorStatus.Ok else {
        mcp_wire::encode_error(out, id, mcp_wire::RpcErrorCode.InvalidParams, "Invalid pagination cursor");
        return;
    }
    var res: u8[>..] = [];
    res.append("{\"tasks\":[");
    var first = true;
    let lo = page.start;
    let hi = min(page.end, indices.len);
    if lo >= 0 && lo < hi && hi <= indices.len {
        for slot in indices[lo..hi] {
            if slot >= 0 && slot < task_arena.slots.len {
                if !first { res.push(','); }
                first = false;
                write_task_json(task_arena.slots[slot].rec, res);
            }
        }
    }
    res.push(']');
    write_next_cursor_field(page, res);
    res.push('}');
    mcp_wire::encode_result(out, id, res[..]);
}

fn handle_tasks_result(srv: Server&, id: mcp_wire::RpcId, params: const u8[:], out: u8[>..]&) {
    var tid: u8[..64] = [];
    guard parse_task_id_param(params, tid) else {
        mcp_wire::encode_error(out, id, mcp_wire::RpcErrorCode.InvalidParams, "Missing taskId");
        return;
    }
    let res_slice, rec, ok = get_task_result(srv.tasks, tid[..], srv.now_ms);
    guard ok else {
        mcp_wire::encode_error(out, id, mcp_wire::RpcErrorCode.InvalidParams, "Unknown or expired taskId");
        return;
    }
    guard mcp_types::is_terminal_task_status(rec.status) else {
        mcp_wire::encode_error(out, id, mcp_wire::RpcErrorCode.InvalidParams, "Task has not reached a terminal status");
        return;
    }
    if res_slice.len > 0 {
        mcp_wire::encode_result(out, id, res_slice);
        return;
    }
    if rec.status == mcp_types::TaskStatus.Failed {
        let msg = if rec.status_message.len > 0 { rec.status_message[..] } else { "Task failed" };
        mcp_wire::encode_error(out, id, mcp_wire::RpcErrorCode.InternalError, msg);
        return;
    }
    if rec.status == mcp_types::TaskStatus.Cancelled {
        mcp_wire::encode_error(out, id, mcp_wire::RpcErrorCode.InvalidParams, "Task was cancelled");
        return;
    }
    mcp_wire::encode_result(out, id, "{}");
}

fn handle_tasks_cancel<Pump, F>(
    srv:    Server&,
    id:     mcp_wire::RpcId,
    params: const u8[:],
    pump:   Pump&,
    out:    u8[>..]&,
) {
    var tid: u8[..64] = [];
    guard parse_task_id_param(params, tid) else {
        mcp_wire::encode_error(out, id, mcp_wire::RpcErrorCode.InvalidParams, "Missing taskId");
        return;
    }
    let rec, ok = cancel_task(srv.tasks, tid[..], "Cancelled by client", srv.now_ms);
    guard ok else {
        mcp_wire::encode_error(out, id, mcp_wire::RpcErrorCode.InvalidParams, "Task not found or already terminal");
        return;
    }
    var ctx = RequestCtx<Pump> { .. };
    init_request_ctx(ctx, srv, RequestKind.Other, id, mcp_types::ProgressToken.None, pump);
    let ev: ServerEvent = ServerEvent.TaskCancel { task_id: rec.task_id };
    F(ctx, ev);
    pump = ctx.pump;
    srv.next_server_req_id = ctx.next_s2c_id;

    var res: u8[>..] = [];
    write_task_json(rec, res);
    mcp_wire::encode_result(out, id, res[..]);
}

fn dispatch_tasks_method<Pump, F>(
    srv:    Server&,
    id:     mcp_wire::RpcId,
    method: const u8[:],
    params: const u8[:],
    pump:   Pump&,
    out:    u8[>..]&,
) -> bool {
    guard method.len >= 6 && method[..6] == "tasks/" else { return false; }
    guard srv.config.enable_tasks && mcp_types::supports_tasks(srv.negotiated_version) else {
        mcp_wire::encode_error(out, id, mcp_wire::RpcErrorCode.MethodNotFound, "Tasks not supported");
        return true;
    }
    if method == "tasks/get" { handle_tasks_get(srv, id, params, out); return true; }
    if method == "tasks/list" { handle_tasks_list(srv, id, params, out); return true; }
    if method == "tasks/result" { handle_tasks_result(srv, id, params, out); return true; }
    if method == "tasks/cancel" { handle_tasks_cancel<Pump>(srv, id, params, pump, out) { ctx, ev => F(ctx, ev); }; return true; }
    mcp_wire::encode_error(out, id, mcp_wire::RpcErrorCode.MethodNotFound, "Method not found");
    return true;
}

// --- Core request & notification routing -------------------------------------

fn dispatch_ready_request<Pump, F>(
    srv:    Server&,
    id:     mcp_wire::RpcId,
    method: const u8[:],
    params: const u8[:],
    pump:   Pump&,
    out:    u8[>..]&,
) {
    if method == "tools/list" { handle_tools_list(srv, id, params, out); return; }
    if method == "tools/call" { handle_tools_call<Pump>(srv, id, params, pump, out) { ctx, ev => F(ctx, ev); }; return; }
    if method == "resources/list" { handle_resources_list(srv, id, params, out); return; }
    if method == "resources/templates/list" { handle_resource_templates_list(srv, id, params, out); return; }
    if method == "resources/read" { handle_resources_read<Pump>(srv, id, params, pump, out) { ctx, ev => F(ctx, ev); }; return; }
    if method == "resources/subscribe" { handle_resources_subscribe(srv, id, params, out); return; }
    if method == "resources/unsubscribe" { handle_resources_unsubscribe(srv, id, params, out); return; }
    if method == "prompts/list" { handle_prompts_list(srv, id, params, out); return; }
    if method == "prompts/get" { handle_prompts_get<Pump>(srv, id, params, pump, out) { ctx, ev => F(ctx, ev); }; return; }
    if method == "completion/complete" { handle_completion_complete<Pump>(srv, id, params, pump, out) { ctx, ev => F(ctx, ev); }; return; }
    if method == "logging/setLevel" { handle_logging_set_level(srv, id, params, out); return; }
    let handled_task = dispatch_tasks_method<Pump>(srv, id, method, params, pump, out) { ctx, ev => F(ctx, ev); };
    if handled_task { return; }
    mcp_wire::encode_error(out, id, mcp_wire::RpcErrorCode.MethodNotFound, "Method not found");
}

fn dispatch_request_msg<Stage, Pump, F>(
    srv:    Server&,
    id:     mcp_wire::RpcId,
    method: const u8[:],
    params: const u8[:],
    stage:  Stage&,
    pump:   Pump&,
    out:    u8[>..]&,
) -> bool {
    var st_ctx = StageCtx {
        method:           method,
        id:               id,
        is_notification:  false,
        protocol_version: srv.negotiated_version,
        lifecycle:        srv.lifecycle,
        ..
    };
    let verdict = stage.on_ingress(params, st_ctx);
    if verdict == StageVerdict.Abort { return false; }
    if verdict == StageVerdict.ShortCircuit {
        mcp_wire::encode_error(out, id, st_ctx.error_code, st_ctx.error_message);
        stage.on_egress(st_ctx);
        return true;
    }

    if method == "ping" {
        mcp_wire::encode_result(out, id, "{}");
        stage.on_egress(st_ctx);
        return true;
    }
    if method == "initialize" {
        handle_initialize(srv, id, params, out);
        stage.on_egress(st_ctx);
        return true;
    }
    // Invariant(lifecycle-gate): stateful servers reject non-ping/initialize requests until Ready.
    // Cost: removing this dispatches tool and resource handlers before handshake completion.
    if !srv.config.stateless && srv.lifecycle != mcp_types::ServerLifecycleState.Ready {
        mcp_wire::encode_error(out, id, mcp_wire::RpcErrorCode.InvalidRequest, "Server not ready");
        stage.on_egress(st_ctx);
        return true;
    }
    dispatch_ready_request<Pump>(srv, id, method, params, pump, out) { ctx, ev => F(ctx, ev); };
    stage.on_egress(st_ctx);
    return true;
}

fn handle_cancelled_notification<Pump, F>(
    srv:    Server&,
    params: const u8[:],
    pump:   Pump&,
) {
    var r = json::reader(params);
    guard params.len > 0 && mcp_wire::json_peek(r) == '{' else { return; }
    var scratch: u8[>..] = [];
    var req_id = mcp_wire::RpcId.None;
    var has_id = false;
    var r_off: i64 = 0;
    var r_len: i64 = 0;
    mcp_wire::json_each_member(r) { raw_k =>
        var kb: u8[..32] = [];
        let k = mcp_wire::json_decode_key(raw_k, kb);
        if k == "requestId" {
            req_id, has_id = disp_read_rpc_id(r);
        } else if k == "reason" {
            let o, l, ok = mcp_wire::json_read_str_span(r, scratch);
            if ok { r_off = o; r_len = l; }
        } else {
            r.skip();
        }
    };
    guard r.finish() && has_id else { return; }
    let reason = mcp_wire::json_span_slice(scratch[..], r_off, r_len);
    let _ = mark_request_cancelled(srv, req_id, reason);
    var ctx = RequestCtx<Pump> { .. };
    init_request_ctx(ctx, srv, RequestKind.Other, mcp_wire::RpcId.None, mcp_types::ProgressToken.None, pump);
    let ev: ServerEvent = ServerEvent.Cancelled { request_id: req_id, reason: reason };
    F(ctx, ev);
    pump = ctx.pump;
    srv.next_server_req_id = ctx.next_s2c_id;
}

fn dispatch_notification_msg<Stage, Pump, F>(
    srv:    Server&,
    method: const u8[:],
    params: const u8[:],
    stage:  Stage&,
    pump:   Pump&,
) -> bool {
    var st_ctx = StageCtx {
        method:           method,
        id:               mcp_wire::RpcId.None,
        is_notification:  true,
        protocol_version: srv.negotiated_version,
        lifecycle:        srv.lifecycle,
        ..
    };
    let verdict = stage.on_ingress(params, st_ctx);
    if verdict == StageVerdict.Abort { return false; }
    if verdict == StageVerdict.ShortCircuit {
        stage.on_egress(st_ctx);
        return true;
    }

    if method == "notifications/initialized" {
        if srv.lifecycle == mcp_types::ServerLifecycleState.Initializing || srv.config.stateless {
            if !srv.config.stateless {
                srv.lifecycle = mcp_types::ServerLifecycleState.Ready;
            }
            var ctx = RequestCtx<Pump> { .. };
            init_request_ctx(ctx, srv, RequestKind.Other, mcp_wire::RpcId.None, mcp_types::ProgressToken.None, pump);
            let ev: ServerEvent = ServerEvent.Initialized {
                client_info:      srv.client_info,
                protocol_version: srv.negotiated_version,
            };
            F(ctx, ev);
            pump = ctx.pump;
            srv.next_server_req_id = ctx.next_s2c_id;
        }
    } else if method == "notifications/cancelled" {
        handle_cancelled_notification<Pump>(srv, params, pump) { ctx, ev => F(ctx, ev); };
    }
    stage.on_egress(st_ctx);
    return true;
}

fn dispatch_decoded_item<Stage, Pump, F>(
    srv:   Server&,
    item:  mcp_wire::DecodedItem,
    stage: Stage&,
    pump:  Pump&,
    out:   u8[>..]&,
) -> bool {
    match item {
        Err e => {
            mcp_wire::encode_error(out, e.id, e.code, e.reason);
            return true;
        },
        Ok m => {
            return match m.msg {
                Request req => dispatch_request_msg<Stage, Pump>(
                    srv,
                    req.id,
                    req.method[..],
                    req.params,
                    stage,
                    pump,
                    out,
                ) { ctx, ev => F(ctx, ev); },
                Notification n => dispatch_notification_msg<Stage, Pump>(
                    srv,
                    n.method[..],
                    n.params,
                    stage,
                    pump,
                ) { ctx, ev => F(ctx, ev); },
                Response r => {
                    let _, _ = resolve_pending_server_req(srv, r.id);
                    true
                },
                ErrorResponse er => {
                    let _, _ = resolve_pending_server_req(srv, er.id);
                    true
                },
            };
        },
    }
}

fn dispatch_batch<Stage, Pump, F>(
    srv:    Server&,
    pkt:    const mcp_wire::DecodedPacket&,
    stage:  Stage&,
    pump:   Pump&,
    outbox: Outbox&,
) -> bool {
    var batch_out: u8[>..] = [];
    batch_out.push('[');
    var resp_count: i64     = 0;
    var item_out:   u8[>..] = [];
    for &item in pkt.items {
        item_out.clear();
        let ok_item = dispatch_decoded_item<Stage, Pump>(srv, item, stage, pump, item_out) { ctx, ev => F(ctx, ev); };
        guard ok_item else {
            return false;
        }
        if item_out.len > 0 {
            if resp_count > 0 { batch_out.push(','); }
            batch_out.append(item_out[..]);
            resp_count += 1;
        }
    }
    if resp_count > 0 {
        batch_out.push(']');
        push_frame(outbox, batch_out[..]);
    }
    return true;
}

// Dispatches one incoming JSON-RPC 2.0 frame (single or version-gated batch) into `outbox`.
// Returns false if the server is `Closed` or `<Stage>` returned `StageVerdict.Abort`.
fn dispatch_frame<Stage, Pump, F>(
    srv:       Server&,
    raw_bytes: const u8[:],
    stage:     Stage&,
    pump:      Pump&,
    outbox:    Outbox&,
) -> bool {
    guard srv.lifecycle != mcp_types::ServerLifecycleState.Closed else { return false; }
    // Defense(arena-cap): clears shared args_decode_scratch when length exceeds 65536 bytes.
    // Cost: removing this lets long-lived servers retain oversized scratch buffers across frames.
    if args_decode_scratch.len > 65536 { args_decode_scratch.clear(); }

    // Invariant(batch-version): gates JSON-RPC batch decoding by negotiated MCP protocol version.
    // Cost: removing this accepts batch arrays on revisions that disallow them.
    let allow_batch = if srv.version_negotiated {
        mcp_types::supports_jsonrpc_batch(srv.negotiated_version)
    } else {
        srv.config.allow_legacy_batch
    };
    let wire_cfg = mcp_wire::WireConfig {
        max_message_bytes: srv.config.max_message_bytes,
        max_json_depth:    mcp_wire::MAX_JSON_DEPTH,
        allow_batch:       allow_batch,
    };

    var pkt = mcp_wire::DecodedPacket { .. };
    let ok = mcp_wire::decode_packet(raw_bytes, wire_cfg, pkt);
    if !ok {
        var err_buf: u8[>..] = [];
        mcp_wire::encode_error(err_buf, mcp_wire::RpcId.Null, pkt.fatal_code, pkt.fatal_reason);
        push_frame(outbox, err_buf[..]);
        return true;
    }

    if pkt.kind == mcp_wire::PacketKind.Batch {
        return dispatch_batch<Stage, Pump>(srv, pkt, stage, pump, outbox) { ctx, ev => F(ctx, ev); };
    }
    if pkt.items.len > 0 {
        var resp_buf: u8[>..] = [];
        let ok_item = dispatch_decoded_item<Stage, Pump>(srv, pkt.items[0], stage, pump, resp_buf) { ctx, ev => F(ctx, ev); };
        guard ok_item else {
            return false;
        }
        if resp_buf.len > 0 {
            push_frame(outbox, resp_buf[..]);
        }
    }
    return true;
}

// Convenience overload using `NoOpStage` and `NoOpPump` for Sans-IO tests and simple callers.
fn dispatch_frame<F>(srv: Server&, raw_bytes: const u8[:], outbox: Outbox&) -> bool {
    var st = NoOpStage {};
    var pm = NoOpPump {};
    return dispatch_frame<NoOpStage, NoOpPump>(srv, raw_bytes, st, pm, outbox) { ctx, ev => F(ctx, ev); };
}

// Convenience overload with a custom `<Stage>` and `NoOpPump`.
fn dispatch_frame_with_stage<Stage, F>(
    srv:       Server&,
    raw_bytes: const u8[:],
    stage:     Stage&,
    outbox:    Outbox&,
) -> bool {
    var pm = NoOpPump {};
    return dispatch_frame<Stage, NoOpPump>(srv, raw_bytes, stage, pm, outbox) { ctx, ev => F(ctx, ev); };
}
