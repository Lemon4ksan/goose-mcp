// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Startup registration tables for MCP tools, resources, resource templates, prompts, and completions.
namespace mcp_server;

import std;
import schema.builder;
import types.protocol;
import types.content;
import types.tools;
import types.resources;
import types.prompts;
import .uri_template;

// Registered completion target paired with its dispatch `handler_id`.
struct CompletionEntry {
    ref:        mcp_types::CompletionRef = mcp_types::CompletionRef.PromptRef { name: [] },
    handler_id: i32                      = 0,
}

struct StrSpan {
    off: i32 = 0,
    len: i32 = 0,
}

struct StoredAnnotations {
    has_annotations:    bool    = false,
    has_audience:       bool    = false,
    audience_user:      bool    = false,
    audience_assistant: bool    = false,
    has_priority:       bool    = false,
    priority:           f64     = 0.0,
    last_modified:      StrSpan = StrSpan { .. },
}

struct StoredToolAnnotations {
    has_annotations:      bool    = false,
    title:                StrSpan = StrSpan { .. },
    has_read_only_hint:   bool    = false,
    read_only_hint:       bool    = false,
    has_destructive_hint: bool    = false,
    destructive_hint:     bool    = true,
    has_idempotent_hint:  bool    = false,
    idempotent_hint:      bool    = false,
    has_open_world_hint:  bool    = false,
    open_world_hint:      bool    = true,
}

struct ToolSlot {
    reg_id:            i32                    = -1,
    handler_id:        i32                    = 0,
    name:              u8[..128]              = [],
    title:             StrSpan                = StrSpan { .. },
    desc:              StrSpan                = StrSpan { .. },
    input_schema:      mcp_schema::Schema     = mcp_schema::Schema { .. },
    has_output_schema: bool                   = false,
    output_schema:     mcp_schema::Schema     = mcp_schema::Schema { .. },
    annotations:       StoredToolAnnotations  = StoredToolAnnotations { .. },
    task_support:      mcp_types::TaskSupport = mcp_types::TaskSupport.Forbidden,
}

struct ResourceSlot {
    reg_id:      i32               = -1,
    handler_id:  i32               = 0,
    uri:         u8[..512]         = [],
    name:        u8[..128]         = [],
    title:       StrSpan           = StrSpan { .. },
    desc:        StrSpan           = StrSpan { .. },
    mime_type:   StrSpan           = StrSpan { .. },
    has_size:    bool              = false,
    size:        i64               = 0,
    annotations: StoredAnnotations = StoredAnnotations { .. },
}

struct TemplateSlot {
    reg_id:       i32               = -1,
    handler_id:   i32               = 0,
    uri_template: u8[..512]         = [],
    name:         u8[..128]         = [],
    title:        StrSpan           = StrSpan { .. },
    desc:         StrSpan           = StrSpan { .. },
    mime_type:    StrSpan           = StrSpan { .. },
    annotations:  StoredAnnotations = StoredAnnotations { .. },
}

struct StoredPromptArg {
    name:     u8[..128] = [],
    title:    StrSpan   = StrSpan { .. },
    desc:     StrSpan   = StrSpan { .. },
    required: bool      = false,
}

struct PromptSlot {
    reg_id:     i32                   = -1,
    handler_id: i32                   = 0,
    name:       u8[..128]             = [],
    title:      StrSpan               = StrSpan { .. },
    desc:       StrSpan               = StrSpan { .. },
    args:       StoredPromptArg[..16] = [],
}

struct CompletionSlot {
    reg_id: i32             = -1,
    entry:  CompletionEntry = CompletionEntry { .. },
}

struct RegistryMeta {
    next_handler_id: i32 = 1,
}

root struct RegistryArena {
    tools:       ToolSlot[>..]       = [],
    resources:   ResourceSlot[>..]   = [],
    templates:   TemplateSlot[>..]   = [],
    prompts:     PromptSlot[>..]     = [],
    completions: CompletionSlot[>..] = [],
    metas:       RegistryMeta[>..]   = [],
    strings:     u8[>..]             = [],
}

var reg_arena = RegistryArena { .. };

// Handle to growable registration tables populated during startup and immutable during dispatch.
struct ServerRegistry {
    id: i32 = -1,
}

fn new_server_registry() -> ServerRegistry {
    let idx = reg_arena.metas.len as! i32;
    reg_arena.metas.push(RegistryMeta { .. });
    return ServerRegistry { id: idx };
}

fn intern_reg_str(s: const u8[:]) -> StrSpan {
    if s.len == 0 { return StrSpan { .. }; }
    let off = reg_arena.strings.len as! i32;
    let len = s.len as! i32;
    reg_arena.strings.append(s);
    return StrSpan { off: off, len: len };
}

fn reg_str(sp: StrSpan) -> const u8[:] {
    guard sp.off >= 0 && sp.len > 0 else { return ""; }
    let start: i64 = sp.off;
    let end:   i64 = start + sp.len;
    guard end <= reg_arena.strings.len else { return ""; }
    return reg_arena.strings[start..end];
}

fn store_annotations(has_ann: bool, ann: const mcp_types::Annotations&) -> StoredAnnotations {
    if !has_ann { return StoredAnnotations { .. }; }
    return StoredAnnotations {
        has_annotations:    true,
        has_audience:       ann.has_audience,
        audience_user:      ann.audience_user,
        audience_assistant: ann.audience_assistant,
        has_priority:       ann.has_priority,
        priority:           ann.priority,
        last_modified:      intern_reg_str(ann.last_modified),
    };
}

fn load_annotations(sa: StoredAnnotations) -> bool, mcp_types::Annotations {
    if !sa.has_annotations { return false, mcp_types::Annotations { .. }; }
    return true, mcp_types::Annotations {
        has_audience:       sa.has_audience,
        audience_user:      sa.audience_user,
        audience_assistant: sa.audience_assistant,
        has_priority:       sa.has_priority,
        priority:           sa.priority,
        last_modified:      reg_str(sa.last_modified),
    };
}

fn store_tool_annotations(
    has_ann: bool,
    ann:     const mcp_types::ToolAnnotations&,
) -> StoredToolAnnotations {
    if !has_ann { return StoredToolAnnotations { .. }; }
    return StoredToolAnnotations {
        has_annotations:      true,
        title:                intern_reg_str(ann.title),
        has_read_only_hint:   ann.has_read_only_hint,
        read_only_hint:       ann.read_only_hint,
        has_destructive_hint: ann.has_destructive_hint,
        destructive_hint:     ann.destructive_hint,
        has_idempotent_hint:  ann.has_idempotent_hint,
        idempotent_hint:      ann.idempotent_hint,
        has_open_world_hint:  ann.has_open_world_hint,
        open_world_hint:      ann.open_world_hint,
    };
}

fn reg_tool_count(reg: const ServerRegistry&) -> i64 {
    var n: i64 = 0;
    for i in reg_arena.tools.len {
        if reg_arena.tools[i].reg_id == reg.id { n += 1; }
    }
    return n;
}

fn reg_resource_count(reg: const ServerRegistry&) -> i64 {
    var n: i64 = 0;
    for i in reg_arena.resources.len {
        if reg_arena.resources[i].reg_id == reg.id { n += 1; }
    }
    return n;
}

fn reg_template_count(reg: const ServerRegistry&) -> i64 {
    var n: i64 = 0;
    for i in reg_arena.templates.len {
        if reg_arena.templates[i].reg_id == reg.id { n += 1; }
    }
    return n;
}

fn reg_prompt_count(reg: const ServerRegistry&) -> i64 {
    var n: i64 = 0;
    for i in reg_arena.prompts.len {
        if reg_arena.prompts[i].reg_id == reg.id { n += 1; }
    }
    return n;
}

fn collect_reg_tool_indices(reg: const ServerRegistry&, out: i64[>..]&) {
    out.clear();
    for i in reg_arena.tools.len {
        if reg_arena.tools[i].reg_id == reg.id { out.push(i); }
    }
}

fn collect_reg_resource_indices(reg: const ServerRegistry&, out: i64[>..]&) {
    out.clear();
    for i in reg_arena.resources.len {
        if reg_arena.resources[i].reg_id == reg.id { out.push(i); }
    }
}

fn collect_reg_template_indices(reg: const ServerRegistry&, out: i64[>..]&) {
    out.clear();
    for i in reg_arena.templates.len {
        if reg_arena.templates[i].reg_id == reg.id { out.push(i); }
    }
}

fn collect_reg_prompt_indices(reg: const ServerRegistry&, out: i64[>..]&) {
    out.clear();
    for i in reg_arena.prompts.len {
        if reg_arena.prompts[i].reg_id == reg.id { out.push(i); }
    }
}

fn alloc_handler_id(reg: ServerRegistry&) -> i32 {
    let idx = reg.id as i64;
    guard idx >= 0 && idx < reg_arena.metas.len else { return -1; }
    let id = reg_arena.metas[idx].next_handler_id;
    reg_arena.metas[idx].next_handler_id += 1;
    return id;
}

fn completion_ref_eq(a: const mcp_types::CompletionRef&, b: const mcp_types::CompletionRef&) -> bool {
    match a {
        PromptRef pa => {
            return match b {
                PromptRef pb => pa.name[..] == pb.name[..],
                _ => false,
            };
        },
        ResourceTemplateRef ra => {
            return match b {
                ResourceTemplateRef rb => ra.uri[..] == rb.uri[..],
                _ => false,
            };
        },
    }
}

fn find_tool_by_name(reg: const ServerRegistry&, name: const u8[:]) -> i64 {
    for i in reg_arena.tools.len {
        if reg_arena.tools[i].reg_id == reg.id && reg_arena.tools[i].name[..] == name {
            return i;
        }
    }
    return -1;
}

fn find_resource_by_uri(reg: const ServerRegistry&, uri: const u8[:]) -> i64 {
    for i in reg_arena.resources.len {
        if reg_arena.resources[i].reg_id == reg.id && reg_arena.resources[i].uri[..] == uri {
            return i;
        }
    }
    return -1;
}

fn match_resource_template(reg: const ServerRegistry&, uri: const u8[:]) -> i64, UriParams, bool {
    for i in reg_arena.templates.len {
        if reg_arena.templates[i].reg_id != reg.id { continue; }
        let params, ok = match_uri_template(reg_arena.templates[i].uri_template[..], uri);
        if ok {
            return i, params, true;
        }
    }
    return -1, UriParams { .. }, false;
}

fn find_prompt_by_name(reg: const ServerRegistry&, name: const u8[:]) -> i64 {
    for i in reg_arena.prompts.len {
        if reg_arena.prompts[i].reg_id == reg.id && reg_arena.prompts[i].name[..] == name {
            return i;
        }
    }
    return -1;
}

fn find_completion(reg: const ServerRegistry&, target: const mcp_types::CompletionRef&) -> i64 {
    for i in reg_arena.completions.len {
        if reg_arena.completions[i].reg_id == reg.id &&
           completion_ref_eq(reg_arena.completions[i].entry.ref, target) {
            return i;
        }
    }
    return -1;
}

fn reg_add_tool(
    reg:          ServerRegistry&,
    name:         const u8[:],
    desc:         const u8[:],
    input_schema: mcp_schema::Schema,
) -> i32 {
    guard reg.id >= 0 && name.len > 0 && find_tool_by_name(reg, name) < 0 else { return -1; }
    var name_buf: u8[..128] = [];
    guard mcp_types::copy_bounded(name_buf, name) else { return -1; }
    let hid = alloc_handler_id(reg);
    reg_arena.tools.push(ToolSlot {
        reg_id:       reg.id,
        handler_id:   hid,
        name:         name_buf,
        desc:         intern_reg_str(desc),
        input_schema: input_schema,
        ..
    });
    return hid;
}

fn reg_add_tool_ex(reg: ServerRegistry&, def_in: mcp_types::ToolDef) -> i32 {
    guard reg.id >= 0 && def_in.name.len > 0 && find_tool_by_name(reg, def_in.name[..]) < 0 else {
        return -1;
    }
    let hid = if def_in.handler_id > 0 { def_in.handler_id } else { alloc_handler_id(reg) };
    reg_arena.tools.push(ToolSlot {
        reg_id:            reg.id,
        handler_id:        hid,
        name:              def_in.name,
        title:             intern_reg_str(def_in.title),
        desc:              intern_reg_str(def_in.description),
        input_schema:      def_in.input_schema,
        has_output_schema: def_in.has_output_schema,
        output_schema:     def_in.output_schema,
        annotations:       store_tool_annotations(def_in.has_annotations, def_in.annotations),
        task_support:      def_in.task_support,
    });
    return hid;
}

fn reg_add_resource(
    reg:       ServerRegistry&,
    uri:       const u8[:],
    name:      const u8[:],
    desc:      const u8[:],
    mime_type: const u8[:],
) -> i32 {
    guard reg.id >= 0 && uri.len > 0 && find_resource_by_uri(reg, uri) < 0 else { return -1; }
    var uri_buf:  u8[..512] = [];
    var name_buf: u8[..128] = [];
    guard mcp_types::copy_bounded(uri_buf, uri) else { return -1; }
    guard mcp_types::copy_bounded(name_buf, name) else { return -1; }
    let hid = alloc_handler_id(reg);
    reg_arena.resources.push(ResourceSlot {
        reg_id:     reg.id,
        handler_id: hid,
        uri:        uri_buf,
        name:       name_buf,
        desc:       intern_reg_str(desc),
        mime_type:  intern_reg_str(mime_type),
        ..
    });
    return hid;
}

fn reg_add_resource_ex(reg: ServerRegistry&, def_in: mcp_types::ResourceDef) -> i32 {
    guard reg.id >= 0 && def_in.uri.len > 0 && find_resource_by_uri(reg, def_in.uri[..]) < 0 else {
        return -1;
    }
    let hid = if def_in.handler_id > 0 { def_in.handler_id } else { alloc_handler_id(reg) };
    reg_arena.resources.push(ResourceSlot {
        reg_id:      reg.id,
        handler_id:  hid,
        uri:         def_in.uri,
        name:        def_in.name,
        title:       intern_reg_str(def_in.title),
        desc:        intern_reg_str(def_in.description),
        mime_type:   intern_reg_str(def_in.mime_type),
        has_size:    def_in.has_size,
        size:        def_in.size,
        annotations: store_annotations(def_in.has_annotations, def_in.annotations),
    });
    return hid;
}

fn reg_add_resource_template(
    reg:          ServerRegistry&,
    uri_template: const u8[:],
    name:         const u8[:],
    desc:         const u8[:],
    mime_type:    const u8[:],
) -> i32 {
    guard reg.id >= 0 && is_valid_uri_template(uri_template) else { return -1; }
    var tmpl_buf: u8[..512] = [];
    var name_buf: u8[..128] = [];
    guard mcp_types::copy_bounded(tmpl_buf, uri_template) else { return -1; }
    guard mcp_types::copy_bounded(name_buf, name) else { return -1; }
    let hid = alloc_handler_id(reg);
    reg_arena.templates.push(TemplateSlot {
        reg_id:       reg.id,
        handler_id:   hid,
        uri_template: tmpl_buf,
        name:         name_buf,
        desc:         intern_reg_str(desc),
        mime_type:    intern_reg_str(mime_type),
        ..
    });
    return hid;
}

fn reg_add_prompt(
    reg:  ServerRegistry&,
    name: const u8[:],
    desc: const u8[:],
    args: const mcp_types::PromptArg[:],
) -> i32 {
    guard reg.id >= 0 && name.len > 0 && find_prompt_by_name(reg, name) < 0 else { return -1; }
    guard args.len <= mcp_types::MAX_PROMPT_ARGS else { return -1; }
    var name_buf: u8[..128] = [];
    guard mcp_types::copy_bounded(name_buf, name) else { return -1; }
    let hid = alloc_handler_id(reg);
    var slot = PromptSlot {
        reg_id:     reg.id,
        handler_id: hid,
        name:       name_buf,
        desc:       intern_reg_str(desc),
        ..
    };
    for &a in args {
        slot.args.push(StoredPromptArg {
            name:     a.name,
            title:    intern_reg_str(a.title),
            desc:     intern_reg_str(a.description),
            required: a.required,
        });
    }
    reg_arena.prompts.push(slot);
    return hid;
}

fn reg_add_completion(reg: ServerRegistry&, target: mcp_types::CompletionRef) -> i32 {
    guard reg.id >= 0 && find_completion(reg, target) < 0 else { return -1; }
    let hid = alloc_handler_id(reg);
    reg_arena.completions.push(CompletionSlot {
        reg_id: reg.id,
        entry:  CompletionEntry { ref: target, handler_id: hid },
    });
    return hid;
}
