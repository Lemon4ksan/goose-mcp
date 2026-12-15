// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// MCP tool definitions, behavioral annotations, task support modes, and tool call results.
namespace mcp_types;

import std;
import schema.builder;
import .protocol;
import .content;

const MAX_CALL_RESULT_BLOCKS: i64 = 16;

// Optional behavioral hints for MCP tools (`tools/list`).
struct ToolAnnotations {
    title:                const u8[:] = "",
    has_read_only_hint:   bool        = false,
    read_only_hint:       bool        = false,
    has_destructive_hint: bool        = false,
    destructive_hint:     bool        = true,
    has_idempotent_hint:  bool        = false,
    idempotent_hint:      bool        = false,
    has_open_world_hint:  bool        = false,
    open_world_hint:      bool        = true,
}

// Whether a tool supports or requires asynchronous task execution (`2025-11-25`).
enum TaskSupport {
    Forbidden,
    Optional,
    Required,
}

fn task_support_str(ts: TaskSupport) -> const u8[:] {
    match ts {
        Forbidden => "forbidden",
        Optional => "optional",
        Required => "required",
    }
}

fn parse_task_support(s: const u8[:]) -> TaskSupport, bool {
    if s == "forbidden" { return TaskSupport.Forbidden, true; }
    if s == "optional" { return TaskSupport.Optional, true; }
    if s == "required" { return TaskSupport.Required, true; }
    return TaskSupport.Forbidden, false;
}

// Registered MCP tool entry (`tools/list`, `tools/call`).
struct ToolDef {
    name:              u8[..128]          = [],
    title:             const u8[:]        = "",
    description:       const u8[:]        = "",
    icons:             Icon[..4]          = [],
    input_schema:      mcp_schema::Schema = mcp_schema::Schema { .. },
    has_output_schema: bool               = false,
    output_schema:     mcp_schema::Schema = mcp_schema::Schema { .. },
    has_annotations:   bool               = false,
    annotations:       ToolAnnotations    = ToolAnnotations { .. },
    task_support:      TaskSupport        = TaskSupport.Forbidden,
    handler_id:        i32                = 0,
}

// Result payload for `tools/call`.
struct CallToolResult {
    content:                ContentBlock[..16] = [],
    has_structured_content: bool               = false,
    structured_content:     const u8[:]        = "",
    is_error:               bool               = false,
}

fn make_tool_def(
    name:         const u8[:],
    desc:         const u8[:],
    input_schema: mcp_schema::Schema,
    handler_id:   i32,
) -> ToolDef, bool {
    var def = ToolDef {
        description:  desc,
        input_schema: input_schema,
        handler_id:   handler_id,
        ..
    };
    guard copy_bounded(def.name, name) else { return def, false; }
    return def, true;
}

fn make_tool_def_ex(
    name:              const u8[:],
    title:             const u8[:],
    desc:              const u8[:],
    input_schema:      mcp_schema::Schema,
    has_output_schema: bool,
    output_schema:     mcp_schema::Schema,
    has_annotations:   bool,
    annotations:       ToolAnnotations,
    task_support:      TaskSupport,
    handler_id:        i32,
) -> ToolDef, bool {
    var def = ToolDef {
        title:             title,
        description:       desc,
        input_schema:      input_schema,
        has_output_schema: has_output_schema,
        output_schema:     output_schema,
        has_annotations:   has_annotations,
        annotations:       annotations,
        task_support:      task_support,
        handler_id:        handler_id,
        ..
    };
    guard copy_bounded(def.name, name) else { return def, false; }
    return def, true;
}
