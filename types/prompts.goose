// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// MCP prompt definitions, prompt messages, and argument completion metadata.
namespace mcp_types;

import std;
import .protocol;
import .content;

const MAX_PROMPT_ARGS:       i64 = 16;
const MAX_COMPLETION_VALUES: i64 = 100;

// Argument metadata for a registered prompt (`prompts/list`).
struct PromptArg {
    name:        u8[..128]   = [],
    title:       const u8[:] = "",
    description: const u8[:] = "",
    required:    bool        = false,
}

// Registered prompt template (`prompts/list`, `prompts/get`).
struct PromptDef {
    name:        u8[..128]       = [],
    title:       const u8[:]     = "",
    description: const u8[:]     = "",
    args:        PromptArg[..16] = [],
    icons:       Icon[..4]       = [],
    handler_id:  i32             = 0,
}

// Single message returned by `prompts/get`.
struct PromptMessage {
    role:    Role         = Role.User,
    content: ContentBlock = ContentBlock.Text { text: TextContent { .. } },
}

// Target reference for `completion/complete`.
enum CompletionRef {
    PromptRef { name: u8[..128] },
    ResourceTemplateRef { uri: u8[..512] },
}

struct CompletionArgument {
    name:  u8[..128]   = [],
    value: const u8[:] = "",
}

struct CompletionResult {
    values:    const u8[:][..100] = [],
    has_total: bool               = false,
    total:     i64                = 0,
    has_more:  bool               = false,
}

fn make_prompt_arg(
    name:     const u8[:],
    desc:     const u8[:],
    required: bool,
) -> PromptArg, bool {
    var arg = PromptArg {
        description: desc,
        required:    required,
        ..
    };
    guard copy_bounded(arg.name, name) else { return arg, false; }
    return arg, true;
}

fn make_prompt_def(
    name:       const u8[:],
    desc:       const u8[:],
    args:       const PromptArg[:],
    handler_id: i32,
) -> PromptDef, bool {
    guard args.len <= MAX_PROMPT_ARGS else {
        return PromptDef { description: desc, handler_id: handler_id, .. }, false;
    }
    var def = PromptDef {
        description: desc,
        handler_id:  handler_id,
        ..
    };
    guard copy_bounded(def.name, name) else { return def, false; }
    for &a in args {
        def.args.push(copy(a));
    }
    return def, true;
}

fn prompt_completion_ref(name: const u8[:]) -> CompletionRef, bool {
    var buf: u8[..128] = [];
    guard copy_bounded(buf, name) else {
        return CompletionRef.PromptRef { name: buf }, false;
    }
    return CompletionRef.PromptRef { name: buf }, true;
}

fn resource_completion_ref(uri: const u8[:]) -> CompletionRef, bool {
    var buf: u8[..512] = [];
    guard copy_bounded(buf, uri) else {
        return CompletionRef.ResourceTemplateRef { uri: buf }, false;
    }
    return CompletionRef.ResourceTemplateRef { uri: buf }, true;
}
