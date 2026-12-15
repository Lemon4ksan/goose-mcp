// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Server-to-client request and response types: roots, sampling (with tools), and elicitation.
namespace mcp_types;

import std;
import schema.builder;
import .protocol;
import .content;

const MAX_SAMPLING_MESSAGES: i64 = 16;
const MAX_SAMPLING_HINTS:    i64 = 8;
const MAX_SAMPLING_STOPS:    i64 = 8;
const MAX_SAMPLING_TOOLS:    i64 = 16;

// Client filesystem or workspace root (`roots/list`).
struct Root {
    uri:  u8[..512]   = [],
    name: const u8[:] = "",
}

fn make_root(uri: const u8[:], name: const u8[:]) -> Root, bool {
    var r = Root { name: name, .. };
    guard copy_bounded(r.uri, uri) else { return r, false; }
    return r, true;
}

// Model name hint in `sampling/createMessage`.
struct ModelHint {
    name: const u8[:] = "",
}

struct SamplingMessage {
    role:    Role         = Role.User,
    content: ContentBlock = ContentBlock.Text { text: TextContent { .. } },
}

enum IncludeContext {
    None,
    ThisServer,
    AllServers,
}

fn include_context_str(c: IncludeContext) -> const u8[:] {
    match c {
        None => "none",
        ThisServer => "thisServer",
        AllServers => "allServers",
    }
}

enum ToolChoiceMode {
    Auto,
    Required,
    None,
}

fn tool_choice_mode_str(m: ToolChoiceMode) -> const u8[:] {
    match m {
        Auto => "auto",
        Required => "required",
        None => "none",
    }
}

struct SamplingToolChoice {
    has_mode: bool           = false,
    mode:     ToolChoiceMode = ToolChoiceMode.Auto,
}

struct SamplingTool {
    name:         u8[..128]          = [],
    description:  const u8[:]        = "",
    input_schema: mcp_schema::Schema = mcp_schema::Schema { .. },
}

fn make_sampling_tool(
    name:         const u8[:],
    desc:         const u8[:],
    input_schema: mcp_schema::Schema,
) -> SamplingTool, bool {
    var t = SamplingTool { description: desc, input_schema: input_schema, .. };
    guard copy_bounded(t.name, name) else { return t, false; }
    return t, true;
}

// Parameters for `sampling/createMessage`.
struct SamplingRequest {
    messages:                  SamplingMessage[..16] = [],
    model_hints:               ModelHint[..8]        = [],
    has_cost_priority:         bool                  = false,
    cost_priority:             f64                   = 0.0,
    has_speed_priority:        bool                  = false,
    speed_priority:            f64                   = 0.0,
    has_intelligence_priority: bool                  = false,
    intelligence_priority:     f64                   = 0.0,
    system_prompt:             const u8[:]           = "",
    include_context:           IncludeContext        = IncludeContext.None,
    has_temperature:           bool                  = false,
    temperature:               f64                   = 0.0,
    max_tokens:                i64                   = 1024,
    stop_sequences:            const u8[:][..8]      = [],
    tools:                     SamplingTool[..16]    = [],
    has_tool_choice:           bool                  = false,
    tool_choice:               SamplingToolChoice    = SamplingToolChoice { .. },
}

// Result from `sampling/createMessage`.
struct SamplingResult {
    role:        Role         = Role.Assistant,
    content:     ContentBlock = ContentBlock.Text { text: TextContent { .. } },
    model:       const u8[:]  = "",
    stop_reason: const u8[:]  = "",
}

// Form or out-of-band URL elicitation request (`elicitation/create`).
enum ElicitationRequest {
    Form { message: const u8[:], requested_schema: mcp_schema::Schema },
    Url { message: const u8[:], url: const u8[:], elicitation_id: u8[..128] },
}

enum ElicitationAction {
    Accept,
    Decline,
    Cancel,
}

fn elicitation_action_str(a: ElicitationAction) -> const u8[:] {
    match a {
        Accept => "accept",
        Decline => "decline",
        Cancel => "cancel",
    }
}

fn parse_elicitation_action(s: const u8[:]) -> ElicitationAction, bool {
    if s == "accept" { return ElicitationAction.Accept, true; }
    if s == "decline" { return ElicitationAction.Decline, true; }
    if s == "cancel" { return ElicitationAction.Cancel, true; }
    return ElicitationAction.Cancel, false;
}

// Client response to `elicitation/create` (`Accept` carries raw JSON object slice).
enum ElicitationResult {
    Accept { content: const u8[:] },
    Decline,
    Cancel,
}

fn form_elicitation(message: const u8[:], requested_schema: mcp_schema::Schema) -> ElicitationRequest {
    return ElicitationRequest.Form { message: message, requested_schema: requested_schema };
}

fn url_elicitation(
    message:        const u8[:],
    url:            const u8[:],
    elicitation_id: const u8[:],
) -> ElicitationRequest, bool {
    var id_buf: u8[..128] = [];
    guard copy_bounded(id_buf, elicitation_id) else {
        return ElicitationRequest.Url { message: message, url: url, elicitation_id: id_buf }, false;
    }
    return ElicitationRequest.Url { message: message, url: url, elicitation_id: id_buf }, true;
}
