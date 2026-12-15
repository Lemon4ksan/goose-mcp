// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// MCP resource definitions, resource template metadata, resource content payloads, and subscriptions.
namespace mcp_types;

import std;
import .protocol;
import .content;

// Registered static MCP resource (`resources/list`, `resources/read`).
struct ResourceDef {
    uri:             u8[..512]   = [],
    name:            u8[..128]   = [],
    title:           const u8[:] = "",
    description:     const u8[:] = "",
    mime_type:       const u8[:] = "",
    has_size:        bool        = false,
    size:            i64         = 0,
    icons:           Icon[..4]   = [],
    has_annotations: bool        = false,
    annotations:     Annotations = Annotations { .. },
    handler_id:      i32         = 0,
}

// Registered RFC 6570 parameterized resource template (`resources/templates/list`).
struct ResourceTemplateDef {
    uri_template:    u8[..512]   = [],
    name:            u8[..128]   = [],
    title:           const u8[:] = "",
    description:     const u8[:] = "",
    mime_type:       const u8[:] = "",
    icons:           Icon[..4]   = [],
    has_annotations: bool        = false,
    annotations:     Annotations = Annotations { .. },
    handler_id:      i32         = 0,
}

// Resource payload item returned by `resources/read`.
struct ResourceContent {
    uri:       const u8[:]  = "",
    mime_type: const u8[:]  = "",
    body:      ResourceBody = ResourceBody.Text { text: "" },
}

// Tracked resource subscription entry for `resources/subscribe` / `unsubscribe`.
struct ResourceSubscription {
    active: bool      = false,
    uri:    u8[..512] = [],
}

fn make_resource_def(
    uri:        const u8[:],
    name:       const u8[:],
    desc:       const u8[:],
    mime_type:  const u8[:],
    handler_id: i32,
) -> ResourceDef, bool {
    var def = ResourceDef {
        description: desc,
        mime_type:   mime_type,
        handler_id:  handler_id,
        ..
    };
    guard copy_bounded(def.uri, uri) else { return def, false; }
    guard copy_bounded(def.name, name) else { return def, false; }
    return def, true;
}

fn make_resource_template_def(
    uri_template: const u8[:],
    name:         const u8[:],
    desc:         const u8[:],
    mime_type:    const u8[:],
    handler_id:   i32,
) -> ResourceTemplateDef, bool {
    var def = ResourceTemplateDef {
        description: desc,
        mime_type:   mime_type,
        handler_id:  handler_id,
        ..
    };
    guard copy_bounded(def.uri_template, uri_template) else { return def, false; }
    guard copy_bounded(def.name, name) else { return def, false; }
    return def, true;
}

fn text_resource_content(uri: const u8[:], mime_type: const u8[:], text: const u8[:]) -> ResourceContent {
    return ResourceContent {
        uri:       uri,
        mime_type: mime_type,
        body:      ResourceBody.Text { text: text },
    };
}

fn blob_resource_content(uri: const u8[:], mime_type: const u8[:], blob: const u8[:]) -> ResourceContent {
    return ResourceContent {
        uri:       uri,
        mime_type: mime_type,
        body:      ResourceBody.Blob { blob: blob },
    };
}
