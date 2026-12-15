// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// MCP content blocks, roles, and annotations (text, image, audio, resource link, embedded resource).
namespace mcp_types;

import std;

// Participant role in prompts and sampling messages.
enum Role {
    User,
    Assistant,
}

fn role_str(r: Role) -> const u8[:] {
    match r {
        User => "user",
        Assistant => "assistant",
    }
}

fn parse_role(s: const u8[:]) -> Role, bool {
    if s == "user" { return Role.User, true; }
    if s == "assistant" { return Role.Assistant, true; }
    return Role.User, false;
}

// Optional metadata guiding client rendering and priority.
struct Annotations {
    has_audience:       bool        = false,
    audience_user:      bool        = false,
    audience_assistant: bool        = false,
    has_priority:       bool        = false,
    priority:           f64         = 0.0,
    last_modified:      const u8[:] = "",
}

struct TextContent {
    text:            const u8[:] = "",
    has_annotations: bool        = false,
    annotations:     Annotations = Annotations { .. },
}

struct ImageContent {
    data:            const u8[:] = "",
    mime_type:       const u8[:] = "",
    has_annotations: bool        = false,
    annotations:     Annotations = Annotations { .. },
}

struct AudioContent {
    data:            const u8[:] = "",
    mime_type:       const u8[:] = "",
    has_annotations: bool        = false,
    annotations:     Annotations = Annotations { .. },
}

struct ResourceLinkContent {
    uri:             const u8[:] = "",
    name:            const u8[:] = "",
    title:           const u8[:] = "",
    description:     const u8[:] = "",
    mime_type:       const u8[:] = "",
    has_size:        bool        = false,
    size:            i64         = 0,
    has_annotations: bool        = false,
    annotations:     Annotations = Annotations { .. },
}

enum ResourceBody {
    Text { text: const u8[:] },
    Blob { blob: const u8[:] },
}

struct EmbeddedResourceContent {
    uri:             const u8[:]  = "",
    mime_type:       const u8[:]  = "",
    body:            ResourceBody = ResourceBody.Text { text: "" },
    has_annotations: bool         = false,
    annotations:     Annotations  = Annotations { .. },
}

enum ContentBlock {
    Text { text: TextContent },
    Image { image: ImageContent },
    Audio { audio: AudioContent },
    ResourceLink { link: ResourceLinkContent },
    EmbeddedResource { resource: EmbeddedResourceContent },
}

fn text_block(text: const u8[:]) -> ContentBlock {
    return ContentBlock.Text { text: TextContent { text: text, .. } };
}

fn image_block(data: const u8[:], mime_type: const u8[:]) -> ContentBlock {
    return ContentBlock.Image {
        image: ImageContent { data: data, mime_type: mime_type, .. },
    };
}

fn audio_block(data: const u8[:], mime_type: const u8[:]) -> ContentBlock {
    return ContentBlock.Audio {
        audio: AudioContent { data: data, mime_type: mime_type, .. },
    };
}

fn resource_link_block(
    uri:       const u8[:],
    name:      const u8[:],
    mime_type: const u8[:],
) -> ContentBlock {
    return ContentBlock.ResourceLink {
        link: ResourceLinkContent { uri: uri, name: name, mime_type: mime_type, .. },
    };
}

fn embedded_text_block(
    uri:       const u8[:],
    mime_type: const u8[:],
    text:      const u8[:],
) -> ContentBlock {
    return ContentBlock.EmbeddedResource {
        resource: EmbeddedResourceContent {
            uri:       uri,
            mime_type: mime_type,
            body:      ResourceBody.Text { text: text },
            ..
        },
    };
}

fn embedded_blob_block(
    uri:       const u8[:],
    mime_type: const u8[:],
    blob:      const u8[:],
) -> ContentBlock {
    return ContentBlock.EmbeddedResource {
        resource: EmbeddedResourceContent {
            uri:       uri,
            mime_type: mime_type,
            body:      ResourceBody.Blob { blob: blob },
            ..
        },
    };
}
