// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Draft 2020-12 JSON Schema serializer for mcp_schema::Schema.
namespace mcp_schema;

import std;
import json;
import .builder;

// Appends the Draft 2020-12 JSON Schema representation of s to out.
fn emit_json(s: const Schema&, out: u8[>..]&) {
    emit_node(s.root, out, 0);
}

// Emits optional "description" field if present on node.
fn emit_desc(node: SchemaNode, out: u8[>..]&) {
    guard node.desc_len > 0 else { return; }
    out.append(",\"description\":");
    json::format_string(out, arena_str(node.desc_off, node.desc_len));
}

// Emits optional "default" raw JSON literal if present on node.
fn emit_default(node: SchemaNode, out: u8[>..]&) {
    guard node.has_default && node.default_len > 0 else { return; }
    out.append(",\"default\":");
    out.append(arena_str(node.default_off, node.default_len));
}

// Emits optional "required" array for object properties marked required.
fn emit_required(node: SchemaNode, out: u8[>..]&) {
    var wrote_header = false;
    var cur = node.first_prop;
    while cur >= 0 && cur < default_arena.props.len {
        let p = default_arena.props[cur];
        if p.required {
            if !wrote_header {
                out.append(",\"required\":[");
                wrote_header = true;
            } else {
                out.push(',');
            }
            json::format_string(out, arena_str(p.name_off, p.name_len));
        }
        cur = p.next_prop;
    }
    if wrote_header {
        out.push(']');
    }
}

// Emits a single numeric bound value, preferring integer formatting when exact on integer schemas.
fn emit_bound_num(v: f64, prefer_int: bool, out: u8[>..]&) {
    if prefer_int && v >= -9007199254740992.0 && v <= 9007199254740992.0 {
        let iv = v as! i64;
        if iv == v {
            json::format_int(out, iv);
            return;
        }
    }
    json::format_number(out, v);
}

// Emits a string schema node.
fn emit_string(node: SchemaNode, out: u8[>..]&) {
    out.append("{\"type\":\"string\"");
    emit_desc(node, out);
    if node.has_min_len {
        out.append(",\"minLength\":");
        json::format_int(out, node.min_len);
    }
    if node.has_max_len {
        out.append(",\"maxLength\":");
        json::format_int(out, node.max_len);
    }
    if node.has_const {
        out.append(",\"const\":");
        json::format_string(out, arena_str(node.const_off, node.const_len));
    }
    if node.has_enum {
        out.append(",\"enum\":[");
        var cur = node.first_enum;
        var first = true;
        while cur >= 0 && cur < default_arena.enums.len {
            let item = default_arena.enums[cur];
            if !first { out.push(','); }
            first = false;
            json::format_string(out, arena_str(item.str_off, item.str_len));
            cur = item.next_item;
        }
        out.push(']');
    }
    emit_default(node, out);
    out.push('}');
}

// Emits an integer or number schema node.
fn emit_numeric(node: SchemaNode, type_name: const u8[:], prefer_int: bool, out: u8[>..]&) {
    out.append("{\"type\":\"");
    out.append(type_name);
    out.push('"');
    emit_desc(node, out);
    if node.has_min {
        out.append(",\"minimum\":");
        emit_bound_num(node.min_val, prefer_int, out);
    }
    if node.has_max {
        out.append(",\"maximum\":");
        emit_bound_num(node.max_val, prefer_int, out);
    }
    emit_default(node, out);
    out.push('}');
}

// Emits a boolean schema node.
fn emit_boolean(node: SchemaNode, out: u8[>..]&) {
    out.append("{\"type\":\"boolean\"");
    emit_desc(node, out);
    emit_default(node, out);
    out.push('}');
}

// Emits an object schema node and its child properties.
fn emit_object(node: SchemaNode, out: u8[>..]&, depth: i32) {
    out.append("{\"type\":\"object\"");
    emit_desc(node, out);
    if node.prop_count > 0 {
        out.append(",\"properties\":{");
        var cur = node.first_prop;
        var first = true;
        while cur >= 0 && cur < default_arena.props.len {
            let p = default_arena.props[cur];
            if !first { out.push(','); }
            first = false;
            json::format_key(out, arena_str(p.name_off, p.name_len));
            emit_node(p.node_idx, out, depth + 1);
            cur = p.next_prop;
        }
        out.push('}');
    }
    emit_required(node, out);
    if node.has_additional_props {
        out.append(",\"additionalProperties\":");
        json::format_bool(out, node.additional_props);
    }
    emit_default(node, out);
    out.push('}');
}

// Emits an array schema node and its items schema.
fn emit_array(node: SchemaNode, out: u8[>..]&, depth: i32) {
    out.append("{\"type\":\"array\"");
    emit_desc(node, out);
    if node.elem_node >= 0 {
        out.append(",\"items\":");
        emit_node(node.elem_node, out, depth + 1);
    }
    if node.has_min_items {
        out.append(",\"minItems\":");
        json::format_int(out, node.min_items);
    }
    if node.has_max_items {
        out.append(",\"maxItems\":");
        json::format_int(out, node.max_items);
    }
    emit_default(node, out);
    out.push('}');
}

// Recursively emits a schema node by arena index with depth guard.
recursive fn emit_node(node_idx: i32, out: u8[>..]&, depth: i32) {
    guard depth <= MAX_JSON_DEPTH else { out.append("{}"); return; }
    guard node_idx >= 0 && node_idx < default_arena.nodes.len else { out.append("{}"); return; }
    let node = default_arena.nodes[node_idx];
    match node.kind {
        Raw => {
            let raw_s = arena_str(node.raw_off, node.raw_len);
            if raw_s.len == 0 { out.append("{}"); } else { out.append(raw_s); }
        },
        Object => { emit_object(node, out, depth); },
        String => { emit_string(node, out); },
        Integer => { emit_numeric(node, "integer", true, out); },
        Number => { emit_numeric(node, "number", false, out); },
        Boolean => { emit_boolean(node, out); },
        Array => { emit_array(node, out, depth); },
    }
}
