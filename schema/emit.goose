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

fn is_plain_json_str(s: const u8[:]) -> bool {
    for c in s {
        if c < 0x20 || c == '"' || c == '\\' { return false; }
    }
    return true;
}

fn hex_digit(n: u8) -> u8 {
    let d = n & 15;
    return if d < 10 { '0' + d } else { 'a' + (d - 10) };
}

fn write_json_str_escaped(out: u8[>..]&, s: const u8[:]) {
    for c in s {
        if c >= 0x20 && c != '"' && c != '\\' { out.push(c); continue; }
        if c == '"' || c == '\\' { out.push('\\'); out.push(c); }
        else if c == '\n' { out.append("\\n"); }
        else if c == '\r' { out.append("\\r"); }
        else if c == '\t' { out.append("\\t"); }
        else if c == 8 { out.append("\\b"); }
        else if c == 12 { out.append("\\f"); }
        else {
            out.append("\\u00");
            out.push(hex_digit(c >> 4));
            out.push(hex_digit(c));
        }
    }
}

fn write_json_str(out: u8[>..]&, s: const u8[:]) {
    out.push('"');
    if is_plain_json_str(s) { out.append(s); } else { write_json_str_escaped(out, s); }
    out.push('"');
}

// Emits optional "description" field if present on node.
fn emit_desc(node: const SchemaNode&, out: u8[>..]&) {
    guard node.desc_len > 0 else { return; }
    out.append(",\"description\":");
    write_json_str(out, arena_str(node.desc_off, node.desc_len));
}

// Emits optional "default" raw JSON literal if present on node.
fn emit_default(node: const SchemaNode&, out: u8[>..]&) {
    guard node.has_default && node.default_len > 0 else { return; }
    out.append(",\"default\":");
    out.append(arena_str(node.default_off, node.default_len));
}

// Emits optional "required" array for object properties marked required.
fn emit_required(node: const SchemaNode&, out: u8[>..]&) {
    var wrote_header = false;
    var cur = node.first_prop;
    for _ in node.prop_count {
        guard cur >= 0 && cur < default_arena.props.len else { break; }
        let p .= default_arena.props[cur];
        if p.required {
            if !wrote_header {
                out.append(",\"required\":[");
                wrote_header = true;
            } else {
                out.push(',');
            }
            write_json_str(out, arena_str(p.name_off, p.name_len));
        }
        cur = p.next_prop;
    }
    if wrote_header {
        out.push(']');
    }
}

// Emits v as an integer if prefer_int is true and v is an exact i64; returns true if emitted.
fn try_emit_exact_int(v: f64, prefer_int: bool, out: u8[>..]&) -> bool {
    guard prefer_int && v >= -9007199254740992.0 && v <= 9007199254740992.0 else { return false; }
    let iv = v as! i64;
    guard iv == v else { return false; }
    json::format_int(out, iv);
    return true;
}

// Emits a string schema node.
fn emit_string(node: const SchemaNode&, out: u8[>..]&) {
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
        write_json_str(out, arena_str(node.const_off, node.const_len));
    }
    if node.has_enum {
        out.append(",\"enum\":[");
        var cur = node.first_enum;
        var first = true;
        for _ in node.enum_count {
            guard cur >= 0 && cur < default_arena.enums.len else { break; }
            let item .= default_arena.enums[cur];
            if !first { out.push(','); }
            first = false;
            write_json_str(out, arena_str(item.str_off, item.str_len));
            cur = item.next_item;
        }
        out.push(']');
    }
    emit_default(node, out);
    out.push('}');
}

// Emits an integer or number schema node.
fn emit_numeric(node: const SchemaNode&, type_name: const u8[:], prefer_int: bool, out: u8[>..]&) {
    out.append("{\"type\":\"");
    out.append(type_name);
    out.push('"');
    emit_desc(node, out);
    if node.has_min {
        out.append(",\"minimum\":");
        if !try_emit_exact_int(node.min_val, prefer_int, out) {
            json::format_number(out, node.min_val);
        }
    }
    if node.has_max {
        out.append(",\"maximum\":");
        if !try_emit_exact_int(node.max_val, prefer_int, out) {
            json::format_number(out, node.max_val);
        }
    }
    emit_default(node, out);
    out.push('}');
}

// Emits a boolean schema node.
fn emit_boolean(node: const SchemaNode&, out: u8[>..]&) {
    out.append("{\"type\":\"boolean\"");
    emit_desc(node, out);
    emit_default(node, out);
    out.push('}');
}

// Emits an object schema node and its child properties.
fn emit_object(node: const SchemaNode&, out: u8[>..]&, depth: i32) {
    out.append("{\"type\":\"object\"");
    emit_desc(node, out);
    if node.prop_count > 0 {
        out.append(",\"properties\":{");
        var cur = node.first_prop;
        var first = true;
        for _ in node.prop_count {
            guard cur >= 0 && cur < default_arena.props.len else { break; }
            let p .= default_arena.props[cur];
            if !first { out.push(','); }
            first = false;
            write_json_str(out, arena_str(p.name_off, p.name_len));
            out.push(':');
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
fn emit_array(node: const SchemaNode&, out: u8[>..]&, depth: i32) {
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
    let node .= default_arena.nodes[node_idx];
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
