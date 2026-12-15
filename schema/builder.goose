// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Compact AST arena, constructors, and UFCS mutators for MCP JSON Schemas.
namespace mcp_schema;

import std;

let MAX_JSON_DEPTH: i32 = 64;

// Kind of JSON Schema node stored in the arena.
enum SchemaKind {
    Object,
    String,
    Integer,
    Number,
    Boolean,
    Array,
    Raw,
}

// Single property entry on an Object schema node, linked in insertion order.
struct SchemaProp {
    name_off:  i32  = 0,
    name_len:  i32  = 0,
    node_idx:  i32  = -1,
    required:  bool = false,
    next_prop: i32  = -1,
}

// Single string entry for an enum constraint list.
struct SchemaStrItem {
    str_off:   i32 = 0,
    str_len:   i32 = 0,
    next_item: i32 = -1,
}

// Fixed-size AST node stored in SchemaArena.nodes.
struct SchemaNode {
    kind:                 SchemaKind = SchemaKind.Object,
    desc_off:             i32        = 0,
    desc_len:             i32        = 0,
    raw_off:              i32        = 0,
    raw_len:              i32        = 0,
    has_default:          bool       = false,
    default_off:          i32        = 0,
    default_len:          i32        = 0,
    first_prop:           i32        = -1,
    last_prop:            i32        = -1,
    prop_count:           i32        = 0,
    has_additional_props: bool       = false,
    additional_props:     bool       = true,
    elem_node:            i32        = -1,
    has_min_items:        bool       = false,
    min_items:            i64        = 0,
    has_max_items:        bool       = false,
    max_items:            i64        = 0,
    has_min_len:          bool       = false,
    min_len:              i64        = 0,
    has_max_len:          bool       = false,
    max_len:              i64        = 0,
    has_const:            bool       = false,
    const_off:            i32        = 0,
    const_len:            i32        = 0,
    has_enum:             bool       = false,
    first_enum:           i32        = -1,
    last_enum:            i32        = -1,
    enum_count:           i32        = 0,
    has_min:              bool       = false,
    min_val:              f64        = 0.0,
    has_max:              bool       = false,
    max_val:              f64        = 0.0,
}

// Growable AST arena holding all schema nodes, property links, enum items, and interned strings.
root struct SchemaArena {
    nodes:   SchemaNode[>..]    = [],
    props:   SchemaProp[>..]    = [],
    enums:   SchemaStrItem[>..] = [],
    strings: u8[>..]            = [],
}

var default_arena = SchemaArena { .. };

// Lightweight handle referencing a root SchemaNode inside the schema arena.
struct Schema {
    root: i32 = -1,
}

// Interns a byte slice into strings and returns (offset, length).
fn intern_str(strings: u8[>..]&, s: const u8[:]) -> i32, i32 {
    if s.len == 0 { return 0, 0; }
    let off = strings.len as! i32;
    let len = s.len as! i32;
    strings.append(s);
    return off, len;
}

// Returns a read-only view of an interned string in default_arena.strings.
fn arena_str(off: i32, len: i32) -> const u8[:] {
    guard off >= 0 && len > 0 else { return ""; }
    let start: i64 = off;
    let end:   i64 = start + len;
    guard end <= default_arena.strings.len else { return ""; }
    return default_arena.strings[start..end];
}

// Appends a SchemaNode to default_arena.nodes and returns its arena index.
fn push_node(node: SchemaNode) -> i32 {
    let idx = default_arena.nodes.len as! i32;
    default_arena.nodes.push(node);
    return idx;
}

// Allocates a new SchemaNode of the given kind and returns its arena index.
fn alloc_node(kind: SchemaKind) -> i32 {
    return push_node(SchemaNode { kind: kind, .. });
}

// Sets description on a node index if non-empty.
fn set_node_desc(node_idx: i32, desc: const u8[:]) {
    guard desc.len > 0 else { return; }
    guard node_idx >= 0 && node_idx < default_arena.nodes.len else { return; }
    let off, len = intern_str(default_arena.strings, desc);
    guard node_idx < default_arena.nodes.len else { return; }
    let node .= default_arena.nodes[node_idx];
    node.desc_off = off;
    node.desc_len = len;
}

// Attaches or updates a named property on an Object node.
fn attach_prop(obj_idx: i32, name: const u8[:], child_idx: i32, required: bool) {
    guard obj_idx >= 0 && obj_idx < default_arena.nodes.len else { return; }
    guard child_idx >= 0 && child_idx < default_arena.nodes.len else { return; }
    guard default_arena.nodes[obj_idx].kind == SchemaKind.Object else { return; }

    var cur = default_arena.nodes[obj_idx].first_prop;
    let prop_count = default_arena.nodes[obj_idx].prop_count;
    for _ in prop_count {
        guard cur >= 0 && cur < default_arena.props.len else { break; }
        let p .= default_arena.props[cur];
        let existing = arena_str(p.name_off, p.name_len);
        if existing == name {
            p.node_idx = child_idx;
            p.required = required;
            return;
        }
        cur = p.next_prop;
    }

    let n_off, n_len = intern_str(default_arena.strings, name);
    let p_idx = default_arena.props.len as! i32;
    default_arena.props.push(SchemaProp {
        name_off:  n_off,
        name_len:  n_len,
        node_idx:  child_idx,
        required:  required,
        next_prop: -1,
    });
    guard obj_idx < default_arena.nodes.len else { return; }
    let prev_last = default_arena.nodes[obj_idx].last_prop;
    if prev_last >= 0 && prev_last < default_arena.props.len {
        default_arena.props[prev_last].next_prop = p_idx;
    } else {
        default_arena.nodes[obj_idx].first_prop = p_idx;
    }
    let obj .= default_arena.nodes[obj_idx];
    obj.last_prop = p_idx;
    obj.prop_count += 1;
}

// --- Constructors ------------------------------------------------------------

// Creates an empty object schema.
fn object() -> Schema {
    return Schema { root: alloc_node(SchemaKind.Object) };
}

// Creates an object schema and passes it to a setup block.
fn object<F: fn(Schema&)>() -> Schema {
    var s = object();
    F(s);
    return s;
}

// Creates a string schema.
fn string() -> Schema {
    return Schema { root: alloc_node(SchemaKind.String) };
}

// Creates an integer schema.
fn integer() -> Schema {
    return Schema { root: alloc_node(SchemaKind.Integer) };
}

// Creates a number (floating-point) schema.
fn number() -> Schema {
    return Schema { root: alloc_node(SchemaKind.Number) };
}

// Creates a boolean schema.
fn boolean() -> Schema {
    return Schema { root: alloc_node(SchemaKind.Boolean) };
}

// Creates an array schema with the given item schema.
fn array(item_schema: Schema) -> Schema {
    return Schema { root: push_node(SchemaNode { kind: SchemaKind.Array, elem_node: item_schema.root, .. }) };
}

// Creates a raw JSON schema passthrough from a JSON object slice.
fn raw(json_slice: const u8[:]) -> Schema {
    let off, len = intern_str(default_arena.strings, json_slice);
    return Schema { root: push_node(SchemaNode { kind: SchemaKind.Raw, raw_off: off, raw_len: len, .. }) };
}

// --- UFCS Property Mutators --------------------------------------------------

// Sets the description on any schema node.
fn describe(s: Schema&, desc: const u8[:]) {
    set_node_desc(s.root, desc);
}

// Attaches an existing schema as a named property on an object schema.
fn prop(s: Schema&, name: const u8[:], desc: const u8[:], child: Schema, required: bool = false) {
    set_node_desc(child.root, desc);
    attach_prop(s.root, name, child.root, required);
}

// Adds a string property to an object schema.
fn prop_string(s: Schema&, name: const u8[:], desc: const u8[:] = "", required: bool = false) {
    let c = alloc_node(SchemaKind.String);
    set_node_desc(c, desc);
    attach_prop(s.root, name, c, required);
}

// Adds a string property and configures it via a setup block.
fn prop_string<F: fn(Schema&)>(s: Schema&, name: const u8[:], desc: const u8[:], required: bool) {
    var child = string();
    set_node_desc(child.root, desc);
    F(child);
    attach_prop(s.root, name, child.root, required);
}

// Adds an integer property to an object schema.
fn prop_int(s: Schema&, name: const u8[:], desc: const u8[:] = "", required: bool = false) {
    let c = alloc_node(SchemaKind.Integer);
    set_node_desc(c, desc);
    attach_prop(s.root, name, c, required);
}

// Adds an integer property and configures it via a setup block.
fn prop_int<F: fn(Schema&)>(s: Schema&, name: const u8[:], desc: const u8[:], required: bool) {
    var child = integer();
    set_node_desc(child.root, desc);
    F(child);
    attach_prop(s.root, name, child.root, required);
}

// Adds a number property to an object schema.
fn prop_number(s: Schema&, name: const u8[:], desc: const u8[:] = "", required: bool = false) {
    let c = alloc_node(SchemaKind.Number);
    set_node_desc(c, desc);
    attach_prop(s.root, name, c, required);
}

// Adds a number property and configures it via a setup block.
fn prop_number<F: fn(Schema&)>(s: Schema&, name: const u8[:], desc: const u8[:], required: bool) {
    var child = number();
    set_node_desc(child.root, desc);
    F(child);
    attach_prop(s.root, name, child.root, required);
}

// Adds a boolean property to an object schema.
fn prop_bool(s: Schema&, name: const u8[:], desc: const u8[:] = "", required: bool = false) {
    let c = alloc_node(SchemaKind.Boolean);
    set_node_desc(c, desc);
    attach_prop(s.root, name, c, required);
}

// Adds a boolean property and configures it via a setup block.
fn prop_bool<F: fn(Schema&)>(s: Schema&, name: const u8[:], desc: const u8[:], required: bool) {
    var child = boolean();
    set_node_desc(child.root, desc);
    F(child);
    attach_prop(s.root, name, child.root, required);
}

// Adds an array property with item_schema to an object schema.
fn prop_array(s: Schema&, name: const u8[:], desc: const u8[:], item_schema: Schema, required: bool = false) {
    var arr = array(item_schema);
    set_node_desc(arr.root, desc);
    attach_prop(s.root, name, arr.root, required);
}

// Adds an array property (required before item_schema overload).
fn prop_array(s: Schema&, name: const u8[:], desc: const u8[:], required: bool, item_schema: Schema) {
    prop_array(s, name, desc, item_schema, required);
}

// Adds an array property and configures it via a setup block.
fn prop_array<F: fn(Schema&)>(s: Schema&, name: const u8[:], desc: const u8[:], item_schema: Schema, required: bool) {
    var arr = array(item_schema);
    set_node_desc(arr.root, desc);
    F(arr);
    attach_prop(s.root, name, arr.root, required);
}

// Adds a pre-built object (or any schema) property to an object schema.
fn prop_object(s: Schema&, name: const u8[:], desc: const u8[:], child: Schema, required: bool = false) {
    set_node_desc(child.root, desc);
    attach_prop(s.root, name, child.root, required);
}

// Adds a pre-built object property (required before child overload).
fn prop_object(s: Schema&, name: const u8[:], desc: const u8[:], required: bool, child: Schema) {
    prop_object(s, name, desc, child, required);
}

// Adds a nested object property and configures it via a setup block.
fn prop_object<F: fn(Schema&)>(s: Schema&, name: const u8[:], desc: const u8[:], required: bool = false) {
    var child = object();
    set_node_desc(child.root, desc);
    F(child);
    attach_prop(s.root, name, child.root, required);
}

// --- UFCS Constraint Mutators ------------------------------------------------

// Restricts a string schema to one of the given string enum values.
fn enum_values(s: Schema&, items: const u8[:][:]) {
    let idx = s.root;
    guard idx >= 0 && idx < default_arena.nodes.len else { return; }
    var first_e: i32 = -1;
    var last_e:  i32 = -1;
    var count:   i32 = 0;

    for item in items {
        let off, len = intern_str(default_arena.strings, item);
        let e_idx = default_arena.enums.len as! i32;
        default_arena.enums.push(SchemaStrItem {
            str_off:   off,
            str_len:   len,
            next_item: -1,
        });
        if last_e >= 0 && last_e < default_arena.enums.len {
            default_arena.enums[last_e].next_item = e_idx;
        } else {
            first_e = e_idx;
        }
        last_e = e_idx;
        count += 1;
    }

    guard idx < default_arena.nodes.len else { return; }
    let node .= default_arena.nodes[idx];
    node.has_enum = true;
    node.first_enum = first_e;
    node.last_enum = last_e;
    node.enum_count = count;
}

// Restricts a string schema to a single constant string value.
fn const_str(s: Schema&, v: const u8[:]) {
    let idx = s.root;
    guard idx >= 0 && idx < default_arena.nodes.len else { return; }
    let off, len = intern_str(default_arena.strings, v);
    guard idx < default_arena.nodes.len else { return; }
    let node .= default_arena.nodes[idx];
    node.has_const = true;
    node.const_off = off;
    node.const_len = len;
}

// Sets inclusive minimum and maximum numeric bounds on an integer or number schema.
fn range(s: Schema&, min_val: f64, max_val: f64) {
    let idx = s.root;
    guard idx >= 0 && idx < default_arena.nodes.len else { return; }
    let node .= default_arena.nodes[idx];
    node.has_min = true;
    node.min_val = min_val;
    node.has_max = true;
    node.max_val = max_val;
}

// Sets minLength and maxLength on a string schema (negative values leave that bound unset).
fn length_bounds(s: Schema&, min_len: i64, max_len: i64) {
    let idx = s.root;
    guard idx >= 0 && idx < default_arena.nodes.len else { return; }
    let node .= default_arena.nodes[idx];
    if min_len >= 0 {
        node.has_min_len = true;
        node.min_len = min_len;
    }
    if max_len >= 0 {
        node.has_max_len = true;
        node.max_len = max_len;
    }
}

// Sets minItems and maxItems on an array schema (negative values leave that bound unset).
fn items_bounds(s: Schema&, min_items: i64, max_items: i64) {
    let idx = s.root;
    guard idx >= 0 && idx < default_arena.nodes.len else { return; }
    let node .= default_arena.nodes[idx];
    if min_items >= 0 {
        node.has_min_items = true;
        node.min_items = min_items;
    }
    if max_items >= 0 {
        node.has_max_items = true;
        node.max_items = max_items;
    }
}

// Controls whether additional properties are allowed on an object schema.
fn additional_properties(s: Schema&, allowed: bool) {
    let idx = s.root;
    guard idx >= 0 && idx < default_arena.nodes.len else { return; }
    let node .= default_arena.nodes[idx];
    node.has_additional_props = true;
    node.additional_props = allowed;
}

// Sets a raw JSON literal as the schema's "default" value.
fn default_raw(s: Schema&, json_literal: const u8[:]) {
    let idx = s.root;
    guard idx >= 0 && idx < default_arena.nodes.len else { return; }
    guard json_literal.len > 0 else { return; }
    let off, len = intern_str(default_arena.strings, json_literal);
    guard idx < default_arena.nodes.len else { return; }
    let node .= default_arena.nodes[idx];
    node.has_default = true;
    node.default_off = off;
    node.default_len = len;
}
