// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Zero-allocation streaming JSON validator against mcp_schema::Schema.
namespace mcp_schema;

import std;
import json;
import .builder;

// Validates raw_json against s with zero heap allocations, reporting path-qualified
// errors into err_out and enforcing nesting depth <= MAX_JSON_DEPTH (64).
fn validate(s: const Schema&, raw_json: const u8[:], err_out: u8[>..]&) -> bool {
    var r = json::reader(raw_json);
    var path: u8[..512] = [];
    path.push('$');

    if s.root < 0 || s.root >= default_arena.nodes.len {
        guard skip_json_bounded(r, 0, path[..], err_out) else { return false; }
        return finish_reader(r, path[..], err_out);
    }

    guard validate_node(s.root, r, 0, path, err_out) else { return false; }
    return finish_reader(r, path[..], err_out);
}

// Verifies no trailing non-whitespace bytes remain after the root JSON value.
fn finish_reader(r: json::Reader&, path: const u8[:], err_out: u8[>..]&) -> bool {
    if json::finish(r) { return true; }
    format_path_err(err_out, path, r.error);
    return false;
}

// Appends "<path>: <msg>" to err_out.
fn format_path_err(err_out: u8[>..]&, path: const u8[:], msg: const u8[:]) {
    err_out.append(path);
    err_out.append(": ");
    err_out.append(msg);
}

// Appends ".<key>" to the bounded path buffer without overflowing.
fn push_path_prop(path: u8[..512]&, key: const u8[:]) {
    guard path.len + 1 < path.cap else { return; }
    path.push('.');
    let take = min(key.len, path.cap - path.len);
    if take > 0 { path.append(key[..take]); }
}

// Appends "[<idx>]" to the bounded path buffer without overflowing.
fn push_path_index(path: u8[..512]&, idx: i64) {
    var num_buf: u8[..32] = [];
    num_buf.push('[');
    format(num_buf, idx);
    num_buf.push(']');
    let take = min(num_buf.len, path.cap - path.len);
    if take > 0 { path.append(num_buf[..take]); }
}

// Encodes a Unicode code point into UTF-8 bytes in buf and returns byte count (1..4).
fn utf8_encode_cp(cp: i64, buf: u8[4]&) -> i64 {
    if cp < 0x80 {
        buf[0] = cp as! u8;
        return 1;
    }
    if cp < 0x800 {
        buf[0] = (0xC0 | (cp >> 6)) as! u8;
        buf[1] = (0x80 | (cp & 0x3F)) as! u8;
        return 2;
    }
    if cp < 0x10000 {
        buf[0] = (0xE0 | (cp >> 12)) as! u8;
        buf[1] = (0x80 | ((cp >> 6) & 0x3F)) as! u8;
        buf[2] = (0x80 | (cp & 0x3F)) as! u8;
        return 3;
    }
    buf[0] = (0xF0 | (cp >> 18)) as! u8;
    buf[1] = (0x80 | ((cp >> 12) & 0x3F)) as! u8;
    buf[2] = (0x80 | ((cp >> 6) & 0x3F)) as! u8;
    buf[3] = (0x80 | (cp & 0x3F)) as! u8;
    return 4;
}

// Parses 4 hexadecimal digits at text[pos..pos+4]; returns -1 if invalid.
fn parse_hex4(text: const u8[:], pos: i64, end: i64) -> i64 {
    guard pos >= 0 && pos + 4 <= end && end <= text.len else { return -1; }
    var cp: i64 = 0;
    for i in 4 {
        let d = ascii::hex_value(text[pos + i]);
        guard d >= 0 else { return -1; }
        cp = cp * 16 + d;
    }
    return cp;
}

// Decodes a \uXXXX escape (and optional surrogate pair) starting after '\u' at text[pos..end].
fn decode_unicode_escape(text: const u8[:], pos: i64, end: i64) -> i64, i64, bool {
    var cp = parse_hex4(text, pos, end);
    guard cp >= 0 else { return pos, 0, false; }
    var next_pos = pos + 4;
    if cp >= 0xD800 && cp < 0xDC00 && next_pos + 6 <= end && text[next_pos] == '\\' && text[next_pos + 1] == 'u' {
        let lo = parse_hex4(text, next_pos + 2, end);
        if lo >= 0xDC00 && lo < 0xE000 {
            cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
            next_pos += 6;
        }
    }
    return next_pos, cp, true;
}

// Decodes one JSON escape starting after '\' at text[pos..end], returning (next_pos, code_point, ok).
fn decode_escape_cp(text: const u8[:], pos: i64, end: i64) -> i64, i64, bool {
    guard pos >= 0 && pos < end && end <= text.len else { return pos, 0, false; }
    let e = text[pos];
    if e == '"' || e == '\\' || e == '/' { return pos + 1, e, true; }
    if e == 'n' { return pos + 1, '\n', true; }
    if e == 't' { return pos + 1, '\t', true; }
    if e == 'r' { return pos + 1, '\r', true; }
    if e == 'b' { return pos + 1, 8, true; }
    if e == 'f' { return pos + 1, 12, true; }
    guard e == 'u' else { return pos, 0, false; }
    return decode_unicode_escape(text, pos + 1, end);
}

// Counts UTF-8 code points in an unescaped slice text[start..end].
fn count_plain_codepoints(text: const u8[:], start: i64, end: i64) -> i64 {
    guard start >= 0 && end >= start && end <= text.len else { return -1; }
    var count: i64 = 0;
    for c in text[start..end] {
        if (c & 0xC0) != 0x80 { count += 1; }
    }
    return count;
}

// Counts UTF-8 code points in an escaped JSON string body text[start..end].
fn count_escaped_codepoints(text: const u8[:], start: i64, end: i64) -> i64 {
    guard start >= 0 && end >= start && end <= text.len else { return -1; }
    var count: i64 = 0;
    var pos = start;
    while pos < end {
        let c = text[pos];
        if c != '\\' {
            if (c & 0xC0) != 0x80 { count += 1; }
            pos += 1;
            continue;
        }
        let next_pos, _, ok = decode_escape_cp(text, pos + 1, end);
        guard ok && next_pos > pos else { return -1; }
        pos = next_pos;
        count += 1;
    }
    return count;
}

// Counts Unicode code points in a validated JSON string body text[start..end].
fn json_str_codepoints(text: const u8[:], start: i64, end: i64, escaped: bool) -> i64 {
    guard start >= 0 && end >= start && end <= text.len else { return -1; }
    if !escaped { return count_plain_codepoints(text, start, end); }
    return count_escaped_codepoints(text, start, end);
}

// Matches one JSON escape sequence at text[pos..end] against target[t_pos..], returning (next_pos, next_t_pos) or (-1, 0).
fn match_escaped_cp(
    text:   const u8[:],
    pos:    i64,
    end:    i64,
    target: const u8[:],
    t_pos:  i64,
) -> i64, i64 {
    let next_pos, cp, ok = decode_escape_cp(text, pos + 1, end);
    guard ok && next_pos > pos else { return -1, 0; }
    var buf: u8[4] = [0; 4];
    let n = utf8_encode_cp(cp, buf);
    guard n >= 1 && n <= 4 else { return -1, 0; }
    var tp = t_pos;
    guard tp >= 0 else { return -1, 0; }
    for j in n {
        guard tp < target.len && target[tp] == buf[j] else { return -1, 0; }
        tp += 1;
    }
    return next_pos, tp;
}

// Checks whether decoded JSON string body text[start..end] equals target without allocating.
fn json_str_equals(text: const u8[:], start: i64, end: i64, escaped: bool, target: const u8[:]) -> bool {
    guard start >= 0 && end >= start && end <= text.len else { return false; }
    if !escaped { return text[start..end] == target; }

    var pos = start;
    var t_pos: i64 = 0;
    while pos < end {
        let c = text[pos];
        if c != '\\' {
            guard t_pos < target.len && target[t_pos] == c else { return false; }
            t_pos += 1;
            pos += 1;
            continue;
        }
        let np, ntp = match_escaped_cp(text, pos, end, target, t_pos);
        guard np >= 0 && ntp >= 0 else { return false; }
        pos = np;
        t_pos = ntp;
    }
    return t_pos == target.len;
}

// Scans a JSON string token at r.pos, returning (body_start, body_end, escaped, ok).
fn scan_json_str_token(r: json::Reader&, path: const u8[:], err_out: u8[>..]&) -> i64, i64, bool, bool {
    guard json::peek(r) == '"' else {
        format_path_err(err_out, path, "expected string");
        return 0, 0, false, false;
    }
    let start = r.pos + 1;
    let end, escaped = json::scan_string(r.text, start);
    if end < 0 || (escaped && !json::valid_escapes(r.text, start, end)) {
        format_path_err(err_out, path, "malformed string");
        return 0, 0, false, false;
    }
    r.pos = end + 1;
    return start, end, escaped, true;
}

// Scans a JSON keyword literal ("true", "false", or "null") at r.pos.
fn skip_word(r: json::Reader&, w: const u8[:]) -> bool {
    let text = r.text;
    let pos = r.pos;
    guard pos >= 0 && pos <= text.len else { return false; }
    let tail = text[pos..];
    guard tail.len >= w.len && tail[..w.len] == w else { return false; }
    r.pos = pos + w.len;
    return true;
}

// Advances open-container stack past a closed container or comma in skip_json_bounded.
fn skip_close_loop(
    r:       json::Reader&,
    open:    bool[64]&,
    top:     i32&,
    member:  bool&,
    path:    const u8[:],
    err_out: u8[>..]&,
) -> bool, bool {
    while top > 0 {
        let idx = top - 1;
        guard idx >= 0 && idx < 64 else { return false, false; }
        let in_obj = open[idx];
        let d = json::peek(r);
        if d == ',' {
            r.pos += 1;
            member = in_obj;
            return true, true;
        }
        let close_ch: u8 = if in_obj { '}' } else { ']' };
        if d != close_ch {
            format_path_err(err_out, path, if in_obj { "expected ',' or '}'" } else { "expected ',' or ']'" });
            return false, false;
        }
        r.pos += 1;
        top -= 1;
    }
    return true, false;
}

// Consumes one JSON key and ':' when inside an object during skip_json_bounded.
fn skip_member_key(r: json::Reader&, path: const u8[:], err_out: u8[>..]&) -> bool {
    guard json::peek(r) == '"' else {
        format_path_err(err_out, path, "expected object key");
        return false;
    }
    let start = r.pos + 1;
    let end, escaped = json::scan_string(r.text, start);
    if end < 0 || (escaped && !json::valid_escapes(r.text, start, end)) {
        format_path_err(err_out, path, "malformed object key");
        return false;
    }
    r.pos = end + 1;
    guard json::peek(r) == ':' else {
        format_path_err(err_out, path, "expected ':'");
        return false;
    }
    r.pos += 1;
    return true;
}

// Consumes a JSON keyword ("true", "false", "null") or number token in skip_json_bounded.
fn skip_keyword_or_number(r: json::Reader&, c: u8, path: const u8[:], err_out: u8[>..]&) -> bool {
    if c == 't' && skip_word(r, "true") { return true; }
    if c == 'f' && skip_word(r, "false") { return true; }
    if c == 'n' && skip_word(r, "null") { return true; }
    if c == '-' || ascii::is_digit(c) {
        let n = json::scan_number(r.text, r.pos);
        guard n.end > r.pos else {
            format_path_err(err_out, path, "malformed number");
            return false;
        }
        r.pos = n.end;
        return true;
    }
    format_path_err(err_out, path, "expected JSON value");
    return false;
}

// Consumes one scalar JSON token (string, bool, null, or number) in skip_json_bounded.
fn skip_scalar_token(r: json::Reader&, c: u8, path: const u8[:], err_out: u8[>..]&) -> bool {
    if c == '"' {
        let start = r.pos + 1;
        let end, escaped = json::scan_string(r.text, start);
        if end < 0 || (escaped && !json::valid_escapes(r.text, start, end)) {
            format_path_err(err_out, path, "malformed string");
            return false;
        }
        r.pos = end + 1;
        return true;
    }
    return skip_keyword_or_number(r, c, path, err_out);
}

// Enters a '{' or '[' container in skip_json_bounded, returning (ok, entered_nonempty, is_obj).
fn skip_open_container(
    r:          json::Reader&,
    c:          u8,
    base_depth: i32,
    open:       bool[64]&,
    top:        i32&,
    path:       const u8[:],
    err_out:    u8[>..]&,
) -> bool, bool, bool {
    let t = top;
    let next_depth = base_depth + t + 1;
    if next_depth > MAX_JSON_DEPTH || t < 0 || t >= 64 {
        format_path_err(err_out, path, "maximum JSON nesting depth (64) exceeded");
        return false, false, false;
    }
    let is_obj = c == '{';
    r.pos += 1;
    if json::peek(r) == (if is_obj { '}' } else { ']' }) {
        r.pos += 1;
        return true, false, false;
    }
    open[t] = is_obj;
    top = t + 1;
    return true, true, is_obj;
}

// Processes one value step in skip_json_bounded, returning (ok, entered_container).
fn skip_next_value(
    r:          json::Reader&,
    base_depth: i32,
    open:       bool[64]&,
    top:        i32&,
    member:     bool&,
    path:       const u8[:],
    err_out:    u8[>..]&,
) -> bool, bool {
    if member {
        guard skip_member_key(r, path, err_out) else { return false, false; }
    }
    let c = json::peek(r);
    if c == '{' || c == '[' {
        let ok_open, entered, is_obj = skip_open_container(r, c, base_depth, open, top, path, err_out);
        guard ok_open else { return false, false; }
        if entered {
            member = is_obj;
            return true, true;
        }
        return true, false;
    }
    guard skip_scalar_token(r, c, path, err_out) else { return false, false; }
    return true, false;
}

// Validates and skips any JSON value with zero heap allocations and depth <= MAX_JSON_DEPTH.
fn skip_json_bounded(r: json::Reader&, base_depth: i32, path: const u8[:], err_out: u8[>..]&) -> bool {
    var open: bool[64] = [false; 64];
    var top:  i32      = 0;
    var member = false;

    loop {
        let ok_val, entered = skip_next_value(r, base_depth, open, top, member, path, err_out);
        guard ok_val else { return false; }
        if entered { continue; }

        member = false;
        let ok, cont = skip_close_loop(r, open, top, member, path, err_out);
        guard ok else { return false; }
        if !cont { return true; }
    }
}

// Validates minLength and maxLength constraints on a scanned JSON string.
fn validate_string_len(
    node:    const SchemaNode&,
    text:    const u8[:],
    start:   i64,
    end:     i64,
    escaped: bool,
    path:    const u8[:],
    err_out: u8[>..]&,
) -> bool {
    guard node.has_min_len || node.has_max_len else { return true; }
    let cp_len = json_str_codepoints(text, start, end, escaped);
    guard cp_len >= 0 else {
        format_path_err(err_out, path, "malformed string");
        return false;
    }
    if node.has_min_len && cp_len < node.min_len {
        format_path_err(err_out, path, "string length below minLength");
        return false;
    }
    if node.has_max_len && cp_len > node.max_len {
        format_path_err(err_out, path, "string length exceeds maxLength");
        return false;
    }
    return true;
}

// Validates a string value against length, const, and enum constraints.
fn validate_string(
    node:    const SchemaNode&,
    r:       json::Reader&,
    path:    const u8[:],
    err_out: u8[>..]&,
) -> bool {
    let start, end, escaped, ok = scan_json_str_token(r, path, err_out);
    guard ok else { return false; }
    guard validate_string_len(node, r.text, start, end, escaped, path, err_out) else { return false; }

    if node.has_const {
        let target = arena_str(node.const_off, node.const_len);
        if !json_str_equals(r.text, start, end, escaped, target) {
            format_path_err(err_out, path, "string does not match const");
            return false;
        }
    }
    if node.has_enum && !matches_enum(node, r.text, start, end, escaped) {
        format_path_err(err_out, path, "value not in enum");
        return false;
    }
    return true;
}

// Returns true if the scanned string matches at least one enum entry on node.
fn matches_enum(
    node:    const SchemaNode&,
    text:    const u8[:],
    start:   i64,
    end:     i64,
    escaped: bool,
) -> bool {
    var cur = node.first_enum;
    for _ in node.enum_count {
        guard cur >= 0 && cur < default_arena.enums.len else { break; }
        let item .= default_arena.enums[cur];
        if json_str_equals(text, start, end, escaped, arena_str(item.str_off, item.str_len)) {
            return true;
        }
        cur = item.next_item;
    }
    return false;
}

// Validates an integer or number value against type and inclusive range bounds.
fn validate_numeric(
    node:        const SchemaNode&,
    require_int: bool,
    r:           json::Reader&,
    path:        const u8[:],
    err_out:     u8[>..]&,
) -> bool {
    let c = json::peek(r);
    guard c == '-' || ascii::is_digit(c) else {
        format_path_err(err_out, path, if require_int { "expected integer" } else { "expected number" });
        return false;
    }
    let n = json::scan_number(r.text, r.pos);
    guard n.end > r.pos else {
        format_path_err(err_out, path, "malformed number");
        return false;
    }
    if require_int && !n.is_int {
        format_path_err(err_out, path, "expected integer");
        return false;
    }
    r.pos = n.end;
    if node.has_min && n.value < node.min_val {
        format_path_err(err_out, path, "value below minimum");
        return false;
    }
    if node.has_max && n.value > node.max_val {
        format_path_err(err_out, path, "value exceeds maximum");
        return false;
    }
    return true;
}

// Validates a boolean value.
fn validate_boolean(r: json::Reader&, path: const u8[:], err_out: u8[>..]&) -> bool {
    let c = json::peek(r);
    if c == 't' && skip_word(r, "true") { return true; }
    if c == 'f' && skip_word(r, "false") { return true; }
    format_path_err(err_out, path, "expected boolean");
    return false;
}

// Finds a property matching JSON key text[start..end] and returns (prop_ordinal, child_node_idx).
fn find_object_prop(
    node:    const SchemaNode&,
    text:    const u8[:],
    start:   i64,
    end:     i64,
    escaped: bool,
) -> i32, i32 {
    var cur = node.first_prop;
    for ordinal in node.prop_count {
        guard cur >= 0 && cur < default_arena.props.len else { break; }
        let p .= default_arena.props[cur];
        if json_str_equals(text, start, end, escaped, arena_str(p.name_off, p.name_len)) {
            return ordinal, p.node_idx;
        }
        cur = p.next_prop;
    }
    return -1, -1;
}

// Marks property ordinal as seen in the 512-bit stack bitset.
fn mark_prop_seen(seen: u64[8]&, ordinal: i32) {
    guard ordinal >= 0 && ordinal < 512 else { return; }
    let word = ordinal >> 6;
    let bit = ordinal & 63;
    guard word >= 0 && word < 8 else { return; }
    seen[word] |= ((1 as u64) << bit);
}

// Verifies every required property on node was seen in the JSON object.
fn check_required_props(
    node:    const SchemaNode&,
    seen:    const u64[8]&,
    path:    u8[..512]&,
    err_out: u8[>..]&,
) -> bool {
    var cur = node.first_prop;
    for ordinal in node.prop_count {
        guard cur >= 0 && cur < default_arena.props.len else { break; }
        let p .= default_arena.props[cur];
        if p.required && ordinal < 512 {
            let word = ordinal >> 6;
            let bit = ordinal & 63;
            guard word >= 0 && word < 8 else { return false; }
            if (seen[word] & ((1 as u64) << bit)) == 0 {
                let mark = path.len;
                push_path_prop(path, arena_str(p.name_off, p.name_len));
                format_path_err(err_out, path[..], "missing required property");
                path.resize(mark);
                return false;
            }
        }
        cur = p.next_prop;
    }
    return true;
}

// Validates a single JSON object member entry.
fn validate_object_member(
    node:       const SchemaNode&,
    r:          json::Reader&,
    next_depth: i32,
    seen:       u64[8]&,
    path:       u8[..512]&,
    err_out:    u8[>..]&,
) -> bool {
    let k_start, k_end, k_esc, k_ok = scan_json_str_token(r, path[..], err_out);
    guard k_ok else { return false; }
    guard json::peek(r) == ':' else {
        format_path_err(err_out, path[..], "expected ':'");
        return false;
    }
    r.pos += 1;

    let text = r.text;
    guard k_start >= 0 && k_end >= k_start && k_end <= text.len else { return false; }
    let p_name = text[k_start..k_end];
    let ordinal, child_idx = find_object_prop(node, text, k_start, k_end, k_esc);
    let mark = path.len;
    push_path_prop(path, p_name);
    if ordinal >= 0 {
        mark_prop_seen(seen, ordinal);
        let ok = validate_node(child_idx, r, next_depth, path, err_out);
        path.resize(mark);
        return ok;
    }
    if node.has_additional_props && !node.additional_props {
        format_path_err(err_out, path[..], "additional property not allowed");
        path.resize(mark);
        return false;
    }
    let skip_ok = skip_json_bounded(r, next_depth, path[..], err_out);
    path.resize(mark);
    return skip_ok;
}

// Validates a JSON object against an Object schema node.
fn validate_object(
    node:    const SchemaNode&,
    r:       json::Reader&,
    depth:   i32,
    path:    u8[..512]&,
    err_out: u8[>..]&,
) -> bool {
    guard json::peek(r) == '{' else {
        format_path_err(err_out, path[..], "expected object");
        return false;
    }
    let next_depth = depth + 1;
    guard next_depth <= MAX_JSON_DEPTH else {
        format_path_err(err_out, path[..], "maximum JSON nesting depth (64) exceeded");
        return false;
    }
    r.pos += 1;

    var seen: u64[8] = [0; 8];
    if json::peek(r) == '}' {
        r.pos += 1;
        return check_required_props(node, seen, path, err_out);
    }

    loop {
        guard validate_object_member(node, r, next_depth, seen, path, err_out) else { return false; }
        let d = json::peek(r);
        if d == ',' {
            r.pos += 1;
            continue;
        }
        if d == '}' {
            r.pos += 1;
            break;
        }
        format_path_err(err_out, path[..], "expected ',' or '}'");
        return false;
    }
    return check_required_props(node, seen, path, err_out);
}

// Validates minItems and maxItems bounds on an array count.
fn check_array_bounds(node: const SchemaNode&, count: i64, path: const u8[:], err_out: u8[>..]&) -> bool {
    if node.has_min_items && count < node.min_items {
        format_path_err(err_out, path, "array length below minItems");
        return false;
    }
    if node.has_max_items && count > node.max_items {
        format_path_err(err_out, path, "array length exceeds maxItems");
        return false;
    }
    return true;
}

// Validates elements of a non-empty JSON array and consumes its closing ']'.
fn validate_array_elements(
    node:       const SchemaNode&,
    r:          json::Reader&,
    next_depth: i32,
    path:       u8[..512]&,
    err_out:    u8[>..]&,
) -> i64, bool {
    var count: i64 = 0;
    loop {
        let mark = path.len;
        push_path_index(path, count);
        let elem_ok = if node.elem_node >= 0 {
            validate_node(node.elem_node, r, next_depth, path, err_out)
        } else {
            skip_json_bounded(r, next_depth, path[..], err_out)
        };
        path.resize(mark);
        guard elem_ok else { return count, false; }
        count += 1;

        let d = json::peek(r);
        if d == ',' {
            r.pos += 1;
            continue;
        }
        if d == ']' {
            r.pos += 1;
            return count, true;
        }
        format_path_err(err_out, path[..], "expected ',' or ']'");
        return count, false;
    }
}

// Validates a JSON array against an Array schema node.
fn validate_array(
    node:    const SchemaNode&,
    r:       json::Reader&,
    depth:   i32,
    path:    u8[..512]&,
    err_out: u8[>..]&,
) -> bool {
    guard json::peek(r) == '[' else {
        format_path_err(err_out, path[..], "expected array");
        return false;
    }
    let next_depth = depth + 1;
    guard next_depth <= MAX_JSON_DEPTH else {
        format_path_err(err_out, path[..], "maximum JSON nesting depth (64) exceeded");
        return false;
    }
    r.pos += 1;

    var count: i64 = 0;
    if json::peek(r) == ']' {
        r.pos += 1;
    } else {
        let elem_count, ok = validate_array_elements(node, r, next_depth, path, err_out);
        guard ok else { return false; }
        count = elem_count;
    }
    return check_array_bounds(node, count, path[..], err_out);
}

// Recursively validates the JSON value at r against the schema node at node_idx.
recursive fn validate_node(
    node_idx: i32,
    r:        json::Reader&,
    depth:    i32,
    path:     u8[..512]&,
    err_out:  u8[>..]&,
) -> bool {
    guard node_idx >= 0 && node_idx < default_arena.nodes.len else {
        return skip_json_bounded(r, depth, path[..], err_out);
    }
    let node .= default_arena.nodes[node_idx];
    match node.kind {
        Raw => { return skip_json_bounded(r, depth, path[..], err_out); },
        Object => { return validate_object(node, r, depth, path, err_out); },
        String => { return validate_string(node, r, path[..], err_out); },
        Integer => { return validate_numeric(node, true, r, path[..], err_out); },
        Number => { return validate_numeric(node, false, r, path[..], err_out); },
        Boolean => { return validate_boolean(r, path[..], err_out); },
        Array => { return validate_array(node, r, depth, path, err_out); },
    }
}
