// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RFC 6570 Level 1-3 URI template matcher with zero-copy `UriParams[16]` capture.
// Supports simple `{var}`, reserved `{+var}`, fragment `{#var}`, label `{.var}`,
// path segment `{/var}`, and form query `{?var,var2}` / `{&var,var2}` expressions.
namespace mcp_server;

import std;

const MAX_URI_PARAMS: i64 = 16;
const MAX_URI_LEN:    i64 = 512;
const MAX_EXPR_VARS:  i64 = 16;

// Single zero-copy captured template parameter (`name` points into template, `value` into URI).
struct UriParam {
    name:  const u8[:] = "",
    value: const u8[:] = "",
}

// Fixed-capacity parameter list populated by `match_uri_template`.
struct UriParams {
    items: UriParam[16] = [UriParam { .. }; 16],
    len:   i64          = 0,
}

fn get(p: const UriParams&, name: const u8[:]) -> const u8[:], bool {
    for i in p.len {
        if p.items[i].name == name {
            return p.items[i].value, true;
        }
    }
    return "", false;
}

fn has(p: const UriParams&, name: const u8[:]) -> bool {
    let _, ok = get(p, name);
    return ok;
}

// Internal zero-lifetime index span for a captured parameter.
struct UriSpan {
    name_start: u16 = 0,
    name_end:   u16 = 0,
    val_start:  u16 = 0,
    val_end:    u16 = 0,
}

struct UriSpans {
    items: UriSpan[16] = [UriSpan { .. }; 16],
    len:   i64         = 0,
}

fn push_span(
    s:          UriSpans&,
    name_start: i64,
    name_end:   i64,
    val_start:  i64,
    val_end:    i64,
) -> bool {
    guard s.len >= 0 && s.len < MAX_URI_PARAMS else { return false; }
    guard name_start >= 0 && name_end >= name_start && name_end <= MAX_URI_LEN else { return false; }
    guard val_start >= 0 && val_end >= val_start && val_end <= MAX_URI_LEN else { return false; }
    s.items[s.len] = UriSpan {
        name_start: name_start as! u16,
        name_end:   name_end as! u16,
        val_start:  val_start as! u16,
        val_end:    val_end as! u16,
    };
    s.len += 1;
    return true;
}

// Parsed RFC 6570 expression `{op var1,var2,...}` using offsets into `tmpl`.
struct ExprSpec {
    op:        u8      = 0,
    var_start: u16[16] = [0; 16],
    var_end:   u16[16] = [0; 16],
    var_count: i64     = 0,
}

fn is_var_char(c: u8) -> bool {
    return (c >= 'a' && c <= 'z') ||
           (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') ||
           c == '_' || c == '.';
}

fn is_supported_op(c: u8) -> bool {
    return c == '+' || c == '#' || c == '.' || c == '/' || c == '?' || c == '&';
}

// Scans a single variable identifier `[A-Za-z0-9_.]+`, advancing `pos`.
fn scan_var_name(tmpl: const u8[:], pos: i64&) -> i64, i64, bool {
    let start = pos;
    while pos < tmpl.len && is_var_char(tmpl[pos]) {
        pos += 1;
    }
    guard pos > start && start >= 0 && pos <= MAX_URI_LEN else { return 0, 0, false; }
    return start, pos, true;
}

// Parses `{...}` starting at `tmpl[start] == '{'`, returning `(spec, next_pos, ok)`.
fn parse_expr(tmpl: const u8[:], start: i64) -> ExprSpec, i64, bool {
    var spec = ExprSpec { .. };
    guard start >= 0 && start < tmpl.len && tmpl[start] == '{' else { return spec, start, false; }
    var pos = start + 1;
    guard pos < tmpl.len else { return spec, start, false; }

    if is_supported_op(tmpl[pos]) {
        spec.op = tmpl[pos];
        pos += 1;
    }

    while pos < tmpl.len {
        let vs, ve, ok_var = scan_var_name(tmpl, pos);
        guard ok_var && spec.var_count < MAX_EXPR_VARS else { return spec, start, false; }
        spec.var_start[spec.var_count] = vs as! u16;
        spec.var_end[spec.var_count] = ve as! u16;
        spec.var_count += 1;

        guard pos < tmpl.len else { return spec, start, false; }
        if tmpl[pos] == '}' { return spec, pos + 1, true; }
        guard tmpl[pos] == ',' else { return spec, start, false; }
        pos += 1;
    }
    return spec, start, false;
}

// Validates that `tmpl` is a well-formed RFC 6570 Level 1-3 template within `MAX_URI_LEN`.
fn is_valid_uri_template(tmpl: const u8[:]) -> bool {
    guard tmpl.len > 0 && tmpl.len <= MAX_URI_LEN else { return false; }
    var i:          i64 = 0;
    var total_vars: i64 = 0;
    while i < tmpl.len {
        let c = tmpl[i];
        if c == '}' { return false; }
        if c == '{' {
            let spec, next_i, ok = parse_expr(tmpl, i);
            guard ok else { return false; }
            total_vars += spec.var_count;
            guard total_vars <= MAX_URI_PARAMS else { return false; }
            i = next_i;
        } else {
            i += 1;
        }
    }
    return true;
}

// Returns the next literal slice in `tmpl` starting at `pos` (up to next `{` or end)
// and whether a follow-up expression immediately starts with a delimiter byte.
fn next_stop_info(tmpl: const u8[:], pos: i64) -> const u8[:], u8 {
    if pos >= tmpl.len { return "", 0; }
    if tmpl[pos] == '{' {
        let spec, _, ok = parse_expr(tmpl, pos);
        if ok && (spec.op == '.' || spec.op == '/' || spec.op == '?' || spec.op == '&' || spec.op == '#') {
            return "", spec.op;
        }
        return "", 0;
    }
    var end = pos;
    while end < tmpl.len && tmpl[end] != '{' {
        end += 1;
    }
    return tmpl[pos..end], 0;
}

fn is_segment_boundary(c: u8) -> bool {
    return c == '/' || c == '?' || c == '#';
}

fn has_stop_lit_at(uri: const u8[:], pos: i64, stop_lit: const u8[:]) -> bool {
    guard stop_lit.len > 0 && pos >= 0 && pos + stop_lit.len <= uri.len else { return false; }
    return uri[pos..pos + stop_lit.len] == stop_lit;
}

fn is_value_stop_byte(c: u8, stop_op: u8, sep: u8, allow_slash: bool) -> bool {
    if sep != 0 && c == sep { return true; }
    if stop_op != 0 && c == stop_op { return true; }
    if !allow_slash && is_segment_boundary(c) { return true; }
    return allow_slash && (stop_op == '?' || stop_op == '#') && (c == '?' || c == '#');
}

// Finds the end of a captured variable value in `uri` starting at `ui`.
fn find_value_end(
    uri:         const u8[:],
    ui:          i64,
    stop_lit:    const u8[:],
    stop_op:     u8,
    sep:         u8,
    allow_slash: bool,
) -> i64 {
    var pos = ui;
    while pos < uri.len {
        if has_stop_lit_at(uri, pos, stop_lit) { return pos; }
        if is_value_stop_byte(uri[pos], stop_op, sep, allow_slash) { return pos; }
        pos += 1;
    }
    return pos;
}

fn match_delimited_vars(
    spec:        const ExprSpec&,
    uri:         const u8[:],
    ui:          i64&,
    stop_lit:    const u8[:],
    stop_op:     u8,
    prefix:      u8,
    sep:         u8,
    allow_slash: bool,
    spans:       UriSpans&,
) -> bool {
    if prefix != 0 {
        guard ui < uri.len && uri[ui] == prefix else { return false; }
        ui += 1;
    }
    for idx in spec.var_count {
        if idx > 0 {
            guard ui < uri.len && uri[ui] == sep else { return false; }
            ui += 1;
        }
        let item_sep = if idx + 1 < spec.var_count { sep } else { 0 };
        let val_end = find_value_end(uri, ui, stop_lit, stop_op, item_sep, allow_slash);
        guard val_end > ui else { return false; }
        let ns = spec.var_start[idx] as i64;
        let ne = spec.var_end[idx] as i64;
        guard push_span(spans, ns, ne, ui, val_end) else { return false; }
        ui = val_end;
    }
    return true;
}

fn find_expr_var(tmpl: const u8[:], spec: const ExprSpec&, name: const u8[:]) -> i64 {
    for i in spec.var_count {
        let s = spec.var_start[i] as i64;
        let e = spec.var_end[i] as i64;
        if s <= e && e <= tmpl.len && tmpl[s..e] == name {
            return i;
        }
    }
    return -1;
}

fn scan_query_end(uri: const u8[:], ui: i64, stop_lit: const u8[:], stop_op: u8) -> i64 {
    var pos = ui;
    while pos < uri.len {
        if stop_lit.len > 0 && pos + stop_lit.len <= uri.len && uri[pos..pos + stop_lit.len] == stop_lit {
            return pos;
        }
        let c = uri[pos];
        if c == '#' || (stop_op != 0 && c == stop_op) { return pos; }
        pos += 1;
    }
    return pos;
}

fn match_query_pair(
    tmpl:     const u8[:],
    spec:     const ExprSpec&,
    pair:     const u8[:],
    val_base: i64,
    amp:      i64,
    spans:    UriSpans&,
) -> bool {
    var eq: i64 = -1;
    for j in pair.len {
        if pair[j] == '=' { eq = j; break; }
    }
    guard eq > 0 else { return false; }
    let var_idx = find_expr_var(tmpl, spec, pair[..eq]);
    guard var_idx >= 0 else { return false; }
    let ns = spec.var_start[var_idx] as i64;
    let ne = spec.var_end[var_idx] as i64;
    return push_span(spans, ns, ne, val_base + eq + 1, amp);
}

fn match_query_vars(
    tmpl:     const u8[:],
    spec:     const ExprSpec&,
    uri:      const u8[:],
    ui:       i64&,
    stop_lit: const u8[:],
    stop_op:  u8,
    prefix:   u8,
    spans:    UriSpans&,
) -> bool {
    if ui >= uri.len || uri[ui] != prefix {
        return true;
    }
    ui += 1;
    let q_end = scan_query_end(uri, ui, stop_lit, stop_op);
    guard q_end > ui else { return false; }

    var pos = ui;
    while pos < q_end {
        var amp = pos;
        while amp < q_end && uri[amp] != '&' {
            amp += 1;
        }
        guard match_query_pair(tmpl, spec, uri[pos..amp], pos, amp, spans) else {
            return false;
        }
        pos = if amp < q_end { amp + 1 } else { q_end };
    }
    ui = q_end;
    return true;
}

fn match_expr(
    tmpl:     const u8[:],
    spec:     const ExprSpec&,
    uri:      const u8[:],
    ui:       i64&,
    stop_lit: const u8[:],
    stop_op:  u8,
    spans:    UriSpans&,
) -> bool {
    if spec.op == 0 {
        return match_delimited_vars(spec, uri, ui, stop_lit, stop_op, 0, ',', false, spans);
    }
    if spec.op == '+' {
        return match_delimited_vars(spec, uri, ui, stop_lit, stop_op, 0, ',', true, spans);
    }
    if spec.op == '#' {
        return match_delimited_vars(spec, uri, ui, stop_lit, stop_op, '#', ',', true, spans);
    }
    if spec.op == '.' {
        return match_delimited_vars(spec, uri, ui, stop_lit, stop_op, '.', '.', false, spans);
    }
    if spec.op == '/' {
        return match_delimited_vars(spec, uri, ui, stop_lit, stop_op, '/', '/', false, spans);
    }
    if spec.op == '?' || spec.op == '&' {
        return match_query_vars(tmpl, spec, uri, ui, stop_lit, stop_op, spec.op, spans);
    }
    return false;
}

// Matches `uri` against RFC 6570 Level 1-3 `tmpl`, returning zero-copy `UriParams` slices.
fn match_uri_template(tmpl: const u8[:], uri: const u8[:]) -> UriParams, bool {
    var params = UriParams { .. };
    guard tmpl.len > 0 && tmpl.len <= MAX_URI_LEN else { return params, false; }
    guard uri.len <= MAX_URI_LEN else { return params, false; }

    var spans = UriSpans { .. };
    var ti: i64 = 0;
    var ui: i64 = 0;
    while ti < tmpl.len {
        if tmpl[ti] == '{' {
            let spec, next_ti, ok = parse_expr(tmpl, ti);
            guard ok else { return params, false; }
            let stop_lit, stop_op = next_stop_info(tmpl, next_ti);
            guard match_expr(tmpl, spec, uri, ui, stop_lit, stop_op, spans) else {
                return params, false;
            }
            ti = next_ti;
        } else {
            guard ui < uri.len && tmpl[ti] != '}' && tmpl[ti] == uri[ui] else {
                return params, false;
            }
            ti += 1;
            ui += 1;
        }
    }
    guard ui == uri.len else { return params, false; }

    for i in spans.len {
        let sp = spans.items[i];
        let ns = sp.name_start as i64;
        let ne = sp.name_end as i64;
        let vs = sp.val_start as i64;
        let ve = sp.val_end as i64;
        guard ns <= ne && ne <= tmpl.len && vs <= ve && ve <= uri.len else {
            return UriParams { .. }, false;
        }
        params.items[i] = UriParam { name: tmpl[ns..ne], value: uri[vs..ve] };
    }
    params.len = spans.len;
    return params, true;
}
