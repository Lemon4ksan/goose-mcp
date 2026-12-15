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
    let n = min(max(p.len, 0), MAX_URI_PARAMS);
    for &item in p.items[..n] {
        if item.name == name {
            return item.value, true;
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
    let idx = s.len;
    guard idx >= 0 && idx < MAX_URI_PARAMS else { return false; }
    guard name_start >= 0 && name_end >= name_start && name_end <= MAX_URI_LEN else { return false; }
    guard val_start >= 0 && val_end >= val_start && val_end <= MAX_URI_LEN else { return false; }
    s.items[idx] = UriSpan {
        name_start: name_start as! u16,
        name_end:   name_end as! u16,
        val_start:  val_start as! u16,
        val_end:    val_end as! u16,
    };
    s.len = idx + 1;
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
    guard start >= 0 && start <= tmpl.len else { return 0, 0, false; }
    var end = tmpl.len;
    for c, off in tmpl[start..] {
        if !is_var_char(c) {
            end = start + off;
            break;
        }
    }
    guard end > start && end <= MAX_URI_LEN else { return 0, 0, false; }
    pos = end;
    return start, end, true;
}

// Parses `{...}` starting at `tmpl[start] == '{'`, returning `(spec, next_pos, ok)`.
fn parse_expr(tmpl: const u8[:], start: i64) -> ExprSpec, i64, bool {
    var spec = ExprSpec { .. };
    guard start >= 0 && start < tmpl.len else { return spec, start, false; }
    guard tmpl[start] == '{' else { return spec, start, false; }
    var pos = start + 1;
    guard pos < tmpl.len else { return spec, start, false; }

    if is_supported_op(tmpl[pos]) {
        spec.op = tmpl[pos];
        pos += 1;
    }

    loop {
        guard pos >= 0 && pos < tmpl.len else { return spec, start, false; }
        var p = pos;
        let vs, ve, ok_var = scan_var_name(tmpl, p);
        let vc = spec.var_count;
        guard ok_var && vc >= 0 && vc < MAX_EXPR_VARS else { return spec, start, false; }
        spec.var_start[vc] = vs as! u16;
        spec.var_end[vc] = ve as! u16;
        spec.var_count = vc + 1;

        guard p >= 0 && p < tmpl.len else { return spec, start, false; }
        let end_c = tmpl[p];
        if end_c == '}' { return spec, p + 1, true; }
        guard end_c == ',' else { return spec, start, false; }
        pos = p + 1;
    }
}

// Validates that `tmpl` is a well-formed RFC 6570 Level 1-3 template within `MAX_URI_LEN`.
fn is_valid_uri_template(tmpl: const u8[:]) -> bool {
    guard tmpl.len > 0 && tmpl.len <= MAX_URI_LEN else { return false; }
    var i:          i64 = 0;
    var total_vars: i64 = 0;
    loop {
        if i >= tmpl.len { break; }
        guard i >= 0 else { return false; }
        let c = tmpl[i];
        if c == '}' { return false; }
        if c == '{' {
            let spec, next_i, ok = parse_expr(tmpl, i);
            guard ok && next_i > i && next_i <= tmpl.len else { return false; }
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
    guard pos >= 0 && pos < tmpl.len else { return "", 0; }
    if tmpl[pos] == '{' {
        let spec, _, ok = parse_expr(tmpl, pos);
        if ok && (spec.op == '.' || spec.op == '/' || spec.op == '?' || spec.op == '&' || spec.op == '#') {
            return "", spec.op;
        }
        return "", 0;
    }
    let tail = tmpl[pos..];
    var rel_end = tail.len;
    for c, off in tail {
        if c == '{' { rel_end = off; break; }
    }
    return tail[..rel_end], 0;
}

fn is_segment_boundary(c: u8) -> bool {
    return c == '/' || c == '?' || c == '#';
}

fn has_stop_lit_at(uri: const u8[:], pos: i64, stop_lit: const u8[:]) -> bool {
    guard stop_lit.len > 0 && pos >= 0 && pos <= uri.len else { return false; }
    let tail = uri[pos..];
    guard stop_lit.len <= tail.len else { return false; }
    return tail[..stop_lit.len] == stop_lit;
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
    guard ui >= 0 && ui <= uri.len else { return uri.len; }
    for c, off in uri[ui..] {
        let pos = ui + off;
        if has_stop_lit_at(uri, pos, stop_lit) { return pos; }
        if is_value_stop_byte(c, stop_op, sep, allow_slash) { return pos; }
    }
    return uri.len;
}

fn clamp_expr_var_count(count: i64) -> i64 {
    if count < 0 { return 0; }
    if count > MAX_EXPR_VARS { return MAX_EXPR_VARS; }
    return count;
}

fn match_delimited_var_step(
    spec:        const ExprSpec&,
    idx:         i64,
    n:           i64,
    uri:         const u8[:],
    u:           i64&,
    stop_lit:    const u8[:],
    stop_op:     u8,
    sep:         u8,
    allow_slash: bool,
    spans:       UriSpans&,
) -> bool {
    guard idx >= 0 && idx < MAX_EXPR_VARS else { return false; }
    var pos = u;
    if idx > 0 {
        guard pos >= 0 && pos < uri.len else { return false; }
        guard uri[pos] == sep else { return false; }
        pos += 1;
    }
    let item_sep = if idx + 1 < n { sep } else { 0 };
    let val_end = find_value_end(uri, pos, stop_lit, stop_op, item_sep, allow_slash);
    guard val_end > pos else { return false; }
    let ns = spec.var_start[idx] as i64;
    let ne = spec.var_end[idx] as i64;
    guard push_span(spans, ns, ne, pos, val_end) else { return false; }
    u = val_end;
    return true;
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
    var u = ui;
    if prefix != 0 {
        guard u >= 0 && u < uri.len else { return false; }
        guard uri[u] == prefix else { return false; }
        u += 1;
    }
    let n = clamp_expr_var_count(spec.var_count);
    guard n >= 0 && n <= MAX_EXPR_VARS else { return false; }
    for idx in n {
        guard match_delimited_var_step(spec, idx, n, uri, u, stop_lit, stop_op, sep, allow_slash, spans) else {
            return false;
        }
    }
    ui = u;
    return true;
}

fn find_expr_var(tmpl: const u8[:], spec: const ExprSpec&, name: const u8[:]) -> i64 {
    let n = clamp_expr_var_count(spec.var_count);
    guard n >= 0 && n <= MAX_EXPR_VARS else { return -1; }
    for i in n {
        let s = spec.var_start[i] as i64;
        let e = spec.var_end[i] as i64;
        if s >= 0 && s <= e && e <= tmpl.len {
            if tmpl[s..e] == name {
                return i;
            }
        }
    }
    return -1;
}

fn scan_query_end(uri: const u8[:], ui: i64, stop_lit: const u8[:], stop_op: u8) -> i64 {
    guard ui >= 0 && ui <= uri.len else { return uri.len; }
    for c, off in uri[ui..] {
        let pos = ui + off;
        if has_stop_lit_at(uri, pos, stop_lit) { return pos; }
        if c == '#' || (stop_op != 0 && c == stop_op) { return pos; }
    }
    return uri.len;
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
    for c, j in pair {
        if c == '=' { eq = j; break; }
    }
    guard eq > 0 && eq <= pair.len else { return false; }
    let var_idx = find_expr_var(tmpl, spec, pair[..eq]);
    guard var_idx >= 0 && var_idx < MAX_EXPR_VARS else { return false; }
    let ns = spec.var_start[var_idx] as i64;
    let ne = spec.var_end[var_idx] as i64;
    return push_span(spans, ns, ne, val_base + eq + 1, amp);
}

fn find_query_amp(uri: const u8[:], pos: i64, q_end: i64) -> i64 {
    guard pos >= 0 && q_end >= pos && q_end <= uri.len else { return q_end; }
    for c, off in uri[pos..q_end] {
        if c == '&' { return pos + off; }
    }
    return q_end;
}

fn match_query_pairs(
    tmpl:  const u8[:],
    spec:  const ExprSpec&,
    uri:   const u8[:],
    start: i64,
    q_end: i64,
    spans: UriSpans&,
) -> bool {
    var pos = start;
    loop {
        if pos >= q_end { break; }
        guard pos >= 0 else { return false; }
        let amp = find_query_amp(uri, pos, q_end);
        guard amp >= pos && amp <= q_end else { return false; }
        guard match_query_pair(tmpl, spec, uri[pos..amp], pos, amp, spans) else {
            return false;
        }
        pos = if amp < q_end { amp + 1 } else { q_end };
    }
    return true;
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
    var u = ui;
    guard u >= 0 && u <= uri.len else { return false; }
    if u == uri.len || uri[u] != prefix {
        return true;
    }
    u += 1;
    let q_end = scan_query_end(uri, u, stop_lit, stop_op);
    guard q_end > u && q_end <= uri.len else { return false; }
    guard match_query_pairs(tmpl, spec, uri, u, q_end, spans) else { return false; }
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

fn materialize_uri_params(
    tmpl:   const u8[:],
    uri:    const u8[:],
    spans:  const UriSpans&,
    params: UriParams&,
) -> bool {
    let n = spans.len;
    guard n >= 0 && n <= MAX_URI_PARAMS else { return false; }
    for i in n {
        let sp = spans.items[i];
        let ns = sp.name_start as i64;
        let ne = sp.name_end as i64;
        let vs = sp.val_start as i64;
        let ve = sp.val_end as i64;
        guard ns >= 0 && ns <= ne && ne <= tmpl.len else { return false; }
        guard vs >= 0 && vs <= ve && ve <= uri.len else { return false; }
        params.items[i] = UriParam { name: tmpl[ns..ne], value: uri[vs..ve] };
    }
    params.len = n;
    return true;
}

fn match_template_expr_at(
    tmpl:  const u8[:],
    uri:   const u8[:],
    ti:    i64,
    ui:    i64&,
    spans: UriSpans&,
) -> i64, bool {
    let spec, next_ti, ok = parse_expr(tmpl, ti);
    guard ok && next_ti > ti && next_ti <= tmpl.len else { return ti, false; }
    let stop_lit, stop_op = next_stop_info(tmpl, next_ti);
    guard match_expr(tmpl, spec, uri, ui, stop_lit, stop_op, spans) else {
        return ti, false;
    }
    return next_ti, true;
}

fn match_template_step(
    tmpl:  const u8[:],
    uri:   const u8[:],
    ti:    i64&,
    ui:    i64&,
    spans: UriSpans&,
) -> bool {
    let cur = ti;
    guard cur >= 0 && cur < tmpl.len else { return false; }
    let tc = tmpl[cur];
    if tc == '{' {
        let next_ti, ok = match_template_expr_at(tmpl, uri, cur, ui, spans);
        guard ok else { return false; }
        ti = next_ti;
        return true;
    }
    let u = ui;
    guard u >= 0 && u < uri.len else { return false; }
    guard tc != '}' && tc == uri[u] else { return false; }
    ti = cur + 1;
    ui = u + 1;
    return true;
}

// Matches `uri` against RFC 6570 Level 1-3 `tmpl`, returning zero-copy `UriParams` slices.
fn match_uri_template(tmpl: const u8[:], uri: const u8[:]) -> UriParams, bool {
    var params = UriParams { .. };
    guard tmpl.len > 0 && tmpl.len <= MAX_URI_LEN else { return params, false; }
    guard uri.len <= MAX_URI_LEN else { return params, false; }

    var spans = UriSpans { .. };
    var ti: i64 = 0;
    var ui: i64 = 0;
    loop {
        if ti >= tmpl.len { break; }
        guard match_template_step(tmpl, uri, ti, ui, spans) else { return params, false; }
    }
    guard ui == uri.len else { return params, false; }
    guard materialize_uri_params(tmpl, uri, spans, params) else {
        return UriParams { .. }, false;
    }
    return params, true;
}
