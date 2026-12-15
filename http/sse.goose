// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// W3C Server-Sent Events (text/event-stream) encoder and streaming parser.
namespace mcp_http;

import std;

const SSE_MAX_EVENT_TYPE_LEN: i64 = 64;
const SSE_MAX_ID_LEN:         i64 = 128;
const SSE_MAX_FIELD_NAME_LEN: i64 = 16;
const SSE_MAX_RETRY_LEN:      i64 = 24;
const SSE_DEFAULT_MAX_DATA:   i64 = 4194304;
const SSE_DEFAULT_RETRY_MS:   u32 = 3000;

enum SseLineMode {
    Start,
    FieldName,
    AfterColon,
    ValueData,
    ValueEvent,
    ValueId,
    ValueRetry,
    SkipLine,
}

// Borrowed view of a single completed SSE event yielded by `sse_feed`.
struct SseEventView {
    event:     const u8[:] = "message",
    data:      const u8[:] = "",
    id:        const u8[:] = "",
    retry_ms:  u32         = 0,
    has_retry: bool        = false,
}

// Incremental W3C EventSource parser supporting CR, LF, CRLF, multi-line data,
// comments, UTF-8 BOM stripping, and arbitrary data payloads up to `max_data_bytes`.
struct SseParser {
    cur_event:          u8[..64]    = [],
    last_event_id:      u8[..128]   = [],
    pending_id:         u8[..128]   = [],
    field_buf:          u8[..16]    = [],
    retry_buf:          u8[..24]    = [],
    retry_ms:           u32         = SSE_DEFAULT_RETRY_MS,
    max_data_bytes:     i64         = SSE_DEFAULT_MAX_DATA,
    mode:               SseLineMode = SseLineMode.Start,
    bom_state:          u8          = 0,
    prev_was_cr:        bool        = false,
    has_data:           bool        = false,
    has_pending_id:     bool        = false,
    pending_id_invalid: bool        = false,
    has_pending_retry:  bool        = false,
    overflowed:         bool        = false,
    cur_data:           u8[>..]     = [],
}

// ---- Bounded Buffer Helpers -------------------------------------------------

inline fn sse_buf_cap<B>(b: const B&) -> i64 {
    return b.cap;
}

inline fn sse_buf_cap(b: const u8[>..]&) -> i64 {
    return 0x7FFFFFFF;
}

inline fn sse_buf_cap(b: const u8[>..<]&) -> i64 {
    return 0x7FFFFFFF;
}

inline fn sse_try_push<B>(dst: B&, b: u8) -> bool {
    let c = sse_buf_cap(dst);
    guard dst.len >= 0 && dst.len < c else { return false; }
    dst.push(b);
    return true;
}

inline fn sse_try_append<B>(dst: B&, src: const u8[:]) -> bool {
    let c = sse_buf_cap(dst);
    guard dst.len >= 0 && src.len >= 0 && src.len <= c - dst.len else { return false; }
    dst.append(src);
    return true;
}

inline fn sse_try_set<B>(dst: B&, src: const u8[:]) -> bool {
    let c = sse_buf_cap(dst);
    guard src.len >= 0 && src.len <= c else { return false; }
    dst.clear();
    dst.append(src);
    return true;
}

// ---- W3C SSE Encoder --------------------------------------------------------

// Returns prefix length before any ASCII control character (0x00..0x1F or 0x7F).
fn sse_clean_token_len(s: const u8[:]) -> i64 {
    for i in s.len {
        if s[i] < 0x20 || s[i] == 0x7F {
            return i;
        }
    }
    return s.len;
}

fn sse_find_eol(data: const u8[:], start: i64) -> i64 {
    var i = start;
    while i < data.len && data[i] != '\r' && data[i] != '\n' {
        i += 1;
    }
    return i;
}

fn sse_write_data_line<B>(out: B&, line: const u8[:]) -> bool {
    return sse_try_append(out, "data: ") && sse_try_append(out, line) && sse_try_push(out, '\n');
}

fn sse_encode_data_lines<B>(out: B&, data: const u8[:]) -> bool {
    var start: i64 = 0;
    loop {
        let eol = sse_find_eol(data, start);
        guard start >= 0 && start <= eol && eol <= data.len else { return false; }
        guard sse_write_data_line(out, data[start..eol]) else { return false; }
        if eol >= data.len {
            return true;
        }
        let step = if data[eol] == '\r' && eol + 1 < data.len && data[eol + 1] == '\n' { 2 } else { 1 };
        start = eol + step;
    }
}

fn sse_write_retry<B>(out: B&, retry_ms: u32) -> bool {
    if retry_ms == 0 { return true; }
    var rbuf: u8[..16] = [];
    format(rbuf, retry_ms);
    return sse_try_append(out, "retry: ") && sse_try_append(out, rbuf[..]) && sse_try_push(out, '\n');
}

fn sse_write_id<B>(out: B&, id: const u8[:]) -> bool {
    if id.len == 0 { return true; }
    let id_len = sse_clean_token_len(id);
    if id_len <= 0 || id_len > id.len { return true; }
    return sse_try_append(out, "id: ") && sse_try_append(out, id[..id_len]) && sse_try_push(out, '\n');
}

fn sse_write_event_type<B>(out: B&, event_type: const u8[:]) -> bool {
    if event_type.len == 0 { return true; }
    let ev_len = sse_clean_token_len(event_type);
    guard ev_len >= 0 && ev_len <= event_type.len else { return false; }
    let ev = event_type[..ev_len];
    if ev.len == 0 || ev == "message" { return true; }
    return sse_try_append(out, "event: ") && sse_try_append(out, ev) && sse_try_push(out, '\n');
}

// Encodes an SSE event into `out`. Rolls back `out` on fixed-buffer overflow.
fn sse_encode_event<B>(
    out:        B&,
    event_type: const u8[:],
    data:       const u8[:],
    id:         const u8[:] = "",
    retry_ms:   u32         = 0,
) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };

    guard sse_write_retry(out, retry_ms) &&
        sse_write_id(out, id) &&
        sse_write_event_type(out, event_type) &&
        sse_encode_data_lines(out, data) &&
        sse_try_push(out, '\n') else {
        return false;
    }
    committed = true;
    return true;
}

// Encodes an SSE comment line (e.g. keepalive ping), sanitizing control bytes.
fn sse_encode_comment<B>(out: B&, comment: const u8[:] = "ping") -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };

    let clean_len = sse_clean_token_len(comment);
    guard clean_len >= 0 && clean_len <= comment.len else { return false; }
    guard sse_try_append(out, ": ") &&
        sse_try_append(out, comment[..clean_len]) &&
        sse_try_append(out, "\n\n") else {
        return false;
    }
    committed = true;
    return true;
}

// Encodes an MCP Streamable HTTP priming event carrying an event ID and optional retry.
fn sse_encode_priming<B>(out: B&, id: const u8[:], retry_ms: u32 = 0) -> bool {
    return sse_encode_event(out, "", "", id, retry_ms);
}

// ---- W3C SSE Streaming Parser -----------------------------------------------

fn new_sse_parser(max_data_bytes: i64 = SSE_DEFAULT_MAX_DATA) -> SseParser {
    let eff_max = if max_data_bytes > 0 { max_data_bytes } else { SSE_DEFAULT_MAX_DATA };
    return SseParser { max_data_bytes: eff_max, .. };
}

fn sse_parse_retry_u32(raw: const u8[:]) -> u32, bool {
    guard raw.len > 0 else { return 0, false; }
    var val: u64 = 0;
    for b in raw {
        guard b >= '0' && b <= '9' else { return 0, false; }
        val = val * 10 + (b - '0');
        if val > 0xFFFFFFFF {
            return 0xFFFFFFFF, true;
        }
    }
    return val as u32, true;
}

fn sse_reset_event_state(p: SseParser&) {
    p.cur_event.clear();
    p.cur_data.clear();
    p.pending_id.clear();
    p.field_buf.clear();
    p.retry_buf.clear();
    p.mode = SseLineMode.Start;
    p.has_data = false;
    p.has_pending_id = false;
    p.pending_id_invalid = false;
    p.has_pending_retry = false;
    p.overflowed = false;
}

// Discards any incomplete pending event at EOF while preserving `last_event_id` and `retry_ms`.
fn sse_flush(p: SseParser&) {
    sse_reset_event_state(p);
    p.prev_was_cr = false;
    p.bom_state = 0;
}

fn sse_dispatch_event<F>(p: SseParser&) {
    if p.has_pending_id && !p.pending_id_invalid {
        let _ = sse_try_set(p.last_event_id, p.pending_id[..]);
    }
    p.pending_id.clear();
    p.has_pending_id = false;
    p.pending_id_invalid = false;

    if p.overflowed || !p.has_data {
        p.cur_event.clear();
        p.cur_data.clear();
        p.has_data = false;
        p.has_pending_retry = false;
        p.overflowed = false;
        return;
    }

    let ev_type = if p.cur_event.len > 0 { p.cur_event[..] } else { "message" };
    let ev = SseEventView {
        event:     ev_type,
        data:      p.cur_data[..],
        id:        p.last_event_id[..],
        retry_ms:  if p.has_pending_retry { p.retry_ms } else { 0 },
        has_retry: p.has_pending_retry,
    };
    F(ev);

    p.cur_event.clear();
    p.cur_data.clear();
    p.has_data = false;
    p.has_pending_retry = false;
    p.overflowed = false;
}

fn sse_begin_data_line(p: SseParser&) {
    if p.has_data && !p.overflowed {
        if p.cur_data.len < p.max_data_bytes {
            p.cur_data.push('\n');
        } else {
            p.overflowed = true;
        }
    }
    p.has_data = true;
}

fn sse_enter_field_value_mode(p: SseParser&) {
    let name = p.field_buf[..];
    if name == "data" {
        sse_begin_data_line(p);
        p.mode = SseLineMode.ValueData;
    } else if name == "event" {
        p.cur_event.clear();
        p.mode = SseLineMode.ValueEvent;
    } else if name == "id" {
        p.pending_id.clear();
        p.pending_id_invalid = false;
        p.mode = SseLineMode.ValueId;
    } else if name == "retry" {
        p.retry_buf.clear();
        p.mode = SseLineMode.ValueRetry;
    } else {
        p.mode = SseLineMode.SkipLine;
    }
}

fn sse_finish_line<F>(p: SseParser&) {
    let m = p.mode;
    p.mode = SseLineMode.Start;

    match m {
        Start => {
            sse_dispatch_event(p) { ev => F(ev) };
        },
        FieldName => {
            // Line without colon: field value is empty string (W3C §9.2.6).
            sse_enter_field_value_mode(p);
            let new_mode = p.mode;
            p.mode = SseLineMode.Start;
            if new_mode == SseLineMode.ValueId {
                p.has_pending_id = true;
            }
        },
        AfterColon => {
            if p.field_buf[..] == "id" && !p.pending_id_invalid {
                p.has_pending_id = true;
            }
        },
        ValueId => {
            if !p.pending_id_invalid {
                p.has_pending_id = true;
            }
        },
        ValueRetry => {
            let num, ok = sse_parse_retry_u32(p.retry_buf[..]);
            if ok {
                p.retry_ms = num;
                p.has_pending_retry = true;
            }
            p.retry_buf.clear();
        },
        _ => {},
    }
    p.field_buf.clear();
}

fn sse_push_value_byte(p: SseParser&, b: u8) {
    match p.mode {
        ValueData => {
            if !p.overflowed {
                if p.cur_data.len < p.max_data_bytes {
                    p.cur_data.push(b);
                } else {
                    p.overflowed = true;
                }
            }
        },
        ValueEvent => {
            let _ = sse_try_push(p.cur_event, b);
        },
        ValueId => {
            if b == 0 {
                p.pending_id_invalid = true;
            } else if !p.pending_id_invalid {
                let _ = sse_try_push(p.pending_id, b);
            }
        },
        ValueRetry => {
            let _ = sse_try_push(p.retry_buf, b);
        },
        _ => {},
    }
}

fn sse_step_line_byte<F>(p: SseParser&, b: u8) {
    if b == '\r' {
        sse_finish_line(p) { ev => F(ev) };
        p.prev_was_cr = true;
        return;
    }
    if b == '\n' {
        if p.prev_was_cr {
            p.prev_was_cr = false;
            return;
        }
        sse_finish_line(p) { ev => F(ev) };
        return;
    }
    p.prev_was_cr = false;

    if p.mode == SseLineMode.Start {
        if b == ':' {
            p.mode = SseLineMode.SkipLine;
            return;
        }
        p.field_buf.clear();
        p.mode = SseLineMode.FieldName;
    }

    if p.mode == SseLineMode.FieldName {
        if b == ':' {
            p.mode = SseLineMode.AfterColon;
            return;
        }
        if !sse_try_push(p.field_buf, b) {
            p.mode = SseLineMode.SkipLine;
        }
        return;
    }

    if p.mode == SseLineMode.AfterColon {
        sse_enter_field_value_mode(p);
        if b == ' ' {
            return;
        }
    }

    sse_push_value_byte(p, b);
}

fn sse_feed_byte<F>(p: SseParser&, b: u8) {
    if p.bom_state >= 3 {
        sse_step_line_byte(p, b) { ev => F(ev) };
        return;
    }
    if p.bom_state == 0 && b == 0xEF {
        p.bom_state = 1;
        return;
    }
    if p.bom_state == 1 {
        if b == 0xBB {
            p.bom_state = 2;
            return;
        }
        p.bom_state = 3;
        sse_step_line_byte(p, 0xEF) { ev => F(ev) };
        sse_step_line_byte(p, b) { ev => F(ev) };
        return;
    }
    if p.bom_state == 2 {
        p.bom_state = 3;
        if b == 0xBF {
            return;
        }
        sse_step_line_byte(p, 0xEF) { ev => F(ev) };
        sse_step_line_byte(p, 0xBB) { ev => F(ev) };
        sse_step_line_byte(p, b) { ev => F(ev) };
        return;
    }
    p.bom_state = 3;
    sse_step_line_byte(p, b) { ev => F(ev) };
}

// Feeds an incoming byte chunk into `p`, invoking `F(ev)` for each completed event.
fn sse_feed<F>(p: SseParser&, chunk: const u8[:]) {
    for b in chunk {
        sse_feed_byte(p, b) { ev => F(ev) };
    }
}
