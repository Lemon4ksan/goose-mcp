// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Pure stdlib incremental SSE chunk parser for mcp_v2.
// Avoids importing http/sse.goose (which lives in mcp_http) so mcp.build stays stdlib-only.
// Zero module globals, zero heap growth, safe across 1-byte splits, CRLF, and multibyte UTF-8.
namespace mcp_v2;

import std;
import .ir;
import .step;

const SSE_FLAG_PREV_CR:     u8 = 1;
const SSE_FLAG_OVERFLOW:    u8 = 2;
const SSE_FLAG_HAS_DATA:    u8 = 4;
const SSE_FLAG_HAS_COMMENT: u8 = 8;
const SSE_FLAG_HAS_ID:      u8 = 16;
const SSE_FLAG_BAD_UTF8:    u8 = 32;

enum SseMode {
    LineStart,
    FieldName,
    AfterColon,
    ValData,
    ValEvent,
    ValId,
    ValRetry,
    Comment,
    SkipLine,
}

// Caller-owned incremental SSE stream cursor with packed flag bits.
struct SseCursor {
    mode:            SseMode  = SseMode.LineStart,
    flags:           u8       = 0,
    bom_state:       u8       = 0,
    utf8_rem:        u8       = 0,
    field_buf:       u8[..16] = [],
    retry_buf:       u8[..24] = [],
    id_buf:          u8[..64] = [],
    data_len:        i64      = 0,
    last_event_len:  i64      = 0,
    max_frame_bytes: i64      = DEFAULT_MAX_FRAME_BYTES,
    retry_ms:        u32      = 3000,
    last_event_id:   u64      = 0,
}

fn sse_has_flag(cur: const SseCursor&, flag: u8) -> bool {
    return (cur.flags & flag) != 0;
}

fn sse_set_flag(cur: SseCursor&, flag: u8, on: bool) {
    if on {
        cur.flags |= flag;
    } else {
        cur.flags &= ~flag;
    }
}

fn sse_reset_event(cur: SseCursor&) {
    cur.field_buf.clear();
    cur.retry_buf.clear();
    cur.id_buf.clear();
    cur.data_len = 0;
    cur.mode = SseMode.LineStart;
    sse_set_flag(cur, SSE_FLAG_HAS_DATA | SSE_FLAG_HAS_COMMENT | SSE_FLAG_OVERFLOW, false);
}

fn sse_parse_u32_retry(raw: const u8[:]) -> u32, bool {
    guard raw.len > 0 else { return 0, false; }
    var v: u64 = 0;
    for b in raw {
        guard b >= '0' && b <= '9' else { return 0, false; }
        v = v * 10 + (b - '0');
        if v > 0xFFFFFFFF { return 0xFFFFFFFF, true; }
    }
    return v as u32, true;
}

fn sse_parse_u64_id(raw: const u8[:]) -> u64, bool {
    guard raw.len > 0 else { return 0, false; }
    var v: u64 = 0;
    let max_div10: u64 = 1844674407370955161;
    for b in raw {
        guard b >= '0' && b <= '9' else { return 0, false; }
        let d = (b - '0') as u64;
        if v > max_div10 || (v == max_div10 && d > 5) { return 0, false; }
        v = v * 10 + d;
    }
    return v, true;
}

fn sse_track_utf8(cur: SseCursor&, b: u8) {
    if cur.utf8_rem > 0 {
        if (b & 0xC0) == 0x80 {
            cur.utf8_rem -= 1;
            return;
        }
        sse_set_flag(cur, SSE_FLAG_BAD_UTF8, true);
        cur.utf8_rem = 0;
    }
    if b < 0x80 { return; }
    if b >= 0xC2 && b <= 0xDF { cur.utf8_rem = 1; return; }
    if b >= 0xE0 && b <= 0xEF { cur.utf8_rem = 2; return; }
    if b >= 0xF0 && b <= 0xF4 { cur.utf8_rem = 3; return; }
    sse_set_flag(cur, SSE_FLAG_BAD_UTF8, true);
}

fn sse_write_data_byte(cur: SseCursor&, b: u8, out_data: u8[:]) -> bool {
    let limit = min(effective_max_frame(cur.max_frame_bytes), out_data.len);
    if cur.data_len < 0 || cur.data_len >= limit {
        sse_set_flag(cur, SSE_FLAG_OVERFLOW, true);
        return false;
    }
    let idx = cur.data_len;
    guard idx >= 0 && idx < out_data.len else {
        sse_set_flag(cur, SSE_FLAG_OVERFLOW, true);
        return false;
    }
    out_data[idx] = b;
    cur.data_len = idx + 1;
    sse_track_utf8(cur, b);
    return true;
}

fn sse_commit_field(cur: SseCursor&) {
    if cur.mode == SseMode.ValId {
        let id, ok = sse_parse_u64_id(cur.id_buf[..]);
        if ok {
            cur.last_event_id = id;
            sse_set_flag(cur, SSE_FLAG_HAS_ID, true);
        }
        cur.id_buf.clear();
    } else if cur.mode == SseMode.ValRetry {
        let ms, ok = sse_parse_u32_retry(cur.retry_buf[..]);
        if ok { cur.retry_ms = ms; }
        cur.retry_buf.clear();
    }
    cur.field_buf.clear();
}

fn sse_trim_trailing_lf(cur: SseCursor&, out_data: const u8[:]) {
    let tail = cur.data_len - 1;
    guard tail >= 0 && tail < out_data.len else { return; }
    if out_data[tail] == '\n' {
        cur.data_len = tail;
    }
}

fn sse_finish_line(
    cur:            SseCursor&,
    out_data:       u8[:],
    out_events:     u64&,
    out_heartbeats: u64&,
) {
    if cur.mode == SseMode.LineStart {
        if sse_has_flag(cur, SSE_FLAG_HAS_DATA) && !sse_has_flag(cur, SSE_FLAG_OVERFLOW) {
            sse_trim_trailing_lf(cur, out_data);
            cur.last_event_len = cur.data_len;
            out_events += 1;
        } else if sse_has_flag(cur, SSE_FLAG_HAS_COMMENT) && !sse_has_flag(cur, SSE_FLAG_HAS_DATA) {
            out_heartbeats += 1;
        }
        sse_reset_event(cur);
        return;
    }
    if cur.mode == SseMode.ValData && sse_has_flag(cur, SSE_FLAG_HAS_DATA) {
        let _ = sse_write_data_byte(cur, '\n', out_data);
    }
    sse_commit_field(cur);
    cur.mode = SseMode.LineStart;
}

fn sse_select_field_mode(cur: SseCursor&) {
    let f = cur.field_buf[..];
    if f == "data" { cur.mode = SseMode.ValData; sse_set_flag(cur, SSE_FLAG_HAS_DATA, true); return; }
    if f == "event" { cur.mode = SseMode.ValEvent; return; }
    if f == "id" { cur.mode = SseMode.ValId; cur.id_buf.clear(); return; }
    if f == "retry" { cur.mode = SseMode.ValRetry; cur.retry_buf.clear(); return; }
    cur.mode = SseMode.SkipLine;
}

fn sse_step_value_byte(cur: SseCursor&, b: u8, out_data: u8[:]) {
    match cur.mode {
        ValData => { let _ = sse_write_data_byte(cur, b, out_data); },
        ValId => {
            guard cur.id_buf.len < cur.id_buf.cap else { cur.mode = SseMode.SkipLine; return; }
            cur.id_buf.push(b);
        },
        ValRetry => {
            guard cur.retry_buf.len < cur.retry_buf.cap else { cur.mode = SseMode.SkipLine; return; }
            cur.retry_buf.push(b);
        },
        _ => {},
    }
}

fn sse_enter_after_field_colon(cur: SseCursor&) {
    sse_select_field_mode(cur);
    if cur.mode == SseMode.ValData {
        cur.mode = SseMode.AfterColon;
    }
}

fn sse_step_byte(
    cur:            SseCursor&,
    b:              u8,
    out_data:       u8[:],
    out_events:     u64&,
    out_heartbeats: u64&,
) {
    // Quirk(SSE-CRLF): CR at chunk tail sets prev_cr so a leading LF in the next chunk merges into one EOL.
    // Cost: removing this splits CRLF pairs across chunks into spurious blank lines and premature dispatches.
    if sse_has_flag(cur, SSE_FLAG_PREV_CR) {
        sse_set_flag(cur, SSE_FLAG_PREV_CR, false);
        if b == '\n' { return; }
    }
    if b == '\r' {
        sse_set_flag(cur, SSE_FLAG_PREV_CR, true);
        sse_finish_line(cur, out_data, out_events, out_heartbeats);
        return;
    }
    if b == '\n' {
        sse_finish_line(cur, out_data, out_events, out_heartbeats);
        return;
    }
    if cur.mode == SseMode.LineStart {
        if b == ':' {
            sse_set_flag(cur, SSE_FLAG_HAS_COMMENT, true);
            cur.mode = SseMode.Comment;
            return;
        }
        cur.field_buf.clear();
        cur.mode = SseMode.FieldName;
    }
    if cur.mode == SseMode.FieldName {
        if b == ':' {
            sse_enter_after_field_colon(cur);
            return;
        }
        guard cur.field_buf.len < cur.field_buf.cap else { cur.mode = SseMode.SkipLine; return; }
        cur.field_buf.push(b);
        return;
    }
    if cur.mode == SseMode.AfterColon {
        cur.mode = SseMode.ValData;
        if b == ' ' { return; }
    }
    sse_step_value_byte(cur, b, out_data);
}

fn sse_skip_bom(cur: SseCursor&, b: u8) -> bool {
    if cur.bom_state == 0 {
        if b == 0xEF { cur.bom_state = 1; return true; }
        cur.bom_state = 3;
        return false;
    }
    if cur.bom_state == 1 {
        if b == 0xBB { cur.bom_state = 2; return true; }
        cur.bom_state = 3;
        return false;
    }
    if cur.bom_state == 2 {
        cur.bom_state = 3;
        return b == 0xBF;
    }
    return false;
}

// Feeds an arbitrary byte slice into cur without heap allocations.
// Returns false if max_frame_bytes or out_data capacity overflowed.
fn sse_feed_chunk(
    cur:            SseCursor&,
    chunk:          const u8[:],
    out_data:       u8[:],
    out_events:     u64&,
    out_heartbeats: u64&,
) -> bool {
    for b in chunk {
        if cur.bom_state < 3 && sse_skip_bom(cur, b) { continue; }
        sse_step_byte(cur, b, out_data, out_events, out_heartbeats);
    }
    return !sse_has_flag(cur, SSE_FLAG_OVERFLOW);
}

fn sse_feed_to_kernel(
    cur:      SseCursor&,
    st:       McpKernelState&,
    chunk:    const u8[:],
    data_buf: u8[:],
    out_fx:   McpEffect[:],
    now_ms:   i64,
) -> i64, bool {
    var evs: u64 = 0;
    var hbs: u64 = 0;
    let ok = sse_feed_chunk(cur, chunk, data_buf, evs, hbs);
    if !ok {
        return 0, false;
    }
    if evs == 0 {
        return 0, true;
    }
    let span = MsgSpan { off: 0, len: cur.last_event_len as! u32 };
    let n = step(st, McpInput.SseChunk { span: span, now_ms: now_ms }, data_buf, out_fx);
    return n, true;
}
