// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// MCP cursor pagination using ASCII decimal offsets (`"50"`).
namespace mcp_server;

import std;
import json;
import .args;

const PAGINATION_INVALID_PARAMS: i32 = -32602;
const MAX_CURSOR_LEN:            i64 = 20;

enum CursorStatus {
    Ok,
    InvalidCursor,
}

// Computed slice window `[start..end)` and optional `nextCursor` for a list response.
struct PageSlice {
    start:       i64      = 0,
    end:         i64      = 0,
    has_next:    bool     = false,
    next_cursor: u8[..32] = [],
}

// Parses an ASCII decimal offset cursor. Returns `(0, true)` when `has_cursor == false`.
// Rejects empty strings, signs, non-digits, and i64 overflow.
fn parse_cursor(cursor: const u8[:], has_cursor: bool) -> i64, bool {
    if !has_cursor { return 0, true; }
    guard cursor.len > 0 && cursor.len <= MAX_CURSOR_LEN else { return 0, false; }

    var offset: i64 = 0;
    let max_div10: i64 = 922337203685477580;
    let max_last:  i64 = 7;

    for b in cursor {
        guard b >= '0' && b <= '9' else { return 0, false; }
        let d = (b - '0') as i64;
        if offset > max_div10 || (offset == max_div10 && d > max_last) {
            return 0, false;
        }
        offset = offset * 10 + d;
    }
    return offset, true;
}

// Formats a non-negative offset as an ASCII decimal cursor into `out`.
fn format_cursor(offset: i64, out: u8[..32]&) {
    out.clear();
    if offset <= 0 {
        out.push('0');
        return;
    }
    var rev: u8[32] = [0; 32];
    var pos: i64    = 32;
    var v = offset;
    while v > 0 && pos > 0 {
        pos -= 1;
        rev[pos] = ('0' + (v % 10)) as! u8;
        v /= 10;
    }
    guard pos >= 0 && pos <= 32 else { return; }
    out.append(rev[pos..]);
}

// Computes the bounded slice `[start..end)` for `total_items` and `page_size`.
// When `page_size == 0`, returns all remaining items on one page without `nextCursor`.
// Returns `CursorStatus.InvalidCursor` (`-32602`) for malformed or out-of-range cursors.
fn compute_page(
    total_items: i64,
    page_size:   i64,
    cursor:      const u8[:],
    has_cursor:  bool,
) -> PageSlice, CursorStatus {
    var page = PageSlice { .. };
    guard total_items >= 0 && page_size >= 0 else {
        return page, CursorStatus.InvalidCursor;
    }
    let offset, ok = parse_cursor(cursor, has_cursor);
    guard ok else { return page, CursorStatus.InvalidCursor; }

    if has_cursor && offset > 0 && offset >= total_items {
        return page, CursorStatus.InvalidCursor;
    }
    if has_cursor && total_items == 0 && offset == 0 {
        return page, CursorStatus.InvalidCursor;
    }

    page.start = offset;
    if page_size == 0 {
        page.end = total_items;
        page.has_next = false;
        return page, CursorStatus.Ok;
    }

    let end = min(offset + page_size, total_items);
    page.end = end;
    if end < total_items {
        page.has_next = true;
        format_cursor(end, page.next_cursor);
    }
    return page, CursorStatus.Ok;
}

// Appends `,"nextCursor":"<offset>"` into `out` only if `page.has_next` is true.
fn write_next_cursor_field(page: const PageSlice&, out: u8[>..]&) {
    if !page.has_next { return; }
    out.push(',');
    json_write_key(out, "nextCursor");
    json_write_string(out, page.next_cursor[..]);
}
