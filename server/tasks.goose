// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Bounded MCP Tasks state machine and registry (`MAX_TASKS = 256`, revision 2025-11-25).
namespace mcp_server;

import std;
import os;
import json;
import types.protocol;
import types.tasks;
import .pagination;

const MAX_TASKS:                  i64         = 256;
const TASK_ID_RAW_BYTES:          i64         = 16;
const TASK_ARENA_COMPACT_MIN_LEN: i64         = 262144;
const TASK_HEX_DIGITS:            const u8[:] = "0123456789abcdef";

struct TaskSlot {
    reg_id: i32                   = -1,
    rec:    mcp_types::TaskRecord = mcp_types::TaskRecord { .. },
}

struct TaskRegMeta {
    active_count:             i64 = 0,
    default_ttl_ms:           i64 = 300000,
    default_poll_interval_ms: i64 = 1000,
}

root struct TaskArena {
    metas:        TaskRegMeta[>..] = [],
    slots:        TaskSlot[>..]    = [],
    result_arena: u8[>..]          = [],
    dead_bytes:   i64              = 0,
}

var task_arena = TaskArena { .. };

// Handle to a bounded task registry holding up to `MAX_TASKS` concurrent tasks.
struct TaskRegistry {
    id: i32 = -1,
}

fn new_task_registry(default_ttl_ms: i64 = 300000, default_poll_interval_ms: i64 = 1000) -> TaskRegistry {
    let idx = task_arena.metas.len as! i32;
    task_arena.metas.push(TaskRegMeta {
        active_count:             0,
        default_ttl_ms:           default_ttl_ms,
        default_poll_interval_ms: default_poll_interval_ms,
    });
    for _ in MAX_TASKS {
        task_arena.slots.push(TaskSlot { reg_id: idx, rec: mcp_types::TaskRecord { .. } });
    }
    return TaskRegistry { id: idx };
}

fn reg_slot_base(reg: const TaskRegistry&) -> i64 {
    let id = reg.id as i64;
    guard id >= 0 && id < task_arena.metas.len else { return -1; }
    let base = id * MAX_TASKS;
    guard base >= 0 && base + MAX_TASKS <= task_arena.slots.len else { return -1; }
    return base;
}

fn task_active_count(reg: const TaskRegistry&) -> i64 {
    let id = reg.id as i64;
    guard id >= 0 && id < task_arena.metas.len else { return 0; }
    return task_arena.metas[id].active_count;
}

fn generate_task_id_hex(out: u8[..64]&) -> bool {
    out.clear();
    var raw: u8[16] = [0; 16];
    guard ::random_bytes(raw[..]) else { return false; }
    for b in raw {
        let hi = ((b >> 4) & 0x0F) as i64;
        let lo = (b & 0x0F) as i64;
        guard hi >= 0 && hi < 16 && lo >= 0 && lo < 16 else { return false; }
        out.push(TASK_HEX_DIGITS[hi]);
        out.push(TASK_HEX_DIGITS[lo]);
    }
    return true;
}

fn find_task_slot_raw(reg: const TaskRegistry&, task_id: const u8[:]) -> i64 {
    guard task_id.len > 0 else { return -1; }
    let base = reg_slot_base(reg);
    guard base >= 0 else { return -1; }
    for i in MAX_TASKS {
        let idx = base + i;
        if task_arena.slots[idx].rec.active && task_arena.slots[idx].rec.task_id[..] == task_id {
            return idx;
        }
    }
    return -1;
}

fn alloc_unique_task_id(reg: const TaskRegistry&, out: u8[..64]&) -> bool {
    for _ in 8 {
        guard generate_task_id_hex(out) else { return false; }
        if find_task_slot_raw(reg, out[..]) < 0 {
            return true;
        }
    }
    return false;
}

fn task_is_expired(rec: const mcp_types::TaskRecord&, now_ms: i64) -> bool {
    return rec.active && rec.ttl_ms > 0 && now_ms - rec.created_at >= rec.ttl_ms;
}

fn compact_task_result_arena() {
    var next_arena: u8[>..] = [];
    for i in task_arena.slots.len {
        if !task_arena.slots[i].rec.active { continue; }
        let off = task_arena.slots[i].rec.result_off;
        let len = task_arena.slots[i].rec.result_len;
        if len <= 0 || off < 0 || off + len > task_arena.result_arena.len {
            task_arena.slots[i].rec.result_off = 0;
            task_arena.slots[i].rec.result_len = 0;
            continue;
        }
        let new_off = next_arena.len;
        next_arena.append(task_arena.result_arena[off..off + len]);
        task_arena.slots[i].rec.result_off = new_off;
    }
    task_arena.result_arena.clear();
    task_arena.result_arena.append(next_arena[..]);
    task_arena.dead_bytes = 0;
}

fn clear_task_slot(reg: TaskRegistry&, slot_idx: i64) {
    guard slot_idx >= 0 && slot_idx < task_arena.slots.len else { return; }
    let mid = reg.id as i64;
    if task_arena.slots[slot_idx].rec.active && mid >= 0 && mid < task_arena.metas.len {
        if task_arena.metas[mid].active_count > 0 {
            task_arena.metas[mid].active_count -= 1;
        }
    }
    task_arena.dead_bytes += task_arena.slots[slot_idx].rec.result_len;
    task_arena.slots[slot_idx].rec = mcp_types::TaskRecord { .. };
}

// Reclaims dead bytes in `task_arena.result_arena` when called between dispatch frames.
fn compact_tasks_arena() {
    if task_arena.dead_bytes >= TASK_ARENA_COMPACT_MIN_LEN {
        compact_task_result_arena();
    }
}

// Removes all tasks whose TTL has elapsed at `now_ms`. Returns number of evicted tasks.
fn prune_expired_tasks(reg: TaskRegistry&, now_ms: i64) -> i64 {
    let base = reg_slot_base(reg);
    guard base >= 0 else { return 0; }
    var evicted: i64 = 0;
    for i in MAX_TASKS {
        let idx = base + i;
        if task_is_expired(task_arena.slots[idx].rec, now_ms) {
            clear_task_slot(reg, idx);
            evicted += 1;
        }
    }
    return evicted;
}

fn find_free_task_slot(reg: const TaskRegistry&) -> i64 {
    let base = reg_slot_base(reg);
    guard base >= 0 else { return -1; }
    for i in MAX_TASKS {
        let idx = base + i;
        if !task_arena.slots[idx].rec.active {
            return idx;
        }
    }
    return -1;
}

fn find_oldest_terminal_task_slot(reg: const TaskRegistry&) -> i64 {
    let base = reg_slot_base(reg);
    guard base >= 0 else { return -1; }
    var best_idx: i64 = -1;
    var best_ts:  i64 = 0;
    for i in MAX_TASKS {
        let idx = base + i;
        if !task_arena.slots[idx].rec.active { continue; }
        if !mcp_types::is_terminal_task_status(task_arena.slots[idx].rec.status) { continue; }
        if best_idx < 0 || task_arena.slots[idx].rec.created_at < best_ts {
            best_idx = idx;
            best_ts = task_arena.slots[idx].rec.created_at;
        }
    }
    return best_idx;
}

// Creates a new task in `Working` status using `os::random_bytes` for its ID.
// Evicts expired tasks (and oldest terminal task if full) before allocating.
fn create_task(
    reg:     TaskRegistry&,
    ttl_ms:  i64,
    has_ttl: bool,
    now_ms:  i64,
) -> mcp_types::TaskRecord, bool {
    let mid = reg.id as i64;
    guard mid >= 0 && mid < task_arena.metas.len else {
        return mcp_types::TaskRecord { .. }, false;
    }
    let _ = prune_expired_tasks(reg, now_ms);
    var slot = find_free_task_slot(reg);
    if slot < 0 {
        let victim = find_oldest_terminal_task_slot(reg);
        if victim >= 0 {
            clear_task_slot(reg, victim);
            slot = victim;
        }
    }
    guard slot >= 0 && slot < task_arena.slots.len else {
        return mcp_types::TaskRecord { .. }, false;
    }

    var tid: u8[..64] = [];
    guard alloc_unique_task_id(reg, tid) else {
        return mcp_types::TaskRecord { .. }, false;
    }

    let eff_ttl = if has_ttl { ttl_ms } else { task_arena.metas[mid].default_ttl_ms };
    task_arena.slots[slot].rec = mcp_types::TaskRecord {
        active:           true,
        task_id:          tid,
        status:           mcp_types::TaskStatus.Working,
        status_message:   [],
        created_at:       now_ms,
        last_updated_at:  now_ms,
        ttl_ms:           eff_ttl,
        poll_interval_ms: task_arena.metas[mid].default_poll_interval_ms,
        result_json:      "",
        result_off:       0,
        result_len:       0,
        is_error:         false,
    };
    task_arena.metas[mid].active_count += 1;
    return task_arena.slots[slot].rec, true;
}

// Looks up an active, non-expired task by `task_id`.
fn get_task(reg: TaskRegistry&, task_id: const u8[:], now_ms: i64) -> mcp_types::TaskRecord, bool {
    let _ = prune_expired_tasks(reg, now_ms);
    let slot = find_task_slot_raw(reg, task_id);
    guard slot >= 0 && slot < task_arena.slots.len else {
        return mcp_types::TaskRecord { .. }, false;
    }
    return task_arena.slots[slot].rec, true;
}

fn set_task_message(dst: u8[..256]&, msg: const u8[:]) {
    dst.clear();
    let take = if msg.len <= dst.cap { msg.len } else { dst.cap };
    if take > 0 { dst.append(msg[..take]); }
}

// Transitions an active non-terminal task to `status` and optional `status_message`.
fn set_task_status(
    reg:            TaskRegistry&,
    task_id:        const u8[:],
    status:         mcp_types::TaskStatus,
    status_message: const u8[:],
    now_ms:         i64,
) -> bool {
    let _ = prune_expired_tasks(reg, now_ms);
    let slot = find_task_slot_raw(reg, task_id);
    guard slot >= 0 && slot < task_arena.slots.len else { return false; }
    guard !mcp_types::is_terminal_task_status(task_arena.slots[slot].rec.status) else {
        return false;
    }

    task_arena.slots[slot].rec.status = status;
    task_arena.slots[slot].rec.last_updated_at = now_ms;
    set_task_message(task_arena.slots[slot].rec.status_message, status_message);
    return true;
}

fn store_task_result_bytes(slot: i64, result_json: const u8[:]) {
    guard slot >= 0 && slot < task_arena.slots.len else { return; }
    task_arena.dead_bytes += task_arena.slots[slot].rec.result_len;
    if result_json.len == 0 {
        task_arena.slots[slot].rec.result_off = 0;
        task_arena.slots[slot].rec.result_len = 0;
        return;
    }
    let off = task_arena.result_arena.len;
    task_arena.result_arena.append(result_json);
    task_arena.slots[slot].rec.result_off = off;
    task_arena.slots[slot].rec.result_len = result_json.len;
}

// Transitions a non-terminal task to `Completed` and stores its JSON result payload.
fn complete_task(
    reg:            TaskRegistry&,
    task_id:        const u8[:],
    result_json:    const u8[:],
    is_error:       bool,
    status_message: const u8[:],
    now_ms:         i64,
) -> bool {
    let _ = prune_expired_tasks(reg, now_ms);
    let slot = find_task_slot_raw(reg, task_id);
    guard slot >= 0 && slot < task_arena.slots.len else { return false; }
    guard !mcp_types::is_terminal_task_status(task_arena.slots[slot].rec.status) else {
        return false;
    }

    store_task_result_bytes(slot, result_json);
    task_arena.slots[slot].rec.status = mcp_types::TaskStatus.Completed;
    task_arena.slots[slot].rec.is_error = is_error;
    task_arena.slots[slot].rec.last_updated_at = now_ms;
    set_task_message(task_arena.slots[slot].rec.status_message, status_message);
    return true;
}

// Transitions a non-terminal task to `Failed` with an error message and optional JSON result.
fn fail_task(
    reg:            TaskRegistry&,
    task_id:        const u8[:],
    status_message: const u8[:],
    result_json:    const u8[:] = "",
    now_ms:         i64         = 0,
) -> bool {
    let _ = prune_expired_tasks(reg, now_ms);
    let slot = find_task_slot_raw(reg, task_id);
    guard slot >= 0 && slot < task_arena.slots.len else { return false; }
    guard !mcp_types::is_terminal_task_status(task_arena.slots[slot].rec.status) else {
        return false;
    }

    store_task_result_bytes(slot, result_json);
    task_arena.slots[slot].rec.status = mcp_types::TaskStatus.Failed;
    task_arena.slots[slot].rec.is_error = true;
    task_arena.slots[slot].rec.last_updated_at = now_ms;
    set_task_message(task_arena.slots[slot].rec.status_message, status_message);
    return true;
}

// Transitions a non-terminal task to `Cancelled`. Returns false if missing or already terminal.
fn cancel_task(
    reg:            TaskRegistry&,
    task_id:        const u8[:],
    status_message: const u8[:] = "Cancelled",
    now_ms:         i64         = 0,
) -> mcp_types::TaskRecord, bool {
    let _ = prune_expired_tasks(reg, now_ms);
    let slot = find_task_slot_raw(reg, task_id);
    guard slot >= 0 && slot < task_arena.slots.len else {
        return mcp_types::TaskRecord { .. }, false;
    }
    guard !mcp_types::is_terminal_task_status(task_arena.slots[slot].rec.status) else {
        return task_arena.slots[slot].rec, false;
    }

    task_arena.slots[slot].rec.status = mcp_types::TaskStatus.Cancelled;
    task_arena.slots[slot].rec.last_updated_at = now_ms;
    set_task_message(task_arena.slots[slot].rec.status_message, status_message);
    return task_arena.slots[slot].rec, true;
}

// Returns `(result_json_slice, task_record, found)` for `tasks/result`.
fn get_task_result(
    reg:     TaskRegistry&,
    task_id: const u8[:],
    now_ms:  i64,
) -> const u8[:], mcp_types::TaskRecord, bool {
    let _ = prune_expired_tasks(reg, now_ms);
    let slot = find_task_slot_raw(reg, task_id);
    guard slot >= 0 && slot < task_arena.slots.len else {
        return "", mcp_types::TaskRecord { .. }, false;
    }
    let rec = task_arena.slots[slot].rec;
    let off = rec.result_off;
    let len = rec.result_len;
    if len <= 0 || off < 0 || off + len > task_arena.result_arena.len {
        return "", rec, true;
    }
    return task_arena.result_arena[off..off + len], rec, true;
}

// Collects active non-expired task slot indices in `task_arena.slots` and computes pagination.
fn list_tasks(
    reg:         TaskRegistry&,
    page_size:   i64,
    cursor:      const u8[:],
    has_cursor:  bool,
    now_ms:      i64,
    out_indices: i64[>..]&,
    out_page:    PageSlice&,
) -> CursorStatus {
    out_indices.clear();
    let _ = prune_expired_tasks(reg, now_ms);
    let base = reg_slot_base(reg);
    if base >= 0 {
        for i in MAX_TASKS {
            let idx = base + i;
            if task_arena.slots[idx].rec.active {
                out_indices.push(idx);
            }
        }
    }
    let page, st = compute_page(out_indices.len, page_size, cursor, has_cursor);
    out_page = page;
    return st;
}

// --- JSON formatting for TaskRecord ------------------------------------------

fn push_2digits(out: u8[>..]&, v: i64) {
    let x = if v < 0 { 0 } else if v > 99 { 99 } else { v };
    out.push(('0' + x / 10) as! u8);
    out.push(('0' + x % 10) as! u8);
}

fn push_3digits(out: u8[>..]&, v: i64) {
    let x = if v < 0 { 0 } else if v > 999 { 999 } else { v };
    out.push(('0' + x / 100) as! u8);
    out.push(('0' + (x / 10) % 10) as! u8);
    out.push(('0' + x % 10) as! u8);
}

fn push_4digits(out: u8[>..]&, v: i64) {
    let x = if v < 0 { 0 } else if v > 9999 { 9999 } else { v };
    out.push(('0' + x / 1000) as! u8);
    out.push(('0' + (x / 100) % 10) as! u8);
    out.push(('0' + (x / 10) % 10) as! u8);
    out.push(('0' + x % 10) as! u8);
}

// Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
fn civil_from_days(z_in: i64) -> i64, i64, i64 {
    let z = z_in + 719468;
    let era = if z >= 0 { z / 146097 } else { (z - 146096) / 146097 };
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y0 = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + (if mp < 10 { 3 } else { -9 });
    let y = y0 + (if m <= 2 { 1 } else { 0 });
    return y, m, d;
}

// Formats epoch milliseconds as UTC ISO-8601 `"YYYY-MM-DDTHH:MM:SS.sssZ"`.
fn write_iso8601_utc(ms_in: i64, out: u8[>..]&) {
    let ms_clamped = if ms_in < 0 { 0 } else { ms_in };
    let total_secs = ms_clamped / 1000;
    let rem_ms = ms_clamped % 1000;
    let days = total_secs / 86400;
    let day_secs = total_secs % 86400;
    let hour = day_secs / 3600;
    let minute = (day_secs % 3600) / 60;
    let sec = day_secs % 60;
    let year, month, day = civil_from_days(days);

    out.push('"');
    push_4digits(out, year);
    out.push('-');
    push_2digits(out, month);
    out.push('-');
    push_2digits(out, day);
    out.push('T');
    push_2digits(out, hour);
    out.push(':');
    push_2digits(out, minute);
    out.push(':');
    push_2digits(out, sec);
    out.push('.');
    push_3digits(out, rem_ms);
    out.append("Z\"");
}

// Writes a `TaskRecord` JSON object (`taskId`, `status`, optional `statusMessage`, `createdAt`, `lastUpdatedAt`, `ttl`, `pollInterval`).
fn write_task_json(rec: const mcp_types::TaskRecord&, out: u8[>..]&) {
    out.append("{\"taskId\":");
    json::format_string(out, rec.task_id[..]);
    out.append(",\"status\":");
    json::format_string(out, mcp_types::task_status_str(rec.status));
    if rec.status_message.len > 0 {
        out.append(",\"statusMessage\":");
        json::format_string(out, rec.status_message[..]);
    }
    out.append(",\"createdAt\":");
    write_iso8601_utc(rec.created_at, out);
    out.append(",\"lastUpdatedAt\":");
    write_iso8601_utc(rec.last_updated_at, out);
    out.append(",\"ttl\":");
    if rec.ttl_ms > 0 {
        json::format_int(out, rec.ttl_ms);
    } else {
        out.append("null");
    }
    if rec.poll_interval_ms > 0 {
        out.append(",\"pollInterval\":");
        json::format_int(out, rec.poll_interval_ms);
    }
    out.push('}');
}
