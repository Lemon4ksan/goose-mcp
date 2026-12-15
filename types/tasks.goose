// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// MCP experimental Tasks state machine types (revision 2025-11-25).
namespace mcp_types;

import std;

// Lifecycle states for an asynchronous MCP task.
enum TaskStatus {
    Working,
    InputRequired,
    Completed,
    Failed,
    Cancelled,
}

// Optional `task` metadata supplied on `tools/call` or client requests.
struct TaskParams {
    has_ttl: bool = false,
    ttl_ms:  i64  = 0,
}

// Flat-table task entry managed by `mcp_server::TaskRegistry`.
struct TaskRecord {
    active:           bool        = false,
    task_id:          u8[..64]    = [],
    status:           TaskStatus  = TaskStatus.Working,
    status_message:   u8[..256]   = [],
    created_at:       i64         = 0,
    last_updated_at:  i64         = 0,
    ttl_ms:           i64         = 300000,
    poll_interval_ms: i64         = 1000,
    result_json:      const u8[:] = "",
    result_off:       i64         = 0,
    result_len:       i64         = 0,
    is_error:         bool        = false,
}

fn task_status_str(s: TaskStatus) -> const u8[:] {
    match s {
        Working => "working",
        InputRequired => "input_required",
        Completed => "completed",
        Failed => "failed",
        Cancelled => "cancelled",
    }
}

fn parse_task_status(s: const u8[:]) -> TaskStatus, bool {
    if s == "working" { return TaskStatus.Working, true; }
    if s == "input_required" { return TaskStatus.InputRequired, true; }
    if s == "completed" { return TaskStatus.Completed, true; }
    if s == "failed" { return TaskStatus.Failed, true; }
    if s == "cancelled" { return TaskStatus.Cancelled, true; }
    return TaskStatus.Working, false;
}

// Terminal task states cannot transition further.
fn is_terminal_task_status(s: TaskStatus) -> bool {
    match s {
        Completed, Failed, Cancelled => true,
        Working, InputRequired => false,
    }
}
