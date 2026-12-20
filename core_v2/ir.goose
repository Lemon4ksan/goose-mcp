// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === core_v2 Architecture ===
// +-------------------------------------------------------------------+
// | Caller (adapter_wire / adapter_sse / sim / transport)             |
// |   injects: buf: const u8[:], now_ms: i64, entropy: u64            |
// +----------------------------------+--------------------------------+
//                                    |
//                                    v  McpInput (WireEnvelope / HttpHeaderIn / ...)
// +----------------------------------+--------------------------------+
// | mcp_v2::step(st&, input, buf, out_fx[:]) -> i64                   |
// |   McpKernelState (0 globals, 0 heap allocs, 0 OS calls):          |
// |     +-- session phase & negotiated version                        |
// |     +-- tasks[16]          (TTL eviction, entropy-seeded IDs)     |
// |     +-- replay_ring[64]    (Last-Event-ID window)                 |
// |     +-- buckets[32]        (per-IP token bucket)                  |
// |     +-- inflight[32]       (cancel-vs-response fence)             |
// |     +-- cancelled_ids[32]  (tombstones for early cancels)         |
// +----------------------------------+--------------------------------+
//                                    |
//                                    v  McpEffect[0..n]
// +----------------------------------+--------------------------------+
// | Pure caller sink (SendJsonRpc / EmitSseEvent / ReplayEvents /     |
// |   DispatchHandler / TaskCreated / TaskEvicted / SessionRejected)  |
// +-------------------------------------------------------------------+
//
// Zero-copy IR and caller-owned state types for the Sans-IO mcp_v2 kernel.
// Zero module globals, zero heap growth, zero ::random_bytes, zero http/ or wing_h1 imports.
namespace mcp_v2;

import std;

const MAX_TASKS:               i64 = 16;
const REPLAY_CAP:              i64 = 64;
const MAX_BUCKETS:             i64 = 32;
const MAX_INFLIGHT:            i64 = 32;
const MAX_CANCELLED:           i64 = 32;
const MAX_BATCH_IDS:           i64 = 64;
const DEFAULT_MAX_FRAME_BYTES: i64 = 4194304;
const HARD_MAX_FRAME_BYTES:    i64 = 16777216;
const MAX_ORIGIN_LEN:          i64 = 128;

// Offset and length referencing caller-owned immutable input bytes.
struct MsgSpan {
    off: u32 = 0,
    len: u32 = 0,
}

enum McpMethod {
    Initialize,
    Initialized,
    Ping,
    ToolsList,
    ToolsCall,
    ResourcesList,
    ResourcesRead,
    PromptsList,
    PromptsGet,
    TasksGet,
    TasksCancel,
    CancelNotification,
    Unknown,
}

enum HttpVerb {
    Get,
    Post,
    Delete,
    Options,
    Other,
}

enum SessionPhase {
    Uninitialized,
    Initializing,
    Ready,
    Closed,
}

enum TaskStatus {
    Empty,
    Working,
    Completed,
    Cancelled,
    Expired,
}

enum EvictReason {
    Expired,
    Cancelled,
    SessionClosed,
    TableFull,
}

enum SecReason {
    BadOrigin,
    Unauthorized,
    RateLimited,
    FrameTooLarge,
    InvalidSession,
    ReplayGap,
    DuplicateBatchId,
    NotReady,
    SessionClosed,
    BadSpan,
    BadVerb,
}

// Flat parsed request header replacing intermediate span structs.
struct WireEnvelope {
    rpc_id:        i64       = 0,
    has_id:        bool      = false,
    is_batch:      bool      = false,
    batch_idx:     u16       = 0,
    method:        McpMethod = McpMethod.Unknown,
    params:        MsgSpan   = MsgSpan { .. },
    session_id:    MsgSpan   = MsgSpan { .. },
    last_event_id: u64       = 0,
    auth_token:    MsgSpan   = MsgSpan { .. },
    origin:        MsgSpan   = MsgSpan { .. },
}

enum McpInput {
    FrameIn { env: WireEnvelope, now_ms: i64, entropy: u64 },
    HttpHeaderIn {
        verb:        HttpVerb,
        path:        MsgSpan,
        origin:      MsgSpan,
        bearer_ok:   bool,
        peer_bucket: u32,
        now_ms:      i64,
    },
    SseChunk { span: MsgSpan, now_ms: i64 },
    TaskProgress { task_id: u64, done: bool, result: MsgSpan, now_ms: i64 },
    Cancel { rpc_id: i64, now_ms: i64 },
    SessionClose { session_id: MsgSpan, now_ms: i64 },
    Tick { now_ms: i64 },
}

enum McpEffect {
    SendJsonRpc { rpc_id: i64, status: i32, payload: MsgSpan },
    SendHttpStatus { code: u16, close_conn: bool },
    EmitSseEvent { event_id: u64, data: MsgSpan },
    ReplayEvents { from_event_id: u64, count: u16 },
    DispatchHandler { rpc_id: i64, method: McpMethod, params: MsgSpan },
    TaskCreated { task_id: u64, expires_ms: i64 },
    TaskEvicted { task_id: u64, reason: EvictReason },
    SessionOpened { session_id_hash: u64 },
    SessionRejected { code: u16, reason: SecReason },
}

struct TaskSlot {
    active:     bool       = false,
    task_id:    u64        = 0,
    rpc_id:     i64        = 0,
    created_ms: i64        = 0,
    ttl_ms:     i64        = 0,
    state:      TaskStatus = TaskStatus.Empty,
}

struct ReplaySlot {
    valid:    bool    = false,
    event_id: u64     = 0,
    span:     MsgSpan = MsgSpan { .. },
}

struct RateBucket {
    in_use:         bool = false,
    peer_key:       u32  = 0,
    tokens:         i64  = 0,
    last_refill_ms: i64  = 0,
}

struct InflightSlot {
    active:    bool = false,
    rpc_id:    i64  = 0,
    cancelled: bool = false,
    is_task:   bool = false,
}

struct CancelTombstone {
    valid:  bool = false,
    rpc_id: i64  = 0,
}

// Caller-owned state for the pure mcp_v2 protocol state machine.
struct McpKernelState {
    phase:               SessionPhase        = SessionPhase.Uninitialized,
    protocol_version:    u32                 = 20251125,
    session_id_hash:     u64                 = 0,
    allowed_origin:      u8[..128]           = [],
    require_origin:      bool                = true,
    max_frame_bytes:     i64                 = DEFAULT_MAX_FRAME_BYTES,
    default_task_ttl_ms: i64                 = 30000,
    rate_capacity:       i64                 = 16,
    rate_refill_per_sec: i64                 = 8,
    rate_enabled:        bool                = true,
    last_now_ms:         i64                 = 0,
    next_event_id:       u64                 = 1,
    replay_head:         i64                 = 0,
    replay_count:        i64                 = 0,
    batch_seen_ids:      i64[64]             = [0; 64],
    batch_seen_count:    i64                 = 0,
    tasks:               TaskSlot[16]        = [TaskSlot { .. }; 16],
    replay_ring:         ReplaySlot[64]      = [ReplaySlot { .. }; 64],
    buckets:             RateBucket[32]      = [RateBucket { .. }; 32],
    inflight:            InflightSlot[32]    = [InflightSlot { .. }; 32],
    cancelled_ids:       CancelTombstone[32] = [CancelTombstone { .. }; 32],
    cancel_head:         i64                 = 0,
    dropped_fx:          u64                 = 0,
}

// Defense(bounds-check): subtraction form avoids u32->i64 wraparound on adversarial spans.
// Cost: removing this lets crafted off+len pairs slice past caller buffer boundaries.
fn span_valid(sp: MsgSpan, buf_len: i64) -> bool {
    let off = sp.off as i64;
    let len = sp.len as i64;
    return buf_len >= 0 && off >= 0 && len >= 0 && off <= buf_len && len <= buf_len - off;
}

fn span_slice(buf: const u8[:], sp: MsgSpan) -> const u8[:], bool {
    guard span_valid(sp, buf.len) else { return "", false; }
    let off = sp.off as i64;
    let end = off + sp.len;
    guard off >= 0 && end >= off && end <= buf.len else { return "", false; }
    return buf[off..end], true;
}

fn effective_max_frame(limit: i64) -> i64 {
    if limit <= 0 { return DEFAULT_MAX_FRAME_BYTES; }
    return min(limit, HARD_MAX_FRAME_BYTES);
}

fn emit_fx(out_fx: McpEffect[:], n: i64&, fx: McpEffect, dropped: u64&) -> bool {
    let idx = n;
    guard idx >= 0 && idx < out_fx.len else {
        dropped += 1;
        return false;
    }
    out_fx[idx] = fx;
    n = idx + 1;
    return true;
}

fn fnv1a_byte(h_bits: i64, b: u8) -> i64 {
    let h = ((h_bits as! u64) ^ b) * 0x100000001b3;
    return h as! i64;
}

fn fnv1a_u64(data: const u8[:]) -> u64 {
    var h_bits: i64 = 0xcbf29ce484222325 as! i64;
    for b in data {
        h_bits = fnv1a_byte(h_bits, b);
    }
    return h_bits as! u64;
}

// Parses an unsigned decimal u64 using overflow-checked i64 limbs (max 18446744073709551615).
fn parse_u64_dec(raw: const u8[:]) -> u64, bool {
    guard raw.len > 0 && raw.len <= 20 else { return 0, false; }
    var hi: i64 = 0;
    var lo: i64 = 0;
    for b in raw {
        guard b >= '0' && b <= '9' else { return 0, false; }
        let carry = lo / 100000000;
        lo = (lo % 100000000) * 10 + (b - '0');
        hi = hi * 10 + carry;
        if hi > 18446744073 || (hi == 18446744073 && lo > 709551615) {
            return 0, false;
        }
    }
    return (hi as u64) * 1000000000 + (lo as u64), true;
}

fn mix_u64(x: u64) -> u64 {
    var z = x + 0x9e3779b97f4a7c15;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9;
    z = (z ^ (z >> 27)) * 0x94d049bb133111eb;
    return z ^ (z >> 31);
}

fn parse_method_token(name: const u8[:]) -> McpMethod {
    if name == "initialize" { return McpMethod.Initialize; }
    if name == "notifications/initialized" { return McpMethod.Initialized; }
    if name == "ping" { return McpMethod.Ping; }
    if name == "tools/list" { return McpMethod.ToolsList; }
    if name == "tools/call" { return McpMethod.ToolsCall; }
    if name == "resources/list" { return McpMethod.ResourcesList; }
    if name == "resources/read" { return McpMethod.ResourcesRead; }
    if name == "prompts/list" { return McpMethod.PromptsList; }
    if name == "prompts/get" { return McpMethod.PromptsGet; }
    if name == "tasks/get" { return McpMethod.TasksGet; }
    if name == "tasks/cancel" { return McpMethod.TasksCancel; }
    if name == "notifications/cancelled" { return McpMethod.CancelNotification; }
    return McpMethod.Unknown;
}

fn set_allowed_origin(st: McpKernelState&, origin: const u8[:]) -> bool {
    guard origin.len <= st.allowed_origin.cap else { return false; }
    st.allowed_origin.clear();
    st.allowed_origin.append(origin);
    return true;
}
