// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Pure step transition for the Sans-IO mcp_v2 kernel.
// Zero module globals, zero heap growth, zero OS calls: caller injects buf, now_ms, and entropy.
namespace mcp_v2;

import std;
import .ir;

fn clamp_now(st: McpKernelState&, now_ms: i64) -> i64 {
    if now_ms > st.last_now_ms {
        st.last_now_ms = now_ms;
    }
    return st.last_now_ms;
}

fn find_rate_bucket(st: McpKernelState&, peer_bucket: u32, now_ms: i64) -> i64 {
    var free_idx:   i64 = -1;
    var oldest_idx: i64 = 0;
    var oldest_ms:  i64 = st.buckets[0].last_refill_ms;
    for i in MAX_BUCKETS {
        guard i >= 0 && i < st.buckets.len else { return -1; }
        let b = st.buckets[i];
        if b.in_use && b.peer_key == peer_bucket { return i; }
        if !b.in_use && free_idx < 0 { free_idx = i; }
        if b.last_refill_ms < oldest_ms {
            oldest_ms = b.last_refill_ms;
            oldest_idx = i;
        }
    }
    let idx = if free_idx >= 0 { free_idx } else { oldest_idx };
    guard idx >= 0 && idx < st.buckets.len else { return -1; }
    st.buckets[idx] = RateBucket {
        in_use:         true,
        peer_key:       peer_bucket,
        tokens:         max(st.rate_capacity, 1),
        last_refill_ms: now_ms,
    };
    return idx;
}

fn take_rate_token(st: McpKernelState&, peer_bucket: u32, now_ms: i64) -> bool {
    if !st.rate_enabled { return true; }
    let cap = max(st.rate_capacity, 1);
    let idx = find_rate_bucket(st, peer_bucket, now_ms);
    guard idx >= 0 && idx < st.buckets.len else { return false; }
    let elapsed = now_ms - st.buckets[idx].last_refill_ms;
    if elapsed > 0 && st.rate_refill_per_sec > 0 {
        let added = (elapsed / 1000) * st.rate_refill_per_sec;
        if added > 0 {
            st.buckets[idx].tokens = min(cap, st.buckets[idx].tokens + added);
            let step_ms = (elapsed / 1000) * 1000;
            st.buckets[idx].last_refill_ms += step_ms;
        }
    }
    if st.buckets[idx].tokens <= 0 { return false; }
    st.buckets[idx].tokens -= 1;
    return true;
}

fn origin_allowed(st: const McpKernelState&, origin: const u8[:]) -> bool {
    if !st.require_origin { return true; }
    if origin.len == 0 { return false; }
    if st.allowed_origin.len == 0 { return false; }
    return origin == st.allowed_origin[..];
}

fn record_cancel_tombstone(st: McpKernelState&, rpc_id: i64) {
    let idx = st.cancel_head % MAX_CANCELLED;
    guard idx >= 0 && idx < st.cancelled_ids.len else { return; }
    st.cancelled_ids[idx] = CancelTombstone { valid: true, rpc_id: rpc_id };
    st.cancel_head = (st.cancel_head + 1) % MAX_CANCELLED;
}

fn is_cancel_tombstoned(st: const McpKernelState&, rpc_id: i64) -> bool {
    for i in MAX_CANCELLED {
        guard i >= 0 && i < st.cancelled_ids.len else { return false; }
        let slot = st.cancelled_ids[i];
        if slot.valid && slot.rpc_id == rpc_id { return true; }
    }
    return false;
}

fn find_inflight_slot(st: const McpKernelState&, rpc_id: i64) -> i64 {
    for i in MAX_INFLIGHT {
        guard i >= 0 && i < st.inflight.len else { return -1; }
        let slot = st.inflight[i];
        if slot.active && slot.rpc_id == rpc_id { return i; }
    }
    return -1;
}

fn track_inflight(st: McpKernelState&, rpc_id: i64, is_task: bool) -> bool {
    var free_idx: i64 = -1;
    for i in MAX_INFLIGHT {
        guard i >= 0 && i < st.inflight.len else { return false; }
        if st.inflight[i].active && st.inflight[i].rpc_id == rpc_id { return false; }
        if !st.inflight[i].active && free_idx < 0 { free_idx = i; }
    }
    guard free_idx >= 0 && free_idx < st.inflight.len else { return false; }
    st.inflight[free_idx] = InflightSlot {
        active:    true,
        rpc_id:    rpc_id,
        cancelled: false,
        is_task:   is_task,
    };
    return true;
}

fn clear_inflight(st: McpKernelState&, rpc_id: i64) -> bool {
    let idx = find_inflight_slot(st, rpc_id);
    if idx < 0 { return false; }
    guard idx < st.inflight.len else { return false; }
    let was_cancelled = st.inflight[idx].cancelled;
    st.inflight[idx] = InflightSlot { .. };
    return was_cancelled;
}

fn task_id_in_use(st: const McpKernelState&, tid: u64) -> bool {
    if tid == 0 { return true; }
    for i in MAX_TASKS {
        guard i >= 0 && i < st.tasks.len else { return true; }
        if st.tasks[i].active && st.tasks[i].task_id == tid { return true; }
    }
    return false;
}

// Defense(entropy-collision): mixes caller entropy until task_id is non-zero and unique among active slots.
// Cost: removing this lets colliding caller entropy overwrite or alias unrelated task lookups.
fn derive_unique_task_id(st: const McpKernelState&, entropy: u64) -> u64 {
    var cand = mix_u64(entropy);
    for attempt in MAX_TASKS + 4 {
        if !task_id_in_use(st, cand) { return cand; }
        cand = mix_u64(cand + (attempt as u64) + 1);
    }
    return 0;
}

fn find_task_slot(st: const McpKernelState&, tid: u64) -> i64 {
    guard tid != 0 else { return -1; }
    for i in MAX_TASKS {
        guard i >= 0 && i < st.tasks.len else { return -1; }
        if st.tasks[i].active && st.tasks[i].task_id == tid { return i; }
    }
    return -1;
}

fn find_free_task_slot(st: const McpKernelState&) -> i64 {
    for i in MAX_TASKS {
        guard i >= 0 && i < st.tasks.len else { return -1; }
        if !st.tasks[i].active { return i; }
    }
    return -1;
}

fn append_replay_event(st: McpKernelState&, span: MsgSpan) -> u64 {
    let ev_id = st.next_event_id;
    st.next_event_id += 1;
    let idx = st.replay_head % REPLAY_CAP;
    guard idx >= 0 && idx < st.replay_ring.len else { return ev_id; }
    st.replay_ring[idx] = ReplaySlot { valid: true, event_id: ev_id, span: span };
    st.replay_head = (st.replay_head + 1) % REPLAY_CAP;
    if st.replay_count < REPLAY_CAP {
        st.replay_count += 1;
    }
    return ev_id;
}

fn replay_bounds(st: const McpKernelState&) -> u64, u64, bool {
    if st.replay_count <= 0 || st.next_event_id <= 1 {
        return 0, 0, false;
    }
    let latest = st.next_event_id - 1;
    let span = st.replay_count as u64;
    let oldest = if latest >= span { latest - span + 1 } else { 1 };
    return oldest, latest, true;
}

// Invariant(replay-ring): Last-Event-ID replay rejects evicted (< oldest) and future (> latest) IDs.
// Cost: removing this silently skips dropped events or accepts forged future cursors.
fn handle_replay_request(
    st:            McpKernelState&,
    last_event_id: u64,
    out_fx:        McpEffect[:],
    n:             i64&,
) -> bool {
    if last_event_id == 0 { return true; }
    let oldest, latest, has_events = replay_bounds(st);
    if !has_events || last_event_id > latest {
        let _ = emit_fx(
            out_fx, n,
            McpEffect.SessionRejected { code: 409, reason: SecReason.ReplayGap },
            st.dropped_fx,
        );
        return false;
    }
    if last_event_id + 1 < oldest {
        let _ = emit_fx(
            out_fx, n,
            McpEffect.SessionRejected { code: 410, reason: SecReason.ReplayGap },
            st.dropped_fx,
        );
        return false;
    }
    let start_id = last_event_id + 1;
    let count = if start_id <= latest { (latest - start_id + 1) as u16 } else { 0 };
    let _ = emit_fx(
        out_fx, n,
        McpEffect.ReplayEvents { from_event_id: start_id, count: count },
        st.dropped_fx,
    );
    return true;
}

fn check_batch_duplicate(st: McpKernelState&, env: WireEnvelope) -> bool {
    if !env.is_batch {
        st.batch_seen_count = 0;
        return false;
    }
    if env.batch_idx == 0 {
        st.batch_seen_count = 0;
    }
    if !env.has_id { return false; }
    for i in st.batch_seen_count {
        guard i >= 0 && i < st.batch_seen_ids.len else { return true; }
        if st.batch_seen_ids[i] == env.rpc_id { return true; }
    }
    let idx = st.batch_seen_count;
    guard idx >= 0 && idx < st.batch_seen_ids.len else { return true; }
    st.batch_seen_ids[idx] = env.rpc_id;
    st.batch_seen_count = idx + 1;
    return false;
}

fn close_session_all(st: McpKernelState&, out_fx: McpEffect[:], n: i64&) {
    st.phase = SessionPhase.Closed;
    for i in MAX_TASKS {
        guard i >= 0 && i < st.tasks.len else { return; }
        if st.tasks[i].active {
            let tid = st.tasks[i].task_id;
            st.tasks[i] = TaskSlot { .. };
            let _ = emit_fx(
                out_fx, n,
                McpEffect.TaskEvicted { task_id: tid, reason: EvictReason.SessionClosed },
                st.dropped_fx,
            );
        }
    }
    for i in MAX_INFLIGHT {
        guard i >= 0 && i < st.inflight.len else { return; }
        st.inflight[i] = InflightSlot { .. };
    }
    let _ = emit_fx(out_fx, n, McpEffect.SendHttpStatus { code: 204, close_conn: true }, st.dropped_fx);
}

fn step_http_header(
    st:          McpKernelState&,
    verb:        HttpVerb,
    path:        MsgSpan,
    origin:      MsgSpan,
    bearer_ok:   bool,
    peer_bucket: u32,
    now_ms:      i64,
    buf:         const u8[:],
    out_fx:      McpEffect[:],
    n:           i64&,
) {
    if !span_valid(path, buf.len) {
        let _ = emit_fx(out_fx, n, McpEffect.SessionRejected { code: 400, reason: SecReason.BadSpan }, st.dropped_fx);
        return;
    }
    let orig_slice, ok_orig = span_slice(buf, origin);
    if !ok_orig || !origin_allowed(st, orig_slice) {
        let _ = emit_fx(
            out_fx, n,
            McpEffect.SessionRejected { code: 403, reason: SecReason.BadOrigin },
            st.dropped_fx,
        );
        return;
    }
    if !bearer_ok {
        let _ = emit_fx(
            out_fx, n,
            McpEffect.SessionRejected { code: 401, reason: SecReason.Unauthorized },
            st.dropped_fx,
        );
        return;
    }
    if !take_rate_token(st, peer_bucket, now_ms) {
        let _ = emit_fx(
            out_fx, n,
            McpEffect.SessionRejected { code: 429, reason: SecReason.RateLimited },
            st.dropped_fx,
        );
        return;
    }
    if verb == HttpVerb.Delete {
        close_session_all(st, out_fx, n);
        return;
    }
    if verb == HttpVerb.Other {
        let _ = emit_fx(out_fx, n, McpEffect.SessionRejected { code: 405, reason: SecReason.BadVerb }, st.dropped_fx);
        return;
    }
    let _ = emit_fx(out_fx, n, McpEffect.SendHttpStatus { code: 200, close_conn: false }, st.dropped_fx);
}

fn step_cancel(st: McpKernelState&, rpc_id: i64, out_fx: McpEffect[:], n: i64&) {
    record_cancel_tombstone(st, rpc_id);
    let inf_idx = find_inflight_slot(st, rpc_id);
    if inf_idx >= 0 && inf_idx < st.inflight.len {
        st.inflight[inf_idx].cancelled = true;
    }
    for i in MAX_TASKS {
        guard i >= 0 && i < st.tasks.len else { return; }
        if st.tasks[i].active && st.tasks[i].rpc_id == rpc_id {
            let tid = st.tasks[i].task_id;
            st.tasks[i] = TaskSlot { .. };
            let _ = emit_fx(
                out_fx, n,
                McpEffect.TaskEvicted { task_id: tid, reason: EvictReason.Cancelled },
                st.dropped_fx,
            );
        }
    }
}

fn step_create_task(
    st:      McpKernelState&,
    rpc_id:  i64,
    now_ms:  i64,
    entropy: u64,
    out_fx:  McpEffect[:],
    n:       i64&,
) {
    let slot = find_free_task_slot(st);
    if slot < 0 {
        let _ = emit_fx(
            out_fx, n,
            McpEffect.TaskEvicted { task_id: 0, reason: EvictReason.TableFull },
            st.dropped_fx,
        );
        return;
    }
    let tid = derive_unique_task_id(st, entropy);
    guard tid != 0 && slot < st.tasks.len else { return; }
    let ttl = max(st.default_task_ttl_ms, 1);
    st.tasks[slot] = TaskSlot {
        active:     true,
        task_id:    tid,
        rpc_id:     rpc_id,
        created_ms: now_ms,
        ttl_ms:     ttl,
        state:      TaskStatus.Working,
    };
    let _ = emit_fx(out_fx, n, McpEffect.TaskCreated { task_id: tid, expires_ms: now_ms + ttl }, st.dropped_fx);
}

fn step_frame_authorized(
    st:      McpKernelState&,
    env:     WireEnvelope,
    now_ms:  i64,
    entropy: u64,
    out_fx:  McpEffect[:],
    n:       i64&,
) {
    if env.method == McpMethod.CancelNotification {
        if env.has_id { step_cancel(st, env.rpc_id, out_fx, n); }
        return;
    }
    if env.method == McpMethod.Initialize {
        st.phase = SessionPhase.Initializing;
        st.session_id_hash = mix_u64(entropy ^ (now_ms as u64));
        let _ = emit_fx(out_fx, n, McpEffect.SessionOpened { session_id_hash: st.session_id_hash }, st.dropped_fx);
        let _ = emit_fx(
            out_fx, n,
            McpEffect.DispatchHandler { rpc_id: env.rpc_id, method: env.method, params: env.params },
            st.dropped_fx,
        );
        return;
    }
    if env.method == McpMethod.Initialized {
        if st.phase == SessionPhase.Initializing { st.phase = SessionPhase.Ready; }
        return;
    }
    if env.method == McpMethod.Ping {
        let _ = emit_fx(
            out_fx, n,
            McpEffect.DispatchHandler { rpc_id: env.rpc_id, method: env.method, params: env.params },
            st.dropped_fx,
        );
        return;
    }
    if st.phase != SessionPhase.Ready {
        let _ = emit_fx(out_fx, n, McpEffect.SessionRejected { code: 400, reason: SecReason.NotReady }, st.dropped_fx);
        return;
    }
    if env.has_id && is_cancel_tombstoned(st, env.rpc_id) {
        return;
    }
    if env.method == McpMethod.ToolsCall {
        let _ = track_inflight(st, env.rpc_id, true);
        step_create_task(st, env.rpc_id, now_ms, entropy, out_fx, n);
    } else if env.has_id {
        let _ = track_inflight(st, env.rpc_id, false);
    }
    let _ = emit_fx(
        out_fx, n,
        McpEffect.DispatchHandler { rpc_id: env.rpc_id, method: env.method, params: env.params },
        st.dropped_fx,
    );
}

fn step_frame_in(
    st:      McpKernelState&,
    env:     WireEnvelope,
    now_ms:  i64,
    entropy: u64,
    buf:     const u8[:],
    out_fx:  McpEffect[:],
    n:       i64&,
) {
    if st.phase == SessionPhase.Closed {
        let _ = emit_fx(
            out_fx, n,
            McpEffect.SessionRejected { code: 404, reason: SecReason.SessionClosed },
            st.dropped_fx,
        );
        return;
    }
    if !span_valid(env.params, buf.len) || !span_valid(env.session_id, buf.len) {
        let _ = emit_fx(out_fx, n, McpEffect.SessionRejected { code: 400, reason: SecReason.BadSpan }, st.dropped_fx);
        return;
    }
    if env.params.len > effective_max_frame(st.max_frame_bytes) {
        let _ = emit_fx(
            out_fx, n,
            McpEffect.SessionRejected { code: 413, reason: SecReason.FrameTooLarge },
            st.dropped_fx,
        );
        return;
    }
    if env.last_event_id > 0 {
        guard handle_replay_request(st, env.last_event_id, out_fx, n) else { return; }
    }
    if check_batch_duplicate(st, env) {
        let _ = emit_fx(
            out_fx, n,
            McpEffect.SessionRejected { code: 400, reason: SecReason.DuplicateBatchId },
            st.dropped_fx,
        );
        return;
    }
    step_frame_authorized(st, env, now_ms, entropy, out_fx, n);
}

fn step_task_progress(
    st:      McpKernelState&,
    task_id: u64,
    done:    bool,
    result:  MsgSpan,
    now_ms:  i64,
    buf:     const u8[:],
    out_fx:  McpEffect[:],
    n:       i64&,
) {
    guard st.phase != SessionPhase.Closed else { return; }
    guard span_valid(result, buf.len) else {
        let _ = emit_fx(out_fx, n, McpEffect.SessionRejected { code: 400, reason: SecReason.BadSpan }, st.dropped_fx);
        return;
    }
    let slot = find_task_slot(st, task_id);
    guard slot >= 0 && slot < st.tasks.len else { return; }
    let rec = st.tasks[slot];
    if rec.ttl_ms > 0 && now_ms - rec.created_ms >= rec.ttl_ms {
        st.tasks[slot] = TaskSlot { .. };
        let _ = clear_inflight(st, rec.rpc_id);
        let _ = emit_fx(
            out_fx, n,
            McpEffect.TaskEvicted { task_id: task_id, reason: EvictReason.Expired },
            st.dropped_fx,
        );
        return;
    }
    let cancelled = is_cancel_tombstoned(st, rec.rpc_id);
    if cancelled {
        st.tasks[slot] = TaskSlot { .. };
        let _ = clear_inflight(st, rec.rpc_id);
        return;
    }
    let ev_id = append_replay_event(st, result);
    let _ = emit_fx(out_fx, n, McpEffect.EmitSseEvent { event_id: ev_id, data: result }, st.dropped_fx);
    if done {
        st.tasks[slot] = TaskSlot { .. };
        if !clear_inflight(st, rec.rpc_id) {
            let _ = emit_fx(
                out_fx, n,
                McpEffect.SendJsonRpc { rpc_id: rec.rpc_id, status: 200, payload: result },
                st.dropped_fx,
            );
        }
    }
}

fn step_tick(st: McpKernelState&, now_ms: i64, out_fx: McpEffect[:], n: i64&) {
    for i in MAX_TASKS {
        guard i >= 0 && i < st.tasks.len else { return; }
        let rec = st.tasks[i];
        if rec.active && rec.ttl_ms > 0 && now_ms - rec.created_ms >= rec.ttl_ms {
            st.tasks[i] = TaskSlot { .. };
            let _ = clear_inflight(st, rec.rpc_id);
            let _ = emit_fx(
                out_fx, n,
                McpEffect.TaskEvicted { task_id: rec.task_id, reason: EvictReason.Expired },
                st.dropped_fx,
            );
        }
    }
}

fn step_sse_chunk(
    st:     McpKernelState&,
    span:   MsgSpan,
    buf:    const u8[:],
    out_fx: McpEffect[:],
    n:      i64&,
) {
    if st.phase == SessionPhase.Closed {
        let _ = emit_fx(
            out_fx, n,
            McpEffect.SessionRejected { code: 404, reason: SecReason.SessionClosed },
            st.dropped_fx,
        );
        return;
    }
    if !span_valid(span, buf.len) {
        let _ = emit_fx(
            out_fx, n,
            McpEffect.SessionRejected { code: 400, reason: SecReason.BadSpan },
            st.dropped_fx,
        );
        return;
    }
    if span.len > effective_max_frame(st.max_frame_bytes) {
        let _ = emit_fx(
            out_fx, n,
            McpEffect.SessionRejected { code: 413, reason: SecReason.FrameTooLarge },
            st.dropped_fx,
        );
        return;
    }
    let ev_id = append_replay_event(st, span);
    let _ = emit_fx(out_fx, n, McpEffect.EmitSseEvent { event_id: ev_id, data: span }, st.dropped_fx);
}

fn step_session_close(
    st:         McpKernelState&,
    session_id: MsgSpan,
    buf:        const u8[:],
    out_fx:     McpEffect[:],
    n:          i64&,
) {
    if !span_valid(session_id, buf.len) {
        let _ = emit_fx(
            out_fx, n,
            McpEffect.SessionRejected { code: 400, reason: SecReason.BadSpan },
            st.dropped_fx,
        );
        return;
    }
    close_session_all(st, out_fx, n);
}

// Advances the kernel by one event, writing emitted effects into out_fx and returning the count.
fn step(
    st:     McpKernelState&,
    input:  McpInput,
    buf:    const u8[:],
    out_fx: McpEffect[:],
) -> i64 {
    var n: i64 = 0;
    match input {
        HttpHeaderIn h => {
            let t = clamp_now(st, h.now_ms);
            step_http_header(st, h.verb, h.path, h.origin, h.bearer_ok, h.peer_bucket, t, buf, out_fx, n);
        },
        FrameIn f => {
            let t = clamp_now(st, f.now_ms);
            step_frame_in(st, f.env, t, f.entropy, buf, out_fx, n);
        },
        SseChunk sc => {
            let _ = clamp_now(st, sc.now_ms);
            step_sse_chunk(st, sc.span, buf, out_fx, n);
        },
        TaskProgress tp => {
            let t = clamp_now(st, tp.now_ms);
            step_task_progress(st, tp.task_id, tp.done, tp.result, t, buf, out_fx, n);
        },
        Cancel c => {
            let _ = clamp_now(st, c.now_ms);
            step_cancel(st, c.rpc_id, out_fx, n);
        },
        SessionClose sc => {
            let _ = clamp_now(st, sc.now_ms);
            step_session_close(st, sc.session_id, buf, out_fx, n);
        },
        Tick tk => {
            let t = clamp_now(st, tk.now_ms);
            step_tick(st, t, out_fx, n);
        },
    }
    return n;
}
