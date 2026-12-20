// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Deterministic seeded fault simulator for the Sans-IO mcp_v2 kernel.
// Zero globals, zero heap growth, zero OS calls; identical seeds yield identical trace hashes.
namespace mcp_v2;

import std;
import .ir;
import .step;
import .adapter_sse;

struct SimRng {
    state: u64 = 1,
}

fn sim_next_u64(rng: SimRng&) -> u64 {
    rng.state += 0x9e3779b97f4a7c15;
    return mix_u64(rng.state);
}

struct SimReport {
    steps:                i64 = 0,
    trace_hash:           u64 = 0xcbf29ce484222325,
    handlers_dispatched:  i64 = 0,
    rejected_count:       i64 = 0,
    tasks_created:        i64 = 0,
    tasks_evicted:        i64 = 0,
    replays_ok:           i64 = 0,
    replay_gaps:          i64 = 0,
    sse_events:           i64 = 0,
    sse_heartbeats:       i64 = 0,
    sse_overflows:        i64 = 0,
    cancelled_suppressed: i64 = 0,
    invariant_failures:   i64 = 0,
}

fn sim_mix_u64(h: u64&, v: u64) {
    h ^= v;
    h *= 0x100000001b3;
}

fn sim_record_fx(rep: SimReport&, fx: McpEffect) {
    match fx {
        SendJsonRpc r => {
            sim_mix_u64(rep.trace_hash, 1);
            sim_mix_u64(rep.trace_hash, r.rpc_id as! u64);
        },
        SendHttpStatus s => {
            sim_mix_u64(rep.trace_hash, 2);
            sim_mix_u64(rep.trace_hash, s.code);
        },
        EmitSseEvent e => {
            sim_mix_u64(rep.trace_hash, 3);
            sim_mix_u64(rep.trace_hash, e.event_id);
        },
        ReplayEvents rp => {
            sim_mix_u64(rep.trace_hash, 4);
            sim_mix_u64(rep.trace_hash, rp.from_event_id);
            sim_mix_u64(rep.trace_hash, rp.count);
            rep.replays_ok += 1;
        },
        DispatchHandler d => {
            sim_mix_u64(rep.trace_hash, 5);
            sim_mix_u64(rep.trace_hash, d.rpc_id as! u64);
            rep.handlers_dispatched += 1;
        },
        TaskCreated tc => {
            sim_mix_u64(rep.trace_hash, 6);
            sim_mix_u64(rep.trace_hash, tc.task_id);
            rep.tasks_created += 1;
        },
        TaskEvicted te => {
            sim_mix_u64(rep.trace_hash, 7);
            sim_mix_u64(rep.trace_hash, te.task_id);
            rep.tasks_evicted += 1;
        },
        SessionOpened so => {
            sim_mix_u64(rep.trace_hash, 8);
            sim_mix_u64(rep.trace_hash, so.session_id_hash);
        },
        SessionRejected sr => {
            sim_mix_u64(rep.trace_hash, 9);
            sim_mix_u64(rep.trace_hash, sr.code);
            rep.rejected_count += 1;
            if sr.reason == SecReason.ReplayGap {
                rep.replay_gaps += 1;
            }
        },
    }
}

fn sim_step(
    st:     McpKernelState&,
    input:  McpInput,
    buf:    const u8[:],
    out_fx: McpEffect[:],
    rep:    SimReport&,
) -> i64 {
    let n = step(st, input, buf, out_fx);
    rep.steps += 1;
    for i in n {
        guard i >= 0 && i < out_fx.len else { return n; }
        sim_record_fx(rep, out_fx[i]);
    }
    return n;
}

fn sim_init_ready(
    st:     McpKernelState&,
    buf:    const u8[:],
    out_fx: McpEffect[:],
    rep:    SimReport&,
    rng:    SimRng&,
) {
    st = McpKernelState { .. };
    let _ = set_allowed_origin(st, "http://127.0.0.1");
    let init_env = WireEnvelope { rpc_id: 1, has_id: true, method: McpMethod.Initialize, .. };
    let init_in = McpInput.FrameIn { env: init_env, now_ms: 100, entropy: sim_next_u64(rng) };
    let _ = sim_step(st, init_in, buf, out_fx, rep);
    let ready_env = WireEnvelope { has_id: false, method: McpMethod.Initialized, .. };
    let ready_in = McpInput.FrameIn { env: ready_env, now_ms: 110, entropy: sim_next_u64(rng) };
    let _ = sim_step(st, ready_in, buf, out_fx, rep);
}

fn sim_has_reject(out_fx: const McpEffect[:], n: i64, reason: SecReason) -> bool {
    for i in n {
        guard i >= 0 && i < out_fx.len else { return false; }
        match out_fx[i] {
            SessionRejected sr => { if sr.reason == reason { return true; } },
            _ => {},
        }
    }
    return false;
}

fn sim_has_dispatch(out_fx: const McpEffect[:], n: i64) -> bool {
    for i in n {
        guard i >= 0 && i < out_fx.len else { return false; }
        match out_fx[i] {
            DispatchHandler => { return true; },
            _ => {},
        }
    }
    return false;
}

fn sim_has_jsonrpc(out_fx: const McpEffect[:], n: i64, rpc_id: i64) -> bool {
    for i in n {
        guard i >= 0 && i < out_fx.len else { return false; }
        match out_fx[i] {
            SendJsonRpc r => { if r.rpc_id == rpc_id { return true; } },
            _ => {},
        }
    }
    return false;
}

fn sim_find_created_task_id(fx: const McpEffect[:], n: i64) -> u64 {
    for i in n {
        guard i >= 0 && i < fx.len else { return 0; }
        match fx[i] {
            TaskCreated tc => { return tc.task_id; },
            _ => {},
        }
    }
    return 0;
}

fn sim_scenario_batch_cancel(rng: SimRng&, rep: SimReport&) {
    var st = McpKernelState { .. };
    var fx: McpEffect[16] = [McpEffect.SendHttpStatus { code: 0, close_conn: false }; 16];
    let payload: const u8[:] = "{}";

    let pre = WireEnvelope { rpc_id: 10, has_id: true, method: McpMethod.ToolsList, .. };
    let pre_in = McpInput.FrameIn { env: pre, now_ms: 10, entropy: sim_next_u64(rng) };
    let n_pre = sim_step(st, pre_in, payload, fx[..], rep);
    if sim_has_dispatch(fx[..], n_pre) || !sim_has_reject(fx[..], n_pre, SecReason.NotReady) {
        rep.invariant_failures += 1;
    }

    sim_init_ready(st, payload, fx[..], rep, rng);
    let b0 = WireEnvelope { rpc_id: 20, has_id: true, is_batch: true, batch_idx: 0, method: McpMethod.Ping, .. };
    let b1 = WireEnvelope { rpc_id: 20, has_id: true, is_batch: true, batch_idx: 1, method: McpMethod.ToolsList, .. };
    let b0_in = McpInput.FrameIn { env: b0, now_ms: 120, entropy: sim_next_u64(rng) };
    let b1_in = McpInput.FrameIn { env: b1, now_ms: 121, entropy: sim_next_u64(rng) };
    let _ = sim_step(st, b0_in, payload, fx[..], rep);
    let n_dup = sim_step(st, b1_in, payload, fx[..], rep);
    if !sim_has_reject(fx[..], n_dup, SecReason.DuplicateBatchId) {
        rep.invariant_failures += 1;
    }

    let cancel_early = (sim_next_u64(rng) & 1) == 0;
    let cid: i64 = 77;
    if cancel_early {
        let _ = sim_step(st, McpInput.Cancel { rpc_id: cid, now_ms: 125 }, payload, fx[..], rep);
    }
    let call = WireEnvelope { rpc_id: cid, has_id: true, method: McpMethod.ToolsCall, .. };
    let call_in = McpInput.FrameIn { env: call, now_ms: 130, entropy: sim_next_u64(rng) };
    let n_call = sim_step(st, call_in, payload, fx[..], rep);
    if cancel_early {
        if sim_has_dispatch(fx[..], n_call) { rep.invariant_failures += 1; }
        rep.cancelled_suppressed += 1;
        return;
    }
    let tid = sim_find_created_task_id(fx[..], n_call);
    let _ = sim_step(st, McpInput.Cancel { rpc_id: cid, now_ms: 135 }, payload, fx[..], rep);
    let n_tp = sim_step(
        st,
        McpInput.TaskProgress { task_id: tid, done: true, result: MsgSpan { off: 0, len: 2 }, now_ms: 140 },
        payload,
        fx[..],
        rep,
    );
    if sim_has_jsonrpc(fx[..], n_tp, cid) { rep.invariant_failures += 1; }
    rep.cancelled_suppressed += 1;
}

fn sim_record_task_id(ids: u64[16]&, idx: i64, tid: u64, rep: SimReport&) {
    for p in idx {
        guard p >= 0 && p < ids.len else { return; }
        if ids[p] == tid { rep.invariant_failures += 1; }
    }
    guard idx >= 0 && idx < ids.len else { return; }
    ids[idx] = tid;
}

fn sim_scenario_task_ttl(rng: SimRng&, rep: SimReport&) {
    var st = McpKernelState { .. };
    var fx: McpEffect[16] = [McpEffect.SendHttpStatus { code: 0, close_conn: false }; 16];
    let payload: const u8[:] = "{}";
    sim_init_ready(st, payload, fx[..], rep, rng);
    st.default_task_ttl_ms = 500;
    let fixed_entropy = sim_next_u64(rng);

    var ids: u64[16] = [0; 16];
    for idx in MAX_TASKS {
        let env = WireEnvelope { rpc_id: 200 + idx, has_id: true, method: McpMethod.ToolsCall, .. };
        let n = sim_step(st, McpInput.FrameIn { env: env, now_ms: 200, entropy: fixed_entropy }, payload, fx[..], rep);
        for k in n {
            guard k >= 0 && k < fx.len else { break; }
            match fx[k] {
                TaskCreated tc => { sim_record_task_id(ids, idx, tc.task_id, rep); },
                _ => {},
            }
        }
    }
    let over_env = WireEnvelope { rpc_id: 999, has_id: true, method: McpMethod.ToolsCall, .. };
    let _ = sim_step(st, McpInput.FrameIn { env: over_env, now_ms: 205, entropy: fixed_entropy }, payload, fx[..], rep);
    let _ = sim_step(st, McpInput.Tick { now_ms: 800 }, payload, fx[..], rep);
}

fn sim_scenario_replay_ring(rng: SimRng&, rep: SimReport&) {
    var st = McpKernelState { .. };
    var fx: McpEffect[16] = [McpEffect.SendHttpStatus { code: 0, close_conn: false }; 16];
    let payload: const u8[:] = "ev";
    sim_init_ready(st, payload, fx[..], rep, rng);

    let total_evs = 72;
    for i in total_evs {
        let sp = MsgSpan { off: 0, len: 2 };
        let _ = sim_step(st, McpInput.SseChunk { span: sp, now_ms: 300 + i }, payload, fx[..], rep);
    }

    let ev_env = WireEnvelope { rpc_id: 1, has_id: true, method: McpMethod.Ping, last_event_id: 2, .. };
    let ev_in = McpInput.FrameIn { env: ev_env, now_ms: 400, entropy: sim_next_u64(rng) };
    let n_ev = sim_step(st, ev_in, payload, fx[..], rep);
    if !sim_has_reject(fx[..], n_ev, SecReason.ReplayGap) { rep.invariant_failures += 1; }

    let fu_env = WireEnvelope { rpc_id: 2, has_id: true, method: McpMethod.Ping, last_event_id: 999, .. };
    let fu_in = McpInput.FrameIn { env: fu_env, now_ms: 401, entropy: sim_next_u64(rng) };
    let n_fu = sim_step(st, fu_in, payload, fx[..], rep);
    if !sim_has_reject(fx[..], n_fu, SecReason.ReplayGap) { rep.invariant_failures += 1; }

    let bd_env = WireEnvelope { rpc_id: 4, has_id: true, method: McpMethod.Ping, last_event_id: 8, .. };
    let bd_in = McpInput.FrameIn { env: bd_env, now_ms: 403, entropy: sim_next_u64(rng) };
    let n_bd = sim_step(st, bd_in, payload, fx[..], rep);
    if sim_has_reject(fx[..], n_bd, SecReason.ReplayGap) { rep.invariant_failures += 1; }

    let ok_env = WireEnvelope { rpc_id: 3, has_id: true, method: McpMethod.Ping, last_event_id: 68, .. };
    let ok_in = McpInput.FrameIn { env: ok_env, now_ms: 402, entropy: sim_next_u64(rng) };
    let n_ok = sim_step(st, ok_in, payload, fx[..], rep);
    if sim_has_reject(fx[..], n_ok, SecReason.ReplayGap) { rep.invariant_failures += 1; }
}

fn sim_scenario_sse_splits(rng: SimRng&, rep: SimReport&) {
    let stream: const u8[:] = ": ping\r\n\r\nid: 7\r\ndata: caf\xC3\xA9\r\ndata: ok\r\n\r\n";
    var cur = SseCursor { max_frame_bytes: 64, .. };
    var out_buf: u8[64] = [0; 64];
    let step_sz = ((sim_next_u64(rng) % 5) + 1) as i64;
    let n_chunks = (stream.len + step_sz - 1) / step_sz;
    for chunk_idx in n_chunks {
        let pos = chunk_idx * step_sz;
        let end = min(pos + step_sz, stream.len);
        guard pos >= 0 && end >= pos && end <= stream.len else { break; }
        let ok = sse_feed_chunk(cur, stream[pos..end], out_buf[..], rep.sse_events, rep.sse_heartbeats);
        if !ok { rep.invariant_failures += 1; }
    }
    if sse_has_flag(cur, SSE_FLAG_BAD_UTF8) { rep.invariant_failures += 1; }

    var small_cur = SseCursor { max_frame_bytes: 4, .. };
    var small_buf: u8[4] = [0; 4];
    let over: const u8[:] = "data: oversized\n\n";
    var evs: i64 = 0;
    var hbs: i64 = 0;
    if sse_feed_chunk(small_cur, over, small_buf[..], evs, hbs) {
        rep.invariant_failures += 1;
    } else {
        rep.sse_overflows += 1;
    }
}

fn sim_scenario_security_teardown(rng: SimRng&, rep: SimReport&) {
    var st = McpKernelState { .. };
    var fx: McpEffect[16] = [McpEffect.SendHttpStatus { code: 0, close_conn: false }; 16];
    let buf: const u8[:] = "/mcphttp://127.0.0.1http://evil.test";
    let p = MsgSpan { off: 0, len: 4 };
    let good = MsgSpan { off: 4, len: 16 };
    let bad = MsgSpan { off: 20, len: 16 };
    let _ = set_allowed_origin(st, "http://127.0.0.1");
    st.rate_capacity = 2;
    st.rate_refill_per_sec = 2;

    let bad_org = McpInput.HttpHeaderIn {
        verb: HttpVerb.Post, path: p, origin: bad, bearer_ok: true, peer_bucket: 9, now_ms: 100,
    };
    let n_org = sim_step(st, bad_org, buf, fx[..], rep);
    if !sim_has_reject(fx[..], n_org, SecReason.BadOrigin) { rep.invariant_failures += 1; }

    let bad_auth = McpInput.HttpHeaderIn {
        verb: HttpVerb.Post, path: p, origin: good, bearer_ok: false, peer_bucket: 9, now_ms: 101,
    };
    let n_auth = sim_step(st, bad_auth, buf, fx[..], rep);
    if !sim_has_reject(fx[..], n_auth, SecReason.Unauthorized) { rep.invariant_failures += 1; }

    let ok1 = McpInput.HttpHeaderIn {
        verb: HttpVerb.Post, path: p, origin: good, bearer_ok: true, peer_bucket: 9, now_ms: 102,
    };
    let ok2 = McpInput.HttpHeaderIn {
        verb: HttpVerb.Post, path: p, origin: good, bearer_ok: true, peer_bucket: 9, now_ms: 103,
    };
    let rl = McpInput.HttpHeaderIn {
        verb: HttpVerb.Post, path: p, origin: good, bearer_ok: true, peer_bucket: 9, now_ms: 104,
    };
    let _ = sim_step(st, ok1, buf, fx[..], rep);
    let _ = sim_step(st, ok2, buf, fx[..], rep);
    let n_rl = sim_step(st, rl, buf, fx[..], rep);
    if !sim_has_reject(fx[..], n_rl, SecReason.RateLimited) { rep.invariant_failures += 1; }

    let ok3 = McpInput.HttpHeaderIn {
        verb: HttpVerb.Post, path: p, origin: good, bearer_ok: true, peer_bucket: 9, now_ms: 1200,
    };
    let n_ok = sim_step(st, ok3, buf, fx[..], rep);
    if sim_has_reject(fx[..], n_ok, SecReason.RateLimited) { rep.invariant_failures += 1; }

    let del = McpInput.HttpHeaderIn {
        verb: HttpVerb.Delete, path: p, origin: good, bearer_ok: true, peer_bucket: 9, now_ms: 1201,
    };
    let _ = sim_step(st, del, buf, fx[..], rep);
    let pc_env = WireEnvelope { rpc_id: 50, has_id: true, method: McpMethod.Ping, .. };
    let pc_in = McpInput.FrameIn { env: pc_env, now_ms: 1202, entropy: sim_next_u64(rng) };
    let n_pc = sim_step(st, pc_in, buf, fx[..], rep);
    if sim_has_dispatch(fx[..], n_pc) || !sim_has_reject(fx[..], n_pc, SecReason.SessionClosed) {
        rep.invariant_failures += 1;
    }
}

fn sim_run(seed: u64, rounds: i64) -> SimReport {
    var rng = SimRng { state: seed };
    var rep = SimReport { .. };
    let n_rounds = max(rounds, 1);
    for _ in n_rounds {
        sim_scenario_batch_cancel(rng, rep);
        sim_scenario_task_ttl(rng, rep);
        sim_scenario_replay_ring(rng, rep);
        sim_scenario_sse_splits(rng, rep);
        sim_scenario_security_teardown(rng, rep);
    }
    return rep;
}
