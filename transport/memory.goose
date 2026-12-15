// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// In-process MemoryTransport and synchronous bidirectional MemoryPump for deterministic testing.
namespace mcp_transport;

import std;
import wire.error;
import wire.jsonrpc;
import wire.codec;
import types.protocol;
import server.server;
import server.stage;
import server.result;
import server.dispatch;

const MEM_KIND_C2S:      i32 = 0;
const MEM_KIND_S2C:      i32 = 1;
const MEM_KIND_DEFERRED: i32 = 2;

const MEM_ARENA_COMPACT_MIN: i64 = 262144;

struct MemFrameSpan {
    bus_id:   i32  = -1,
    kind:     i32  = 0,
    consumed: bool = false,
    off:      i64  = 0,
    len:      i64  = 0,
}

struct MemBusSlot {
    active: bool = false,
    closed: bool = false,
}

root struct MemArena {
    buses:      MemBusSlot[>..]   = [],
    frames:     MemFrameSpan[>..] = [],
    data:       u8[>..]           = [],
    dead_bytes: i64               = 0,
}

var mem_arena = MemArena { .. };

// Lightweight handle to an in-process bidirectional `c2s` / `s2c` frame transport.
struct MemoryTransport {
    id: i32 = -1,
}

// Synchronous bidirectional server-to-client pump backed by `MemoryTransport`.
struct MemoryPump {
    id: i32 = -1,
}

fn compact_mem_arena() {
    var next_frames: MemFrameSpan[>..] = [];
    var next_data:   u8[>..]           = [];
    for &sp in mem_arena.frames {
        if sp.consumed { continue; }
        let idx = sp.bus_id as i64;
        if idx < 0 || idx >= mem_arena.buses.len { continue; }
        if !mem_arena.buses[idx].active { continue; }
        let new_off = next_data.len;
        let off = sp.off;
        let len = sp.len;
        let end = off + len;
        if len > 0 && off >= 0 && end >= off && end <= mem_arena.data.len {
            next_data.append(mem_arena.data[off..end]);
        }
        next_frames.push(MemFrameSpan {
            bus_id:   sp.bus_id,
            kind:     sp.kind,
            consumed: false,
            off:      new_off,
            len:      sp.len,
        });
    }
    mem_arena.frames.clear();
    for &f in next_frames {
        mem_arena.frames.push(f);
    }
    mem_arena.data.clear();
    mem_arena.data.append(next_data[..]);
    mem_arena.dead_bytes = 0;
}

fn maybe_compact_mem_arena() {
    if mem_arena.dead_bytes >= MEM_ARENA_COMPACT_MIN {
        compact_mem_arena();
    }
}

fn clear_bus_frames(bus_id: i32) {
    for &sp in mem_arena.frames {
        if sp.bus_id == bus_id && !sp.consumed {
            sp.consumed = true;
            mem_arena.dead_bytes += sp.len;
        }
    }
    maybe_compact_mem_arena();
}

fn mem_push(bus_id: i32, kind: i32, frame: const u8[:]) {
    let off = mem_arena.data.len;
    mem_arena.data.append(frame);
    mem_arena.frames.push(MemFrameSpan {
        bus_id:   bus_id,
        kind:     kind,
        consumed: false,
        off:      off,
        len:      frame.len,
    });
}

fn mem_pop(bus_id: i32, kind: i32, out: u8[>..]&) -> bool {
    out.clear();
    for &sp in mem_arena.frames {
        if !sp.consumed && sp.bus_id == bus_id && sp.kind == kind {
            let off = sp.off;
            let len = sp.len;
            let end = off + len;
            if len > 0 && off >= 0 && end >= off && end <= mem_arena.data.len {
                out.append(mem_arena.data[off..end]);
            }
            sp.consumed = true;
            mem_arena.dead_bytes += len;
            return true;
        }
    }
    return false;
}

fn mem_count(bus_id: i32, kind: i32) -> i64 {
    var n: i64 = 0;
    for &sp in mem_arena.frames {
        if !sp.consumed && sp.bus_id == bus_id && sp.kind == kind {
            n += 1;
        }
    }
    return n;
}

fn new_memory_transport() -> MemoryTransport {
    var free_idx: i64 = -1;
    for &bus, i in mem_arena.buses {
        if !bus.active {
            free_idx = i;
            break;
        }
    }
    if free_idx >= 0 && free_idx < mem_arena.buses.len {
        let bus .= mem_arena.buses[free_idx];
        bus = MemBusSlot { active: true, .. };
        clear_bus_frames(free_idx as! i32);
        return MemoryTransport { id: free_idx as! i32 };
    }
    let idx = mem_arena.buses.len as! i32;
    mem_arena.buses.push(MemBusSlot { active: true, .. });
    return MemoryTransport { id: idx };
}

fn memory_pump(tr: MemoryTransport) -> MemoryPump {
    return MemoryPump { id: tr.id };
}

fn close(tr: MemoryTransport) {
    let idx = tr.id as i64;
    guard idx >= 0 && idx < mem_arena.buses.len else { return; }
    mem_arena.buses[idx].closed = true;
}

fn release_memory_transport(tr: MemoryTransport) {
    let idx = tr.id as i64;
    guard idx >= 0 && idx < mem_arena.buses.len else { return; }
    let bus .= mem_arena.buses[idx];
    bus = MemBusSlot { active: false, closed: true };
    clear_bus_frames(tr.id);
}

fn is_closed(tr: MemoryTransport) -> bool {
    let idx = tr.id as i64;
    guard idx >= 0 && idx < mem_arena.buses.len else { return true; }
    return mem_arena.buses[idx].closed;
}

fn send_c2s(tr: MemoryTransport, frame: const u8[:]) -> bool {
    let idx = tr.id as i64;
    guard idx >= 0 && idx < mem_arena.buses.len else { return false; }
    if mem_arena.buses[idx].closed { return false; }
    mem_push(tr.id, MEM_KIND_C2S, frame);
    return true;
}

fn recv_c2s(tr: MemoryTransport, out: u8[>..]&) -> bool {
    let idx = tr.id as i64;
    guard idx >= 0 && idx < mem_arena.buses.len else { return false; }
    maybe_compact_mem_arena();
    if mem_pop(tr.id, MEM_KIND_DEFERRED, out) {
        return true;
    }
    return mem_pop(tr.id, MEM_KIND_C2S, out);
}

fn send_s2c(tr: MemoryTransport, frame: const u8[:]) -> bool {
    let idx = tr.id as i64;
    guard idx >= 0 && idx < mem_arena.buses.len else { return false; }
    if mem_arena.buses[idx].closed { return false; }
    mem_push(tr.id, MEM_KIND_S2C, frame);
    return true;
}

fn recv_s2c(tr: MemoryTransport, out: u8[>..]&) -> bool {
    let idx = tr.id as i64;
    guard idx >= 0 && idx < mem_arena.buses.len else { return false; }
    maybe_compact_mem_arena();
    return mem_pop(tr.id, MEM_KIND_S2C, out);
}

fn c2s_len(tr: MemoryTransport) -> i64 {
    let idx = tr.id as i64;
    guard idx >= 0 && idx < mem_arena.buses.len else { return 0; }
    return mem_count(tr.id, MEM_KIND_C2S) + mem_count(tr.id, MEM_KIND_DEFERRED);
}

fn s2c_len(tr: MemoryTransport) -> i64 {
    let idx = tr.id as i64;
    guard idx >= 0 && idx < mem_arena.buses.len else { return 0; }
    return mem_count(tr.id, MEM_KIND_S2C);
}

fn frame_matches_rpc_id(frame: const u8[:], req_id: mcp_wire::RpcId, max_bytes: i64) -> bool {
    let cfg = mcp_wire::WireConfig { max_message_bytes: max_bytes, .. };
    let msg, _, ok = mcp_wire::decode_single(frame, cfg);
    guard ok else { return false; }
    return match msg {
        Response resp => mcp_wire::id_eq(resp.id, req_id),
        ErrorResponse err => mcp_wire::id_eq(err.id, req_id),
        _ => false,
    };
}

// Synchronous bidirectional exchange used by `RequestCtx<MemoryPump>`.
fn pump_exchange(
    p:         MemoryPump&,
    req_json:  const u8[:],
    req_id:    mcp_wire::RpcId,
    max_bytes: i64,
    resp_out:  u8[>..]&,
) -> mcp_server::ServerReqStatus {
    let idx = p.id as i64;
    guard idx >= 0 && idx < mem_arena.buses.len else {
        return mcp_server::ServerReqStatus.TransportClosed;
    }
    if mem_arena.buses[idx].closed {
        return mcp_server::ServerReqStatus.TransportClosed;
    }
    mem_push(p.id, MEM_KIND_S2C, req_json);

    var frame: u8[>..] = [];
    var pong:  u8[>..] = [];
    loop {
        if !mem_pop(p.id, MEM_KIND_C2S, frame) {
            return mcp_server::ServerReqStatus.TransportClosed;
        }
        if frame_matches_rpc_id(frame[..], req_id, max_bytes) {
            resp_out.clear();
            resp_out.append(frame[..]);
            return mcp_server::ServerReqStatus.Ok;
        }
        if mcp_server::try_reply_interleaved_ping(frame[..], max_bytes, pong) {
            mem_push(p.id, MEM_KIND_S2C, pong[..]);
            continue;
        }
        mem_push(p.id, MEM_KIND_DEFERRED, frame[..]);
    }
}

// Dispatches a single frame from `tr.c2s` through `srv`, pushing all outbox frames to `tr.s2c`.
fn step_memory_server<Stage, F>(
    srv:   mcp_server::Server&,
    tr:    MemoryTransport,
    stage: Stage&,
) -> bool {
    var in_frame: u8[>..] = [];
    guard recv_c2s(tr, in_frame) else { return false; }
    var pump = memory_pump(tr);
    var outbox = mcp_server::outbox_new();
    let keep = mcp_server::dispatch_frame<Stage, MemoryPump>(
        srv,
        in_frame[..],
        stage,
        pump,
        outbox,
    ) { ctx, ev => F(ctx, ev); };
    for i in mcp_server::frame_count(outbox) {
        let _ = send_s2c(tr, mcp_server::frame_at(outbox, i));
    }
    return keep;
}

fn step_memory_server<F>(srv: mcp_server::Server&, tr: MemoryTransport) -> bool {
    var st = mcp_server::NoOpStage {};
    return step_memory_server<mcp_server::NoOpStage>(srv, tr, st) { ctx, ev => F(ctx, ev); };
}

// Processes all currently queued `c2s` frames through `srv` and returns the count handled.
fn serve_memory_all<Stage, F>(
    srv:   mcp_server::Server&,
    tr:    MemoryTransport,
    stage: Stage&,
) -> i64 {
    var count: i64 = 0;
    while c2s_len(tr) > 0 && srv.lifecycle != mcp_types::ServerLifecycleState.Closed {
        let keep = step_memory_server<Stage>(srv, tr, stage) { ctx, ev => F(ctx, ev); };
        count += 1;
        if !keep { break; }
    }
    return count;
}

fn serve_memory_all<F>(srv: mcp_server::Server&, tr: MemoryTransport) -> i64 {
    var st = mcp_server::NoOpStage {};
    return serve_memory_all<mcp_server::NoOpStage>(srv, tr, st) { ctx, ev => F(ctx, ev); };
}
