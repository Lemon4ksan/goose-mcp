// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Bounded HTTP session registry (Mcp-Session-Id) and SSE Last-Event-ID replay ring.
namespace mcp_http;

import std;
import os;
import types.protocol;
import .security;

const MAX_HTTP_SESSIONS:            i64 = 64;
const MAX_SSE_REPLAY_EVENTS:        i64 = 64;
const SESSION_ID_RAW_BYTES:         i64 = 16;
const MAX_SESSION_ID_LEN:           i64 = 64;
const MAX_PROTOCOL_VERSION_LEN:     i64 = 32;
const MAX_REPLAY_EVENT_TYPE_LEN:    i64 = 64;
const MAX_REPLAY_EVENT_ID_LEN:      i64 = 64;
const REPLAY_ARENA_COMPACT_MIN_LEN: i64 = 262144;

const HEX_LOWER_DIGITS: const u8[:] = "0123456789abcdef";

enum ReplayStatus {
    Ok,
    EmptyLastEventId,
    InvalidSession,
    NotFound,
}

struct ReplayEventView {
    id:    const u8[:] = "",
    event: const u8[:] = "message",
    data:  const u8[:] = "",
    seq:   u64         = 0,
}

struct ReplaySlot {
    active:   bool     = false,
    seq:      u64      = 0,
    id:       u8[..64] = [],
    event:    u8[..64] = [],
    data_off: i64      = 0,
    data_len: i64      = 0,
}

struct HttpSession {
    active:              bool                              = false,
    initialized:         bool                              = false,
    lifecycle:           mcp_types::ServerLifecycleState   = mcp_types::ServerLifecycleState.Uninitialized,
    negotiated_version:  mcp_types::ProtocolVersion        = mcp_types::ProtocolVersion.V2025_11_25,
    version_negotiated:  bool                              = false,
    client_capabilities: mcp_types::ClientCapabilities     = mcp_types::ClientCapabilities { .. },
    session_id:          u8[..64]                          = [],
    protocol_version:    u8[..32]                          = [],
    created_at_ms:       i64                               = 0,
    last_seen_ms:        i64                               = 0,
    next_event_seq:      u64                               = 1,
    ring_write:          i64                               = 0,
    ring_count:          i64                               = 0,
    ring:                ReplaySlot[MAX_SSE_REPLAY_EVENTS] = [ReplaySlot { .. }; MAX_SSE_REPLAY_EVENTS],
}

// Fixed-capacity store of up to `MAX_HTTP_SESSIONS` active MCP HTTP sessions,
// backed by a compacting byte arena for SSE replay payloads.
struct SessionStore {
    sessions:         HttpSession[MAX_HTTP_SESSIONS] = [HttpSession { .. }; MAX_HTTP_SESSIONS],
    active_count:     i64                            = 0,
    arena_dead_bytes: i64                            = 0,
    arena:            u8[>..]                        = [],
}

fn new_session_store() -> SessionStore {
    return SessionStore { .. };
}

// ---- Session ID Generation & Validation -------------------------------------

// MCP Streamable HTTP requires `Mcp-Session-Id` to contain only visible ASCII (0x21..0x7E).
fn is_valid_session_id(id: const u8[:]) -> bool {
    guard id.len > 0 && id.len <= MAX_SESSION_ID_LEN else { return false; }
    for b in id {
        guard b >= 0x21 && b <= 0x7E else { return false; }
    }
    return true;
}

// Generates a 128-bit cryptographically random lowercase hex session ID (32 ASCII bytes).
fn generate_session_id(out: u8[..64]&) -> bool {
    out.clear();
    var raw: u8[16] = [0; 16];
    guard ::random_bytes(raw[..]) else { return false; }
    for b in raw {
        let hi = ((b >> 4) & 0x0F) as i64;
        let lo = (b & 0x0F) as i64;
        guard hi >= 0 && hi < HEX_LOWER_DIGITS.len && lo >= 0 && lo < HEX_LOWER_DIGITS.len else {
            return false;
        }
        out.push(HEX_LOWER_DIGITS[hi]);
        out.push(HEX_LOWER_DIGITS[lo]);
    }
    return true;
}

fn session_set_buf(dst: u8[..32]&, src: const u8[:]) -> bool {
    guard src.len >= 0 && src.len <= dst.cap else { return false; }
    dst.clear();
    dst.append(src);
    return true;
}

fn session_set_buf64(dst: u8[..64]&, src: const u8[:]) -> bool {
    guard src.len >= 0 && src.len <= dst.cap else { return false; }
    dst.clear();
    dst.append(src);
    return true;
}

// ---- Session Lifecycle ------------------------------------------------------

fn find_free_session_slot(store: const SessionStore&) -> i64 {
    for &sess, i in store.sessions {
        if !sess.active {
            return i;
        }
    }
    return -1;
}

fn reset_session_slot(sess: HttpSession&) {
    sess = HttpSession { .. };
}

// Looks up an active session slot by `session_id`.
fn find_session(store: const SessionStore&, session_id: const u8[:]) -> i64, bool {
    guard is_valid_session_id(session_id) else { return -1, false; }
    for &sess, i in store.sessions {
        if sess.active && ct_eq_bytes(session_id, sess.session_id[..]) {
            return i, true;
        }
    }
    return -1, false;
}

// Allocates a new active session with a fresh 128-bit hex `Mcp-Session-Id`.
fn create_session(
    store:            SessionStore&,
    protocol_version: const u8[:] = "2025-11-25",
    now_ms:           i64         = 0,
) -> i64, bool {
    guard store.active_count < MAX_HTTP_SESSIONS else { return -1, false; }
    let slot = find_free_session_slot(store);
    guard slot >= 0 && slot < MAX_HTTP_SESSIONS else { return -1, false; }

    var sid: u8[..64] = [];
    guard generate_session_id(sid) else { return -1, false; }
    let _, dup = find_session(store, sid[..]);
    guard !dup else { return -1, false; }

    var ver_ok = protocol_version.len <= MAX_PROTOCOL_VERSION_LEN;
    guard ver_ok else { return -1, false; }

    let sess .= store.sessions[slot];
    reset_session_slot(sess);
    guard session_set_buf64(sess.session_id, sid[..]) else { return -1, false; }
    guard session_set_buf(sess.protocol_version, protocol_version) else { return -1, false; }
    sess.active = true;
    sess.created_at_ms = now_ms;
    sess.last_seen_ms = now_ms;
    store.active_count += 1;
    return slot, true;
}

fn get_session_id(store: const SessionStore&, slot: i64) -> const u8[:] {
    guard slot >= 0 && slot < MAX_HTTP_SESSIONS else { return ""; }
    let sess .= store.sessions[slot];
    guard sess.active else { return ""; }
    return sess.session_id[..];
}

fn get_protocol_version(store: const SessionStore&, slot: i64) -> const u8[:] {
    guard slot >= 0 && slot < MAX_HTTP_SESSIONS else { return ""; }
    let sess .= store.sessions[slot];
    guard sess.active else { return ""; }
    return sess.protocol_version[..];
}

fn set_protocol_version(store: SessionStore&, slot: i64, protocol_version: const u8[:]) -> bool {
    guard slot >= 0 && slot < MAX_HTTP_SESSIONS else { return false; }
    let sess .= store.sessions[slot];
    guard sess.active else { return false; }
    return session_set_buf(sess.protocol_version, protocol_version);
}

fn is_session_initialized(store: const SessionStore&, slot: i64) -> bool {
    guard slot >= 0 && slot < MAX_HTTP_SESSIONS else { return false; }
    let sess .= store.sessions[slot];
    guard sess.active else { return false; }
    return sess.initialized;
}

fn set_session_initialized(store: SessionStore&, slot: i64, initialized: bool = true) -> bool {
    guard slot >= 0 && slot < MAX_HTTP_SESSIONS else { return false; }
    let sess .= store.sessions[slot];
    guard sess.active else { return false; }
    sess.initialized = initialized;
    return true;
}

fn touch_session(store: SessionStore&, slot: i64, now_ms: i64) -> bool {
    guard slot >= 0 && slot < MAX_HTTP_SESSIONS else { return false; }
    let sess .= store.sessions[slot];
    guard sess.active else { return false; }
    if now_ms > sess.last_seen_ms {
        sess.last_seen_ms = now_ms;
    }
    return true;
}

fn close_session_slot(store: SessionStore&, slot: i64) -> bool {
    guard slot >= 0 && slot < MAX_HTTP_SESSIONS else { return false; }
    let sess .= store.sessions[slot];
    guard sess.active else { return false; }
    for &r in sess.ring {
        if r.active {
            store.arena_dead_bytes += r.data_len;
        }
    }
    reset_session_slot(sess);
    if store.active_count > 0 {
        store.active_count -= 1;
    }
    if store.active_count == 0 {
        store.arena.clear();
        store.arena_dead_bytes = 0;
    }
    return true;
}

fn close_session(store: SessionStore&, session_id: const u8[:]) -> bool {
    let slot, ok = find_session(store, session_id);
    guard ok else { return false; }
    return close_session_slot(store, slot);
}

fn active_session_count(store: const SessionStore&) -> i64 {
    return store.active_count;
}

// Closes any active session idle for more than `idle_timeout_ms` at `now_ms`.
fn evict_expired_sessions(store: SessionStore&, now_ms: i64, idle_timeout_ms: i64) -> i64 {
    guard idle_timeout_ms > 0 else { return 0; }
    var evicted: i64 = 0;
    for i in MAX_HTTP_SESSIONS {
        if store.sessions[i].active {
            let last = store.sessions[i].last_seen_ms;
            if now_ms > last && (now_ms - last) >= idle_timeout_ms {
                if close_session_slot(store, i) {
                    evicted += 1;
                }
            }
        }
    }
    return evicted;
}

// ---- Circular Last-Event-ID Replay Ring -------------------------------------

fn compact_session_replay_slots(
    sess:      HttpSession&,
    old_arena: const u8[:],
    compacted: u8[>..]&,
) {
    for &slot in sess.ring {
        if !slot.active || slot.data_len <= 0 { continue; }
        let old_off = slot.data_off;
        let old_end = old_off + slot.data_len;
        if old_off >= 0 && old_off <= old_end && old_end <= old_arena.len {
            let new_off = compacted.len;
            compacted.append(old_arena[old_off..old_end]);
            slot.data_off = new_off;
        } else {
            slot.data_off = 0;
            slot.data_len = 0;
        }
    }
}

fn compact_replay_arena_if_needed(store: SessionStore&) {
    guard store.arena.len >= REPLAY_ARENA_COMPACT_MIN_LEN &&
        store.arena_dead_bytes * 2 >= store.arena.len else {
        return;
    }
    var compacted: u8[>..] = [];
    for &sess in store.sessions {
        if sess.active {
            compact_session_replay_slots(sess, store.arena[..], compacted);
        }
    }
    store.arena.clear();
    store.arena.append(compacted);
    store.arena_dead_bytes = 0;
}

fn is_valid_replay_id(id: const u8[:]) -> bool {
    guard id.len > 0 && id.len <= MAX_REPLAY_EVENT_ID_LEN else { return false; }
    for b in id {
        guard b >= 0x20 && b != 0x7F else { return false; }
    }
    return true;
}

fn store_replay_entry(
    store:      SessionStore&,
    slot:       i64,
    seq:        u64,
    event_id:   const u8[:],
    event_type: const u8[:],
    data:       const u8[:],
) -> bool {
    guard slot >= 0 && slot < MAX_HTTP_SESSIONS && store.sessions[slot].active else { return false; }
    guard is_valid_replay_id(event_id) else { return false; }

    let eff_event = if event_type.len > 0 { event_type } else { "message" };
    guard eff_event.len <= MAX_REPLAY_EVENT_TYPE_LEN else { return false; }

    compact_replay_arena_if_needed(store);

    let data_off = store.arena.len;
    store.arena.append(data);

    let sess .= store.sessions[slot];
    let write_idx = sess.ring_write;
    guard write_idx >= 0 && write_idx < MAX_SSE_REPLAY_EVENTS else { return false; }

    let target .= sess.ring[write_idx];
    if target.active {
        store.arena_dead_bytes += target.data_len;
    }
    target.active = true;
    target.seq = seq;
    let _ = session_set_buf64(target.id, event_id);
    let _ = session_set_buf64(target.event, eff_event);
    target.data_off = data_off;
    target.data_len = data.len;

    sess.ring_write = (write_idx + 1) % MAX_SSE_REPLAY_EVENTS;
    if sess.ring_count < MAX_SSE_REPLAY_EVENTS {
        sess.ring_count += 1;
    }
    return true;
}

// Records an SSE event with an auto-generated monotonic event ID into `out_id`.
fn push_replay_event(
    store:      SessionStore&,
    slot:       i64,
    event_type: const u8[:],
    data:       const u8[:],
    out_id:     u8[..64]&,
) -> bool {
    guard slot >= 0 && slot < MAX_HTTP_SESSIONS else { return false; }
    let sess .= store.sessions[slot];
    guard sess.active else { return false; }
    let seq = sess.next_event_seq;
    sess.next_event_seq += 1;
    out_id.clear();
    format(out_id, seq);
    return store_replay_entry(store, slot, seq, out_id[..], event_type, data);
}

// Records an SSE event with a caller-supplied event ID into the session's replay ring.
fn push_replay_event_with_id(
    store:      SessionStore&,
    slot:       i64,
    event_id:   const u8[:],
    event_type: const u8[:],
    data:       const u8[:],
) -> bool {
    guard slot >= 0 && slot < MAX_HTTP_SESSIONS else { return false; }
    let sess .= store.sessions[slot];
    guard sess.active else { return false; }
    let seq = sess.next_event_seq;
    sess.next_event_seq += 1;
    return store_replay_entry(store, slot, seq, event_id, event_type, data);
}

fn replay_slot_at(sess: const HttpSession&, logical_idx: i64) -> i64 {
    let start = if sess.ring_count < MAX_SSE_REPLAY_EVENTS { 0 } else { sess.ring_write };
    return (start + logical_idx) % MAX_SSE_REPLAY_EVENTS;
}

fn replay_data_slice(store: const SessionStore&, entry: const ReplaySlot&) -> const u8[:] {
    let off = entry.data_off;
    let end = off + entry.data_len;
    guard off >= 0 && off <= end && end <= store.arena.len else { return ""; }
    return store.arena[off..end];
}

fn find_replay_logical_index(sess: const HttpSession&, last_event_id: const u8[:]) -> i64 {
    for k in sess.ring_count {
        let phys = replay_slot_at(sess, k);
        guard phys >= 0 && phys < MAX_SSE_REPLAY_EVENTS else { continue; }
        let entry .= sess.ring[phys];
        if entry.active && entry.id[..] == last_event_id {
            return k;
        }
    }
    return -1;
}

// Replays all events recorded strictly after `last_event_id` in chronological order.
fn replay_after<F>(
    store:         const SessionStore&,
    slot:          i64,
    last_event_id: const u8[:],
) -> ReplayStatus {
    guard slot >= 0 && slot < MAX_HTTP_SESSIONS && store.sessions[slot].active else {
        return ReplayStatus.InvalidSession;
    }
    guard last_event_id.len > 0 else {
        return ReplayStatus.EmptyLastEventId;
    }

    let sess .= store.sessions[slot];
    let found_idx = find_replay_logical_index(sess, last_event_id);
    guard found_idx >= 0 else {
        return ReplayStatus.NotFound;
    }

    for k in (found_idx + 1)..sess.ring_count {
        let phys = replay_slot_at(sess, k);
        guard phys >= 0 && phys < MAX_SSE_REPLAY_EVENTS else { continue; }
        let entry .= sess.ring[phys];
        if !entry.active { continue; }
        let ev = ReplayEventView {
            id:    entry.id[..],
            event: entry.event[..],
            data:  replay_data_slice(store, entry),
            seq:   entry.seq,
        };
        F(ev);
    }
    return ReplayStatus.Ok;
}

fn get_session_next_seq(store: const SessionStore&, slot: i64) -> u64 {
    guard slot >= 0 && slot < MAX_HTTP_SESSIONS else { return 1; }
    let sess .= store.sessions[slot];
    guard sess.active else { return 1; }
    return sess.next_event_seq;
}

fn sync_session_next_seq(store: SessionStore&, slot: i64, next_seq: u64) {
    guard slot >= 0 && slot < MAX_HTTP_SESSIONS else { return; }
    let sess .= store.sessions[slot];
    guard sess.active else { return; }
    if next_seq > sess.next_event_seq {
        sess.next_event_seq = next_seq;
    }
}

// Yields all active replay events for `slot` with `seq > min_seq` in chronological order.
fn replay_events_after_seq<F>(
    store:   const SessionStore&,
    slot:    i64,
    min_seq: u64,
) {
    guard slot >= 0 && slot < MAX_HTTP_SESSIONS else { return; }
    let sess .= store.sessions[slot];
    guard sess.active else { return; }
    for k in sess.ring_count {
        let phys = replay_slot_at(sess, k);
        guard phys >= 0 && phys < MAX_SSE_REPLAY_EVENTS else { continue; }
        let entry .= sess.ring[phys];
        if !entry.active || entry.seq <= min_seq { continue; }
        let ev = ReplayEventView {
            id:    entry.id[..],
            event: entry.event[..],
            data:  replay_data_slice(store, entry),
            seq:   entry.seq,
        };
        F(ev);
    }
}
