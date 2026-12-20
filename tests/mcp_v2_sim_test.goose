// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Deterministic simulator and adapter tests for the Sans-IO mcp_v2 vertical slice.
//
// RUN: goose build -O2 -o %t.exe %s
// RUN: %t.exe
import std;
import json;
import mcp from "..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";

namespace v2 = mcp_v2;
namespace w = mcp_wire;

fn test_sim_determinism_and_invariants(t: lit::T&) {
    t.run("identical seeds produce identical hashes") { sub =>
        let a = v2::sim_run(0x5EED1234, 4);
        let b = v2::sim_run(0x5EED1234, 4);
        let c = v2::sim_run(0x5EED5678, 4);

        sub.assert_eq(a.invariant_failures, 0);
        sub.assert_eq(b.invariant_failures, 0);
        sub.assert_eq(c.invariant_failures, 0);
        sub.assert_eq(a.trace_hash, b.trace_hash);
        sub.assert_true(a.trace_hash != c.trace_hash);
        sub.assert_true(a.tasks_created > 0);
        sub.assert_true(a.tasks_evicted > 0);
        sub.assert_true(a.replays_ok > 0);
        sub.assert_true(a.replay_gaps > 0);
        sub.assert_true(a.sse_events >= 4);
        sub.assert_true(a.sse_heartbeats >= 4);
        sub.assert_true(a.sse_overflows == 4);
    };
}

fn test_adapter_wire_single_and_batch(t: lit::T&) {
    t.run("single request and batch frame map to WireEnvelope") { sub =>
        let cfg = w::WireConfig { allow_batch: true, .. };
        var envs: v2::WireEnvelope[8] = [v2::WireEnvelope { .. }; 8];

        let single: const u8[:] = "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/list\",\"params\":{\"cursor\":\"1\"}}";
        let n1, _, ok1 = v2::decode_packet_envelopes(single, cfg, envs[..]);
        sub.assert_true(ok1);
        sub.assert_eq(n1, 1);
        sub.assert_eq(envs[0].rpc_id, 7);
        sub.assert_true(envs[0].has_id);
        sub.assert_false(envs[0].is_batch);
        sub.assert_true(envs[0].method == v2::McpMethod.ToolsList);
        let p1, ok_p1 = v2::span_slice(single, envs[0].params);
        sub.assert_true(ok_p1);
        sub.assert_bytes_eq(p1, "{\"cursor\":\"1\"}");

        let batch: const u8[:] = "[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"},{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}]";
        let n2, _, ok2 = v2::decode_packet_envelopes(batch, cfg, envs[..]);
        sub.assert_true(ok2);
        sub.assert_eq(n2, 2);
        sub.assert_true(envs[0].is_batch && envs[0].batch_idx == 0);
        sub.assert_true(envs[1].is_batch && envs[1].batch_idx == 1 && !envs[1].has_id);
        sub.assert_true(envs[1].method == v2::McpMethod.Initialized);

        let id_ok, ok_id = v2::parse_u64_dec("42");
        sub.assert_true(ok_id && id_ok == 42);
        let id_max, ok_max = v2::parse_u64_dec("18446744073709551615");
        sub.assert_true(ok_max && id_max == 18446744073709551615);
        let _, bad_id = v2::parse_u64_dec("18446744073709551616");
        sub.assert_false(bad_id);
    };
}

fn test_adapter_sse_and_kernel_bridge(t: lit::T&) {
    t.run("1-byte splits, BOM, CRLF, UTF-8, and kernel emit") { sub =>
        let raw: const u8[:] = "\xEF\xBB\xBF: keepalive\r\n\r\nid: 12\r\nretry: 500\r\ndata: {\"ok\":true}\r\n\r\n";
        var cur = v2::SseCursor { max_frame_bytes: 128, .. };
        var data_buf: u8[128] = [0; 128];
        var st = v2::McpKernelState { .. };
        var fx: v2::McpEffect[8] = [v2::McpEffect.SendHttpStatus { code: 0, close_conn: false }; 8];

        var total_fx: i64 = 0;
        for i in raw.len {
            let n, ok = v2::sse_feed_to_kernel(cur, st, raw[i..i + 1], data_buf[..], fx[..], 100 + i);
            sub.assert_true(ok);
            total_fx += n;
        }
        sub.assert_true(total_fx >= 1);
        sub.assert_eq(cur.last_event_id, 12);
        sub.assert_eq(cur.retry_ms, 500);
        sub.assert_false(v2::sse_has_flag(cur, v2::SSE_FLAG_BAD_UTF8));

        let bad_span = v2::MsgSpan { off: 0xFFFFFFF0, len: 32 };
        sub.assert_false(v2::span_valid(bad_span, 16));
        let n_close = v2::step(st, v2::McpInput.SessionClose { session_id: v2::MsgSpan { .. }, now_ms: 200 }, raw, fx[..]);
        sub.assert_eq(n_close, 1);
        sub.assert_true(st.phase == v2::SessionPhase.Closed);
    };
}

fn main() {
    var runner = lit::new_runner("mcp_v2 Deterministic Simulator Suite", lit::Verbosity.Verbose);
    lit::run_case(runner, "1. Simulator Determinism & Invariants", test_sim_determinism_and_invariants);
    lit::run_case(runner, "2. Wire Adapter Single & Batch", test_adapter_wire_single_and_batch);
    lit::run_case(runner, "3. SSE Adapter & Kernel Bridge", test_adapter_sse_and_kernel_bridge);
    let ok = lit::finish(runner);
    assert(ok);
    print("ALL_MCP_V2_SIM_PASSED\n");
}
