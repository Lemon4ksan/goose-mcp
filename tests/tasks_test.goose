// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Verification Suite: mcp_server::TaskRegistry state machine, TTL eviction,
// capacity bounds (MAX_TASKS = 256), and MCP 2025-11-25 tasks/* JSON-RPC dispatch.
//
// RUN: goose build -o %t.exe %s
// RUN: %t.exe
import std;
import json;
import mcp from "..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";

namespace w = mcp_wire;
namespace sc = mcp_schema;
namespace ty = mcp_types;
namespace srv = mcp_server;

fn has_sub(hay: const u8[:], needle: const u8[:]) -> bool {
    if needle.len == 0 { return true; }
    if hay.len < needle.len { return false; }
    var i: i64 = 0;
    while i + needle.len <= hay.len {
        if hay[i..i + needle.len] == needle { return true; }
        i += 1;
    }
    return false;
}

fn decode_resp(frame: const u8[:], sub: lit::T&) -> bool, i64, const u8[:] {
    let cfg = w::WireConfig { .. };
    let msg, _, ok = w::decode_single(frame, cfg);
    sub.assert_true(ok);
    if !ok { return false, 0, ""; }
    match msg {
        Response r => { return true, 0, r.result; },
        ErrorResponse e => { return false, e.code, e.message; },
        _ => { return false, 0, ""; },
    }
}

fn test_task_registry_state_machine(t: lit::T&) {
    t.run("Working -> InputRequired -> Completed/Failed/Cancelled & terminal guards") { sub =>
        var reg = srv::new_task_registry(60000, 500);
        let rec1, ok1 = srv::create_task(reg, 10000, true, 1000);
        sub.assert_true(ok1);
        sub.assert_eq(rec1.task_id.len, 32, "128-bit hex taskId");
        sub.assert_true(rec1.status == ty::TaskStatus.Working);
        sub.assert_eq(srv::task_active_count(reg), 1);

        // Working -> InputRequired -> Completed
        sub.assert_true(srv::set_task_status(reg, rec1.task_id[..], ty::TaskStatus.InputRequired, "need confirm", 1500));
        let r_ir, ok_ir = srv::get_task(reg, rec1.task_id[..], 1500);
        sub.assert_true(ok_ir && r_ir.status == ty::TaskStatus.InputRequired);
        sub.assert_bytes_eq(r_ir.status_message[..], "need confirm");

        sub.assert_true(srv::complete_task(reg, rec1.task_id[..], "{\"answer\":42}", false, "done", 2000));
        let res_slice, r_done, ok_done = srv::get_task_result(reg, rec1.task_id[..], 2100);
        sub.assert_true(ok_done && r_done.status == ty::TaskStatus.Completed);
        sub.assert_bytes_eq(res_slice, "{\"answer\":42}");

        // Terminal task rejects further transitions or cancel
        sub.assert_false(srv::set_task_status(reg, rec1.task_id[..], ty::TaskStatus.Working, "reopen", 2200));
        sub.assert_false(srv::fail_task(reg, rec1.task_id[..], "err", "", 2200));
        let _, ok_c = srv::cancel_task(reg, rec1.task_id[..], "nope", 2200);
        sub.assert_false(ok_c);

        // Failed & Cancelled paths
        let rec2, ok2 = srv::create_task(reg, 10000, true, 3000);
        sub.assert_true(ok2);
        sub.assert_true(srv::fail_task(reg, rec2.task_id[..], "boom", "", 3100));
        let r2, ok2g = srv::get_task(reg, rec2.task_id[..], 3200);
        sub.assert_true(ok2g && r2.status == ty::TaskStatus.Failed && r2.is_error);

        let rec3, ok3 = srv::create_task(reg, 10000, true, 4000);
        sub.assert_true(ok3);
        let r3c, ok3c = srv::cancel_task(reg, rec3.task_id[..], "user cancel", 4100);
        sub.assert_true(ok3c && r3c.status == ty::TaskStatus.Cancelled);
    };

    t.run("TTL eviction and MAX_TASKS = 256 capacity bounds") { sub =>
        var reg = srv::new_task_registry(5000, 1000);
        for _ in 256 {
            let _, ok = srv::create_task(reg, 5000, true, 1000);
            sub.assert_true(ok);
        }
        sub.assert_eq(srv::task_active_count(reg), 256);

        // 257th active Working task rejected before TTL expiry
        let _, ok_over = srv::create_task(reg, 5000, true, 5999);
        sub.assert_false(ok_over, "257th active task rejected");

        // At now_ms = 6000 (created_at 1000 + ttl 5000), all 256 expire and 257th succeeds
        let rec_new, ok_new = srv::create_task(reg, 5000, true, 6000);
        sub.assert_true(ok_new);
        sub.assert_eq(srv::task_active_count(reg), 1);
        let _, ok_g = srv::get_task(reg, rec_new.task_id[..], 6000);
        sub.assert_true(ok_g);
    };

    t.run("list_tasks pagination") { sub =>
        var reg = srv::new_task_registry(60000, 1000);
        for _ in 5 {
            let _, ok = srv::create_task(reg, 60000, true, 100);
            sub.assert_true(ok);
        }
        var indices: i64[>..] = [];
        var page = srv::PageSlice { .. };
        let st1 = srv::list_tasks(reg, 2, "", false, 200, indices, page);
        sub.assert_true(st1 == srv::CursorStatus.Ok);
        sub.assert_eq(page.start, 0);
        sub.assert_eq(page.end, 2);
        sub.assert_true(page.has_next);
        sub.assert_bytes_eq(page.next_cursor[..], "2");
    };
}

fn dispatch_tasks_srv(s: srv::Server&, frame: const u8[:], out: srv::Outbox&) -> bool {
    srv::clear(out);
    return srv::dispatch_frame(s, frame, out) { ctx, ev =>
        match ev {
            ToolCall call => {
                if call.name == "slow_job" {
                    ctx.reply_task_created("queued");
                } else if call.name == "fast_job" {
                    ctx.reply_text("fast-result");
                }
            },
            TaskCancel _tc => {},
            _ => {},
        }
    };
}

fn extract_task_id(res_json: const u8[:]) -> u8[..64], bool {
    var r = json::reader(res_json);
    var out:     u8[..64] = [];
    var scratch: u8[>..]  = [];
    if r.peek() != '{' { return out, false; }
    r.each_member() { k =>
        if k == "task" && r.peek() == '{' {
            r.each_member() { tk =>
                if tk == "taskId" {
                    let s = r.read_string(scratch);
                    if s.len <= 64 { out.append(s); }
                } else {
                    r.skip();
                }
            };
        } else {
            r.skip();
        }
    };
    return out, out.len > 0;
}

fn test_tasks_protocol_dispatch(t: lit::T&) {
    t.run("2025-11-25 tools/call task execution, tasks/get, tasks/result, tasks/list, tasks/cancel") { sub =>
        var s = srv::new_server(srv::ServerConfig { stateless: true, page_size: 2, .. });
        s.set_now_ms(10000);

        var t_req, _ = ty::make_tool_def_ex(
            "slow_job",
            "Slow Job",
            "Async job",
            sc::object(),
            false,
            sc::Schema { .. },
            false,
            ty::ToolAnnotations { .. },
            ty::TaskSupport.Required,
            0,
        );
        let _ = s.add_tool_ex(t_req);

        var t_opt, _ = ty::make_tool_def_ex(
            "fast_job",
            "Fast Job",
            "Optional async job",
            sc::object(),
            false,
            sc::Schema { .. },
            false,
            ty::ToolAnnotations { .. },
            ty::TaskSupport.Optional,
            0,
        );
        let _ = s.add_tool_ex(t_opt);
        let _ = s.add_tool("sync_only", "Sync tool", sc::object());

        var out = srv::outbox_new();

        // TaskSupport.Required without task param -> -32602
        sub.assert_true(dispatch_tasks_srv(
            s,
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"slow_job\",\"arguments\":{}}}",
            out,
        ));
        let ok1, code1, _ = decode_resp(srv::frame_at(out, 0), sub);
        sub.assert_false(ok1);
        sub.assert_eq(code1, -32602);

        // TaskSupport.Forbidden with task param -> -32602
        sub.assert_true(dispatch_tasks_srv(
            s,
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"sync_only\",\"arguments\":{},\"task\":{\"ttl\":5000}}}",
            out,
        ));
        let ok2, code2, _ = decode_resp(srv::frame_at(out, 0), sub);
        sub.assert_false(ok2);
        sub.assert_eq(code2, -32602);

        // Deferred slow_job creates Working task
        sub.assert_true(dispatch_tasks_srv(
            s,
            "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"slow_job\",\"arguments\":{},\"task\":{\"ttl\":5000}}}",
            out,
        ));
        let ok3, _, res3 = decode_resp(srv::frame_at(out, 0), sub);
        sub.assert_true(ok3 && has_sub(res3, "\"status\":\"working\""));
        let tid1, has_tid1 = extract_task_id(res3);
        sub.assert_true(has_tid1);

        // tasks/result on Working task -> -32602
        var q_res: u8[>..] = [];
        q_res.append("{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tasks/result\",\"params\":{\"taskId\":\"");
        q_res.append(tid1[..]);
        q_res.append("\"}}");
        sub.assert_true(dispatch_tasks_srv(s, q_res[..], out));
        let ok4, code4, _ = decode_resp(srv::frame_at(out, 0), sub);
        sub.assert_false(ok4);
        sub.assert_eq(code4, -32602);

        // Complete slow_job manually and query tasks/get + tasks/result
        sub.assert_true(srv::complete_task(
            s.tasks,
            tid1[..],
            "{\"content\":[{\"type\":\"text\",\"text\":\"finished\"}]}",
            false,
            "done",
            10500,
        ));
        sub.assert_true(dispatch_tasks_srv(s, q_res[..], out));
        let ok5, _, res5 = decode_resp(srv::frame_at(out, 0), sub);
        sub.assert_true(ok5 && has_sub(res5, "finished"));

        // Immediate completion on TaskSupport.Optional tool
        sub.assert_true(dispatch_tasks_srv(
            s,
            "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/call\",\"params\":{\"name\":\"fast_job\",\"arguments\":{},\"task\":{\"ttl\":5000}}}",
            out,
        ));
        let ok6, _, res6 = decode_resp(srv::frame_at(out, 0), sub);
        sub.assert_true(ok6 && has_sub(res6, "\"status\":\"completed\""));

        // Create a third task and cancel it via tasks/cancel
        sub.assert_true(dispatch_tasks_srv(
            s,
            "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":\"slow_job\",\"arguments\":{},\"task\":{\"ttl\":5000}}}",
            out,
        ));
        let _, _, res7 = decode_resp(srv::frame_at(out, 0), sub);
        let tid3, _ = extract_task_id(res7);

        var q_cancel: u8[>..] = [];
        q_cancel.append("{\"jsonrpc\":\"2.0\",\"id\":8,\"method\":\"tasks/cancel\",\"params\":{\"taskId\":\"");
        q_cancel.append(tid3[..]);
        q_cancel.append("\"}}");
        sub.assert_true(dispatch_tasks_srv(s, q_cancel[..], out));
        let ok8, _, res8 = decode_resp(srv::frame_at(out, 0), sub);
        sub.assert_true(ok8 && has_sub(res8, "\"status\":\"cancelled\""));

        // tasks/list paginated (3 tasks, page_size=2)
        sub.assert_true(dispatch_tasks_srv(s, "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"tasks/list\"}", out));
        let ok9, _, res9 = decode_resp(srv::frame_at(out, 0), sub);
        sub.assert_true(ok9 && has_sub(res9, "\"nextCursor\":\"2\""));
    };

    t.run("tasks/* gated off on 2025-06-18") { sub =>
        var s = srv::new_server("t-old", "0.1.0");
        var out = srv::outbox_new();
        let _ = dispatch_tasks_srv(
            s,
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-06-18\",\"capabilities\":{},\"clientInfo\":{\"name\":\"c\",\"version\":\"1\"}}}",
            out,
        );
        let _ = dispatch_tasks_srv(s, "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}", out);
        let _ = dispatch_tasks_srv(s, "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tasks/list\"}", out);
        let ok, code, _ = decode_resp(srv::frame_at(out, 0), sub);
        sub.assert_false(ok);
        sub.assert_eq(code, -32601);
    };
}

fn main() {
    let runner = lit::new_runner("mcp_server Tasks Registry & Protocol Suite");
    lit::run_case(runner, "1. TaskRegistry State Machine, TTL & MAX_TASKS=256", test_task_registry_state_machine);
    lit::run_case(runner, "2. MCP 2025-11-25 Tasks Protocol Dispatch", test_tasks_protocol_dispatch);
    assert(lit::finish(runner));
}
