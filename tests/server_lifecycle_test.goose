// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Verification Suite: mcp_server lifecycle, version negotiation, stateless mode,
// pagination, schema validation, resources/subscriptions, prompts/completions,
// cancellations, StageChain middleware, and Sans-IO NoOpPump.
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

fn decode_single_resp(
    frame: const u8[:],
    sub:   lit::T&,
) -> bool, i64, const u8[:] {
    let cfg = w::WireConfig { allow_batch: false, .. };
    let msg, _, ok = w::decode_single(frame, cfg);
    sub.assert_true(ok, "valid JSON-RPC response frame");
    if !ok { return false, 0, ""; }
    match msg {
        Response r => { return true, 0, r.result; },
        ErrorResponse e => { return false, e.code, e.message; },
        _ => { return false, 0, ""; },
    }
}

fn dispatch_noop(s: srv::Server&, frame: const u8[:], out: srv::Outbox&) -> bool {
    srv::clear(out);
    return srv::dispatch_frame(s, frame, out) { ctx, ev =>
        match ev {
            ToolCall call => {
                if call.name == "echo" {
                    let msg, ok = call.args.get_string("msg");
                    if ok { ctx.reply_text(msg); } else { ctx.reply_error("missing msg"); }
                } else if call.name == "calc" {
                    let a, ok_a = call.args.get_int("a");
                    let b, ok_b = call.args.get_float("b");
                    let flag, ok_f = call.args.get_bool("flag");
                    if ok_a && ok_b && ok_f && call.args.has_key("a") {
                        var j: u8[>..] = [];
                        j.append("{\"sum\":");
                        json::format_number(j, (a as f64) + b);
                        j.append(",\"flag\":");
                        json::format_bool(j, flag);
                        j.push('}');
                        ctx.reply_structured(j[..]);
                    } else {
                        ctx.reply_error("bad calc args");
                    }
                } else if call.name == "media" {
                    ctx.reply_image("AQID", "image/png");
                    ctx.reply_audio("BAUG", "audio/wav");
                    ctx.reply_resource_link("res://doc", "doc", "text/plain");
                    ctx.reply_resource_text("res://inline", "text/plain", "inline");
                } else {
                    ctx.reply_text("ok");
                }
            },
            ResourceRead req => {
                if req.is_template {
                    let id, ok = srv::get(req.params, "id");
                    if ok {
                        var body: u8[>..] = [];
                        body.append("item:");
                        body.append(id);
                        ctx.reply_resource_text(req.uri, "text/plain", body[..]);
                    }
                } else if req.uri == "mem://info" {
                    ctx.reply_resource_text(req.uri, "application/json", "{\"info\":1}");
                }
            },
            PromptGet req => {
                let topic, _ = req.args.get_string("topic");
                ctx.reply_prompt_message(ty::Role.User, topic);
            },
            Complete req => {
                if req.arg_name == "topic" {
                    ctx.reply_completion(["alpha", "alpha2"], true, 2, false);
                }
            },
            _ => {},
        }
    };
}

fn init_ready(s: srv::Server&, version: const u8[:], sub: lit::T&) {
    var out = srv::outbox_new();
    var init_req: u8[>..] = [];
    init_req.append("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"");
    init_req.append(version);
    init_req.append("\",\"capabilities\":{\"roots\":{\"listChanged\":true}},\"clientInfo\":{\"name\":\"test-cli\",\"version\":\"1.0\"}}}");
    sub.assert_true(dispatch_noop(s, init_req[..], out));
    sub.assert_eq(srv::frame_count(out), 1);
    let ok, _, _ = decode_single_resp(srv::frame_at(out, 0), sub);
    sub.assert_true(ok, "initialize ok");

    sub.assert_true(dispatch_noop(s, "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}", out));
    sub.assert_eq(srv::frame_count(out), 0, "notification emits no frame");
    sub.assert_true(s.lifecycle == ty::ServerLifecycleState.Ready, "server ready");
}

fn make_demo_server() -> srv::Server {
    var s = srv::new_server("demo", "0.1.0");
    var sc_echo = sc::object();
    sc_echo.prop_string("msg", "message", true);
    let _ = s.add_tool("echo", "Echo text", sc_echo);

    var sc_calc = sc::object();
    sc_calc.prop_int("a", "int a", true);
    sc_calc.prop_number("b", "float b", true);
    sc_calc.prop_bool("flag", "flag", true);
    var sc_calc_out = sc::object();
    sc_calc_out.prop_number("sum", "sum", true);
    sc_calc_out.prop_bool("flag", "flag", true);
    var tdef, _ = ty::make_tool_def_ex(
        "calc",
        "Calculator",
        "Adds numbers",
        sc_calc,
        true,
        sc_calc_out,
        false,
        ty::ToolAnnotations { .. },
        ty::TaskSupport.Forbidden,
        0,
    );
    let _ = s.add_tool_ex(tdef);

    let _ = s.add_tool("media", "Media blocks", sc::object());
    let _ = s.add_resource("mem://info", "info", "Info resource", "application/json");
    let _ = s.add_resource_template("mem://item/{id}", "item", "Item template", "text/plain");
    let pa, _ = ty::make_prompt_arg("topic", "Topic", true);
    let _ = s.add_prompt("ask", "Ask prompt", [pa]);
    let cref, _ = ty::prompt_completion_ref("ask");
    let _ = s.add_completion(cref);
    return s;
}

fn test_lifecycle_and_negotiation(t: lit::T&) {
    t.run("Strict lifecycle state transitions and rejections") { sub =>
        var s = make_demo_server();
        var out = srv::outbox_new();
        sub.assert_true(s.lifecycle == ty::ServerLifecycleState.Uninitialized);

        // ping allowed in Uninitialized
        sub.assert_true(dispatch_noop(s, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}", out));
        let ok_p, _, res_p = decode_single_resp(srv::frame_at(out, 0), sub);
        sub.assert_true(ok_p);
        sub.assert_bytes_eq(res_p, "{}");

        // tools/list rejected in Uninitialized with -32600
        sub.assert_true(dispatch_noop(s, "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}", out));
        let ok_tl, code_tl, _ = decode_single_resp(srv::frame_at(out, 0), sub);
        sub.assert_false(ok_tl);
        sub.assert_eq(code_tl, -32600);

        // initialize -> Initializing
        sub.assert_true(dispatch_noop(
            s,
            "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2099-01-01\",\"capabilities\":{},\"clientInfo\":{\"name\":\"c\",\"version\":\"1\"}}}",
            out,
        ));
        sub.assert_true(s.lifecycle == ty::ServerLifecycleState.Initializing);
        sub.assert_true(s.negotiated_version == ty::ProtocolVersion.V2025_11_25, "unknown version falls back to 2025-11-25");

        // tools/list and duplicate initialize rejected in Initializing
        sub.assert_true(dispatch_noop(s, "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/list\"}", out));
        let ok4, code4, _ = decode_single_resp(srv::frame_at(out, 0), sub);
        sub.assert_false(ok4);
        sub.assert_eq(code4, -32600);

        sub.assert_true(dispatch_noop(
            s,
            "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{},\"clientInfo\":{\"name\":\"c\",\"version\":\"1\"}}}",
            out,
        ));
        let ok5, code5, _ = decode_single_resp(srv::frame_at(out, 0), sub);
        sub.assert_false(ok5);
        sub.assert_eq(code5, -32600);

        // notifications/initialized -> Ready, verify Initialized event fires
        var saw_init = false;
        srv::clear(out);
        let ok_d = srv::dispatch_frame(s, "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}", out) { _ctx, ev =>
            match ev {
                Initialized ini => {
                    saw_init = true;
                    sub.assert_bytes_eq(ini.client_info.name, "c");
                },
                _ => {},
            }
        };
        sub.assert_true(ok_d && saw_init);
        sub.assert_true(s.lifecycle == ty::ServerLifecycleState.Ready);

        // duplicate initialize in Ready -> -32600
        sub.assert_true(dispatch_noop(
            s,
            "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{},\"clientInfo\":{\"name\":\"c\",\"version\":\"1\"}}}",
            out,
        ));
        let ok6, code6, _ = decode_single_resp(srv::frame_at(out, 0), sub);
        sub.assert_false(ok6);
        sub.assert_eq(code6, -32600);

        // Closed stops dispatching
        srv::close_server(s);
        sub.assert_false(dispatch_noop(s, "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"ping\"}", out));
        sub.assert_eq(srv::frame_count(out), 0);
    };

    t.run("Version-gated batching, structured output, and stateless mode") { sub =>
        // 2025-03-26 allows batching and hides structuredContent
        var s_old = make_demo_server();
        init_ready(s_old, "2025-03-26", sub);
        var out = srv::outbox_new();
        sub.assert_true(dispatch_noop(
            s_old,
            "[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"},{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"},{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"calc\",\"arguments\":{\"a\":2,\"b\":3.5,\"flag\":true}}}]",
            out,
        ));
        sub.assert_eq(srv::frame_count(out), 1);
        let bframe = srv::frame_at(out, 0);
        sub.assert_true(bframe.len > 2 && bframe[0] == '[', "batch array emitted");
        sub.assert_false(has_sub(bframe, "structuredContent"), "2025-03-26 omits structuredContent");

        // All-notification batch emits zero frames
        sub.assert_true(dispatch_noop(
            s_old,
            "[{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\",\"params\":{\"requestId\":99}}]",
            out,
        ));
        sub.assert_eq(srv::frame_count(out), 0);

        // 2025-06-18 rejects batching with -32600 and includes structuredContent
        var s_new = make_demo_server();
        init_ready(s_new, "2025-06-18", sub);
        sub.assert_true(dispatch_noop(s_new, "[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}]", out));
        let ok_b, code_b, _ = decode_single_resp(srv::frame_at(out, 0), sub);
        sub.assert_false(ok_b);
        sub.assert_eq(code_b, -32600);

        sub.assert_true(dispatch_noop(
            s_new,
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"calc\",\"arguments\":{\"a\":2,\"b\":3.5,\"flag\":true}}}",
            out,
        ));
        let ok_c, _, res_c = decode_single_resp(srv::frame_at(out, 0), sub);
        sub.assert_true(ok_c);
        sub.assert_true(has_sub(res_c, "structuredContent"), "2025-06-18 includes structuredContent");

        // Stateless mode accepts tools/call without initialize and is idempotent on initialize
        var s_stateless = srv::new_server(srv::ServerConfig { stateless: true, .. });
        var sc_e = sc::object();
        sc_e.prop_string("msg", "m", true);
        let _ = s_stateless.add_tool("echo", "Echo", sc_e);
        sub.assert_true(dispatch_noop(
            s_stateless,
            "{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"tools/call\",\"params\":{\"name\":\"echo\",\"arguments\":{\"msg\":\"hi\"}}}",
            out,
        ));
        let ok_st, _, res_st = decode_single_resp(srv::frame_at(out, 0), sub);
        sub.assert_true(ok_st && has_sub(res_st, "hi"));

        sub.assert_true(dispatch_noop(
            s_stateless,
            "{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2026-07-28\",\"capabilities\":{},\"clientInfo\":{\"name\":\"x\",\"version\":\"1\"}}}",
            out,
        ));
        let ok_si, _, res_si = decode_single_resp(srv::frame_at(out, 0), sub);
        sub.assert_true(ok_si && has_sub(res_si, "\"2026-07-28\""));
    };
}

fn test_pagination_and_validation(t: lit::T&) {
    t.run("Cursor pagination across tools/list") { sub =>
        var s = srv::new_server(srv::ServerConfig { stateless: true, page_size: 2, .. });
        let _ = s.add_tool("t1", "d1", sc::object());
        let _ = s.add_tool("t2", "d2", sc::object());
        let _ = s.add_tool("t3", "d3", sc::object());
        let _ = s.add_tool("t4", "d4", sc::object());
        let _ = s.add_tool("t5", "d5", sc::object());

        var out = srv::outbox_new();
        sub.assert_true(dispatch_noop(s, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}", out));
        let ok1, _, r1 = decode_single_resp(srv::frame_at(out, 0), sub);
        sub.assert_true(ok1 && has_sub(r1, "\"t1\"") && has_sub(r1, "\"t2\"") && has_sub(r1, "\"nextCursor\":\"2\""));

        sub.assert_true(dispatch_noop(s, "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\",\"params\":{\"cursor\":\"2\"}}", out));
        let ok2, _, r2 = decode_single_resp(srv::frame_at(out, 0), sub);
        sub.assert_true(ok2 && has_sub(r2, "\"t3\"") && has_sub(r2, "\"t4\"") && has_sub(r2, "\"nextCursor\":\"4\""));

        sub.assert_true(dispatch_noop(s, "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/list\",\"params\":{\"cursor\":\"4\"}}", out));
        let ok3, _, r3 = decode_single_resp(srv::frame_at(out, 0), sub);
        sub.assert_true(ok3 && has_sub(r3, "\"t5\"") && !has_sub(r3, "nextCursor"));

        // Bad cursors return -32602
        sub.assert_true(dispatch_noop(s, "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/list\",\"params\":{\"cursor\":\"-1\"}}", out));
        let ok4, code4, _ = decode_single_resp(srv::frame_at(out, 0), sub);
        sub.assert_false(ok4);
        sub.assert_eq(code4, -32602);

        sub.assert_true(dispatch_noop(s, "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/list\",\"params\":{\"cursor\":\"99\"}}", out));
        let ok5, code5, _ = decode_single_resp(srv::frame_at(out, 0), sub);
        sub.assert_false(ok5);
        sub.assert_eq(code5, -32602);
    };

    t.run("Schema validation, media replies, and escaped ArgsReader") { sub =>
        var s = make_demo_server();
        init_ready(s, "2025-11-25", sub);
        var out = srv::outbox_new();

        // Missing required arg -> -32602
        sub.assert_true(dispatch_noop(
            s,
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"echo\",\"arguments\":{}}}",
            out,
        ));
        let ok1, code1, _ = decode_single_resp(srv::frame_at(out, 0), sub);
        sub.assert_false(ok1);
        sub.assert_eq(code1, -32602);

        // Escaped JSON string in ArgsReader
        sub.assert_true(dispatch_noop(
            s,
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"echo\",\"arguments\":{\"msg\":\"hi\\nworld\"}}}",
            out,
        ));
        let ok2, _, r2 = decode_single_resp(srv::frame_at(out, 0), sub);
        sub.assert_true(ok2 && has_sub(r2, "hi\\nworld"));

        // Media & resource link blocks
        sub.assert_true(dispatch_noop(
            s,
            "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"media\",\"arguments\":{}}}",
            out,
        ));
        let ok3, _, r3 = decode_single_resp(srv::frame_at(out, 0), sub);
        sub.assert_true(
            ok3 && has_sub(r3, "\"type\":\"image\"") && has_sub(r3, "\"type\":\"audio\"") &&
            has_sub(r3, "\"type\":\"resource_link\"") && has_sub(r3, "\"type\":\"resource\""),
        );
    };
}

struct BlockingStage {
    reject_method: const u8[:] = "tools/list",
    abort_method:  const u8[:] = "logging/setLevel",
    egress_count:  i64         = 0,
}

fn mcp_server::on_ingress(st: BlockingStage&, _params: const u8[:], ctx: srv::StageCtx&) -> srv::StageVerdict {
    if ctx.method == st.reject_method {
        ctx.error_code = w::RpcErrorCode.InvalidParams;
        ctx.error_message = "blocked by middleware";
        return srv::StageVerdict.ShortCircuit;
    }
    if ctx.method == st.abort_method {
        return srv::StageVerdict.Abort;
    }
    return srv::StageVerdict.Continue;
}

fn mcp_server::on_egress(st: BlockingStage&, _ctx: const srv::StageCtx&) {
    st.egress_count += 1;
}

fn test_resources_prompts_cancellations_stage(t: lit::T&) {
    t.run("Resources, URI templates, subscriptions, logging, prompts, completions") { sub =>
        var s = make_demo_server();
        init_ready(s, "2025-11-25", sub);
        var out = srv::outbox_new();

        // Static resource read
        sub.assert_true(dispatch_noop(s, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"resources/read\",\"params\":{\"uri\":\"mem://info\"}}", out));
        let ok1, _, r1 = decode_single_resp(srv::frame_at(out, 0), sub);
        sub.assert_true(ok1 && has_sub(r1, "info"));

        // Template resource read
        sub.assert_true(dispatch_noop(s, "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"resources/read\",\"params\":{\"uri\":\"mem://item/scout\"}}", out));
        let ok2, _, r2 = decode_single_resp(srv::frame_at(out, 0), sub);
        sub.assert_true(ok2 && has_sub(r2, "item:scout"));

        // Missing resource -> -32002
        sub.assert_true(dispatch_noop(s, "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"resources/read\",\"params\":{\"uri\":\"mem://missing\"}}", out));
        let ok3, code3, _ = decode_single_resp(srv::frame_at(out, 0), sub);
        sub.assert_false(ok3);
        sub.assert_eq(code3, -32002);

        // Subscriptions
        srv::clear(out);
        sub.assert_false(s.notify_resource_updated("mem://info", out), "not subscribed yet");
        sub.assert_true(dispatch_noop(s, "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"resources/subscribe\",\"params\":{\"uri\":\"mem://info\"}}", out));
        let ok4, _, _ = decode_single_resp(srv::frame_at(out, 0), sub);
        sub.assert_true(ok4);
        srv::clear(out);
        sub.assert_true(s.notify_resource_updated("mem://info", out), "subscribed emits notification");
        sub.assert_eq(srv::frame_count(out), 1);
        sub.assert_true(has_sub(srv::frame_at(out, 0), "notifications/resources/updated"));

        sub.assert_true(dispatch_noop(s, "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"resources/unsubscribe\",\"params\":{\"uri\":\"mem://info\"}}", out));
        srv::clear(out);
        sub.assert_false(s.notify_resource_updated("mem://info", out), "unsubscribed emits nothing");

        // Logging level filtering
        sub.assert_true(dispatch_noop(s, "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"logging/setLevel\",\"params\":{\"level\":\"warning\"}}", out));
        srv::clear(out);
        sub.assert_false(s.send_log_text(ty::LogLevel.Info, "srv", "ignored", out));
        sub.assert_true(s.send_log_text(ty::LogLevel.Error, "srv", "boom", out));
        sub.assert_eq(srv::frame_count(out), 1);

        // Prompts & completions
        sub.assert_true(dispatch_noop(s, "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"prompts/get\",\"params\":{\"name\":\"ask\",\"arguments\":{\"topic\":\"cp\"}}}", out));
        let ok7, _, r7 = decode_single_resp(srv::frame_at(out, 0), sub);
        sub.assert_true(ok7 && has_sub(r7, "\"cp\""));

        sub.assert_true(dispatch_noop(s, "{\"jsonrpc\":\"2.0\",\"id\":8,\"method\":\"prompts/get\",\"params\":{\"name\":\"ask\",\"arguments\":{}}}", out));
        let ok8, code8, _ = decode_single_resp(srv::frame_at(out, 0), sub);
        sub.assert_false(ok8);
        sub.assert_eq(code8, -32602);

        sub.assert_true(dispatch_noop(
            s,
            "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"completion/complete\",\"params\":{\"ref\":{\"type\":\"ref/prompt\",\"name\":\"ask\"},\"argument\":{\"name\":\"topic\",\"value\":\"a\"}}}",
            out,
        ));
        let ok9, _, r9 = decode_single_resp(srv::frame_at(out, 0), sub);
        sub.assert_true(ok9 && has_sub(r9, "alpha2"));
    };

    t.run("Cancellations, StageChain middleware, and NoOpPump") { sub =>
        var s = make_demo_server();
        init_ready(s, "2025-11-25", sub);
        var out = srv::outbox_new();

        var saw_cancel = false;
        let _ = srv::dispatch_frame(
            s,
            "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\",\"params\":{\"requestId\":42,\"reason\":\"timeout\"}}",
            out,
        ) { _ctx, ev =>
            match ev {
                Cancelled c => {
                    saw_cancel = true;
                    sub.assert_true(w::id_eq(c.request_id, w::RpcId.Int { v: 42 }));
                    sub.assert_bytes_eq(c.reason, "timeout");
                },
                _ => {},
            }
        };
        sub.assert_true(saw_cancel);

        // StageChain ShortCircuit and Abort
        var chain = srv::chain_stages(BlockingStage { .. }, srv::NoOpStage {});
        srv::clear(out);
        let ok_sc = srv::dispatch_frame_with_stage(
            s,
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}",
            chain,
            out,
        ) { _ctx, _ev => };
        sub.assert_true(ok_sc);
        let ok_r, code_r, msg_r = decode_single_resp(srv::frame_at(out, 0), sub);
        sub.assert_false(ok_r);
        sub.assert_eq(code_r, -32602);
        sub.assert_bytes_eq(msg_r, "blocked by middleware");
        sub.assert_eq(chain.first.egress_count, 1);

        srv::clear(out);
        let ok_ab = srv::dispatch_frame_with_stage(
            s,
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"logging/setLevel\",\"params\":{\"level\":\"debug\"}}",
            chain,
            out,
        ) { _ctx, _ev => };
        sub.assert_false(ok_ab, "Abort returns false");

        // NoOpPump returns UnsupportedOnTransport, queue_* enqueues server->client requests
        var pump_st = srv::ServerReqStatus.Ok;
        srv::clear(out);
        let _ = srv::dispatch_frame(
            s,
            "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"echo\",\"arguments\":{\"msg\":\"x\"}}}",
            out,
        ) { ctx, _ev =>
            var roots: ty::Root[>..] = [];
            pump_st = ctx.request_roots(roots);
            ctx.reply_text("done");
        };
        sub.assert_true(pump_st == srv::ServerReqStatus.UnsupportedOnTransport);

        srv::clear(out);
        let qid, ok_q = s.queue_roots_request(out);
        sub.assert_true(ok_q && srv::frame_count(out) == 1);
        sub.assert_true(has_sub(srv::frame_at(out, 0), "roots/list"));
        // Feeding response resolves pending server request cleanly
        var resp_frame: u8[>..] = [];
        w::encode_result(resp_frame, qid, "{\"roots\":[]}");
        srv::clear(out);
        sub.assert_true(dispatch_noop(s, resp_frame[..], out));
        sub.assert_eq(srv::frame_count(out), 0);
    };
}

fn main() {
    let runner = lit::new_runner("mcp_server Lifecycle, Dispatch & Features Suite");
    lit::run_case(runner, "1. Lifecycle & Version Negotiation", test_lifecycle_and_negotiation);
    lit::run_case(runner, "2. Pagination & Validation", test_pagination_and_validation);
    lit::run_case(runner, "3. Resources, Prompts, Cancellations & StageChain", test_resources_prompts_cancellations_stage);
    assert(lit::finish(runner));
}
