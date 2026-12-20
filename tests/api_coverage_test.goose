// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Public API coverage suite for the 27 previously uncalled functions and 0-BCE verification.
//
// RUN: goose build -o %t.exe %s
// RUN: %t.exe
// CHECK: ALL_API_COVERAGE_PASSED
import std;
import json;
import crypto from "SorinS/goose-crypto@v0.9.9";
import wing_h1 from "github.com/Lemon4ksan/goose-wing@v0.4.0";
import mcp_http from "..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";

namespace w = mcp_wire;
namespace sc = mcp_schema;
namespace ty = mcp_types;
namespace srv = mcp_server;
namespace cli = mcp_client;
namespace tr = mcp_transport;
namespace http = mcp_http;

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

fn test_types_and_schema_coverage(t: lit::T&) {
    t.run("types constructors and elicitation_action_str") { sub =>
        var tool_schema = sc::object();
        tool_schema.prop_string("q", "Query", true);

        let td, ok_td = ty::make_tool_def("search", "Search index", tool_schema, 101);
        sub.assert_true(ok_td);
        sub.assert_bytes_eq(td.name[..], "search");
        sub.assert_bytes_eq(td.description, "Search index");
        sub.assert_eq(td.handler_id, 101);

        var over_name: u8[>..] = [];
        for _ in 129 { over_name.push('x'); }
        let _, ok_td_bad = ty::make_tool_def(over_name[..], "bad", tool_schema, 1);
        sub.assert_false(ok_td_bad);

        let rd, ok_rd = ty::make_resource_def("mem://blob", "blob", "Binary blob", "application/octet-stream", 102);
        sub.assert_true(ok_rd);
        sub.assert_bytes_eq(rd.uri[..], "mem://blob");
        sub.assert_bytes_eq(rd.name[..], "blob");
        sub.assert_bytes_eq(rd.mime_type, "application/octet-stream");
        sub.assert_eq(rd.handler_id, 102);

        var over_uri: u8[>..] = [];
        for _ in 513 { over_uri.push('u'); }
        let _, ok_rd_bad = ty::make_resource_def(over_uri[..], "bad", "bad", "text/plain", 1);
        sub.assert_false(ok_rd_bad);

        let rtd, ok_rtd = ty::make_resource_template_def(
            "mem://items/{id}",
            "item_tmpl",
            "Templated item",
            "application/json",
            103,
        );
        sub.assert_true(ok_rtd);
        sub.assert_bytes_eq(rtd.uri_template[..], "mem://items/{id}");
        sub.assert_bytes_eq(rtd.name[..], "item_tmpl");
        sub.assert_eq(rtd.handler_id, 103);

        let _, ok_rtd_bad = ty::make_resource_template_def(over_uri[..], "bad", "bad", "text/plain", 1);
        sub.assert_false(ok_rtd_bad);

        var pargs: ty::PromptArg[1] = [ty::PromptArg { .. }; 1];
        let pa, ok_pa = ty::make_prompt_arg("topic", "Prompt topic", true);
        sub.assert_true(ok_pa);
        pargs[0] = pa;

        let pd, ok_pd = ty::make_prompt_def("multi_prompt", "Multi-turn prompt", pargs[..], 104);
        sub.assert_true(ok_pd);
        sub.assert_bytes_eq(pd.name[..], "multi_prompt");
        sub.assert_eq(pd.args.len, 1);
        sub.assert_eq(pd.handler_id, 104);

        var too_many_args: ty::PromptArg[17] = [ty::PromptArg { .. }; 17];
        let _, ok_pd_bad = ty::make_prompt_def("too_many", "Too many args", too_many_args[..], 1);
        sub.assert_false(ok_pd_bad);

        let st_tool, ok_st = ty::make_sampling_tool("calc", "Calculator", tool_schema);
        sub.assert_true(ok_st);
        sub.assert_bytes_eq(st_tool.name[..], "calc");
        sub.assert_bytes_eq(st_tool.description, "Calculator");
        let _, ok_st_bad = ty::make_sampling_tool(over_name[..], "bad", tool_schema);
        sub.assert_false(ok_st_bad);

        sub.assert_bytes_eq(ty::elicitation_action_str(ty::ElicitationAction.Accept), "accept");
        sub.assert_bytes_eq(ty::elicitation_action_str(ty::ElicitationAction.Decline), "decline");
        sub.assert_bytes_eq(ty::elicitation_action_str(ty::ElicitationAction.Cancel), "cancel");

        let ue, ok_ue = ty::url_elicitation("Complete auth", "https://example.com/auth", "elicit-42");
        sub.assert_true(ok_ue);
        match ue {
            Url u => {
                sub.assert_bytes_eq(u.message, "Complete auth");
                sub.assert_bytes_eq(u.url, "https://example.com/auth");
                sub.assert_bytes_eq(u.elicitation_id[..], "elicit-42");
            },
            _ => { sub.assert_true(false, "expected Url elicitation"); },
        }
        let _, ok_ue_bad = ty::url_elicitation("bad", "https://example.com", over_name[..]);
        sub.assert_false(ok_ue_bad);
    };

    t.run("schema::describe and schema::prop") { sub =>
        var child = sc::integer();
        sc::describe(child, "Raw child desc");
        var child_json: u8[>..] = [];
        sc::emit_json(child, child_json);
        sub.assert_true(has_sub(child_json[..], "\"description\":\"Raw child desc\""));

        var obj = sc::object();
        obj.describe("Top-level object");
        obj.prop("count", "Item count", child, true);

        var obj_json: u8[>..] = [];
        sc::emit_json(obj, obj_json);
        sub.assert_true(has_sub(obj_json[..], "\"description\":\"Top-level object\""));
        sub.assert_true(has_sub(obj_json[..], "\"count\":{\"type\":\"integer\",\"description\":\"Item count\"}"));
        sub.assert_true(has_sub(obj_json[..], "\"required\":[\"count\"]"));

        var err_buf: u8[>..] = [];
        sub.assert_true(sc::validate(obj, "{\"count\":7}", err_buf));
        err_buf.clear();
        sub.assert_false(sc::validate(obj, "{}", err_buf));
    };

    t.run("uri_template::has") { sub =>
        let params, ok = srv::match_uri_template("mem://items/{category}/{id}", "mem://items/books/99");
        sub.assert_true(ok);
        sub.assert_true(srv::has(params, "category"));
        sub.assert_true(params.has("id"));
        sub.assert_false(srv::has(params, "missing"));
    };
}

fn test_transport_and_http_coverage(t: lit::T&) {
    t.run("transport::s2c_len and transport::log_stderr") { sub =>
        let bus = tr::new_memory_transport();
        sub.assert_eq(tr::s2c_len(bus), 0);
        sub.assert_true(tr::send_s2c(bus, "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}"));
        sub.assert_eq(tr::s2c_len(bus), 1);

        var frame: u8[>..] = [];
        sub.assert_true(tr::recv_s2c(bus, frame));
        sub.assert_eq(tr::s2c_len(bus), 0);

        tr::log_stderr("[api_coverage_test] log_stderr ok\n");
    };

    t.run("http::push_replay_event_with_id") { sub =>
        var store = http::new_session_store();
        let slot, ok_s = http::create_session(store, "2025-11-25", 100);
        sub.assert_true(ok_s);

        let req_view = wing_h1::RequestView { .. };
        sub.assert_eq(req_view.body.len, 0);

        sub.assert_true(http::push_replay_event_with_id(store, slot, "custom-1", "message", "{\"n\":1}"));
        sub.assert_true(http::push_replay_event_with_id(store, slot, "custom-2", "notice", "{\"n\":2}"));
        sub.assert_false(http::push_replay_event_with_id(store, -1, "bad", "message", "{}"));

        var count:     i64      = 0;
        var seen_ev:   u8[..64] = [];
        var seen_data: u8[..64] = [];
        let rst = http::replay_after(store, slot, "custom-1") { ev =>
            count += 1;
            seen_ev.clear();
            seen_ev.append(ev.event);
            seen_data.clear();
            seen_data.append(ev.data);
        };
        sub.assert_true(rst == http::ReplayStatus.Ok);
        sub.assert_eq(count, 1);
        sub.assert_bytes_eq(seen_ev[..], "notice");
        sub.assert_bytes_eq(seen_data[..], "{\"n\":2}");
    };
}

struct CoverageIds {
    json_tool_id: i32 = -1,
    img_tool_id:  i32 = -1,
    aud_tool_id:  i32 = -1,
    emb_tool_id:  i32 = -1,
    def_tool_id:  i32 = -1,
    blob_res_id:  i32 = -1,
    tmpl_res_id:  i32 = -1,
    prompt_id:    i32 = -1,
    comp_id:      i32 = -1,
}

fn dispatch_coverage_event<Pump>(ctx: srv::RequestCtx<Pump>&, ev: srv::ServerEvent, ids: CoverageIds) {
    match ev {
        ToolCall call => {
            if call.handler_id == ids.json_tool_id {
                ctx.reply_json("{\"status\":\"ok\",\"count\":3}");
            } else if call.handler_id == ids.img_tool_id {
                ctx.reply_image_bytes("PNG", "image/png");
            } else if call.handler_id == ids.aud_tool_id {
                ctx.reply_audio_bytes("WAV", "audio/wav");
            } else if call.handler_id == ids.emb_tool_id {
                ctx.reply_resource_blob("mem://embedded", "application/octet-stream", "AQID");
            } else if call.handler_id == ids.def_tool_id {
                ctx.reply_text("def_tool_ok");
            }
        },
        ResourceRead req => {
            if req.handler_id == ids.blob_res_id {
                ctx.reply_resource_blob(req.uri, "application/octet-stream", "AQID");
            }
        },
        PromptGet pr => {
            if pr.handler_id == ids.prompt_id {
                var msgs: ty::PromptMessage[2] = [ty::PromptMessage { .. }; 2];
                msgs[0] = ty::PromptMessage {
                    role:    ty::Role.User,
                    content: ty::text_block("Hello"),
                };
                msgs[1] = ty::PromptMessage {
                    role:    ty::Role.Assistant,
                    content: ty::text_block("Hi there"),
                };
                ctx.reply_prompt("Two-turn prompt", msgs[..]);
            }
        },
        Complete comp => {
            if comp.handler_id == ids.comp_id {
                var cr = ty::CompletionResult {
                    has_total: true,
                    total:     5,
                    has_more:  true,
                    ..
                };
                cr.values.push("alpha");
                cr.values.push("beta");
                ctx.reply_completion_result(cr);
            }
        },
        _ => {},
    }
}

fn pump_all(
    cli_ob: cli::Outbox&,
    bus:    tr::MemoryTransport,
    s:      srv::Server&,
    ids:    CoverageIds,
    c:      cli::Client&,
) -> i64 {
    let n = cli::outbox_count(cli_ob);
    for i in n {
        let _ = tr::send_c2s(bus, cli::outbox_frame(cli_ob, i));
    }
    cli::outbox_clear(cli_ob);

    let _ = tr::serve_memory_all(s, bus) { ctx, ev =>
        dispatch_coverage_event(ctx, ev, ids);
    };

    var count: i64     = 0;
    var s2c:   u8[>..] = [];
    while tr::recv_s2c(bus, s2c) {
        let _ = cli::feed_frame(c, s2c[..], cli_ob) { _ev => };
        count += 1;
    }
    return count;
}

fn test_server_and_client_coverage(t: lit::T&) {
    t.run("server add_resource_ex, reply_* helpers, and client functions") { sub =>
        var cfg = srv::ServerConfig { name: "cov-srv", version: "1.0.0", .. };
        var s = srv::new_server(cfg);
        var ids = CoverageIds { .. };

        let empty_obj = sc::object();
        ids.json_tool_id = s.add_tool("json_tool", "Return JSON text", empty_obj);
        ids.img_tool_id = s.add_tool("img_tool", "Return PNG bytes", empty_obj);
        ids.aud_tool_id = s.add_tool("aud_tool", "Return WAV bytes", empty_obj);
        ids.emb_tool_id = s.add_tool("emb_tool", "Return embedded blob", empty_obj);

        let td, ok_td = ty::make_tool_def("def_tool", "Tool from make_tool_def", empty_obj, 0);
        sub.assert_true(ok_td);
        ids.def_tool_id = s.add_tool_ex(td);
        sub.assert_true(ids.def_tool_id > 0);

        let rd, ok_rd = ty::make_resource_def(
            "mem://blob",
            "blob",
            "Binary resource",
            "application/octet-stream",
            0,
        );
        sub.assert_true(ok_rd);
        ids.blob_res_id = s.add_resource_ex(rd);
        sub.assert_true(ids.blob_res_id > 0);

        ids.tmpl_res_id = s.add_resource_template("mem://items/{id}", "item", "Item", "application/json");

        var pargs: ty::PromptArg[1] = [ty::PromptArg { .. }; 1];
        let pa, _ = ty::make_prompt_arg("topic", "Topic", false);
        pargs[0] = pa;
        ids.prompt_id = s.add_prompt("multi_prompt", "Multi-turn prompt", pargs[..]);

        let cref, _ = ty::prompt_completion_ref("multi_prompt");
        ids.comp_id = s.add_completion(cref);

        let bus = tr::new_memory_transport();
        var ccfg = cli::ClientConfig {
            name:             "cov-cli",
            version:          "1.0.0",
            protocol_version: ty::ProtocolVersion.V2025_06_18,
            ..
        };
        var c = cli::new_client_with_config(ccfg);
        sub.assert_true(cli::client_negotiated_version(c) == ty::ProtocolVersion.V2025_06_18);

        var ob = cli::new_outbox();
        let _, ok_init = cli::build_initialize(c, ob);
        sub.assert_true(ok_init);
        sub.assert_eq(pump_all(ob, bus, s, ids, c), 1);
        sub.assert_true(cli::client_is_ready(c));
        sub.assert_true(cli::client_negotiated_version(c) == ty::ProtocolVersion.V2025_06_18);

        // Flush notifications/initialized
        sub.assert_eq(pump_all(ob, bus, s, ids, c), 0);

        // outbox_push directly
        var raw_ob = cli::new_outbox();
        cli::outbox_push(raw_ob, "{\"jsonrpc\":\"2.0\",\"method\":\"ping\"}");
        sub.assert_eq(cli::outbox_count(raw_ob), 1);
        sub.assert_bytes_eq(cli::outbox_frame(raw_ob, 0), "{\"jsonrpc\":\"2.0\",\"method\":\"ping\"}");

        // build_list_resource_templates + roundtrip
        let _, ok_lrt = cli::build_list_resource_templates(c, ob, "");
        sub.assert_true(ok_lrt);
        sub.assert_true(has_sub(cli::outbox_frame(ob, 0), "\"resources/templates/list\""));
        sub.assert_eq(pump_all(ob, bus, s, ids, c), 1);

        // cancel_pending + build_cancelled
        let pend_id, ok_p = cli::build_ping(c, ob);
        sub.assert_true(ok_p);
        sub.assert_eq(cli::client_pending_count(c), 1);
        sub.assert_true(cli::cancel_pending(c, pend_id));
        sub.assert_eq(cli::client_pending_count(c), 0);
        sub.assert_false(cli::cancel_pending(c, pend_id));
        cli::outbox_clear(ob);

        sub.assert_true(cli::build_cancelled(c, ob, pend_id, "client_timeout"));
        let cancel_frame = cli::outbox_frame(ob, 0);
        sub.assert_true(has_sub(cancel_frame, "\"notifications/cancelled\""));
        sub.assert_true(has_sub(cancel_frame, "\"client_timeout\""));
        sub.assert_false(cli::build_cancelled(c, ob, w::RpcId.None, "missing_id"));
        cli::outbox_clear(ob);

        // Direct dispatch_frame verification for all 6 server/result reply_* helpers
        var srv_out = srv::outbox_new();
        var frame: u8[>..] = [];

        w::encode_request(frame, w::RpcId.Int { v: 10 }, "tools/call", "{\"name\":\"json_tool\",\"arguments\":{}}");
        sub.assert_true(srv::dispatch_frame(s, frame[..], srv_out) { ctx, ev => dispatch_coverage_event(ctx, ev, ids); });
        sub.assert_true(has_sub(srv::frame_at(srv_out, 0), "{\\\"status\\\":\\\"ok\\\",\\\"count\\\":3}"));

        frame.clear();
        srv::clear(srv_out);
        w::encode_request(frame, w::RpcId.Int { v: 11 }, "tools/call", "{\"name\":\"img_tool\",\"arguments\":{}}");
        sub.assert_true(srv::dispatch_frame(s, frame[..], srv_out) { ctx, ev => dispatch_coverage_event(ctx, ev, ids); });
        sub.assert_true(has_sub(srv::frame_at(srv_out, 0), "\"type\":\"image\""));
        sub.assert_true(has_sub(srv::frame_at(srv_out, 0), "\"data\":\"UE5H\""));

        frame.clear();
        srv::clear(srv_out);
        w::encode_request(frame, w::RpcId.Int { v: 12 }, "tools/call", "{\"name\":\"aud_tool\",\"arguments\":{}}");
        sub.assert_true(srv::dispatch_frame(s, frame[..], srv_out) { ctx, ev => dispatch_coverage_event(ctx, ev, ids); });
        sub.assert_true(has_sub(srv::frame_at(srv_out, 0), "\"type\":\"audio\""));
        sub.assert_true(has_sub(srv::frame_at(srv_out, 0), "\"data\":\"V0FW\""));

        frame.clear();
        srv::clear(srv_out);
        w::encode_request(frame, w::RpcId.Int { v: 13 }, "tools/call", "{\"name\":\"emb_tool\",\"arguments\":{}}");
        sub.assert_true(srv::dispatch_frame(s, frame[..], srv_out) { ctx, ev => dispatch_coverage_event(ctx, ev, ids); });
        sub.assert_true(has_sub(srv::frame_at(srv_out, 0), "\"blob\":\"AQID\""));

        frame.clear();
        srv::clear(srv_out);
        w::encode_request(frame, w::RpcId.Int { v: 14 }, "tools/call", "{\"name\":\"def_tool\",\"arguments\":{}}");
        sub.assert_true(srv::dispatch_frame(s, frame[..], srv_out) { ctx, ev => dispatch_coverage_event(ctx, ev, ids); });
        sub.assert_true(has_sub(srv::frame_at(srv_out, 0), "def_tool_ok"));

        frame.clear();
        srv::clear(srv_out);
        w::encode_request(frame, w::RpcId.Int { v: 15 }, "resources/read", "{\"uri\":\"mem://blob\"}");
        sub.assert_true(srv::dispatch_frame(s, frame[..], srv_out) { ctx, ev => dispatch_coverage_event(ctx, ev, ids); });
        sub.assert_true(has_sub(srv::frame_at(srv_out, 0), "\"blob\":\"AQID\""));
        sub.assert_true(has_sub(srv::frame_at(srv_out, 0), "\"mimeType\":\"application/octet-stream\""));

        frame.clear();
        srv::clear(srv_out);
        w::encode_request(frame, w::RpcId.Int { v: 16 }, "prompts/get", "{\"name\":\"multi_prompt\"}");
        sub.assert_true(srv::dispatch_frame(s, frame[..], srv_out) { ctx, ev => dispatch_coverage_event(ctx, ev, ids); });
        sub.assert_true(has_sub(srv::frame_at(srv_out, 0), "\"description\":\"Two-turn prompt\""));
        sub.assert_true(has_sub(srv::frame_at(srv_out, 0), "Hi there"));

        frame.clear();
        srv::clear(srv_out);
        w::encode_request(
            frame,
            w::RpcId.Int { v: 17 },
            "completion/complete",
            "{\"ref\":{\"type\":\"ref/prompt\",\"name\":\"multi_prompt\"},\"argument\":{\"name\":\"topic\",\"value\":\"a\"}}",
        );
        sub.assert_true(srv::dispatch_frame(s, frame[..], srv_out) { ctx, ev => dispatch_coverage_event(ctx, ev, ids); });
        sub.assert_true(has_sub(srv::frame_at(srv_out, 0), "\"values\":[\"alpha\",\"beta\"]"));
        sub.assert_true(has_sub(srv::frame_at(srv_out, 0), "\"total\":5"));
        sub.assert_true(has_sub(srv::frame_at(srv_out, 0), "\"hasMore\":true"));

        // client_close clears pending calls and transitions to Closed
        let _, ok_p2 = cli::build_ping(c, ob);
        sub.assert_true(ok_p2);
        sub.assert_eq(cli::client_pending_count(c), 1);
        cli::client_close(c);
        sub.assert_true(cli::client_state(c) == ty::ClientLifecycleState.Closed);
        sub.assert_eq(cli::client_pending_count(c), 0);
        sub.assert_false(cli::build_cancelled(c, ob, w::RpcId.Int { v: 1 }, "closed"));
    };
}

fn prepare_compaction_tasks(reg: srv::TaskRegistry&, surv_id: u8[..64]&) -> bool {
    var big: u8[>..] = [];
    for _ in 2048 { big.push('A'); }
    for _ in 140 {
        let rec, ok_c = srv::create_task(reg, 1000, true, 100);
        guard ok_c else { return false; }
        guard srv::complete_task(reg, rec.task_id[..], big[..], false, "done", 200) else { return false; }
    }
    let survivor, ok_surv = srv::create_task(reg, 60000, true, 500);
    guard ok_surv else { return false; }
    guard srv::complete_task(reg, survivor.task_id[..], "{\"keep\":1}", false, "kept", 600) else { return false; }
    surv_id.clear();
    surv_id.append(survivor.task_id[..]);
    return true;
}

fn test_tasks_arena_compaction(t: lit::T&) {
    t.run("compact_tasks_arena below and above threshold") { sub =>
        var reg = srv::new_task_registry(5000, 100);
        srv::compact_tasks_arena();

        var surv_id: u8[..64] = [];
        sub.assert_true(prepare_compaction_tasks(reg, surv_id));

        // At now_ms = 2000, the 140 tasks with ttl_ms=1000 expire, creating > 262144 dead_bytes.
        let evicted = srv::prune_expired_tasks(reg, 2000);
        sub.assert_eq(evicted, 140);
        srv::compact_tasks_arena();

        let res_slice, rec_after, ok_after = srv::get_task_result(reg, surv_id[..], 2100);
        sub.assert_true(ok_after && rec_after.status == ty::TaskStatus.Completed);
        sub.assert_bytes_eq(res_slice, "{\"keep\":1}");
    };
}

fn main() {
    var runner = lit::new_runner("mcp Public API Coverage Suite", lit::Verbosity.Verbose);

    lit::run_case(runner, "1. Types, Schema, and URI Template Coverage", test_types_and_schema_coverage);
    lit::run_case(runner, "2. Transport and HTTP Session Coverage", test_transport_and_http_coverage);
    lit::run_case(runner, "3. Server Results and Client API Coverage", test_server_and_client_coverage);
    lit::run_case(runner, "4. Tasks Arena Compaction Coverage", test_tasks_arena_compaction);

    let ok = lit::finish(runner);
    assert(ok);
    print("ALL_API_COVERAGE_PASSED\n");
}
