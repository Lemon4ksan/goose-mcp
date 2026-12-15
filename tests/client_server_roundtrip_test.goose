// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// End-to-end Client <-> Server roundtrip tests over MemoryTransport across all MCP revisions.
//
// RUN: goose build -o %t.exe %s
// RUN: %t.exe
import std;
import json;
import mcp from "..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";

namespace wire = mcp_wire;
namespace schema = mcp_schema;
namespace types = mcp_types;
namespace server = mcp_server;
namespace client = mcp_client;
namespace transport = mcp_transport;

struct DemoAppState {
    initialized_count:   i64      = 0,
    last_cancelled_id:   i64      = 0,
    cancelled_count:     i64      = 0,
    task_cancel_count:   i64      = 0,
    last_cancelled_task: u8[..64] = [],
    roots_seen:          i64      = 0,
}

struct ToolIds {
    echo_id:       i32 = -1,
    structured_id: i32 = -1,
    long_task_id:  i32 = -1,
    res_static_id: i32 = -1,
    res_tmpl_id:   i32 = -1,
    prompt_id:     i32 = -1,
    comp_id:       i32 = -1,
}

fn build_demo_server(cfg: server::ServerConfig) -> server::Server, ToolIds {
    var srv = server::new_server(cfg);
    var ids = ToolIds { .. };

    var echo_s = schema::object();
    echo_s.prop_string("msg", "Message to echo", true);
    ids.echo_id = srv.add_tool("echo", "Echo a message", echo_s);

    var in_s = schema::object();
    in_s.prop_int("x", "Input integer", true);
    var out_s = schema::object();
    out_s.prop_int("doubled", "Doubled value", true);
    var ann = types::ToolAnnotations {
        title:              "Doubler",
        has_read_only_hint: true,
        read_only_hint:     true,
        ..
    };
    let tdef, ok_t = types::make_tool_def_ex(
        "double",
        "Double Integer",
        "Doubles an integer",
        in_s,
        true,
        out_s,
        true,
        ann,
        types::TaskSupport.Optional,
        0,
    );
    if ok_t {
        ids.structured_id = srv.add_tool_ex(tdef);
    }

    var task_s = schema::object();
    task_s.prop_string("job", "Job name", true);
    let task_def, ok_td = types::make_tool_def_ex(
        "deferred_job",
        "Deferred Job",
        "Starts a deferred task",
        task_s,
        false,
        schema::Schema { .. },
        false,
        types::ToolAnnotations { .. },
        types::TaskSupport.Required,
        0,
    );
    if ok_td {
        ids.long_task_id = srv.add_tool_ex(task_def);
    }

    ids.res_static_id = srv.add_resource("mem://info", "info", "Static info", "text/plain");
    ids.res_tmpl_id = srv.add_resource_template(
        "mem://items/{category}/{id}",
        "item",
        "Dynamic item",
        "application/json",
    );

    var pargs: types::PromptArg[1] = [types::PromptArg { .. }; 1];
    let pa, _ = types::make_prompt_arg("topic", "Topic name", true);
    pargs[0] = pa;
    ids.prompt_id = srv.add_prompt("summarize", "Summarize topic", pargs[..]);

    let cref, _ = types::prompt_completion_ref("summarize");
    ids.comp_id = srv.add_completion(cref);
    return srv, ids;
}

fn handle_server_event<Pump>(
    ctx: server::RequestCtx<Pump>&,
    ev:  server::ServerEvent,
    ids: ToolIds,
    st:  DemoAppState&,
) {
    match ev {
        Initialized => { st.initialized_count += 1; },
        Cancelled c => {
            st.cancelled_count += 1;
            match c.request_id {
                Int n => { st.last_cancelled_id = n.v; },
                _ => {},
            }
        },
        TaskCancel tc => {
            st.task_cancel_count += 1;
            st.last_cancelled_task.clear();
            st.last_cancelled_task.append(tc.task_id[..]);
        },
        ToolCall call => {
            if call.handler_id == ids.echo_id {
                let msg, ok = call.args.get_string("msg");
                if !ok { ctx.reply_error("missing msg"); } else { ctx.reply_text(msg); }
                return;
            }
            if call.handler_id == ids.structured_id {
                let x, ok = call.args.get_int("x");
                if !ok {
                    ctx.reply_error("missing x");
                    return;
                }
                var jbuf: u8[>..] = [];
                jbuf.append("{\"doubled\":");
                json::format_int(jbuf, x * 2);
                jbuf.push('}');
                ctx.reply_structured(jbuf[..]);
                return;
            }
            if call.handler_id == ids.long_task_id {
                ctx.reply_task_created("working on job");
                return;
            }
        },
        ResourceRead req => {
            if req.handler_id == ids.res_static_id {
                ctx.reply_resource_text(req.uri, "text/plain", "hello-resource");
                return;
            }
            if req.handler_id == ids.res_tmpl_id {
                let cat, _ = req.params.get("category");
                let item_id, _ = req.params.get("id");
                var jbuf: u8[>..] = [];
                jbuf.append("{\"cat\":");
                json::format_string(jbuf, cat);
                jbuf.append(",\"id\":");
                json::format_string(jbuf, item_id);
                jbuf.push('}');
                ctx.reply_resource_text(req.uri, "application/json", jbuf[..]);
                return;
            }
        },
        PromptGet pr => {
            if pr.handler_id == ids.prompt_id {
                let topic, _ = pr.args.get_string("topic");
                ctx.reply_prompt_message(types::Role.User, topic);
                return;
            }
        },
        Complete comp => {
            if comp.handler_id == ids.comp_id {
                var vals: const u8[:][2] = ["tf2-demos", "tf2-ticks"];
                ctx.reply_completion(vals[..], true, 2, false);
                return;
            }
        },
    }
}

fn flush_client_to_transport(out: client::Outbox&, tr: transport::MemoryTransport) {
    let n = client::outbox_count(out);
    for i in n {
        let _ = transport::send_c2s(tr, client::outbox_frame(out, i));
    }
    client::outbox_clear(out);
}

fn pump_roundtrip<F: fn(client::ClientEvent)>(
    cli:   client::Client&,
    c_out: client::Outbox&,
    srv:   server::Server&,
    tr:    transport::MemoryTransport,
    ids:   ToolIds,
    st:    DemoAppState&,
) -> i64 {
    flush_client_to_transport(c_out, tr);
    let _ = transport::serve_memory_all(srv, tr) { ctx, ev =>
        handle_server_event(ctx, ev, ids, st);
    };
    var received:  i64     = 0;
    var s2c_frame: u8[>..] = [];
    while transport::recv_s2c(tr, s2c_frame) {
        let _ = client::feed_frame(cli, s2c_frame[..], c_out) { ev =>
            F(ev);
        };
        received += 1;
    }
    return received;
}

fn verify_revision_roundtrip(t: lit::T&, ver: types::ProtocolVersion) {
    let ver_str = types::protocol_version_str(ver);
    t.run(ver_str) { sub =>
        let tr = transport::new_memory_transport();
        let scfg = server::ServerConfig {
            name:         "roundtrip-srv",
            version:      "1.0.0",
            instructions: "Use echo",
            ..
        };
        var srv, ids = build_demo_server(scfg);
        var st = DemoAppState { .. };
        let ccfg = client::ClientConfig {
            name:             "roundtrip-cli",
            version:          "1.0.0",
            protocol_version: ver,
            capabilities: types::ClientCapabilities {
                roots:       types::RootsCapability { enabled: true, list_changed: true },
                sampling:    types::SamplingCapability { enabled: true, tools: true, context: true },
                elicitation: types::ElicitationCapability { enabled: true, form: true, url: true },
                tasks:       types::TasksCapability { enabled: true, list: true, cancel: true, .. },
            },
            ..
        };
        var cli = client::new_client_with_config(ccfg);
        var c_out = client::new_outbox();

        // 1. Initialize handshake
        let init_id, ok_init = client::build_initialize(cli, c_out);
        sub.assert_true(ok_init);
        sub.assert_true(client::client_state(cli) == types::ClientLifecycleState.Initializing);

        var init_seen = false;
        let _ = pump_roundtrip(cli, c_out, srv, tr, ids, st) { ev =>
            match ev {
                InitializeOk io => {
                    sub.assert_true(wire::id_eq(io.id, init_id));
                    sub.assert_true(io.result.protocol_version == ver);
                    sub.assert_bytes_eq(io.result.server_info.name, "roundtrip-srv");
                    sub.assert_bytes_eq(io.result.instructions, "Use echo");
                    init_seen = true;
                },
                _ => { sub.assert_true(false, "unexpected event during initialize"); },
            }
        };
        sub.assert_true(init_seen);
        sub.assert_true(client::client_is_ready(cli));
        sub.assert_true(client::build_initialized_notification(cli, c_out));
        let _ = pump_roundtrip(cli, c_out, srv, tr, ids, st) { _ => {} };
        sub.assert_eq(st.initialized_count, 1);

        // 2. tools/list + tools/call (text & structured)
        let lt_id, ok_lt = client::build_list_tools(cli, c_out);
        let ct_id, ok_ct = client::build_call_tool(cli, c_out, "echo", "{\"msg\":\"ping-echo\"}");
        let st_id, ok_st = client::build_call_tool(cli, c_out, "double", "{\"x\":21}");
        sub.assert_true(ok_lt && ok_ct && ok_st);

        var got_lt = false;
        var got_ct = false;
        var got_st = false;
        let _ = pump_roundtrip(cli, c_out, srv, tr, ids, st) { ev =>
            match ev {
                ListToolsOk lt => {
                    sub.assert_true(wire::id_eq(lt.res.id, lt_id));
                    sub.assert_eq(lt.res.tools.len, 3);
                    sub.assert_bytes_eq(lt.res.tools[0].name[..], "echo");
                    got_lt = true;
                },
                CallToolOk ct => {
                    if wire::id_eq(ct.res.id, ct_id) {
                        sub.assert_eq(ct.res.result.content.len, 1);
                        match ct.res.result.content[0] {
                            Text tb => { sub.assert_bytes_eq(tb.text.text, "ping-echo"); },
                            _ => { sub.assert_true(false, "expected text block"); },
                        }
                        got_ct = true;
                    } else if wire::id_eq(ct.res.id, st_id) {
                        if types::supports_structured_output(ver) {
                            sub.assert_true(ct.res.result.has_structured_content);
                            sub.assert_bytes_eq(ct.res.result.structured_content, "{\"doubled\":42}");
                        } else {
                            sub.assert_false(ct.res.result.has_structured_content);
                        }
                        got_st = true;
                    }
                },
                _ => { sub.assert_true(false, "unexpected tool event"); },
            }
        };
        sub.assert_true(got_lt && got_ct && got_st);

        // 3. Resources, templates, prompts, completions, logging
        let lr_id, _ = client::build_list_resources(cli, c_out);
        let rr_id, _ = client::build_read_resource(cli, c_out, "mem://items/tf2/99");
        let lp_id, _ = client::build_list_prompts(cli, c_out);
        let gp_id, _ = client::build_get_prompt(cli, c_out, "summarize", "{\"topic\":\"ubers\"}");
        let cref, _ = types::prompt_completion_ref("summarize");
        let cp_id, _ = client::build_complete(cli, c_out, cref, "topic", "tf2");
        let lg_id, _ = client::build_set_log_level(cli, c_out, types::LogLevel.Warning);

        var got_lr = false;
        var got_rr = false;
        var got_lp = false;
        var got_gp = false;
        var got_cp = false;
        var got_lg = false;
        let _ = pump_roundtrip(cli, c_out, srv, tr, ids, st) { ev =>
            match ev {
                ListResourcesOk r => { sub.assert_true(wire::id_eq(r.res.id, lr_id)); got_lr = r.res.resources.len == 1; },
                ReadResourceOk r => {
                    sub.assert_true(wire::id_eq(r.res.id, rr_id));
                    sub.assert_eq(r.res.contents.len, 1);
                    match r.res.contents[0].body {
                        Text tb => { sub.assert_bytes_eq(tb.text, "{\"cat\":\"tf2\",\"id\":\"99\"}"); },
                        _ => { sub.assert_true(false, "expected text resource"); },
                    }
                    got_rr = true;
                },
                ListPromptsOk r => { sub.assert_true(wire::id_eq(r.res.id, lp_id)); got_lp = r.res.prompts.len == 1; },
                GetPromptOk r => { sub.assert_true(wire::id_eq(r.res.id, gp_id)); got_gp = r.res.messages.len == 1; },
                CompleteOk r => {
                    sub.assert_true(wire::id_eq(r.res.id, cp_id));
                    sub.assert_eq(r.res.completion.values.len, 2);
                    got_cp = true;
                },
                SetLogLevelOk sid => { sub.assert_true(wire::id_eq(sid.id, lg_id)); got_lg = true; },
                _ => {},
            }
        };
        sub.assert_true(got_lr && got_rr && got_lp && got_gp && got_cp && got_lg);
        sub.assert_eq(client::client_pending_count(cli), 0);

        transport::release_memory_transport(tr);
    };
}

fn test_all_protocol_revisions(t: lit::T&) {
    verify_revision_roundtrip(t, types::ProtocolVersion.V2024_11_05);
    verify_revision_roundtrip(t, types::ProtocolVersion.V2025_03_26);
    verify_revision_roundtrip(t, types::ProtocolVersion.V2025_06_18);
    verify_revision_roundtrip(t, types::ProtocolVersion.V2025_11_25);
}

fn test_stateless_and_batching(t: lit::T&) {
    t.run("Stateless mode (2026-07-28) executes operational calls without initialize") { sub =>
        let tr = transport::new_memory_transport();
        var srv, ids = build_demo_server(server::ServerConfig { stateless: true, .. });
        var st = DemoAppState { .. };
        var cli = client::new_client_with_config(client::ClientConfig {
            stateless:        true,
            protocol_version: types::ProtocolVersion.V2026_07_28_Stateless,
            ..
        });
        var c_out = client::new_outbox();

        let cid, ok = client::build_call_tool(cli, c_out, "echo", "{\"msg\":\"stateless-ok\"}");
        sub.assert_true(ok);
        var saw = false;
        let _ = pump_roundtrip(cli, c_out, srv, tr, ids, st) { ev =>
            match ev {
                CallToolOk ct => {
                    sub.assert_true(wire::id_eq(ct.res.id, cid));
                    saw = true;
                },
                _ => { sub.assert_true(false, "expected CallToolOk"); },
            }
        };
        sub.assert_true(saw);
        transport::release_memory_transport(tr);
    };

    t.run("Batching allowed on 2025-03-26 and rejected on 2025-06-18") { sub =>
        let tr = transport::new_memory_transport();
        var srv, ids = build_demo_server(server::ServerConfig { .. });
        var st = DemoAppState { .. };
        var cli = client::new_client_with_config(client::ClientConfig {
            protocol_version: types::ProtocolVersion.V2025_03_26,
            ..
        });
        var c_out = client::new_outbox();

        let _, _ = client::build_initialize(cli, c_out);
        let _ = pump_roundtrip(cli, c_out, srv, tr, ids, st) { _ => {} };
        let _ = client::build_initialized_notification(cli, c_out);
        let _ = pump_roundtrip(cli, c_out, srv, tr, ids, st) { _ => {} };

        var batch_src = client::new_outbox();
        let pid, _ = client::build_ping(cli, batch_src);
        let tid, _ = client::build_list_tools(cli, batch_src);
        let _ = client::build_progress(cli, batch_src, types::ProgressToken.Int { val: 7 }, 0.5, true, 1.0, "half");
        sub.assert_true(client::build_batch(cli, batch_src, c_out));

        var got_pong = false;
        var got_tools = false;
        let _ = pump_roundtrip(cli, c_out, srv, tr, ids, st) { ev =>
            match ev {
                Pong p => { sub.assert_true(wire::id_eq(p.id, pid)); got_pong = true; },
                ListToolsOk lt => { sub.assert_true(wire::id_eq(lt.res.id, tid)); got_tools = true; },
                _ => { sub.assert_true(false, "unexpected batch item response"); },
            }
        };
        sub.assert_true(got_pong && got_tools);
        transport::release_memory_transport(tr);

        // Now verify 2025-06-18 rejects batching on both client and server.
        let tr2 = transport::new_memory_transport();
        var srv2, ids2 = build_demo_server(server::ServerConfig { .. });
        var st2 = DemoAppState { .. };
        var cli2 = client::new_client_with_config(client::ClientConfig {
            protocol_version: types::ProtocolVersion.V2025_06_18,
            ..
        });
        var c_out2 = client::new_outbox();
        let _, _ = client::build_initialize(cli2, c_out2);
        let _ = pump_roundtrip(cli2, c_out2, srv2, tr2, ids2, st2) { _ => {} };
        let _ = client::build_initialized_notification(cli2, c_out2);
        let _ = pump_roundtrip(cli2, c_out2, srv2, tr2, ids2, st2) { _ => {} };

        var bsrc2 = client::new_outbox();
        let _, _ = client::build_ping(cli2, bsrc2);
        sub.assert_false(client::build_batch(cli2, bsrc2, c_out2));

        let _ = transport::send_c2s(tr2, "[{\"jsonrpc\":\"2.0\",\"id\":99,\"method\":\"ping\"}]");
        let _ = transport::serve_memory_all(srv2, tr2) { ctx, ev => handle_server_event(ctx, ev, ids2, st2); };
        var resp: u8[>..] = [];
        sub.assert_true(transport::recv_s2c(tr2, resp));
        var got_err = false;
        let _ = client::feed_frame(cli2, resp[..], c_out2) { ev =>
            match ev {
                RpcError e => { sub.assert_eq(e.err.code, -32600); got_err = true; },
                _ => {},
            }
        };
        sub.assert_true(got_err);
        transport::release_memory_transport(tr2);
    };
}

fn test_tasks_subscriptions_and_notifications(t: lit::T&) {
    t.run("2025-11-25 Tasks lifecycle, notifications, and cancellation") { sub =>
        let tr = transport::new_memory_transport();
        var srv, ids = build_demo_server(server::ServerConfig { .. });
        var st = DemoAppState { .. };
        var cli = client::new_client("task-cli", "1.0.0");
        var c_out = client::new_outbox();

        let _, _ = client::build_initialize(cli, c_out);
        let _ = pump_roundtrip(cli, c_out, srv, tr, ids, st) { _ => {} };
        let _ = client::build_initialized_notification(cli, c_out);
        let _ = pump_roundtrip(cli, c_out, srv, tr, ids, st) { _ => {} };

        // Start deferred task via tools/call + task metadata
        let tp = types::TaskParams { has_ttl: true, ttl_ms: 60000 };
        let ct_id, ok_ct = client::build_call_tool_task(cli, c_out, "deferred_job", "{\"job\":\"dem\"}", tp);
        sub.assert_true(ok_ct);

        var created_tid: u8[..64] = [];
        let _ = pump_roundtrip(cli, c_out, srv, tr, ids, st) { ev =>
            match ev {
                TaskCreated tc => {
                    sub.assert_true(wire::id_eq(tc.id, ct_id));
                    sub.assert_true(tc.task.status == types::TaskStatus.Working);
                    created_tid = tc.task.task_id;
                },
                _ => { sub.assert_true(false, "expected TaskCreated"); },
            }
        };
        sub.assert_true(created_tid.len > 0);

        // Complete task on server and push status notification
        let ok_comp = server::complete_task(
            srv.tasks,
            created_tid[..],
            "{\"content\":[{\"type\":\"text\",\"text\":\"job-done\"}],\"isError\":false}",
            false,
            "finished",
            100,
        );
        sub.assert_true(ok_comp);
        let rec, ok_rec = server::get_task(srv.tasks, created_tid[..], 100);
        sub.assert_true(ok_rec);

        var s_out = server::outbox_new();
        srv.notify_task_status(rec, s_out);
        let _ = srv.send_log_text(types::LogLevel.Error, "worker", "task finished", s_out);
        srv.send_progress(types::ProgressToken.Int { val: 1 }, 100.0, true, 100.0, "100%", s_out);
        for i in server::frame_count(s_out) {
            let _ = transport::send_s2c(tr, server::frame_at(s_out, i));
        }

        var saw_status = false;
        var saw_log = false;
        var saw_prog = false;
        var fbuf: u8[>..] = [];
        while transport::recv_s2c(tr, fbuf) {
            let _ = client::feed_frame(cli, fbuf[..], c_out) { ev =>
                match ev {
                    TaskStatus ts => {
                        sub.assert_true(ts.task.status == types::TaskStatus.Completed);
                        saw_status = true;
                    },
                    LogMessage lm => {
                        sub.assert_true(lm.notif.level == types::LogLevel.Error);
                        saw_log = true;
                    },
                    Progress pr => {
                        sub.assert_true(pr.notif.has_total);
                        saw_prog = true;
                    },
                    _ => {},
                }
            };
        }
        sub.assert_true(saw_status && saw_log && saw_prog);

        // Query tasks/list, tasks/get, tasks/result
        let _, _ = client::build_list_tasks(cli, c_out);
        let _, _ = client::build_get_task(cli, c_out, created_tid[..]);
        let _, _ = client::build_task_result(cli, c_out, created_tid[..]);
        var got_list = false;
        var got_get = false;
        var got_res = false;
        let _ = pump_roundtrip(cli, c_out, srv, tr, ids, st) { ev =>
            match ev {
                ListTasksOk lt => { got_list = lt.res.tasks.len == 1; },
                GetTaskOk gt => { got_get = gt.task.status == types::TaskStatus.Completed; },
                TaskResultOk tr_ev => { got_res = tr_ev.res.has_tool_result; },
                _ => {},
            }
        };
        sub.assert_true(got_list && got_get && got_res);

        // Start a second task and cancel it
        let _, _ = client::build_call_tool_task(cli, c_out, "deferred_job", "{\"job\":\"cancelme\"}", tp);
        var cancel_tid: u8[..64] = [];
        let _ = pump_roundtrip(cli, c_out, srv, tr, ids, st) { ev =>
            match ev {
                TaskCreated tc => { cancel_tid = tc.task.task_id; },
                _ => {},
            }
        };
        let _, _ = client::build_cancel_task(cli, c_out, cancel_tid[..]);
        var got_cancelled = false;
        let _ = pump_roundtrip(cli, c_out, srv, tr, ids, st) { ev =>
            match ev {
                CancelTaskOk ck => { got_cancelled = ck.task.status == types::TaskStatus.Cancelled; },
                _ => {},
            }
        };
        sub.assert_true(got_cancelled);
        sub.assert_eq(st.task_cancel_count, 1);

        transport::release_memory_transport(tr);
    };

    t.run("Resource subscriptions and list_changed notifications") { sub =>
        let tr = transport::new_memory_transport();
        var srv, ids = build_demo_server(server::ServerConfig { .. });
        var st = DemoAppState { .. };
        var cli = client::new_client("sub-cli", "1.0.0");
        var c_out = client::new_outbox();

        let _, _ = client::build_initialize(cli, c_out);
        let _ = pump_roundtrip(cli, c_out, srv, tr, ids, st) { _ => {} };
        let _ = client::build_initialized_notification(cli, c_out);
        let _ = pump_roundtrip(cli, c_out, srv, tr, ids, st) { _ => {} };

        let _, _ = client::build_subscribe(cli, c_out, "mem://info");
        var sub_ok = false;
        let _ = pump_roundtrip(cli, c_out, srv, tr, ids, st) { ev =>
            match ev {
                SubscribeOk => { sub_ok = true; },
                _ => {},
            }
        };
        sub.assert_true(sub_ok);

        var s_out = server::outbox_new();
        sub.assert_true(srv.notify_resource_updated("mem://info", s_out));
        srv.notify_tools_changed(s_out);
        srv.notify_resources_changed(s_out);
        srv.notify_prompts_changed(s_out);
        for i in server::frame_count(s_out) {
            let _ = transport::send_s2c(tr, server::frame_at(s_out, i));
        }

        var saw_upd = false;
        var saw_tc = false;
        var saw_rc = false;
        var saw_pc = false;
        var fbuf: u8[>..] = [];
        while transport::recv_s2c(tr, fbuf) {
            let _ = client::feed_frame(cli, fbuf[..], c_out) { ev =>
                match ev {
                    ResourceUpdated ru => { saw_upd = ru.uri == "mem://info"; },
                    ToolsListChanged => { saw_tc = true; },
                    ResourcesListChanged => { saw_rc = true; },
                    PromptsListChanged => { saw_pc = true; },
                    _ => {},
                }
            };
        }
        sub.assert_true(saw_upd && saw_tc && saw_rc && saw_pc);

        let _, _ = client::build_unsubscribe(cli, c_out, "mem://info");
        let _ = pump_roundtrip(cli, c_out, srv, tr, ids, st) { _ => {} };
        server::clear(s_out);
        sub.assert_false(srv.notify_resource_updated("mem://info", s_out));
        transport::release_memory_transport(tr);
    };
}

fn test_server_to_client_requests(t: lit::T&) {
    t.run("Server-initiated ping, roots/list, sampling/createMessage, and elicitation/create") { sub =>
        let tr = transport::new_memory_transport();
        var srv, ids = build_demo_server(server::ServerConfig { .. });
        var st = DemoAppState { .. };
        var cli = client::new_client("s2c-cli", "1.0.0");
        var c_out = client::new_outbox();

        let _, _ = client::build_initialize(cli, c_out);
        let _ = pump_roundtrip(cli, c_out, srv, tr, ids, st) { _ => {} };
        let _ = client::build_initialized_notification(cli, c_out);
        let _ = pump_roundtrip(cli, c_out, srv, tr, ids, st) { _ => {} };

        // Queue all 4 server->client requests
        var s_out = server::outbox_new();
        let pid, ok_p = srv.queue_ping_client(s_out);
        let rid, ok_r = srv.queue_roots_request(s_out);

        var sreq = types::SamplingRequest {
            system_prompt: "Be brief",
            max_tokens:    64,
            ..
        };
        sreq.messages.push(types::SamplingMessage {
            role:    types::Role.User,
            content: types::text_block("Analyze tick 1200"),
        });
        let sid, ok_s = srv.queue_sampling_request(sreq, s_out);

        var form_s = schema::object();
        form_s.prop_string("confirm", "Confirm action", true);
        let ereq = types::form_elicitation("Proceed with analysis?", form_s);
        let eid, ok_e = srv.queue_elicitation_request(ereq, s_out);
        sub.assert_true(ok_p && ok_r && ok_s && ok_e);

        for i in server::frame_count(s_out) {
            let _ = transport::send_s2c(tr, server::frame_at(s_out, i));
        }

        var saw_ping = false;
        var saw_roots = false;
        var saw_samp = false;
        var saw_elic = false;
        var fbuf: u8[>..] = [];
        while transport::recv_s2c(tr, fbuf) {
            let _ = client::feed_frame(cli, fbuf[..], c_out) { ev =>
                match ev {
                    ServerPing sp => {
                        sub.assert_true(wire::id_eq(sp.id, pid));
                        saw_ping = true;
                    },
                    RootsListRequest rr => {
                        sub.assert_true(wire::id_eq(rr.id, rid));
                        let root, _ = types::make_root("file:///demos", "TF2 Demos");
                        var roots: types::Root[1] = [root];
                        client::reply_roots(c_out, rr.id, roots[..]);
                        saw_roots = true;
                    },
                    SamplingRequest sr => {
                        sub.assert_true(wire::id_eq(sr.req.id, sid));
                        sub.assert_bytes_eq(sr.req.system_prompt, "Be brief");
                        sub.assert_eq(sr.req.messages.len, 1);
                        let sres = types::SamplingResult {
                            role:        types::Role.Assistant,
                            content:     types::text_block("Good positioning"),
                            model:       "stub-model",
                            stop_reason: "endTurn",
                        };
                        client::reply_sampling(c_out, sr.req.id, sres);
                        saw_samp = true;
                    },
                    ElicitationRequest er => {
                        sub.assert_true(wire::id_eq(er.req.id, eid));
                        sub.assert_true(er.req.mode == client::ElicitationMode.Form);
                        sub.assert_bytes_eq(er.req.message, "Proceed with analysis?");
                        let er_res: types::ElicitationResult = types::ElicitationResult.Accept { content: "{\"confirm\":\"yes\"}" };
                        client::reply_elicitation(c_out, er.req.id, er_res);
                        saw_elic = true;
                    },
                    _ => { sub.assert_true(false, "unexpected s2c event"); },
                }
            };
        }
        sub.assert_true(saw_ping && saw_roots && saw_samp && saw_elic);

        // Send client replies back to server so pending_server_reqs resolves cleanly.
        flush_client_to_transport(c_out, tr);
        let handled = transport::serve_memory_all(srv, tr) { ctx, ev =>
            handle_server_event(ctx, ev, ids, st);
        };
        sub.assert_eq(handled, 4);
        for i in server::MAX_PENDING_SERVER_REQS {
            sub.assert_false(srv.pending_server_reqs[i].active);
        }

        // Also test synchronous MemoryPump inside a RequestCtx<MemoryPump>
        var pre_out = client::new_outbox();
        let pre_root, _ = types::make_root("file:///pre", "PreRoot");
        var pre_roots: types::Root[1] = [pre_root];
        let srv_req_id, _ = wire::id_str("srv-5");
        client::reply_roots(pre_out, srv_req_id, pre_roots[..]);
        flush_client_to_transport(pre_out, tr);

        var pump = transport::memory_pump(tr);
        var rctx = server::RequestCtx<transport::MemoryPump> { .. };
        server::init_request_ctx(rctx, srv, server::RequestKind.ToolCall, wire::RpcId.Int { v: 1 }, types::ProgressToken.None, pump);
        var out_roots: types::Root[>..] = [];
        let rst = rctx.request_roots(out_roots);
        sub.assert_true(rst == server::ServerReqStatus.Ok);
        sub.assert_eq(out_roots.len, 1);
        sub.assert_bytes_eq(out_roots[0].uri[..], "file:///pre");

        transport::release_memory_transport(tr);
    };
}

fn main() {
    let runner = lit::new_runner("client_server_roundtrip_test");
    lit::run_case(runner, "1. All Protocol Revisions (2024-11-05 .. 2025-11-25)", test_all_protocol_revisions);
    lit::run_case(runner, "2. Stateless Mode & Version-Gated Batching", test_stateless_and_batching);
    lit::run_case(runner, "3. Tasks, Subscriptions & Server Notifications", test_tasks_subscriptions_and_notifications);
    lit::run_case(runner, "4. Server-to-Client Requests & MemoryPump", test_server_to_client_requests);
    assert(lit::finish(runner));
}
