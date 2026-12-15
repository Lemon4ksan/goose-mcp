// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// TF2 demo-coaching stdio MCP server stub demonstrating tools, structured output,
// RFC 6570 URI templates, prompts, and argument completions.
import std;
import json;
import mcp from "..";

namespace schema = mcp_schema;
namespace types = mcp_types;
namespace server = mcp_server;
namespace transport = mcp_transport;

fn main() {
    var srv = server::new_server(server::ServerConfig {
        name:         "tf2-coach",
        title:        "TF2 Demo Coaching MCP Server",
        version:      "0.1.0",
        instructions: "Use analyze_demo to inspect TF2 .dem files and tf2:// resources for match summaries.",
        ..
    });

    var analyze_in = schema::object();
    analyze_in.prop_string("demo_path", "Path to TF2 .dem file", true);
    analyze_in.prop_int("tick", "Target tick", false);

    var analyze_out = schema::object();
    analyze_out.prop_string("demo_path", "Analyzed demo path", true);
    analyze_out.prop_int("tick", "Evaluated tick", true);
    analyze_out.prop_string("advice", "Coaching recommendation", true);

    let def, ok_def = types::make_tool_def_ex(
        "analyze_demo",
        "Analyze TF2 Demo",
        "Analyze TF2 demo positioning and uber economy",
        analyze_in,
        true,
        analyze_out,
        true,
        types::ToolAnnotations {
            title:              "Analyze Demo",
            has_read_only_hint: true,
            read_only_hint:     true,
            ..
        },
        types::TaskSupport.Optional,
        0,
    );
    let ID_ANALYZE = if ok_def { srv.add_tool_ex(def) } else { srv.add_tool("analyze_demo", "Analyze TF2 demo", analyze_in) };

    let ID_SUMMARY = srv.add_resource("tf2://summary", "Summary", "Match summary", "application/json");
    let ID_TICK_TMPL = srv.add_resource_template(
        "tf2://demo/{name}/ticks/{tick}",
        "Demo Tick Snapshot",
        "Per-tick snapshot inside a TF2 demo",
        "application/json",
    );

    var coach_args: types::PromptArg[1] = [types::PromptArg { .. }; 1];
    let map_arg, _ = types::make_prompt_arg("map", "TF2 competitive map", true);
    coach_args[0] = map_arg;
    let ID_COACH_PROMPT = srv.add_prompt("coach_review", "Generate a map-specific TF2 review checklist", coach_args[..]);

    let cref, _ = types::prompt_completion_ref("coach_review");
    let ID_MAP_COMPLETE = srv.add_completion(cref);

    transport::log_stderr_line("tf2-coach: ready on stdio");
    transport::serve_stdio(srv) { ctx, ev =>
        match ev {
            ToolCall call => {
                if call.handler_id == ID_ANALYZE {
                    let path, ok = call.args.get_string("demo_path");
                    if !ok {
                        ctx.reply_error("missing demo_path");
                        return;
                    }
                    let tick, has_tick = call.args.get_int("tick");
                    let eval_tick = if has_tick { tick } else { 0 };
                    var payload: u8[>..] = [];
                    payload.append("{\"demo_path\":");
                    json::format_string(payload, path);
                    payload.append(",\"tick\":");
                    json::format_int(payload, eval_tick);
                    payload.append(",\"advice\":\"Hold uber advantage through mid transition\"}");
                    ctx.reply_structured(payload[..]);
                }
            },
            ResourceRead req => {
                if req.handler_id == ID_SUMMARY {
                    ctx.reply_resource_text(req.uri, "application/json", "{\"ok\":true,\"map\":\"cp_process_f12\"}");
                    return;
                }
                if req.handler_id == ID_TICK_TMPL {
                    let dname, _ = req.params.get("name");
                    let dtick, _ = req.params.get("tick");
                    var body: u8[>..] = [];
                    body.append("{\"demo\":");
                    json::format_string(body, dname);
                    body.append(",\"tick\":");
                    json::format_string(body, dtick);
                    body.push('}');
                    ctx.reply_resource_text(req.uri, "application/json", body[..]);
                }
            },
            PromptGet pr => {
                if pr.handler_id == ID_COACH_PROMPT {
                    let map_name, ok = pr.args.get_string("map");
                    let target = if ok { map_name } else { "cp_process_f12" };
                    var prompt_txt: u8[>..] = [];
                    prompt_txt.append("Review midfight rollout, uber tracking, and flank timing on ");
                    prompt_txt.append(target);
                    ctx.reply_prompt_message(types::Role.User, prompt_txt[..]);
                }
            },
            Complete comp => {
                if comp.handler_id == ID_MAP_COMPLETE {
                    var maps: const u8[:][3] = ["cp_process_f12", "cp_snakewater_final1", "cp_sunshine"];
                    ctx.reply_completion(maps[..], true, 3, false);
                }
            },
            _ => {},
        }
    };
}
