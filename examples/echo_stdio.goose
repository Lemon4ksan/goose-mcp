// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Minimal stdio MCP echo server example using the core `mcp` umbrella package.
import std;
import mcp from "..";

namespace schema = mcp_schema;
namespace types = mcp_types;
namespace server = mcp_server;
namespace transport = mcp_transport;

fn main() {
    var srv = server::new_server("echo-stdio", "0.1.0");

    var echo_schema = schema::object();
    echo_schema.prop_string("message", "Text to echo back", true);
    let ID_ECHO = srv.add_tool("echo", "Echoes the supplied message", echo_schema);
    let ID_GREETING = srv.add_resource("echo://greeting", "greeting", "Static greeting", "text/plain");

    var prompt_args: types::PromptArg[1] = [types::PromptArg { .. }; 1];
    let pa, _ = types::make_prompt_arg("name", "Name to greet", true);
    prompt_args[0] = pa;
    let ID_PROMPT = srv.add_prompt("greet", "Generate a greeting prompt", prompt_args[..]);

    transport::log_stderr_line("echo-stdio: listening on stdin/stdout");
    transport::serve_stdio(srv) { ctx, ev =>
        match ev {
            ToolCall call => {
                if call.handler_id == ID_ECHO {
                    let msg, ok = call.args.get_string("message");
                    if !ok {
                        ctx.reply_error("missing message");
                    } else {
                        ctx.reply_text(msg);
                    }
                }
            },
            ResourceRead req => {
                if req.handler_id == ID_GREETING {
                    ctx.reply_resource_text(req.uri, "text/plain", "hello from goose-mcp");
                }
            },
            PromptGet pr => {
                if pr.handler_id == ID_PROMPT {
                    let name, ok = pr.args.get_string("name");
                    let target = if ok { name } else { "world" };
                    var msg: u8[>..] = [];
                    msg.append("Say hello to ");
                    msg.append(target);
                    ctx.reply_prompt_message(types::Role.User, msg[..]);
                }
            },
            _ => {},
        }
    };
}
