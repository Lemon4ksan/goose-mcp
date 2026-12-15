// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Verification Suite: mcp_transport stdio bounded line framing, oversized line recovery,
// zero stdout pollution, MemoryTransport queues, and bidirectional MemoryPump RPCs.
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
namespace tr = mcp_transport;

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

fn test_stdio_bounded_line_scanner(t: lit::T&) {
    t.run("Chunked LF and CRLF framing plus EOF trailing line") { sub =>
        var r = tr::StdioLineReader { .. };
        var line: u8[>..] = [];

        tr::feed_stdio_bytes(r, "{\"jsonrpc\":\"2.0\",");
        sub.assert_true(tr::poll_stdio_line(r, 1024, line) == tr::StdioLineStatus.None);

        tr::feed_stdio_bytes(r, "\"id\":1,\"method\":\"ping\"}\r\n{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}");
        sub.assert_true(tr::poll_stdio_line(r, 1024, line) == tr::StdioLineStatus.Line);
        sub.assert_bytes_eq(line[..], "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}");

        sub.assert_true(tr::poll_stdio_line(r, 1024, line) == tr::StdioLineStatus.None);
        tr::mark_stdio_eof(r);
        sub.assert_true(tr::poll_stdio_line(r, 1024, line) == tr::StdioLineStatus.Line);
        sub.assert_bytes_eq(line[..], "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}");

        sub.assert_true(tr::poll_stdio_line(r, 1024, line) == tr::StdioLineStatus.Eof);
    };

    t.run("Oversized line discards until newline and recovers on next valid frame") { sub =>
        var r = tr::StdioLineReader { .. };
        var line: u8[>..] = [];
        let limit: i64 = 32;

        // First feed 40 bytes without newline -> enters discarding mode without buffering > 32 bytes
        tr::feed_stdio_bytes(r, "0123456789012345678901234567890123456789");
        sub.assert_true(tr::poll_stdio_line(r, limit, line) == tr::StdioLineStatus.None);
        sub.assert_true(r.discarding, "reader entered discarding mode");
        sub.assert_eq(r.line_buf.len, 0, "line_buf cleared instead of exhausting memory");

        // Feed more oversized bytes + newline + next valid frame
        tr::feed_stdio_bytes(r, "more-junk-bytes\n{\"id\":2}\n");
        sub.assert_true(tr::poll_stdio_line(r, limit, line) == tr::StdioLineStatus.Oversized);
        sub.assert_false(r.discarding, "discarding reset after newline");

        sub.assert_true(tr::poll_stdio_line(r, limit, line) == tr::StdioLineStatus.Line);
        sub.assert_bytes_eq(line[..], "{\"id\":2}");
    };
}

fn test_memory_transport_and_bidirectional_pump(t: lit::T&) {
    t.run("MemoryTransport send/recv/close invariants") { sub =>
        let bus = tr::new_memory_transport();
        sub.assert_false(tr::is_closed(bus));
        sub.assert_true(tr::send_c2s(bus, "frame-1"));
        sub.assert_true(tr::send_c2s(bus, "frame-2"));
        sub.assert_eq(tr::c2s_len(bus), 2);

        var out: u8[>..] = [];
        sub.assert_true(tr::recv_c2s(bus, out));
        sub.assert_bytes_eq(out[..], "frame-1");
        sub.assert_true(tr::recv_c2s(bus, out));
        sub.assert_bytes_eq(out[..], "frame-2");
        sub.assert_false(tr::recv_c2s(bus, out));

        tr::close(bus);
        sub.assert_true(tr::is_closed(bus));
        sub.assert_false(tr::send_c2s(bus, "frame-3"));
        sub.assert_false(tr::send_s2c(bus, "frame-4"));
        tr::release_memory_transport(bus);
    };

    t.run("Bidirectional MemoryPump synchronous roots/sampling/elicitation + interleaved ping") { sub =>
        var s = srv::new_server(srv::ServerConfig { stateless: true, .. });
        let _ = s.add_tool("bidir", "Bidirectional test", sc::object());

        let bus = tr::new_memory_transport();

        // Client triggers tool call `bidir` which issues:
        //   srv-1: roots/list
        //   srv-2: sampling/createMessage
        //   srv-3: elicitation/create
        //   srv-4: ping
        // While waiting for srv-1, client also sends an interleaved ping (id 900) and a deferred tool call (id 901)!
        sub.assert_true(tr::send_c2s(
            bus,
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"bidir\",\"arguments\":{}}}",
        ));
        sub.assert_true(tr::send_c2s(bus, "{\"jsonrpc\":\"2.0\",\"id\":900,\"method\":\"ping\"}"));
        sub.assert_true(tr::send_c2s(bus, "{\"jsonrpc\":\"2.0\",\"id\":901,\"method\":\"ping\"}"));
        sub.assert_true(tr::send_c2s(
            bus,
            "{\"jsonrpc\":\"2.0\",\"id\":\"srv-1\",\"result\":{\"roots\":[{\"uri\":\"file:///demo\",\"name\":\"demo\"}]}}",
        ));
        sub.assert_true(tr::send_c2s(
            bus,
            "{\"jsonrpc\":\"2.0\",\"id\":\"srv-2\",\"result\":{\"role\":\"assistant\",\"content\":{\"type\":\"text\",\"text\":\"sampled\"},\"model\":\"goose-llm\",\"stopReason\":\"endTurn\"}}",
        ));
        sub.assert_true(tr::send_c2s(
            bus,
            "{\"jsonrpc\":\"2.0\",\"id\":\"srv-3\",\"result\":{\"action\":\"accept\",\"content\":{\"ok\":true}}}",
        ));
        sub.assert_true(tr::send_c2s(
            bus,
            "{\"jsonrpc\":\"2.0\",\"id\":\"srv-4\",\"result\":{}}",
        ));

        var saw_root_uri: u8[..128] = [];
        var saw_sampled:  u8[..128] = [];
        var saw_elicit_accept = false;
        var saw_ping_ok = false;

        let handled = tr::serve_memory_all(s, bus) { ctx, ev =>
            match ev {
                ToolCall call => {
                    if call.name == "bidir" {
                        var roots: ty::Root[>..] = [];
                        let st_r = ctx.request_roots(roots);
                        sub.assert_true(st_r == srv::ServerReqStatus.Ok);
                        sub.assert_eq(roots.len, 1);
                        if roots.len == 1 {
                            saw_root_uri.append(roots[0].uri[..]);
                        }

                        var sreq = ty::SamplingRequest { .. };
                        var sres = ty::SamplingResult { .. };
                        let st_s = ctx.request_sampling(sreq, sres);
                        sub.assert_true(st_s == srv::ServerReqStatus.Ok);
                        match sres.content {
                            Text tc => { saw_sampled.append(tc.text.text); },
                            _ => {},
                        };

                        var ereq = ty::form_elicitation("confirm", sc::object());
                        var eres = ty::ElicitationResult.Cancel;
                        let st_e = ctx.request_elicitation(ereq, eres);
                        sub.assert_true(st_e == srv::ServerReqStatus.Ok);
                        match eres {
                            Accept a => {
                                saw_elicit_accept = has_sub(a.content, "true");
                            },
                            _ => {},
                        };

                        saw_ping_ok = ctx.ping_client() == srv::ServerReqStatus.Ok;
                        ctx.reply_text("bidir-complete");
                    }
                },
                _ => {},
            }
        };
        sub.assert_true(handled >= 1);
        sub.assert_bytes_eq(saw_root_uri[..], "file:///demo");
        sub.assert_bytes_eq(saw_sampled[..], "sampled");
        sub.assert_true(saw_elicit_accept);
        sub.assert_true(saw_ping_ok);

        // Drain s2c frames and verify:
        // - 4 server->client requests (roots/list, sampling/createMessage, elicitation/create, ping)
        // - interleaved pong for id 900
        // - final tools/call result for id 1
        // - deferred ping 901 was also answered (when id 901 was deferred, wait: let's check!)
        //   Wait: id 901 was a `ping` request too, so try_reply_interleaved_ping answered id 901 as well!
        var seen_bidir_reply = false;
        var seen_900 = false;
        var seen_901 = false;
        var frame: u8[>..] = [];
        while tr::recv_s2c(bus, frame) {
            // Every s2c frame must be single-line (no embedded \n or \r)
            for c in frame {
                sub.assert_true(c != '\n' && c != '\r', "single-line frame invariant");
            }
            if has_sub(frame[..], "bidir-complete") { seen_bidir_reply = true; }
            if has_sub(frame[..], "\"id\":900") { seen_900 = true; }
            if has_sub(frame[..], "\"id\":901") { seen_901 = true; }
        }
        sub.assert_true(seen_bidir_reply);
        sub.assert_true(seen_900 && seen_901);
        tr::release_memory_transport(bus);
    };
}

fn main() {
    let runner = lit::new_runner("mcp_transport Stdio & Memory Verification Suite");
    lit::run_case(runner, "1. Stdio Bounded Line Scanner & Oversized Recovery", test_stdio_bounded_line_scanner);
    lit::run_case(runner, "2. MemoryTransport & Bidirectional MemoryPump", test_memory_transport_and_bidirectional_pump);
    assert(lit::finish(runner));
}
