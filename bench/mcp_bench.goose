// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Microbenchmark suite for goose-mcp hot paths (wire codec, schema validation,
// RFC 6570 URI templates, server tool dispatch, and W3C SSE streaming parser).
//
// RUN: goose run -O2 %s
import std;
import crypto from "SorinS/goose-crypto@v0.9.8";
import wing_h1 from "github.com/Lemon4ksan/goose-wing@v0.3.0";
import mcp_http from "..";

namespace wire = mcp_wire;
namespace schema = mcp_schema;
namespace types = mcp_types;
namespace server = mcp_server;
namespace http = mcp_http;

fn append_fixed2(out: u8[>..]&, scaled_x100: i64) {
    let v = if scaled_x100 < 0 { 0 } else { scaled_x100 };
    let whole = v / 100;
    let frac = v % 100;
    format(out, whole, ".");
    if frac < 10 {
        out.push('0');
    }
    format(out, frac);
}

fn print_bench(name: const u8[:], ops: i64, bytes_per_op: i64, elapsed_ns: i64) {
    let dt = if elapsed_ns > 0 { elapsed_ns } else { 1 };
    let ns_op_x100 = (dt * 100) / ops;
    let total_bytes = ops * bytes_per_op;
    let mb_s_x100 = (total_bytes * 100000) / dt;

    var line: u8[>..] = [];
    line.append("BENCH ");
    line.append(name);
    line.append(" ns_op=");
    append_fixed2(line, ns_op_x100);
    line.append(" mb_s=");
    append_fixed2(line, mb_s_x100);
    line.append(" ops=");
    format(line, ops);
    line.push('\n');
    ::write_stdout(line[..]);
}

fn bench_wire_decode_request(ops: i64) {
    let raw: const u8[:] =
        "{\"jsonrpc\":\"2.0\",\"id\":42,\"method\":\"tools/call\",\"params\":{\"name\":\"analyze_demo\",\"arguments\":{\"demo_path\":\"/var/demos/cp_process_match_8129.dem\",\"tick\":48200,\"verbose\":true}}}";
    let cfg = wire::WireConfig {
        max_message_bytes: 4194304,
        max_json_depth:    64,
        allow_batch:       false,
    };
    var pkt = wire::DecodedPacket { .. };

    for _ in 500 {
        let ok = wire::decode_packet(raw, cfg, pkt);
        assert(ok);
    }

    var checksum: i64 = 0;
    let t0 = ::time_ns();
    for _ in ops {
        let ok = wire::decode_packet(raw, cfg, pkt);
        assert(ok);
        checksum += pkt.items.len;
    }
    let dt = ::time_ns() - t0;
    assert(checksum > 0);
    print_bench("wire_decode_request", ops, raw.len, dt);
}

fn bench_wire_encode_response(ops: i64) {
    let id = wire::RpcId.Int { v: 42 };
    let res_json: const u8[:] =
        "{\"content\":[{\"type\":\"text\",\"text\":\"Demo parsed: 14280 ticks, 24 players, avg tickrate 66.7\"}],\"isError\":false}";
    var out: u8[>..] = [];

    for _ in 500 {
        out.clear();
        wire::encode_result(out, id, res_json);
    }

    var checksum: i64 = 0;
    let t0 = ::time_ns();
    for _ in ops {
        out.clear();
        wire::encode_result(out, id, res_json);
        checksum += out.len;
    }
    let dt = ::time_ns() - t0;
    assert(checksum > 0);
    print_bench("wire_encode_response", ops, out.len, dt);
}

fn bench_schema_validate_object(ops: i64) {
    var sc = schema::object();
    sc.prop_string("demo_path", "Path to TF2 demo file", true);
    sc.prop_int("tick", "Target tick", true);
    sc.prop_number("scale", "Playback scale", false);
    sc.prop_bool("verbose", "Include player stats", true);
    var tags_sc = schema::array(schema::string());
    sc.prop("tags", "Filter tags", tags_sc, false);

    let payload: const u8[:] =
        "{\"demo_path\":\"/var/demos/match.dem\",\"tick\":48200,\"scale\":1.5,\"verbose\":true,\"tags\":[\"6v6\",\"process\"]}";
    var err_out: u8[>..] = [];

    for _ in 500 {
        err_out.clear();
        assert(schema::validate(sc, payload, err_out));
    }

    var checksum: i64 = 0;
    let t0 = ::time_ns();
    for _ in ops {
        err_out.clear();
        let ok = schema::validate(sc, payload, err_out);
        assert(ok);
        checksum += 1;
    }
    let dt = ::time_ns() - t0;
    assert(checksum > 0);
    print_bench("schema_validate_object", ops, payload.len, dt);
}

fn bench_uri_template_match(ops: i64) {
    let tmpl: const u8[:] = "mcp://repos/{owner}/{repo}/issues/{id}{?state,page}";
    let uri:  const u8[:] = "mcp://repos/lemon4ksan/goose-mcp/issues/142?state=open&page=2";

    for _ in 500 {
        let params, ok = server::match_uri_template(tmpl, uri);
        assert(ok && params.len == 5);
    }

    var checksum: i64 = 0;
    let t0 = ::time_ns();
    for _ in ops {
        let params, ok = server::match_uri_template(tmpl, uri);
        assert(ok);
        checksum += params.len;
    }
    let dt = ::time_ns() - t0;
    assert(checksum > 0);
    print_bench("uri_template_match", ops, uri.len, dt);
}

fn bench_server_dispatch_tool_call(ops: i64) {
    var srv = server::new_server("bench-srv", "0.1.0");
    var echo_schema = schema::object();
    echo_schema.prop_string("message", "Message to echo", true);
    echo_schema.prop_int("repeat", "Repeat count", false);
    let ID_ECHO = srv.add_tool("echo", "Echo message", echo_schema);

    var outbox = server::Outbox { .. };
    let init_req: const u8[:] =
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{},\"clientInfo\":{\"name\":\"bench\",\"version\":\"1.0\"}}}";
    let inited_notif: const u8[:] =
        "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}";
    assert(server::dispatch_frame(srv, init_req, outbox) { _ctx, _ev => {} });
    server::clear(outbox);
    assert(server::dispatch_frame(srv, inited_notif, outbox) { _ctx, _ev => {} });

    let call_req: const u8[:] =
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"echo\",\"arguments\":{\"message\":\"hello goose-mcp\",\"repeat\":1}}}";

    for _ in 200 {
        server::clear(outbox);
        let ok = server::dispatch_frame(srv, call_req, outbox) { ctx, ev =>
            match ev {
                ToolCall call => {
                    if call.handler_id == ID_ECHO {
                        let msg, has_msg = call.args.get_string("message");
                        if has_msg { ctx.reply_text(msg); } else { ctx.reply_error("missing message"); }
                    }
                },
                _ => {},
            }
        };
        assert(ok && outbox.count == 1);
    }

    var checksum: i64 = 0;
    let t0 = ::time_ns();
    for _ in ops {
        server::clear(outbox);
        let ok = server::dispatch_frame(srv, call_req, outbox) { ctx, ev =>
            match ev {
                ToolCall call => {
                    if call.handler_id == ID_ECHO {
                        let msg, has_msg = call.args.get_string("message");
                        if has_msg { ctx.reply_text(msg); } else { ctx.reply_error("missing message"); }
                    }
                },
                _ => {},
            }
        };
        assert(ok);
        checksum += outbox.count;
    }
    let dt = ::time_ns() - t0;
    assert(checksum > 0);
    print_bench("server_dispatch_tool_call", ops, call_req.len, dt);
}

fn bench_sse_feed_parse(ops: i64) {
    let chunk: const u8[:] =
        "event: message\nid: ev-101\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"ok\":true}}\n\nevent: message\nid: ev-102\ndata: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"items\":42}}\n\n";
    var parser = http::SseParser { .. };

    for _ in 200 {
        var count: i64 = 0;
        http::sse_feed(parser, chunk) { ev =>
            if ev.data.len > 0 { count += 1; }
        };
        assert(count == 2);
    }

    var checksum: i64 = 0;
    let t0 = ::time_ns();
    for _ in ops {
        var ev_bytes: i64 = 0;
        http::sse_feed(parser, chunk) { ev =>
            ev_bytes += ev.data.len;
        };
        checksum += ev_bytes;
    }
    let dt = ::time_ns() - t0;
    assert(checksum > 0);
    print_bench("sse_feed_parse", ops, chunk.len, dt);
}

fn main() {
    bench_wire_decode_request(50000);
    bench_wire_encode_response(50000);
    bench_schema_validate_object(50000);
    bench_uri_template_match(50000);
    bench_server_dispatch_tool_call(10000);
    bench_sse_feed_parse(20000);
}
