// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Deterministic fuzz and property-testing harness for mcp_wire, mcp_schema, and mcp_server URI templates.
//
// RUN: goose build -O2 -o %t.exe %s
// RUN: %t.exe
import std;
import codec from "../../wire";
import validate from "../../schema";
import uri_template from "../../server";

namespace w = mcp_wire;
namespace s = mcp_schema;
namespace srv = mcp_server;

// SplitMix64 PRNG for deterministic fuzz generation.
inline fn next_u64(state: u64&) -> u64 {
    state += 0x9E3779B97F4A7C15;
    var z = state;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EB;
    return z ^ (z >> 31);
}

inline fn rand_range(state: u64&, bound: u64) -> i64 {
    guard bound > 0 else { return 0; }
    return (next_u64(state) % bound) as! i64;
}

fn has_line_break(bytes: const u8[:]) -> bool {
    for c in bytes {
        if c == '\n' || c == '\r' { return true; }
    }
    return false;
}

fn fill_random_bytes(rng: u64&, out: u8[>..]&, max_len: i64) {
    out.clear();
    let n = rand_range(rng, (max_len + 1) as! u64);
    for i in n {
        out.push((next_u64(rng) & 0xFF) as! u8);
    }
}

fn fill_adversarial_json(rng: u64&, out: u8[>..]&) {
    let tokens: const u8[:][14] = [
        "{", "}", "[", "]", "\"", ":", ",", "\\",
        "\"jsonrpc\"", "\"2.0\"", "\"id\"", "\"method\"", "\"params\"", "\\u00",
    ];
    out.clear();
    let count = rand_range(rng, 24) + 1;
    for i in count {
        let pick = rand_range(rng, 16);
        if pick < 14 {
            out.append(tokens[pick]);
        } else {
            out.push((next_u64(rng) & 0xFF) as! u8);
        }
    }
}

fn mutate_seed(rng: u64&, seed: const u8[:], out: u8[>..]&) {
    out.clear();
    out.append(seed);
    let ops = rand_range(rng, 5) + 1;
    for i in ops {
        if out.len == 0 {
            out.push((next_u64(rng) & 0xFF) as! u8);
            continue;
        }
        let kind = rand_range(rng, 3);
        let idx = rand_range(rng, out.len as! u64);
        if kind == 0 {
            out[idx] = (next_u64(rng) & 0xFF) as! u8;
        } else if kind == 1 && out.len > 1 {
            out.resize(idx);
        } else {
            out.push((next_u64(rng) & 0xFF) as! u8);
        }
    }
}

fn check_wire_invariants(raw: const u8[:], cfg: w::WireConfig) {
    var pkt = w::DecodedPacket { .. };
    let ok = w::decode_packet(raw, cfg, pkt);
    if !ok {
        assert(pkt.fatal_error);
        return;
    }
    assert(!pkt.fatal_error);
    assert(pkt.items.len >= 1 && pkt.items.len <= w::MAX_BATCH_SIZE);
    if pkt.kind == w::PacketKind.Single {
        assert(pkt.items.len == 1);
    } else {
        assert(cfg.allow_batch);
    }

    var encoded: u8[>..] = [];
    for item in pkt.items {
        match item {
            Ok m => {
                encoded.clear();
                match m.msg {
                    Request r => { w::encode_request(encoded, r.id, r.method[..], r.params); },
                    Notification n => { w::encode_notification(encoded, n.method[..], n.params); },
                    Response resp => { w::encode_result(encoded, resp.id, resp.result); },
                    ErrorResponse er => { w::encode_error_code(encoded, er.id, er.code, er.message, er.data); },
                }
                assert(!has_line_break(encoded[..]));
            },
            Err e => {
                assert(pkt.kind == w::PacketKind.Batch);
                assert(w::id_is_present(e.id));
            },
        }
    }
}

fn fuzz_wire_corpus() {
    let cfg_no_batch = w::WireConfig { allow_batch: false, .. };
    let cfg_batch = w::WireConfig { allow_batch: true, .. };

    let corpus: const u8[:][20] = [
        "",
        "   \t\r\n ",
        "{}",
        "[]",
        "[null]",
        "{\"jsonrpc\":\"2.0\",\"id\":null,\"method\":\"ping\"}",
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"x\":1}}",
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":null}",
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32600,\"message\":\"bad\"}}",
        "{\"jsonrpc\":\"2.0\",\"id\":\"\\uD83D\\uDE00\",\"method\":\"ping\"}",
        "{\"jsonrpc\":\"2.0\",\"id\":\"\\uD83D\\u12\",\"method\":\"ping\"}",
        "{\"jsonrpc\":\"2.0\",\"id\":\"\\u00\",\"method\":\"ping\"}",
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"a\x00b\"}",
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"\xFF\xFE\x80\xC0\xAF\"}",
        "{\"jsonrpc\":\"2.0\",\"id\":9223372036854775808,\"method\":\"ping\"}",
        "{\"jsonrpc\":\"2.0\",\"id\":-9223372036854775809,\"method\":\"ping\"}",
        "{\"jsonrpc\":\"2.0\",\"id\":1e9999999,\"method\":\"ping\"}",
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"params\":[[[1]]]}",
        "[{\"jsonrpc\":\"2.0\",\"method\":\"a\"},{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"b\"}]",
        "{\"\\u006a\\u0073\\u006f\\u006e\\u0072\\u0070\\u0063\":\"2.0\",\"id\":1,\"method\":\"ping\"}",
    ];
    for c in corpus {
        check_wire_invariants(c, cfg_no_batch);
        check_wire_invariants(c, cfg_batch);
        let _, _, _ = w::decode_single(c, cfg_no_batch);
    }

    // Depth sweep 1..80
    var deep: u8[>..] = [];
    for depth in 1..81 {
        deep.clear();
        deep.append("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"p\",\"params\":");
        for k in depth { deep.push('['); }
        for k in depth { deep.push(']'); }
        deep.push('}');
        var pkt = w::DecodedPacket { .. };
        let ok = w::decode_packet(deep[..], cfg_no_batch, pkt);
        if depth <= 63 { assert(ok); } else { assert(!ok); }
    }

    // Oversized ID (128 vs 129) and oversized batch (64 vs 65)
    var big_id: u8[>..] = [];
    big_id.append("{\"jsonrpc\":\"2.0\",\"method\":\"p\",\"id\":\"");
    for i in 129 { big_id.push('z'); }
    big_id.append("\"}");
    var pkt_id = w::DecodedPacket { .. };
    assert(!w::decode_packet(big_id[..], cfg_no_batch, pkt_id));
    assert(pkt_id.fatal_code == w::RpcErrorCode.InvalidRequest);

    var batch65: u8[>..] = [];
    batch65.push('[');
    for i in 65 {
        if i > 0 { batch65.push(','); }
        batch65.append("{\"jsonrpc\":\"2.0\",\"method\":\"p\"}");
    }
    batch65.push(']');
    var pkt_b65 = w::DecodedPacket { .. };
    assert(!w::decode_packet(batch65[..], cfg_batch, pkt_b65));
    assert(pkt_b65.fatal_code == w::RpcErrorCode.InvalidRequest);
}

fn fuzz_wire(rng: u64&) {
    let cfg_no_batch = w::WireConfig { allow_batch: false, .. };
    let cfg_batch = w::WireConfig { allow_batch: true, .. };
    let seeds: const u8[:][5] = [
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"a\":1}}",
        "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":[1,2]}",
        "{\"jsonrpc\":\"2.0\",\"id\":\"abc\",\"result\":{\"ok\":true}}",
        "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32602,\"message\":\"bad\",\"data\":1}}",
        "[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"},{\"jsonrpc\":\"2.0\",\"method\":\"n\"}]",
    ];

    var buf: u8[>..] = [];
    for iter in 2500 {
        let mode = iter % 3;
        if mode == 0 {
            fill_random_bytes(rng, buf, 256);
        } else if mode == 1 {
            fill_adversarial_json(rng, buf);
        } else {
            let sidx = rand_range(rng, 5);
            mutate_seed(rng, seeds[sidx], buf);
        }
        let cfg = if (iter & 1) == 0 { cfg_no_batch } else { cfg_batch };
        check_wire_invariants(buf[..], cfg);
        let _, _, _ = w::decode_single(buf[..], cfg);
    }
}

fn build_fuzz_schema() -> s::Schema {
    var root = s::object();
    root.prop_string("name", "item name", true);
    root.prop_int("count", "count", true) { n =>
        n.range(0.0, 100.0);
    };
    root.prop_string("mode", "mode", false) { m =>
        let modes: const u8[:][3] = ["fast", "safe", "raw"];
        m.enum_values(modes);
        m.length_bounds(1, 16);
    };
    root.prop_array("tags", "tags", s::string(), false) { a =>
        a.items_bounds(0, 8);
    };
    root.prop_object("nested", "nested", false) { n =>
        n.prop_bool("ok", "ok", true);
        n.additional_properties(false);
    };
    root.additional_properties(false);
    return root;
}

fn gen_fuzz_payload(rng: u64&, iter: i64, seeds: const u8[:][3], buf: u8[>..]&) {
    let mode = iter % 3;
    if mode == 0 {
        fill_random_bytes(rng, buf, 256);
        return;
    }
    if mode == 1 {
        fill_adversarial_json(rng, buf);
        return;
    }
    mutate_seed(rng, seeds[rand_range(rng, 3)], buf);
}

fn check_schema_depth(raw_sch: s::Schema, buf: u8[>..]&, err: u8[>..]&) {
    for depth in 60..70 {
        buf.clear();
        for k in depth { buf.push('['); }
        for k in depth { buf.push(']'); }
        err.clear();
        let ok = s::validate(raw_sch, buf[..], err);
        if depth <= 64 { assert(ok); } else { assert(!ok && err.len > 0); }
    }
}

fn fuzz_schema(rng: u64&) {
    let sch = build_fuzz_schema();
    let raw_sch = s::raw("{\"type\":\"object\"}");
    var err: u8[>..] = [];
    var buf: u8[>..] = [];

    let valid = "{\"name\":\"demo\",\"count\":5,\"mode\":\"fast\",\"tags\":[\"a\"],\"nested\":{\"ok\":true}}";
    assert(s::validate(sch, valid, err));
    check_schema_depth(raw_sch, buf, err);

    let seeds: const u8[:][3] = [
        valid,
        "{\"name\":\"x\",\"count\":-1,\"extra\":1}",
        "{\"name\":\"\\uD800\",\"count\":1.5,\"tags\":[1,2,3]}",
    ];
    for iter in 2500 {
        gen_fuzz_payload(rng, iter, seeds, buf);
        err.clear();
        if !s::validate(sch, buf[..], err) { assert(err.len > 0); }
        err.clear();
        if !s::validate(raw_sch, buf[..], err) { assert(err.len > 0); }
    }
}

fn fuzz_uri_case(
    rng:       u64&,
    iter:      i64,
    tmpls:     const u8[:][8],
    uri_seeds: const u8[:][6],
    tmpl_buf:  u8[>..]&,
    uri_buf:   u8[>..]&,
) {
    let ti = rand_range(rng, 8);
    let ui = rand_range(rng, 6);
    let mode = iter % 4;
    if mode == 0 {
        fill_random_bytes(rng, uri_buf, 128);
        let p, ok = srv::match_uri_template(tmpls[ti], uri_buf[..]);
        if ok { assert(p.len <= srv::MAX_URI_PARAMS); }
        return;
    }
    if mode == 1 {
        mutate_seed(rng, uri_seeds[ui], uri_buf);
        let p, ok = srv::match_uri_template(tmpls[ti], uri_buf[..]);
        if ok { assert(p.len <= srv::MAX_URI_PARAMS); }
        return;
    }
    if mode == 2 {
        mutate_seed(rng, tmpls[ti], tmpl_buf);
        mutate_seed(rng, uri_seeds[ui], uri_buf);
    } else {
        fill_random_bytes(rng, tmpl_buf, 96);
        fill_random_bytes(rng, uri_buf, 96);
    }
    let _ = srv::is_valid_uri_template(tmpl_buf[..]);
    let p, ok = srv::match_uri_template(tmpl_buf[..], uri_buf[..]);
    if ok { assert(p.len <= srv::MAX_URI_PARAMS); }
}

fn fuzz_uri_templates(rng: u64&) {
    let tmpls: const u8[:][8] = [
        "tf2://demos/{id}",
        "file://{+path}",
        "res://items{/a,b}{#frag}",
        "api://v1/search{?q,lang,page}",
        "doc://item{.ext}",
        "mix://{a}/mid{/b}{?x,y}{#z}",
        "edge://{}",
        "bad://{unclosed",
    ];
    let uri_seeds: const u8[:][6] = [
        "tf2://demos/match_01",
        "file://a/b/c.dem",
        "res://items/foo/bar#sec",
        "api://v1/search?q=tf2&lang=en&page=2",
        "doc://item.json",
        "mix://alpha/mid/beta?x=1&y=2#end",
    ];

    var tmpl_buf: u8[>..] = [];
    var uri_buf:  u8[>..] = [];

    for i in 600 { tmpl_buf.push('a'); }
    let _, ok_over = srv::match_uri_template(tmpl_buf[..], "a");
    assert(!ok_over);

    let too_many_vars = "x://{a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p,q}";
    assert(!srv::is_valid_uri_template(too_many_vars));
    let _, ok_17 = srv::match_uri_template(too_many_vars, "x://1");
    assert(!ok_17);

    for iter in 2500 {
        fuzz_uri_case(rng, iter, tmpls, uri_seeds, tmpl_buf, uri_buf);
    }
}

fn main() {
    var rng: u64 = 0x123456789ABCDEF0;
    fuzz_wire_corpus();
    fuzz_wire(rng);
    fuzz_schema(rng);
    fuzz_uri_templates(rng);
    print("wire_fuzz: 7500+ randomized cases + corpus passed\n");
}
