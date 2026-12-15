// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Verification Suite: mcp_schema (builder AST arena, Draft 2020-12 emit_json, zero-alloc validate).
//
// RUN: goose build -o %t.exe %s
// RUN: %t.exe
import std;
import json;
import builder from "../schema";
import builder.emit;
import builder.validate;
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";

namespace schema = mcp_schema;

fn assert_valid_json(t: lit::T&, text: const u8[:], label: const u8[:]) {
    var doc:     json::Node[>..] = [];
    var decoded: u8[>..]         = [];
    let root, err = json::parse(text, doc, decoded);
    t.assert_true(root != null, label);
    if root == null {
        print("JSON parse error: ", err, "\n");
    }
}

fn test_emit_basic_and_mutators(t: lit::T&) {
    t.run("Primitive constructors and Draft 2020-12 emission") { sub =>
        var out: u8[>..] = [];

        let s_str = schema::string();
        schema::emit_json(s_str, out);
        sub.assert_bytes_eq(out[..], "{\"type\":\"string\"}");

        out.clear();
        let s_int = schema::integer();
        schema::emit_json(s_int, out);
        sub.assert_bytes_eq(out[..], "{\"type\":\"integer\"}");

        out.clear();
        let s_num = schema::number();
        schema::emit_json(s_num, out);
        sub.assert_bytes_eq(out[..], "{\"type\":\"number\"}");

        out.clear();
        let s_bool = schema::boolean();
        schema::emit_json(s_bool, out);
        sub.assert_bytes_eq(out[..], "{\"type\":\"boolean\"}");

        out.clear();
        let s_raw = schema::raw("{\"type\":\"string\",\"format\":\"uuid\"}");
        schema::emit_json(s_raw, out);
        sub.assert_bytes_eq(out[..], "{\"type\":\"string\",\"format\":\"uuid\"}");

        out.clear();
        let s_empty = schema::Schema { .. };
        schema::emit_json(s_empty, out);
        sub.assert_bytes_eq(out[..], "{}");
    };

    t.run("Object UFCS mutators, constraints, and setup blocks") { sub =>
        var s = schema::object();
        s.prop_string("demo_path", "Path to TF2 .dem file", true);
        s.prop_int("tick", "Target tick", false);
        s.prop_bool("verbose", "Verbose output", false);
        s.prop_number("threshold", "Min confidence", false) { p =>
            p.range(0.0, 1.0);
            p.default_raw("0.5");
        };
        s.prop_string("mode", "Analysis mode", true) { p =>
            p.enum_values(["fast", "full"]);
            p.length_bounds(4, 16);
        };
        s.prop_string("version", "Protocol tag", false) { p =>
            p.const_str("v1");
        };
        s.prop_array("tags", "Tag list", schema::string(), false) { a =>
            a.items_bounds(1, 5);
        };
        s.prop_object("filter", "Filter options", false) { sub_obj =>
            sub_obj.prop_int("min_kills", "Minimum kills", true);
            sub_obj.additional_properties(false);
        };
        s.additional_properties(false);

        var out: u8[>..] = [];
        schema::emit_json(s, out);
        assert_valid_json(sub, out[..], "emitted complex schema is valid JSON");

        // Verify expected Draft 2020-12 keys and values are emitted
        sub.assert_true(find(out[..], "\"type\":\"object\"") >= 0);
        sub.assert_true(find(out[..], "\"required\":[\"demo_path\",\"mode\"]") >= 0);
        sub.assert_true(find(out[..], "\"additionalProperties\":false") >= 0);
        sub.assert_true(find(out[..], "\"enum\":[\"fast\",\"full\"]") >= 0);
        sub.assert_true(find(out[..], "\"const\":\"v1\"") >= 0);
        sub.assert_true(find(out[..], "\"minLength\":4,\"maxLength\":16") >= 0);
        sub.assert_true(find(out[..], "\"minItems\":1,\"maxItems\":5") >= 0);
        sub.assert_true(find(out[..], "\"minimum\":0.0,\"maximum\":1.0") >= 0);
        sub.assert_true(find(out[..], "\"default\":0.5") >= 0);
    };

    t.run("Setup-block object constructor and duplicate prop overwrite") { sub =>
        let s = schema::object() { o =>
            o.prop_string("name", "First desc", false);
            o.prop_string("name", "Updated desc", true);
        };
        var out: u8[>..] = [];
        schema::emit_json(s, out);
        assert_valid_json(sub, out[..], "overwritten property schema is valid JSON");
        sub.assert_true(find(out[..], "Updated desc") >= 0);
        sub.assert_true(find(out[..], "First desc") < 0);
        sub.assert_true(find(out[..], "\"required\":[\"name\"]") >= 0);
    };
}

fn test_validate_types_and_paths(t: lit::T&) {
    t.run("Required properties, types, and JSON path errors") { sub =>
        var s = schema::object();
        s.prop_string("demo_path", "Path", true);
        s.prop_int("tick", "Tick", false);
        s.prop_number("ratio", "Ratio", false);
        s.prop_bool("strict", "Strict", false);
        s.prop_object("nested", "Nested", true) { n =>
            n.prop_int("limit", "Limit", true);
        };
        var item_obj = schema::object();
        item_obj.prop_string("id", "Item ID", true);
        s.prop_array("items", "Items", item_obj, false);
        s.additional_properties(false);

        var err: u8[>..] = [];

        // Valid payload
        sub.assert_true(
            schema::validate(
                s,
                "{\"demo_path\":\"match.dem\",\"tick\":1200,\"ratio\":0.75,\"strict\":true,\"nested\":{\"limit\":5},\"items\":[{\"id\":\"a\"}]}",
                err,
            ),
            "valid object payload passes",
        );
        sub.assert_eq(err.len, 0);

        // Missing top-level required property -> $.demo_path
        err.clear();
        sub.assert_false(schema::validate(s, "{\"nested\":{\"limit\":5}}", err));
        sub.assert_true(find(err[..], "$.demo_path") >= 0, "error mentions $.demo_path");

        // Missing nested required property -> $.nested.limit
        err.clear();
        sub.assert_false(schema::validate(s, "{\"demo_path\":\"x\",\"nested\":{}}", err));
        sub.assert_true(find(err[..], "$.nested.limit") >= 0, "error mentions $.nested.limit");

        // Array element error -> $.items[1].id
        err.clear();
        sub.assert_false(
            schema::validate(
                s,
                "{\"demo_path\":\"x\",\"nested\":{\"limit\":1},\"items\":[{\"id\":\"ok\"},{\"id\":99}]}",
                err,
            ),
        );
        sub.assert_true(find(err[..], "$.items[1].id") >= 0, "error mentions $.items[1].id");

        // Disallowed additional property -> $.extra
        err.clear();
        sub.assert_false(
            schema::validate(s, "{\"demo_path\":\"x\",\"nested\":{\"limit\":1},\"extra\":123}", err),
        );
        sub.assert_true(find(err[..], "$.extra") >= 0, "error mentions $.extra");

        // Integer rejects float and string
        err.clear();
        sub.assert_false(
            schema::validate(s, "{\"demo_path\":\"x\",\"nested\":{\"limit\":1},\"tick\":1.5}", err),
        );
        sub.assert_true(find(err[..], "$.tick") >= 0);

        err.clear();
        sub.assert_false(
            schema::validate(s, "{\"demo_path\":\"x\",\"nested\":{\"limit\":1},\"tick\":1.0}", err),
        );
        sub.assert_true(find(err[..], "$.tick") >= 0);

        // Boolean rejects integer and string
        err.clear();
        sub.assert_false(
            schema::validate(s, "{\"demo_path\":\"x\",\"nested\":{\"limit\":1},\"strict\":1}", err),
        );
        sub.assert_true(find(err[..], "$.strict") >= 0);

        // Escaped object key matching
        err.clear();
        sub.assert_true(
            schema::validate(s, "{\"\\u0064emo_path\":\"x\",\"nested\":{\"limit\":1}}", err),
            "escaped property key matches demo_path",
        );
    };
}

fn test_validate_constraints(t: lit::T&) {
    t.run("Range, length_bounds, items_bounds, enum_values, const_str") { sub =>
        var s = schema::object();
        s.prop_int("score", "Score", true) { p => p.range(0, 100); };
        s.prop_number("weight", "Weight", true) { p => p.range(-1.5, 2.5); };
        s.prop_string("code", "Code", true) { p => p.length_bounds(2, 4); };
        s.prop_string("role", "Role", true) { p => p.enum_values(["scout", "medic", "heavy"]); };
        s.prop_string("kind", "Kind", true) { p => p.const_str("demo"); };
        s.prop_array("nums", "Nums", schema::integer(), true) { p => p.items_bounds(1, 3); };

        var err: u8[>..] = [];
        let base_ok = "{\"score\":0,\"weight\":2.5,\"code\":\"ab\",\"role\":\"medic\",\"kind\":\"demo\",\"nums\":[1]}";
        sub.assert_true(schema::validate(s, base_ok, err));

        // Escaped JSON strings and UTF-8 surrogate pair code point counting
        err.clear();
        let utf8_ok = "{\"score\":100,\"weight\":-1.5,\"code\":\"a\\uD83D\\uDE00\",\"role\":\"\\u0073cout\",\"kind\":\"\\u0064emo\",\"nums\":[1,2,3]}";
        sub.assert_true(schema::validate(s, utf8_ok, err), "escaped enum/const and 2-codepoint surrogate pass");

        // Out of range integer
        err.clear();
        sub.assert_false(
            schema::validate(
                s,
                "{\"score\":101,\"weight\":0,\"code\":\"ab\",\"role\":\"medic\",\"kind\":\"demo\",\"nums\":[1]}",
                err,
            ),
        );
        sub.assert_true(find(err[..], "$.score") >= 0);

        // Out of range float
        err.clear();
        sub.assert_false(
            schema::validate(
                s,
                "{\"score\":50,\"weight\":-1.6,\"code\":\"ab\",\"role\":\"medic\",\"kind\":\"demo\",\"nums\":[1]}",
                err,
            ),
        );
        sub.assert_true(find(err[..], "$.weight") >= 0);

        // String too short / too long
        err.clear();
        sub.assert_false(
            schema::validate(
                s,
                "{\"score\":50,\"weight\":0,\"code\":\"a\",\"role\":\"medic\",\"kind\":\"demo\",\"nums\":[1]}",
                err,
            ),
        );
        sub.assert_true(find(err[..], "$.code") >= 0);

        err.clear();
        sub.assert_false(
            schema::validate(
                s,
                "{\"score\":50,\"weight\":0,\"code\":\"abcde\",\"role\":\"medic\",\"kind\":\"demo\",\"nums\":[1]}",
                err,
            ),
        );
        sub.assert_true(find(err[..], "$.code") >= 0);

        // Enum mismatch
        err.clear();
        sub.assert_false(
            schema::validate(
                s,
                "{\"score\":50,\"weight\":0,\"code\":\"ab\",\"role\":\"spy\",\"kind\":\"demo\",\"nums\":[1]}",
                err,
            ),
        );
        sub.assert_true(find(err[..], "$.role") >= 0);

        // Const mismatch
        err.clear();
        sub.assert_false(
            schema::validate(
                s,
                "{\"score\":50,\"weight\":0,\"code\":\"ab\",\"role\":\"medic\",\"kind\":\"other\",\"nums\":[1]}",
                err,
            ),
        );
        sub.assert_true(find(err[..], "$.kind") >= 0);

        // minItems / maxItems
        err.clear();
        sub.assert_false(
            schema::validate(
                s,
                "{\"score\":50,\"weight\":0,\"code\":\"ab\",\"role\":\"medic\",\"kind\":\"demo\",\"nums\":[]}",
                err,
            ),
        );
        sub.assert_true(find(err[..], "$.nums") >= 0);

        err.clear();
        sub.assert_false(
            schema::validate(
                s,
                "{\"score\":50,\"weight\":0,\"code\":\"ab\",\"role\":\"medic\",\"kind\":\"demo\",\"nums\":[1,2,3,4]}",
                err,
            ),
        );
        sub.assert_true(find(err[..], "$.nums") >= 0);
    };
}

fn test_raw_malformed_and_depth(t: lit::T&) {
    t.run("schema::raw skips structural checks but validates JSON syntax and trailing bytes") { sub =>
        let raw_s = schema::raw("{\"type\":\"object\",\"properties\":{\"x\":{\"type\":\"integer\"}}}");
        var err: u8[>..] = [];

        sub.assert_true(schema::validate(raw_s, "{\"x\":\"not_an_int\"}", err));
        sub.assert_true(schema::validate(raw_s, "[1, 2, true, null, {\"a\": \"b\"}]", err));

        err.clear();
        sub.assert_false(schema::validate(raw_s, "", err));
        sub.assert_false(schema::validate(raw_s, "{\"x\":1} trailing", err));
        sub.assert_false(schema::validate(raw_s, "{\"x\":}", err));
    };

    t.run("Depth limit 64 accepted, depth 65 rejected") { sub =>
        var nested64: u8[>..] = [];
        for _ in 64 { nested64.push('['); }
        for _ in 64 { nested64.push(']'); }

        var nested65: u8[>..] = [];
        for _ in 65 { nested65.push('['); }
        for _ in 65 { nested65.push(']'); }

        let raw_s = schema::raw("{}");
        var err: u8[>..] = [];
        sub.assert_true(schema::validate(raw_s, nested64[..], err), "depth 64 raw passes");
        sub.assert_eq(err.len, 0);

        err.clear();
        sub.assert_false(schema::validate(raw_s, nested65[..], err), "depth 65 raw rejected");
        sub.assert_true(find(err[..], "depth") >= 0);

        // Depth 65 via ignored additional property inside a typed object
        var obj = schema::object();
        obj.prop_string("ok", "Ok", true);
        var extra_payload: u8[>..] = [];
        extra_payload.append("{\"ok\":\"yes\",\"extra\":");
        extra_payload.append(nested64[..]);
        extra_payload.push('}');

        err.clear();
        sub.assert_false(
            schema::validate(obj, extra_payload[..], err),
            "depth 65 inside additional property rejected",
        );
        sub.assert_true(find(err[..], "$.extra") >= 0);
    };
}

fn main() {
    let runner = lit::new_runner("mcp_schema Verification Suite");
    lit::run_case(runner, "1. Schema Builder & Draft 2020-12 Emit", test_emit_basic_and_mutators);
    lit::run_case(runner, "2. Schema Validation Types & Paths", test_validate_types_and_paths);
    lit::run_case(runner, "3. Schema Validation Constraints", test_validate_constraints);
    lit::run_case(runner, "4. Raw Schema, Malformed JSON & Depth Limit", test_raw_malformed_and_depth);
    assert(lit::finish(runner));
}
