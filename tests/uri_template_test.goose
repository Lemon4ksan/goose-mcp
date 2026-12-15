// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Unit test suite for RFC 6570 Level 1-3 URI template matcher and decimal cursor pagination.
//
// RUN: goose build -o %t.exe %s
// RUN: %t.exe
import std;
import json;
import uri_template from "../server";
import uri_template.pagination;
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";

namespace srv = mcp_server;

fn test_template_validation(t: lit::T&) {
    t.run("Valid and invalid RFC 6570 templates") { sub =>
        sub.assert_true(srv::is_valid_uri_template("tf2://summary"), "static literal");
        sub.assert_true(srv::is_valid_uri_template("tf2://demo/{id}"), "level 1");
        sub.assert_true(srv::is_valid_uri_template("file://{+path}"), "level 2 reserved");
        sub.assert_true(srv::is_valid_uri_template("doc://readme{#sec}"), "level 2 fragment");
        sub.assert_true(srv::is_valid_uri_template("file://report{.fmt}"), "level 3 label");
        sub.assert_true(srv::is_valid_uri_template("gh://{/owner,repo}"), "level 3 path");
        sub.assert_true(srv::is_valid_uri_template("/search{?q,page}"), "level 3 query");
        sub.assert_true(srv::is_valid_uri_template("/search?v=1{&q,page}"), "level 3 query cont");
        sub.assert_true(
            srv::is_valid_uri_template("{a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p}"),
            "exactly 16 params allowed",
        );

        sub.assert_false(srv::is_valid_uri_template(""), "empty template rejected");
        sub.assert_false(srv::is_valid_uri_template("tf2://demo/{id"), "unclosed brace");
        sub.assert_false(srv::is_valid_uri_template("tf2://demo/id}"), "unopened brace");
        sub.assert_false(srv::is_valid_uri_template("tf2://demo/{}"), "empty expr");
        sub.assert_false(srv::is_valid_uri_template("tf2://demo/{!a}"), "bad operator");
        sub.assert_false(srv::is_valid_uri_template("tf2://demo/{a-b}"), "bad var char");
        sub.assert_false(srv::is_valid_uri_template("tf2://demo/{a,}"), "trailing comma");
        sub.assert_false(
            srv::is_valid_uri_template("{v1,v2,v3,v4,v5,v6,v7,v8,v9,v10,v11,v12,v13,v14,v15,v16,v17}"),
            "over 16 params rejected",
        );
    };
}

fn test_level1_and_level2(t: lit::T&) {
    t.run("Level 1 simple {var} matching") { sub =>
        let p1, ok1 = srv::match_uri_template("tf2://demo/{id}", "tf2://demo/match42");
        sub.assert_true(ok1, "simple suffix match");
        sub.assert_eq(p1.len, 1, "one captured param");
        let v1, f1 = srv::get(p1, "id");
        sub.assert_true(f1, "id present");
        sub.assert_bytes_eq(v1, "match42", "id value");

        let p2, ok2 = srv::match_uri_template("tf2://demo/{id}/ticks", "tf2://demo/match42/ticks");
        sub.assert_true(ok2, "simple mid-path match");
        let v2, f2 = srv::get(p2, "id");
        sub.assert_true(f2 && v2 == "match42", "mid-path id value");

        let p3, ok3 = srv::match_uri_template("tf2://items/{a}-{b}", "tf2://items/red-scout");
        sub.assert_true(ok3, "literal delimiter between vars");
        let va, _ = srv::get(p3, "a");
        let vb, _ = srv::get(p3, "b");
        sub.assert_bytes_eq(va, "red", "a=red");
        sub.assert_bytes_eq(vb, "scout", "b=scout");

        let p4, ok4 = srv::match_uri_template("/coords/{x,y}", "/coords/10,20");
        sub.assert_true(ok4, "multi-var simple");
        let vx, _ = srv::get(p4, "x");
        let vy, _ = srv::get(p4, "y");
        sub.assert_bytes_eq(vx, "10", "x=10");
        sub.assert_bytes_eq(vy, "20", "y=20");

        let _, bad1 = srv::match_uri_template("tf2://demo/{id}", "tf2://demo/a/b");
        sub.assert_false(bad1, "simple var does not cross slash");
        let _, bad2 = srv::match_uri_template("tf2://demo/{id}", "tf2://demo/");
        sub.assert_false(bad2, "simple var rejects empty value");
    };

    t.run("Level 2 reserved {+var} and fragment {#var}") { sub =>
        let p1, ok1 = srv::match_uri_template("file://{+path}", "file:///tmp/demos/cp_badlands.dem");
        sub.assert_true(ok1, "reserved matches slashes");
        let path1, _ = srv::get(p1, "path");
        sub.assert_bytes_eq(path1, "/tmp/demos/cp_badlands.dem", "full path captured");

        let p2, ok2 = srv::match_uri_template(
            "tf2://demos/{+path}/meta",
            "tf2://demos/2026/lan/game1.dem/meta",
        );
        sub.assert_true(ok2, "reserved stops before suffix literal");
        let path2, _ = srv::get(p2, "path");
        sub.assert_bytes_eq(path2, "2026/lan/game1.dem", "path up to /meta");

        let p3, ok3 = srv::match_uri_template("tf2://doc{#section}", "tf2://doc#overview");
        sub.assert_true(ok3, "fragment matches");
        let sec, _ = srv::get(p3, "section");
        sub.assert_bytes_eq(sec, "overview", "section captured");

        let p4, ok4 = srv::match_uri_template("tf2://doc{#x,y}", "tf2://doc#a,b");
        sub.assert_true(ok4, "multi-var fragment");
        let fx, _ = srv::get(p4, "x");
        let fy, _ = srv::get(p4, "y");
        sub.assert_bytes_eq(fx, "a", "fx=a");
        sub.assert_bytes_eq(fy, "b", "fy=b");

        let _, bad_frag = srv::match_uri_template("tf2://doc{#section}", "tf2://doc");
        sub.assert_false(bad_frag, "fragment requires #");
    };
}

fn test_level3_operators(t: lit::T&) {
    t.run("Level 3 label {.var} and path segment {/var}") { sub =>
        let p1, ok1 = srv::match_uri_template("tf2://report{.ext}", "tf2://report.json");
        sub.assert_true(ok1, "label single var");
        let ext, _ = srv::get(p1, "ext");
        sub.assert_bytes_eq(ext, "json", "ext=json");

        let p2, ok2 = srv::match_uri_template("tf2://host{.a,b}", "tf2://host.example.org");
        sub.assert_true(ok2, "label multi var");
        let la, _ = srv::get(p2, "a");
        let lb, _ = srv::get(p2, "b");
        sub.assert_bytes_eq(la, "example", "a=example");
        sub.assert_bytes_eq(lb, "org", "b=org");

        let p3, ok3 = srv::match_uri_template("gh://{/owner,repo}", "gh:///lemon/goose-mcp");
        sub.assert_true(ok3, "path segment multi var");
        let owner, _ = srv::get(p3, "owner");
        let repo, _ = srv::get(p3, "repo");
        sub.assert_bytes_eq(owner, "lemon", "owner=lemon");
        sub.assert_bytes_eq(repo, "goose-mcp", "repo=goose-mcp");
    };

    t.run("Level 3 form query {?var,var2} and {&var}") { sub =>
        let p1, ok1 = srv::match_uri_template("/search{?q,page}", "/search?q=scout&page=3");
        sub.assert_true(ok1, "query full match");
        let q1, _ = srv::get(p1, "q");
        let pg1, _ = srv::get(p1, "page");
        sub.assert_bytes_eq(q1, "scout", "q=scout");
        sub.assert_bytes_eq(pg1, "3", "page=3");

        let p2, ok2 = srv::match_uri_template("/search{?q,page}", "/search?page=3&q=scout");
        sub.assert_true(ok2, "query out-of-order match");
        let q2, _ = srv::get(p2, "q");
        let pg2, _ = srv::get(p2, "page");
        sub.assert_bytes_eq(q2, "scout", "reordered q=scout");
        sub.assert_bytes_eq(pg2, "3", "reordered page=3");

        let p3, ok3 = srv::match_uri_template("/search{?q,page}", "/search?q=only");
        sub.assert_true(ok3, "query partial match");
        let q3, fq3 = srv::get(p3, "q");
        let _, fpg3 = srv::get(p3, "page");
        sub.assert_true(fq3 && q3 == "only", "partial q=only");
        sub.assert_false(fpg3, "omitted page absent");

        let p4, ok4 = srv::match_uri_template("/search{?q,page}", "/search");
        sub.assert_true(ok4, "query omitted altogether");
        sub.assert_eq(p4.len, 0, "no params when query omitted");

        let _, bad_key = srv::match_uri_template("/search{?q,page}", "/search?unknown=1");
        sub.assert_false(bad_key, "unknown query key rejected");

        let _, bad_eq = srv::match_uri_template("/search{?q}", "/search?q");
        sub.assert_false(bad_eq, "missing = rejected");

        let p5, ok5 = srv::match_uri_template(
            "tf2://item{/id}{?format,raw}{#frag}",
            "tf2://item/42?format=json&raw=1#top",
        );
        sub.assert_true(ok5, "combined {/id}{?format,raw}{#frag}");
        let id5, _ = srv::get(p5, "id");
        let fmt5, _ = srv::get(p5, "format");
        let raw5, _ = srv::get(p5, "raw");
        let frag5, _ = srv::get(p5, "frag");
        sub.assert_bytes_eq(id5, "42", "id=42");
        sub.assert_bytes_eq(fmt5, "json", "format=json");
        sub.assert_bytes_eq(raw5, "1", "raw=1");
        sub.assert_bytes_eq(frag5, "top", "frag=top");

        let p6, ok6 = srv::match_uri_template("/api?v=1{&a,b}", "/api?v=1&a=10&b=20");
        sub.assert_true(ok6, "query continuation {&a,b}");
        let a6, _ = srv::get(p6, "a");
        let b6, _ = srv::get(p6, "b");
        sub.assert_bytes_eq(a6, "10", "a=10");
        sub.assert_bytes_eq(b6, "20", "b=20");
    };
}

fn test_pagination_cursors(t: lit::T&) {
    t.run("Decimal cursor pagination windows") { sub =>
        // Single page when page_size == 0
        let pg0, st0 = srv::compute_page(10, 0, "", false);
        sub.assert_true(st0 == srv::CursorStatus.Ok, "page_size=0 ok");
        sub.assert_eq(pg0.start, 0, "start=0");
        sub.assert_eq(pg0.end, 10, "end=10");
        sub.assert_false(pg0.has_next, "no nextCursor when page_size=0");

        // Multi-page traversal: total=7, page_size=3 -> [0..3) "3", [3..6) "6", [6..7) none
        let pg1, st1 = srv::compute_page(7, 3, "", false);
        sub.assert_true(st1 == srv::CursorStatus.Ok, "page 1 ok");
        sub.assert_eq(pg1.start, 0, "p1 start");
        sub.assert_eq(pg1.end, 3, "p1 end");
        sub.assert_true(pg1.has_next, "p1 has_next");
        sub.assert_bytes_eq(pg1.next_cursor[..], "3", "p1 nextCursor=3");

        var json_buf: u8[>..] = [];
        srv::write_next_cursor_field(pg1, json_buf);
        sub.assert_bytes_eq(json_buf[..], ",\"nextCursor\":\"3\"", "json nextCursor emitted");

        let pg2, st2 = srv::compute_page(7, 3, pg1.next_cursor[..], true);
        sub.assert_true(st2 == srv::CursorStatus.Ok, "page 2 ok");
        sub.assert_eq(pg2.start, 3, "p2 start");
        sub.assert_eq(pg2.end, 6, "p2 end");
        sub.assert_true(pg2.has_next, "p2 has_next");
        sub.assert_bytes_eq(pg2.next_cursor[..], "6", "p2 nextCursor=6");

        let pg3, st3 = srv::compute_page(7, 3, pg2.next_cursor[..], true);
        sub.assert_true(st3 == srv::CursorStatus.Ok, "page 3 ok");
        sub.assert_eq(pg3.start, 6, "p3 start");
        sub.assert_eq(pg3.end, 7, "p3 end");
        sub.assert_false(pg3.has_next, "p3 has_next=false");

        var tail_buf: u8[>..] = [];
        srv::write_next_cursor_field(pg3, tail_buf);
        sub.assert_eq(tail_buf.len, 0, "no nextCursor emitted on final page");

        // Empty collection without cursor is valid
        let empty_pg, empty_st = srv::compute_page(0, 10, "", false);
        sub.assert_true(empty_st == srv::CursorStatus.Ok, "empty list ok");
        sub.assert_eq(empty_pg.start, 0, "empty start");
        sub.assert_eq(empty_pg.end, 0, "empty end");
        sub.assert_false(empty_pg.has_next, "empty has_next=false");
    };

    t.run("Invalid and out-of-range cursors rejected") { sub =>
        let _, s_empty = srv::compute_page(10, 5, "", true);
        sub.assert_true(s_empty == srv::CursorStatus.InvalidCursor, "empty cursor rejected");

        let _, s_neg = srv::compute_page(10, 5, "-1", true);
        sub.assert_true(s_neg == srv::CursorStatus.InvalidCursor, "negative cursor rejected");

        let _, s_plus = srv::compute_page(10, 5, "+2", true);
        sub.assert_true(s_plus == srv::CursorStatus.InvalidCursor, "plus sign rejected");

        let _, s_alpha = srv::compute_page(10, 5, "abc", true);
        sub.assert_true(s_alpha == srv::CursorStatus.InvalidCursor, "non-decimal rejected");

        let _, s_space = srv::compute_page(10, 5, " 5", true);
        sub.assert_true(s_space == srv::CursorStatus.InvalidCursor, "whitespace rejected");

        let _, s_ovf = srv::compute_page(10, 5, "99999999999999999999", true);
        sub.assert_true(s_ovf == srv::CursorStatus.InvalidCursor, "overflow rejected");

        let _, s_oob1 = srv::compute_page(7, 3, "7", true);
        sub.assert_true(s_oob1 == srv::CursorStatus.InvalidCursor, "cursor == total rejected");

        let _, s_oob2 = srv::compute_page(7, 3, "50", true);
        sub.assert_true(s_oob2 == srv::CursorStatus.InvalidCursor, "cursor > total rejected");

        let _, s_zero_empty = srv::compute_page(0, 3, "0", true);
        sub.assert_true(s_zero_empty == srv::CursorStatus.InvalidCursor, "cursor on empty rejected");
    };
}

fn main() {
    var runner = lit::new_runner("mcp_server URI Template & Pagination Suite", lit::Verbosity.Verbose);

    lit::run_case(runner, "1. RFC 6570 Template Validation", test_template_validation);
    lit::run_case(runner, "2. RFC 6570 Level 1 & Level 2", test_level1_and_level2);
    lit::run_case(runner, "3. RFC 6570 Level 3 Operators", test_level3_operators);
    lit::run_case(runner, "4. Decimal Offset Pagination", test_pagination_cursors);

    let ok = lit::finish(runner);
    assert(ok);
}
