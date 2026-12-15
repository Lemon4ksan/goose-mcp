// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Bounded newline-framed stdio MCP transport (`serve_stdio`) and synchronous `StdioPump`.
namespace mcp_transport;

import std;
import os;
import wire.error;
import wire.jsonrpc;
import wire.codec;
import types.protocol;
import server.server;
import server.stage;
import server.result;
import server.dispatch;
import .memory;

enum StdioLineStatus {
    None,
    Line,
    Oversized,
    Eof,
}

struct StdioFrameSpan {
    off: i64 = 0,
    len: i64 = 0,
}

// Incremental bounded newline-delimited frame scanner with oversized-line recovery.
root struct StdioLineReader {
    line_buf:       u8[>..]             = [],
    tail_buf:       u8[>..]             = [],
    tail_pos:       i64                 = 0,
    discarding:     bool                = false,
    eof:            bool                = false,
    deferred_data:  u8[>..]             = [],
    deferred_spans: StdioFrameSpan[>..] = [],
    deferred_head:  i64                 = 0,
}

var stdio_global_reader = StdioLineReader { .. };

// Synchronous bidirectional server-to-client pump over stdin/stdout.
struct StdioPump {
    max_message_bytes: i64 = 4194304,
}

fn reset_stdio_reader(r: StdioLineReader&) {
    r.line_buf.clear();
    r.tail_buf.clear();
    r.tail_pos = 0;
    r.discarding = false;
    r.eof = false;
    r.deferred_data.clear();
    r.deferred_spans.clear();
    r.deferred_head = 0;
}

fn write_frame_stdout(frame: const u8[:]) {
    ::write_stdout(frame);
    ::write_stdout("\n");
    ::flush_stdout();
}

fn log_stderr(msg: const u8[:]) {
    ::write_stderr(msg);
}

fn log_stderr_line(msg: const u8[:]) {
    ::write_stderr(msg);
    ::write_stderr("\n");
}

fn strip_trailing_cr(buf: u8[>..]&) {
    if buf.len > 0 && buf[buf.len - 1] == '\r' {
        buf.pop();
    }
}

// Appends raw input bytes into the reader's pending unparsed tail buffer.
fn feed_stdio_bytes(r: StdioLineReader&, chunk: const u8[:]) {
    guard chunk.len > 0 else { return; }
    let pos = r.tail_pos;
    if pos < 0 || pos >= r.tail_buf.len {
        r.tail_buf.clear();
        r.tail_pos = 0;
    } else if pos > 4096 {
        var rem: u8[>..] = [];
        rem.append(r.tail_buf[pos..]);
        r.tail_buf.clear();
        r.tail_buf.append(rem[..]);
        r.tail_pos = 0;
    }
    r.tail_buf.append(chunk);
}

fn mark_stdio_eof(r: StdioLineReader&) {
    r.eof = true;
}

fn finish_scanned_line(r: StdioLineReader&, out_line: u8[>..]&) -> StdioLineStatus {
    if r.discarding {
        r.discarding = false;
        r.line_buf.clear();
        return StdioLineStatus.Oversized;
    }
    strip_trailing_cr(r.line_buf);
    out_line.clear();
    out_line.append(r.line_buf[..]);
    r.line_buf.clear();
    return StdioLineStatus.Line;
}

fn scan_tail_for_newline(r: StdioLineReader&, max_bytes: i64, out_line: u8[>..]&) -> StdioLineStatus {
    let limit = if max_bytes > 0 { max_bytes } else { mcp_wire::DEFAULT_MAX_MESSAGE_BYTES };
    let start = r.tail_pos;
    guard start >= 0 && start <= r.tail_buf.len else {
        r.tail_buf.clear();
        r.tail_pos = 0;
        return StdioLineStatus.None;
    }
    for b, off in r.tail_buf[start..] {
        if b == '\n' {
            r.tail_pos = start + off + 1;
            return finish_scanned_line(r, out_line);
        }
        if r.discarding { continue; }
        if r.line_buf.len >= limit {
            r.discarding = true;
            r.line_buf.clear();
            continue;
        }
        r.line_buf.push(b);
    }
    r.tail_buf.clear();
    r.tail_pos = 0;
    return StdioLineStatus.None;
}

// Consumes already-fed bytes from `r` without touching OS stdin.
fn poll_stdio_line(r: StdioLineReader&, max_bytes: i64, out_line: u8[>..]&) -> StdioLineStatus {
    out_line.clear();
    let st = scan_tail_for_newline(r, max_bytes, out_line);
    if st != StdioLineStatus.None { return st; }
    if !r.eof { return StdioLineStatus.None; }
    if r.discarding {
        r.discarding = false;
        r.line_buf.clear();
        return StdioLineStatus.Oversized;
    }
    if r.line_buf.len > 0 {
        strip_trailing_cr(r.line_buf);
        out_line.append(r.line_buf[..]);
        r.line_buf.clear();
        return StdioLineStatus.Line;
    }
    return StdioLineStatus.Eof;
}

// Reads newline-delimited lines from stdin (non-blocking per line) until a frame, oversized error, or EOF.
fn read_next_stdio_line(r: StdioLineReader&, max_bytes: i64, out_line: u8[>..]&) -> StdioLineStatus {
    let limit = if max_bytes > 0 { max_bytes } else { mcp_wire::DEFAULT_MAX_MESSAGE_BYTES };
    var chunk: u8[>..] = [];
    loop {
        let st = poll_stdio_line(r, max_bytes, out_line);
        if st != StdioLineStatus.None { return st; }
        chunk.clear();
        let ok = ::read_line(chunk);
        if !ok {
            mark_stdio_eof(r);
            continue;
        }
        strip_trailing_cr(chunk);
        if r.line_buf.len == 0 && !r.discarding {
            if chunk.len > limit { return StdioLineStatus.Oversized; }
            out_line.clear();
            out_line.append(chunk[..]);
            return StdioLineStatus.Line;
        }
        feed_stdio_bytes(r, chunk[..]);
        feed_stdio_bytes(r, "\n");
    }
}

fn push_deferred_stdio_frame(r: StdioLineReader&, frame: const u8[:]) {
    let off = r.deferred_data.len;
    r.deferred_data.append(frame);
    r.deferred_spans.push(StdioFrameSpan { off: off, len: frame.len });
}

fn pop_deferred_stdio_frame(r: StdioLineReader&, out: u8[>..]&) -> bool {
    out.clear();
    let head = r.deferred_head;
    guard head >= 0 && head < r.deferred_spans.len else { return false; }
    let sp = r.deferred_spans[head];
    r.deferred_head = head + 1;
    let off = sp.off;
    let len = sp.len;
    let end = off + len;
    if len > 0 && off >= 0 && end >= off && end <= r.deferred_data.len {
        out.append(r.deferred_data[off..end]);
    }
    if r.deferred_head >= r.deferred_spans.len {
        r.deferred_data.clear();
        r.deferred_spans.clear();
        r.deferred_head = 0;
    }
    return true;
}

fn emit_stdio_oversized_error() {
    var err_buf: u8[>..] = [];
    mcp_wire::encode_error(
        err_buf,
        mcp_wire::RpcId.Null,
        mcp_wire::RpcErrorCode.InvalidRequest,
        "message exceeds max_message_bytes",
    );
    write_frame_stdout(err_buf[..]);
}

fn init_stdio_pump_reader(tmp_reader: StdioLineReader&) {
    let pos = stdio_global_reader.tail_pos;
    if pos >= 0 && pos < stdio_global_reader.tail_buf.len {
        tmp_reader.tail_buf.append(stdio_global_reader.tail_buf[pos..]);
        stdio_global_reader.tail_pos = stdio_global_reader.tail_buf.len;
    }
    if stdio_global_reader.eof {
        tmp_reader.eof = true;
    }
}

fn flush_stdio_pump_reader(tmp_reader: const StdioLineReader&) {
    let pos = tmp_reader.tail_pos;
    if pos >= 0 && pos < tmp_reader.tail_buf.len {
        stdio_global_reader.tail_buf.append(tmp_reader.tail_buf[pos..]);
    }
    if tmp_reader.eof {
        stdio_global_reader.eof = true;
    }
}

fn handle_pump_line(
    line:      const u8[:],
    req_id:    mcp_wire::RpcId,
    max_bytes: i64,
    resp_out:  u8[>..]&,
    pong:      u8[>..]&,
) -> bool {
    if frame_matches_rpc_id(line, req_id, max_bytes) {
        resp_out.clear();
        resp_out.append(line);
        return true;
    }
    if mcp_server::try_reply_interleaved_ping(line, max_bytes, pong) {
        write_frame_stdout(pong[..]);
        return false;
    }
    push_deferred_stdio_frame(stdio_global_reader, line);
    return false;
}

// Synchronous bidirectional exchange used by `RequestCtx<StdioPump>`.
fn pump_exchange(
    _p:        StdioPump&,
    req_json:  const u8[:],
    req_id:    mcp_wire::RpcId,
    max_bytes: i64,
    resp_out:  u8[>..]&,
) -> mcp_server::ServerReqStatus {
    write_frame_stdout(req_json);

    var tmp_reader = StdioLineReader { .. };
    init_stdio_pump_reader(tmp_reader);

    var line: u8[>..] = [];
    var pong: u8[>..] = [];
    var status = mcp_server::ServerReqStatus.TransportClosed;
    loop {
        let st = read_next_stdio_line(tmp_reader, max_bytes, line);
        if st == StdioLineStatus.Eof { break; }
        if st == StdioLineStatus.Oversized { emit_stdio_oversized_error(); continue; }
        if line.len == 0 { continue; }
        if handle_pump_line(line[..], req_id, max_bytes, resp_out, pong) {
            status = mcp_server::ServerReqStatus.Ok;
            break;
        }
    }
    flush_stdio_pump_reader(tmp_reader);
    return status;
}

fn next_stdio_frame_or_line(
    r:         StdioLineReader&,
    max_bytes: i64,
    out_line:  u8[>..]&,
) -> StdioLineStatus {
    if pop_deferred_stdio_frame(r, out_line) {
        return StdioLineStatus.Line;
    }
    return read_next_stdio_line(r, max_bytes, out_line);
}

// Runs the stdio MCP server loop reading bounded stdin chunks and writing single-line frames to stdout.
fn serve_stdio<Stage, F>(srv: mcp_server::Server&, stage: Stage&) {
    reset_stdio_reader(stdio_global_reader);
    var pump = StdioPump {
        max_message_bytes: srv.config.max_message_bytes,
    };
    var outbox = mcp_server::outbox_new();
    var line: u8[>..] = [];

    while srv.lifecycle != mcp_types::ServerLifecycleState.Closed {
        let st = next_stdio_frame_or_line(stdio_global_reader, srv.config.max_message_bytes, line);
        if st == StdioLineStatus.Eof {
            mcp_server::close_server(srv);
            break;
        }
        if st == StdioLineStatus.Oversized {
            emit_stdio_oversized_error();
            continue;
        }
        if line.len == 0 { continue; }
        mcp_server::set_now_ms(srv, ::time_ns() / 1000000);
        mcp_server::clear(outbox);
        let keep = mcp_server::dispatch_frame<Stage, StdioPump>(
            srv,
            line[..],
            stage,
            pump,
            outbox,
        ) { ctx, ev => F(ctx, ev); };
        for i in mcp_server::frame_count(outbox) {
            write_frame_stdout(mcp_server::frame_at(outbox, i));
        }
        if !keep { break; }
    }
    reset_stdio_reader(stdio_global_reader);
}

fn serve_stdio<F>(srv: mcp_server::Server&) {
    var st = mcp_server::NoOpStage {};
    serve_stdio<mcp_server::NoOpStage>(srv, st) { ctx, ev => F(ctx, ev); };
}
