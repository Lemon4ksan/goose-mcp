#!/usr/bin/env python3

# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Lemon4ksan

"""tools/mcp_interop_smoke.py.

Zero-dependency Python 3 external MCP client interop smoke harness.
Exercises real compiled `examples/echo_stdio.goose` over OS stdin/stdout pipes
and compiled `examples/http_server.goose` over real loopback TCP sockets
(Streamable HTTP POST /mcp, concurrent stateful sessions, live Legacy SSE
GET /sse + POST /messages, and DELETE /mcp session teardown).
"""

from __future__ import annotations

import argparse
import json
import os
import queue
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

PROTOCOL_VERSION = "2025-11-25"


def repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def find_goose_binary(override: str = "") -> str:
    if override:
        return override
    found = shutil.which("goose")
    if found:
        return found
    home = Path.home()
    pattern = ".goose/*/goose.exe" if sys.platform == "win32" else ".goose/*/goose"
    candidates = sorted(home.glob(pattern))
    if candidates:
        return str(candidates[0])
    return "goose"


def build_goose_env(root: Path) -> dict[str, str]:
    env = dict(os.environ)
    if sys.platform == "win32" and not env.get("GOOSE_CC"):
        cc_win = root / "tools" / "cc_windows.cmd"
        fallback = cc_win if cc_win.exists() else (root / "tools" / "gcc_noavx.cmd")
        if fallback.exists():
            env["GOOSE_CC"] = str(fallback)
    return env


def compile_example(
    root: Path,
    goose_bin: str,
    src_rel: str,
    out_dir: Path,
    name: str,
    env: dict[str, str],
) -> Path:
    suffix = ".exe" if sys.platform == "win32" else ""
    out_path = out_dir / f"{name}{suffix}"
    cmd = [goose_bin, "build", "-O2", "-o", str(out_path), str(root / src_rel)]
    res = subprocess.run(
        cmd,
        cwd=str(root),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if res.returncode != 0 or not out_path.exists():
        raise RuntimeError(
            f"failed to compile {src_rel} (exit {res.returncode}):\n{res.stdout}\n{res.stderr}"
        )
    return out_path


def find_free_tcp_port(host: str = "127.0.0.1") -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((host, 0))
        return int(s.getsockname()[1])


def start_pipe_reader(stream: Any, q: queue.Queue[bytes | None]) -> threading.Thread:
    def _worker() -> None:
        try:
            while True:
                line = stream.readline()
                if not line:
                    break
                q.put(line)
        finally:
            q.put(None)

    t = threading.Thread(target=_worker, daemon=True)
    t.start()
    return t


def expect_json_line(q: queue.Queue[bytes | None], timeout: float, label: str) -> dict[str, Any]:
    try:
        raw = q.get(timeout=timeout)
    except queue.Empty as exc:
        raise AssertionError(f"timeout waiting for stdout JSON-RPC line ({label})") from exc
    if raw is None:
        raise AssertionError(f"unexpected EOF on stdout ({label})")
    text = raw.decode("utf-8", errors="strict").rstrip("\r\n")
    if "\n" in text or "\r" in text or not text:
        raise AssertionError(f"non-single-line or empty stdout frame ({label}): {text!r}")
    try:
        obj = json.loads(text)
    except json.JSONDecodeError as exc:
        raise AssertionError(f"stdout pollution / invalid JSON ({label}): {text!r}") from exc
    if not isinstance(obj, dict) or obj.get("jsonrpc") != "2.0":
        raise AssertionError(f"invalid JSON-RPC 2.0 envelope ({label}): {obj!r}")
    return obj


def send_json_line(proc: subprocess.Popen[bytes], payload: dict[str, Any]) -> None:
    assert proc.stdin is not None
    raw = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
    proc.stdin.write(raw)
    proc.stdin.flush()


def run_stdio_smoke(exe_path: Path, timeout: float) -> None:
    print(f"[stdio] launching {exe_path.name} ...")
    proc = subprocess.Popen(
        [str(exe_path)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        bufsize=0,
    )
    stdout_q: queue.Queue[bytes | None] = queue.Queue()
    stderr_q: queue.Queue[bytes | None] = queue.Queue()
    assert proc.stdout is not None and proc.stderr is not None
    start_pipe_reader(proc.stdout, stdout_q)
    start_pipe_reader(proc.stderr, stderr_q)

    try:
        # 1. initialize (MCP 2025-11-25)
        send_json_line(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "mcp-interop-smoke", "version": "0.1.0"},
                },
            },
        )
        init_resp = expect_json_line(stdout_q, timeout, "initialize")
        assert init_resp.get("id") == 1, init_resp
        res = init_resp["result"]
        assert res["protocolVersion"] == PROTOCOL_VERSION, res
        assert res["serverInfo"]["name"] == "echo-stdio", res
        assert "tools" in res["capabilities"], res

        # 2. notifications/initialized (must not emit a response)
        send_json_line(proc, {"jsonrpc": "2.0", "method": "notifications/initialized"})

        # 3. ping
        send_json_line(proc, {"jsonrpc": "2.0", "id": 2, "method": "ping"})
        ping_resp = expect_json_line(stdout_q, timeout, "ping")
        assert ping_resp.get("id") == 2 and ping_resp.get("result") == {}, ping_resp

        # 4. tools/list
        send_json_line(proc, {"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
        tlist_resp = expect_json_line(stdout_q, timeout, "tools/list")
        assert tlist_resp.get("id") == 3, tlist_resp
        tool_names = [t["name"] for t in tlist_resp["result"]["tools"]]
        assert "echo" in tool_names, tool_names

        # 5. tools/call (echo success)
        send_json_line(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "echo", "arguments": {"message": "hello-interop"}},
            },
        )
        tcall_ok = expect_json_line(stdout_q, timeout, "tools/call ok")
        assert tcall_ok.get("id") == 4, tcall_ok
        assert not tcall_ok["result"].get("isError", False), tcall_ok
        assert tcall_ok["result"]["content"][0]["text"] == "hello-interop", tcall_ok

        # 6. tools/call (error case: missing required message)
        send_json_line(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "echo", "arguments": {}},
            },
        )
        tcall_err = expect_json_line(stdout_q, timeout, "tools/call error")
        assert tcall_err.get("id") == 5, tcall_err
        is_rpc_err = "error" in tcall_err and tcall_err["error"].get("code") == -32602
        is_tool_err = "result" in tcall_err and tcall_err["result"].get("isError") is True
        assert is_rpc_err or is_tool_err, tcall_err

        # 7. resources/list
        send_json_line(proc, {"jsonrpc": "2.0", "id": 6, "method": "resources/list"})
        rlist_resp = expect_json_line(stdout_q, timeout, "resources/list")
        assert rlist_resp.get("id") == 6, rlist_resp
        uris = [r["uri"] for r in rlist_resp["result"]["resources"]]
        assert "echo://greeting" in uris, uris

        # 8. resources/read
        send_json_line(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "resources/read",
                "params": {"uri": "echo://greeting"},
            },
        )
        rread_resp = expect_json_line(stdout_q, timeout, "resources/read")
        assert rread_resp.get("id") == 7, rread_resp
        contents = rread_resp["result"]["contents"]
        assert contents[0]["uri"] == "echo://greeting", contents
        assert contents[0]["text"] == "hello from goose-mcp", contents

        # 9. prompts/list
        send_json_line(proc, {"jsonrpc": "2.0", "id": 8, "method": "prompts/list"})
        plist_resp = expect_json_line(stdout_q, timeout, "prompts/list")
        assert plist_resp.get("id") == 8, plist_resp
        pnames = [p["name"] for p in plist_resp["result"]["prompts"]]
        assert "greet" in pnames, pnames

        # 10. prompts/get
        send_json_line(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 9,
                "method": "prompts/get",
                "params": {"name": "greet", "arguments": {"name": "Alice"}},
            },
        )
        pget_resp = expect_json_line(stdout_q, timeout, "prompts/get")
        assert pget_resp.get("id") == 9, pget_resp
        msgs = pget_resp["result"]["messages"]
        assert msgs[0]["role"] == "user", msgs
        assert "Alice" in msgs[0]["content"]["text"], msgs

        # Clean EOF shutdown
        assert proc.stdin is not None
        proc.stdin.close()
        eof_marker = stdout_q.get(timeout=timeout)
        assert eof_marker is None, f"unexpected trailing stdout after close: {eof_marker!r}"
        rc = proc.wait(timeout=timeout)
        assert rc == 0, f"echo_stdio exited with code {rc}"
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)

    print("[stdio] PASSED all 10 MCP 2025-11-25 stdio checks (strict single-line JSON-RPC).")


class HttpStreamSocket:
    """Minimal raw HTTP/1.1 TCP client supporting Content-Length, chunked, and live SSE."""

    def __init__(self, host: str, port: int, timeout: float) -> None:
        self.host = host
        self.port = port
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        self.buf = bytearray()

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass

    def _fill(self) -> None:
        chunk = self.sock.recv(4096)
        if not chunk:
            raise EOFError("socket closed by peer")
        self.buf.extend(chunk)

    def _read_exact(self, n: int) -> bytes:
        while len(self.buf) < n:
            self._fill()
        data = bytes(self.buf[:n])
        del self.buf[:n]
        return data

    def _read_until(self, marker: bytes) -> bytes:
        while True:
            idx = self.buf.find(marker)
            if idx >= 0:
                end = idx + len(marker)
                data = bytes(self.buf[:end])
                del self.buf[:end]
                return data
            self._fill()

    def send_request(
        self,
        method: str,
        path: str,
        headers: dict[str, str] | None = None,
        body: bytes = b"",
    ) -> None:
        hdrs = {
            "Host": f"{self.host}:{self.port}",
            "Connection": "keep-alive",
        }
        if body:
            hdrs["Content-Length"] = str(len(body))
        if headers:
            hdrs.update(headers)
        lines = [f"{method} {path} HTTP/1.1"]
        for k, v in hdrs.items():
            lines.append(f"{k}: {v}")
        raw = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + body
        self.sock.sendall(raw)

    def read_headers(self) -> tuple[int, dict[str, str]]:
        raw_head = self._read_until(b"\r\n\r\n").decode("latin-1")
        lines = raw_head.split("\r\n")
        status_parts = lines[0].split(" ", 2)
        status = int(status_parts[1])
        hdrs: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                hdrs[k.strip().lower()] = v.strip()
        return status, hdrs

    def read_chunked_piece(self) -> bytes | None:
        size_line = self._read_until(b"\r\n")[:-2]
        size_hex = size_line.split(b";", 1)[0].strip()
        chunk_len = int(size_hex, 16)
        if chunk_len == 0:
            # Consume trailing headers/CRLF after terminating chunk.
            while True:
                trailer = self._read_until(b"\r\n")
                if trailer == b"\r\n":
                    break
            return None
        data = self._read_exact(chunk_len)
        crlf = self._read_exact(2)
        if crlf != b"\r\n":
            raise AssertionError(f"malformed HTTP chunk terminator: {crlf!r}")
        return data

    def read_response(self) -> tuple[int, dict[str, str], bytes]:
        status, hdrs = self.read_headers()
        if status in (204, 304) or 100 <= status < 200:
            return status, hdrs, b""
        if "chunked" in hdrs.get("transfer-encoding", "").lower():
            parts: list[bytes] = []
            while True:
                piece = self.read_chunked_piece()
                if piece is None:
                    break
                parts.append(piece)
            return status, hdrs, b"".join(parts)
        if "content-length" in hdrs:
            clen = int(hdrs["content-length"])
            return status, hdrs, self._read_exact(clen) if clen > 0 else b""
        # Fallback read until EOF
        while True:
            try:
                self._fill()
            except EOFError:
                break
        data = bytes(self.buf)
        self.buf.clear()
        return status, hdrs, data


class SseEventReader:
    """Incremental W3C SSE parser over chunked or raw HttpStreamSocket."""

    def __init__(self, conn: HttpStreamSocket, chunked: bool) -> None:
        self.conn = conn
        self.chunked = chunked
        self.text_buf = ""
        self.cur_event = "message"
        self.cur_data: list[str] = []
        self.cur_id = ""

    def _feed_text(self, text: str) -> list[dict[str, str]]:
        events: list[dict[str, str]] = []
        self.text_buf += text
        while "\n" in self.text_buf:
            line, self.text_buf = self.text_buf.split("\n", 1)
            if line.endswith("\r"):
                line = line[:-1]
            if line == "":
                if self.cur_data:
                    events.append(
                        {
                            "event": self.cur_event,
                            "data": "\n".join(self.cur_data),
                            "id": self.cur_id,
                        }
                    )
                self.cur_event = "message"
                self.cur_data = []
                continue
            if line.startswith(":"):
                continue
            if ":" in line:
                field, val = line.split(":", 1)
                if val.startswith(" "):
                    val = val[1:]
            else:
                field, val = line, ""
            if field == "event":
                self.cur_event = val
            elif field == "data":
                self.cur_data.append(val)
            elif field == "id":
                self.cur_id = val
        return events

    def next_event(self) -> dict[str, str]:
        while True:
            if self.chunked:
                piece = self.conn.read_chunked_piece()
                if piece is None:
                    raise EOFError("SSE stream terminated by 0-length chunk")
            else:
                self.conn._fill()
                piece = bytes(self.conn.buf)
                self.conn.buf.clear()
            events = self._feed_text(piece.decode("utf-8", errors="strict"))
            if events:
                return events[0]


def http_once(
    host: str,
    port: int,
    method: str,
    path: str,
    headers: dict[str, str] | None = None,
    body_obj: dict[str, Any] | None = None,
    timeout: float = 10.0,
) -> tuple[int, dict[str, str], bytes]:
    body = json.dumps(body_obj, separators=(",", ":")).encode("utf-8") if body_obj is not None else b""
    conn = HttpStreamSocket(host, port, timeout)
    try:
        conn.send_request(method, path, headers=headers, body=body)
        return conn.read_response()
    finally:
        conn.close()


def parse_mcp_http_payload(hdrs: dict[str, str], body: bytes) -> dict[str, Any]:
    ctype = hdrs.get("content-type", "").lower()
    text = body.decode("utf-8", errors="strict")
    if "text/event-stream" in ctype:
        data_lines: list[str] = []
        for raw_line in text.splitlines():
            if raw_line.startswith("data:"):
                val = raw_line[5:]
                if val.startswith(" "):
                    val = val[1:]
                data_lines.append(val)
            elif raw_line == "" and data_lines:
                return json.loads("\n".join(data_lines))
        if data_lines:
            return json.loads("\n".join(data_lines))
        raise AssertionError(f"SSE response contained no data event: {text!r}")
    return json.loads(text)


def wait_for_tcp_ready(host: str, port: int, proc: subprocess.Popen[bytes], timeout: float) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            stderr = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
            raise RuntimeError(f"http_server exited prematurely ({proc.returncode}): {stderr}")
        try:
            with socket.create_connection((host, port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise TimeoutError(f"http_server did not bind {host}:{port} within {timeout}s")


def streamable_post_session(
    host: str,
    port: int,
    req_id_base: int,
    msg_text: str,
    timeout: float,
) -> str:
    base_hdrs = {
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
        "MCP-Protocol-Version": PROTOCOL_VERSION,
    }
    st_init, h_init, b_init = http_once(
        host,
        port,
        "POST",
        "/mcp",
        headers=base_hdrs,
        body_obj={
            "jsonrpc": "2.0",
            "id": req_id_base,
            "method": "initialize",
            "params": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": f"http-client-{req_id_base}", "version": "0.1.0"},
            },
        },
        timeout=timeout,
    )
    assert st_init == 200, (st_init, h_init, b_init)
    sid = h_init.get("mcp-session-id", "")
    assert sid, f"missing Mcp-Session-Id header: {h_init}"
    init_json = parse_mcp_http_payload(h_init, b_init)
    assert init_json.get("id") == req_id_base, init_json
    assert init_json["result"]["protocolVersion"] == PROTOCOL_VERSION, init_json

    sess_hdrs = dict(base_hdrs)
    sess_hdrs["Mcp-Session-Id"] = sid

    st_notif, _, b_notif = http_once(
        host,
        port,
        "POST",
        "/mcp",
        headers=sess_hdrs,
        body_obj={"jsonrpc": "2.0", "method": "notifications/initialized"},
        timeout=timeout,
    )
    assert st_notif in (200, 202, 204), (st_notif, b_notif)

    st_call, h_call, b_call = http_once(
        host,
        port,
        "POST",
        "/mcp",
        headers=sess_hdrs,
        body_obj={
            "jsonrpc": "2.0",
            "id": req_id_base + 1,
            "method": "tools/call",
            "params": {"name": "echo", "arguments": {"message": msg_text}},
        },
        timeout=timeout,
    )
    assert st_call == 200, (st_call, h_call, b_call)
    call_json = parse_mcp_http_payload(h_call, b_call)
    assert call_json.get("id") == req_id_base + 1, call_json
    assert call_json["result"]["content"][0]["text"] == msg_text, call_json
    return sid


def run_http_smoke(exe_path: Path, timeout: float) -> None:
    host = "127.0.0.1"
    port = find_free_tcp_port(host)
    env = dict(os.environ)
    env["MCP_HTTP_HOST"] = host
    env["MCP_HTTP_PORT"] = str(port)

    print(f"[http] launching {exe_path.name} on {host}:{port} ...")
    proc = subprocess.Popen(
        [str(exe_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        bufsize=0,
    )
    try:
        wait_for_tcp_ready(host, port, proc, timeout)

        # (a) Streamable HTTP client A
        sid_a = streamable_post_session(host, port, 1, "client-a-hello", timeout)
        print(f"[http] (a) Streamable HTTP client A OK (session={sid_a[:12]}...)")

        # (b) Concurrent second stateful HTTP client B
        sid_b = streamable_post_session(host, port, 101, "client-b-hello", timeout)
        assert sid_b != sid_a, "expected independent Mcp-Session-Id for client B"

        # Verify client A session remains independent & usable after client B initialized
        st_a2, h_a2, b_a2 = http_once(
            host,
            port,
            "POST",
            "/mcp",
            headers={
                "Accept": "application/json, text/event-stream",
                "Content-Type": "application/json",
                "MCP-Protocol-Version": PROTOCOL_VERSION,
                "Mcp-Session-Id": sid_a,
            },
            body_obj={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "echo", "arguments": {"message": "client-a-still-ready"}},
            },
            timeout=timeout,
        )
        assert st_a2 == 200, (st_a2, b_a2)
        a2_json = parse_mcp_http_payload(h_a2, b_a2)
        assert a2_json["result"]["content"][0]["text"] == "client-a-still-ready", a2_json
        print(f"[http] (b) Concurrent stateful client B OK (session={sid_b[:12]}...)")

        # (c) Live Legacy SSE: GET /sse held open on socket 1, POST /messages on socket 2
        sse_sock = HttpStreamSocket(host, port, timeout)
        try:
            sse_sock.send_request("GET", "/sse", headers={"Accept": "text/event-stream"})
            st_sse, h_sse = sse_sock.read_headers()
            assert st_sse == 200, (st_sse, h_sse)
            assert "text/event-stream" in h_sse.get("content-type", "").lower(), h_sse
            is_chunked = "chunked" in h_sse.get("transfer-encoding", "").lower()
            reader = SseEventReader(sse_sock, is_chunked)

            ep_ev = reader.next_event()
            assert ep_ev["event"] == "endpoint", ep_ev
            endpoint_url = ep_ev["data"]
            assert endpoint_url.startswith("/messages?sessionId="), ep_ev

            st_p1, _, b_p1 = http_once(
                host,
                port,
                "POST",
                endpoint_url,
                headers={"Content-Type": "application/json"},
                body_obj={
                    "jsonrpc": "2.0",
                    "id": 201,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {},
                        "clientInfo": {"name": "legacy-sse-client", "version": "0.1.0"},
                    },
                },
                timeout=timeout,
            )
            assert st_p1 == 202, (st_p1, b_p1)
            msg1 = reader.next_event()
            assert msg1["event"] == "message", msg1
            rpc1 = json.loads(msg1["data"])
            assert rpc1.get("id") == 201 and "result" in rpc1, rpc1

            st_p2, _, b_p2 = http_once(
                host,
                port,
                "POST",
                endpoint_url,
                headers={"Content-Type": "application/json"},
                body_obj={"jsonrpc": "2.0", "method": "notifications/initialized"},
                timeout=timeout,
            )
            assert st_p2 == 202, (st_p2, b_p2)

            st_p3, _, b_p3 = http_once(
                host,
                port,
                "POST",
                endpoint_url,
                headers={"Content-Type": "application/json"},
                body_obj={
                    "jsonrpc": "2.0",
                    "id": 202,
                    "method": "tools/call",
                    "params": {"name": "echo", "arguments": {"message": "legacy-sse-live"}},
                },
                timeout=timeout,
            )
            assert st_p3 == 202, (st_p3, b_p3)
            msg2 = reader.next_event()
            assert msg2["event"] == "message", msg2
            rpc2 = json.loads(msg2["data"])
            assert rpc2.get("id") == 202, rpc2
            assert rpc2["result"]["content"][0]["text"] == "legacy-sse-live", rpc2
        finally:
            sse_sock.close()
        print("[http] (c) Live Legacy SSE (GET /sse + POST /messages -> 202 + live push) OK")

        # (d) DELETE /mcp session teardown -> subsequent POST /mcp returns 404
        for label, sid in (("A", sid_a), ("B", sid_b)):
            st_del, _, b_del = http_once(
                host,
                port,
                "DELETE",
                "/mcp",
                headers={"Mcp-Session-Id": sid},
                timeout=timeout,
            )
            assert st_del in (200, 204), (label, st_del, b_del)

            st_after, _, b_after = http_once(
                host,
                port,
                "POST",
                "/mcp",
                headers={
                    "Accept": "application/json, text/event-stream",
                    "Content-Type": "application/json",
                    "MCP-Protocol-Version": PROTOCOL_VERSION,
                    "Mcp-Session-Id": sid,
                },
                body_obj={"jsonrpc": "2.0", "id": 999, "method": "ping"},
                timeout=timeout,
            )
            assert st_after == 404, (label, st_after, b_after)
        print("[http] (d) DELETE /mcp teardown -> subsequent POST /mcp 404 OK")
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)

    print("[http] PASSED all 4 Streamable HTTP + Legacy SSE interop checks.")


def run_inspector_check(stdio_exe: Path, timeout: float, allow_missing: bool) -> None:
    npx_bin = shutil.which("npx")
    if not npx_bin:
        msg = "[inspector] MISSING: `npx` not found on PATH."
        if allow_missing:
            print(f"{msg} Allowed via --allow-missing-inspector.")
            return
        raise RuntimeError(f"{msg} Pass --allow-missing-inspector to skip explicitly.")
    probe = subprocess.run(
        [npx_bin, "--no-install", "@modelcontextprotocol/inspector", "--help"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=timeout,
    )
    if probe.returncode != 0:
        msg = "[inspector] MISSING: `@modelcontextprotocol/inspector` not installed locally."
        if allow_missing:
            print(f"{msg} Allowed via --allow-missing-inspector.")
            return
        raise RuntimeError(f"{msg} Pass --allow-missing-inspector to skip explicitly.")

    res = subprocess.run(
        [
            npx_bin,
            "--no-install",
            "@modelcontextprotocol/inspector",
            "--cli",
            str(stdio_exe),
            "--method",
            "tools/list",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=timeout,
    )
    if res.returncode != 0:
        raise AssertionError(
            f"@modelcontextprotocol/inspector --cli failed (exit {res.returncode}):\n{res.stdout}\n{res.stderr}"
        )
    data = json.loads(res.stdout)
    names = [t.get("name") for t in data.get("tools", [])]
    assert "echo" in names, data
    print("[inspector] PASSED @modelcontextprotocol/inspector --cli tools/list.")


def main() -> int:
    parser = argparse.ArgumentParser(description="External MCP interop smoke harness for goose-mcp")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--stdio-only", action="store_true", help="Run only stdio echo server check")
    mode.add_argument("--http-only", action="store_true", help="Run only HTTP/SSE server check")
    mode.add_argument("--all", action="store_true", help="Run both stdio and HTTP/SSE checks")
    parser.add_argument(
        "--inspector",
        action="store_true",
        help="Also run @modelcontextprotocol/inspector --cli (fails if absent unless --allow-missing-inspector)",
    )
    parser.add_argument(
        "--allow-missing-inspector",
        action="store_true",
        help="Allow --inspector to return 0 when npx or @modelcontextprotocol/inspector is absent",
    )
    parser.add_argument("--goose", type=str, default="", help="Path to goose compiler binary")
    parser.add_argument("--timeout", type=float, default=15.0, help="Per-step timeout in seconds")
    args = parser.parse_args()

    run_stdio = args.stdio_only or args.all or (not args.stdio_only and not args.http_only)
    run_http = args.http_only or args.all or (not args.stdio_only and not args.http_only)

    root = repo_root()
    goose_bin = find_goose_binary(args.goose)
    env = build_goose_env(root)

    with tempfile.TemporaryDirectory(prefix="goose_mcp_interop_") as tmp:
        tmp_dir = Path(tmp)
        if run_stdio:
            stdio_exe = compile_example(
                root, goose_bin, "examples/echo_stdio.goose", tmp_dir, "echo_stdio", env
            )
            run_stdio_smoke(stdio_exe, args.timeout)
            if args.inspector:
                run_inspector_check(stdio_exe, args.timeout, args.allow_missing_inspector)

        if run_http:
            http_exe = compile_example(
                root, goose_bin, "examples/http_server.goose", tmp_dir, "http_server", env
            )
            run_http_smoke(http_exe, args.timeout)

    print("[INTEROP PASSED] All requested external MCP interop checks succeeded.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
