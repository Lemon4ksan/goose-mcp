# Security policy

## Supported versions

`goose-mcp` is in alpha (`0.x`). Security fixes are applied only to the `main`
branch and the latest tagged release in `version.txt`.

## Reporting a vulnerability

Do not open public GitHub issues or pull requests for suspected vulnerabilities.
Report security bugs through [GitHub Private Vulnerability
Reporting](https://github.com/Lemon4ksan/goose-mcp/security/advisories/new).

Include the following details in your report:

- Affected subsystem and source file path.
- A reproduction test case written in Goose or raw JSON-RPC 2.0 input that
  triggers the bug.
- The impact class: out-of-bounds read or write, unbounded loop or CPU
  exhaustion, JSON-RPC framing desync, or malformed input panic.

Reports receive an initial triage response within 7 days. Once a fix is verified
on `main`, an advisory is published upon release.

## Scope

The security boundary covers untrusted JSON-RPC 2.0 and MCP transport input
received from clients or external hosts:

- JSON-RPC 2.0 request framing, notification handling, and ID preservation.
- Tool, resource, and prompt argument parsing and schema validation.
- STDIO and optional HTTP transport message boundaries and payload size limits.

## Out of scope

- Denial of service requiring local root or administrator privileges on the host
  machine.
- Exhaustion of fixed compile-time buffer capacities (`u8[..N]`) when the parser
  returns a bounded error status without panicking or corrupting memory.
- Vulnerabilities in third-party dependencies unless reachable through
  `goose-mcp` APIs.
