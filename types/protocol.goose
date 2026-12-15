// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Core MCP protocol constants, version negotiation, lifecycle states, capabilities,
// logging levels, and progress metadata (revisions 2024-11-05 through 2026-07-28).
namespace mcp_types;

import std;

// Bounded metadata and table capacity limits (Design Spec §3.2).
const MAX_METHOD_LEN:            i64 = 64;
const MAX_TOOL_NAME_LEN:         i64 = 128;
const MAX_PROMPT_NAME_LEN:       i64 = 128;
const MAX_URI_LEN:               i64 = 512;
const MAX_SESSION_ID_LEN:        i64 = 64;
const MAX_ACTIVE_REQUESTS:       i64 = 64;
const MAX_PENDING_CALLS:         i64 = 64;
const MAX_SUBSCRIPTIONS:         i64 = 256;
const MAX_TASKS:                 i64 = 256;
const MAX_HTTP_SESSIONS:         i64 = 64;
const MAX_SSE_REPLAY_EVENTS:     i64 = 64;
const MAX_BATCH_SIZE:            i64 = 64;
const MAX_URI_PARAMS:            i64 = 16;
const MAX_JSON_DEPTH:            i64 = 64;
const MAX_ICONS:                 i64 = 4;
const DEFAULT_MAX_MESSAGE_BYTES: i64 = 4194304;
const HARD_MAX_MESSAGE_BYTES:    i64 = 16777216;

// Supported MCP protocol revisions.
enum ProtocolVersion {
    V2024_11_05,
    V2025_03_26,
    V2025_06_18,
    V2025_11_25,
    V2026_07_28_Stateless,
}

// Server and client session lifecycle states (Design Spec §6).
enum ServerLifecycleState {
    Uninitialized,
    Initializing,
    Ready,
    Closed,
}

enum ClientLifecycleState {
    Uninitialized,
    Initializing,
    Ready,
    Closed,
}

// Canonical MCP wire string for `v`.
fn protocol_version_str(v: ProtocolVersion) -> const u8[:] {
    match v {
        V2024_11_05 => "2024-11-05",
        V2025_03_26 => "2025-03-26",
        V2025_06_18 => "2025-06-18",
        V2025_11_25 => "2025-11-25",
        V2026_07_28_Stateless => "2026-07-28",
    }
}

// Parses a wire protocol version string into `ProtocolVersion`.
fn parse_protocol_version(s: const u8[:]) -> ProtocolVersion, bool {
    if s == "2025-11-25" { return ProtocolVersion.V2025_11_25, true; }
    if s == "2025-06-18" { return ProtocolVersion.V2025_06_18, true; }
    if s == "2025-03-26" { return ProtocolVersion.V2025_03_26, true; }
    if s == "2024-11-05" { return ProtocolVersion.V2024_11_05, true; }
    if s == "2026-07-28" { return ProtocolVersion.V2026_07_28_Stateless, true; }
    return ProtocolVersion.V2025_11_25, false;
}

// Negotiates server `InitializeResult.protocolVersion` per Design Spec §6.
fn negotiate_protocol_version(client_version: const u8[:], stateless: bool) -> ProtocolVersion {
    let parsed, ok = parse_protocol_version(client_version);
    if ok {
        if parsed == ProtocolVersion.V2026_07_28_Stateless && !stateless {
            return ProtocolVersion.V2025_11_25;
        }
        return parsed;
    }
    if stateless { return ProtocolVersion.V2026_07_28_Stateless; }
    return ProtocolVersion.V2025_11_25;
}

// JSON-RPC 2.0 batch arrays are permitted only on `2024-11-05` and `2025-03-26`.
fn supports_jsonrpc_batch(v: ProtocolVersion) -> bool {
    match v {
        V2024_11_05, V2025_03_26 => true,
        _ => false,
    }
}

// `outputSchema` and `structuredContent` were added in `2025-06-18`.
fn supports_structured_output(v: ProtocolVersion) -> bool {
    match v {
        V2025_06_18, V2025_11_25, V2026_07_28_Stateless => true,
        _ => false,
    }
}

// `tasks/*` lifecycle primitives were added in `2025-11-25`.
fn supports_tasks(v: ProtocolVersion) -> bool {
    match v {
        V2025_11_25, V2026_07_28_Stateless => true,
        _ => false,
    }
}

// Icon metadata attached to implementations, tools, resources, and prompts.
struct Icon {
    src:       const u8[:] = "",
    mime_type: const u8[:] = "",
    sizes:     const u8[:] = "",
}

// Client or server implementation metadata exchanged in `initialize`.
struct Implementation {
    name:        const u8[:] = "",
    title:       const u8[:] = "",
    version:     const u8[:] = "",
    website_url: const u8[:] = "",
    icons:       Icon[..4]   = [],
}

struct ToolsCapability {
    enabled:      bool = false,
    list_changed: bool = false,
}

struct ResourcesCapability {
    enabled:      bool = false,
    subscribe:    bool = false,
    list_changed: bool = false,
}

struct PromptsCapability {
    enabled:      bool = false,
    list_changed: bool = false,
}

struct LoggingCapability {
    enabled: bool = false,
}

struct CompletionsCapability {
    enabled: bool = false,
}

struct TasksCapability {
    enabled:     bool = false,
    list:        bool = false,
    cancel:      bool = false,
    tool_call:   bool = false,
    sampling:    bool = false,
    elicitation: bool = false,
}

struct ServerCapabilities {
    tools:       ToolsCapability       = ToolsCapability { .. },
    resources:   ResourcesCapability   = ResourcesCapability { .. },
    prompts:     PromptsCapability     = PromptsCapability { .. },
    logging:     LoggingCapability     = LoggingCapability { .. },
    completions: CompletionsCapability = CompletionsCapability { .. },
    tasks:       TasksCapability       = TasksCapability { .. },
}

struct RootsCapability {
    enabled:      bool = false,
    list_changed: bool = false,
}

struct SamplingCapability {
    enabled: bool = false,
    tools:   bool = false,
    context: bool = false,
}

struct ElicitationCapability {
    enabled: bool = false,
    form:    bool = false,
    url:     bool = false,
}

struct ClientCapabilities {
    roots:       RootsCapability       = RootsCapability { .. },
    sampling:    SamplingCapability    = SamplingCapability { .. },
    elicitation: ElicitationCapability = ElicitationCapability { .. },
    tasks:       TasksCapability       = TasksCapability { .. },
}

// RFC 5424 severity levels supported by `logging/setLevel` and `notifications/message`.
enum LogLevel {
    Debug,
    Info,
    Notice,
    Warning,
    Error,
    Critical,
    Alert,
    Emergency,
}

fn log_level_str(lvl: LogLevel) -> const u8[:] {
    match lvl {
        Debug => "debug",
        Info => "info",
        Notice => "notice",
        Warning => "warning",
        Error => "error",
        Critical => "critical",
        Alert => "alert",
        Emergency => "emergency",
    }
}

fn parse_log_level(s: const u8[:]) -> LogLevel, bool {
    if s == "debug" { return LogLevel.Debug, true; }
    if s == "info" { return LogLevel.Info, true; }
    if s == "notice" { return LogLevel.Notice, true; }
    if s == "warning" { return LogLevel.Warning, true; }
    if s == "error" { return LogLevel.Error, true; }
    if s == "critical" { return LogLevel.Critical, true; }
    if s == "alert" { return LogLevel.Alert, true; }
    if s == "emergency" { return LogLevel.Emergency, true; }
    return LogLevel.Info, false;
}

// Numeric severity ordered from Debug (0) to Emergency (7).
fn log_level_severity(lvl: LogLevel) -> i32 {
    match lvl {
        Debug => 0,
        Info => 1,
        Notice => 2,
        Warning => 3,
        Error => 4,
        Critical => 5,
        Alert => 6,
        Emergency => 7,
    }
}

// Token identifying an in-flight operation for `notifications/progress`.
enum ProgressToken {
    None,
    Int { val: i64 },
    Str { val: u8[..128] },
}

struct ProgressNotification {
    token:     ProgressToken = ProgressToken.None,
    progress:  f64           = 0.0,
    has_total: bool          = false,
    total:     f64           = 0.0,
    message:   const u8[:]   = "",
}

struct InitializeParams {
    protocol_version:     ProtocolVersion    = ProtocolVersion.V2025_11_25,
    raw_protocol_version: u8[..32]           = [],
    capabilities:         ClientCapabilities = ClientCapabilities { .. },
    client_info:          Implementation     = Implementation { .. },
}

struct InitializeResult {
    protocol_version: ProtocolVersion    = ProtocolVersion.V2025_11_25,
    capabilities:     ServerCapabilities = ServerCapabilities { .. },
    server_info:      Implementation     = Implementation { .. },
    instructions:     const u8[:]        = "",
}

// Copies `src` into bounded buffer `dst` if it fits.
fn copy_bounded<B>(dst: B&, src: const u8[:]) -> bool {
    guard src.len >= 0 && src.len <= dst.cap else { return false; }
    dst.clear();
    dst.append(src);
    return true;
}
