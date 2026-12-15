// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Compile-time composable middleware stage pipeline for mcp_server (mirrors wing_h1::StageChain).
namespace mcp_server;

import std;
import wire.error;
import wire.jsonrpc;
import types.protocol;

// Middleware execution verdict returned by `on_ingress`.
enum StageVerdict {
    Continue,
    ShortCircuit,
    Abort,
}

// Per-request metadata passed to middleware stages during JSON-RPC frame dispatch.
struct StageCtx {
    method:           const u8[:]                     = "",
    id:               mcp_wire::RpcId                 = mcp_wire::RpcId.None,
    is_notification:  bool                            = false,
    protocol_version: mcp_types::ProtocolVersion      = mcp_types::ProtocolVersion.V2025_11_25,
    lifecycle:        mcp_types::ServerLifecycleState = mcp_types::ServerLifecycleState.Uninitialized,
    handler_id:       i32                             = -1,
    error_code:       mcp_wire::RpcErrorCode          = mcp_wire::RpcErrorCode.InvalidRequest,
    error_message:    const u8[:]                     = "Request rejected by middleware",
}

// Zero-size no-op middleware stage when no custom stage is wired.
struct NoOpStage {}

// Compile-time monomorphized stage combinator chaining two stages without vtables or heap.
struct StageChain<First, Next> {
    first: First,
    next:  Next,
}

inline fn chain_stages<First, Next>(first: First, next: Next) -> StageChain<First, Next> {
    return StageChain<First, Next> {
        first: first,
        next:  next,
    };
}

inline fn on_ingress(
    _stage:  NoOpStage&,
    _params: const u8[:],
    _ctx:    StageCtx&,
) -> StageVerdict {
    return StageVerdict.Continue;
}

inline fn on_egress(
    _stage: NoOpStage&,
    _ctx:   const StageCtx&,
) {}

inline fn on_ingress<First, Next>(
    chain:  StageChain<First, Next>&,
    params: const u8[:],
    ctx:    StageCtx&,
) -> StageVerdict {
    let v1 = chain.first.on_ingress(params, ctx);
    guard v1 == StageVerdict.Continue else { return v1; }
    return chain.next.on_ingress(params, ctx);
}

inline fn on_egress<First, Next>(
    chain: StageChain<First, Next>&,
    ctx:   const StageCtx&,
) {
    chain.next.on_egress(ctx);
    chain.first.on_egress(ctx);
}
