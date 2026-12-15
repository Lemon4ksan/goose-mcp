// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// JSON-RPC 2.0 and MCP standard error codes.
namespace mcp_wire;

import std;

let PARSE_ERROR:              i64 = -32700;
let INVALID_REQUEST:          i64 = -32600;
let METHOD_NOT_FOUND:         i64 = -32601;
let INVALID_PARAMS:           i64 = -32602;
let INTERNAL_ERROR:           i64 = -32603;
let RESOURCE_NOT_FOUND:       i64 = -32002;
let URL_ELICITATION_REQUIRED: i64 = -32042;

// Standard JSON-RPC 2.0 and MCP wire error codes.
enum RpcErrorCode {
    ParseError,
    InvalidRequest,
    MethodNotFound,
    InvalidParams,
    InternalError,
    ResourceNotFound,
    UrlElicitationRequired,
}

// Converts an RpcErrorCode variant to its signed JSON-RPC integer code.
fn error_code_i64(c: RpcErrorCode) -> i64 {
    match c {
        ParseError => PARSE_ERROR,
        InvalidRequest => INVALID_REQUEST,
        MethodNotFound => METHOD_NOT_FOUND,
        InvalidParams => INVALID_PARAMS,
        InternalError => INTERNAL_ERROR,
        ResourceNotFound => RESOURCE_NOT_FOUND,
        UrlElicitationRequired => URL_ELICITATION_REQUIRED,
    }
}

// Parses a signed JSON-RPC integer code into a known RpcErrorCode variant.
fn error_code_from_i64(v: i64) -> RpcErrorCode, bool {
    match v {
        -32700 => { return RpcErrorCode.ParseError, true; },
        -32600 => { return RpcErrorCode.InvalidRequest, true; },
        -32601 => { return RpcErrorCode.MethodNotFound, true; },
        -32602 => { return RpcErrorCode.InvalidParams, true; },
        -32603 => { return RpcErrorCode.InternalError, true; },
        -32002 => { return RpcErrorCode.ResourceNotFound, true; },
        -32042 => { return RpcErrorCode.UrlElicitationRequired, true; },
        _ => { return RpcErrorCode.InternalError, false; },
    }
}

// Returns the canonical human-readable message for an RpcErrorCode.
fn error_default_message(c: RpcErrorCode) -> const u8[:] {
    match c {
        ParseError => "Parse error",
        InvalidRequest => "Invalid Request",
        MethodNotFound => "Method not found",
        InvalidParams => "Invalid params",
        InternalError => "Internal error",
        ResourceNotFound => "Resource not found",
        UrlElicitationRequired => "URL elicitation required",
    }
}
