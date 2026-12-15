// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// HTTP peripheral security: Origin allowlist, constant-time Bearer auth + AuthVerifier hook,
// RFC 9728 OAuth protected-resource metadata, and deterministic per-IP token-bucket rate limiter.
namespace mcp_http;

import std;
import json;

const MAX_ALLOWED_ORIGINS:    i64 = 16;
const MAX_AUTH_SERVERS:       i64 = 8;
const MAX_SCOPES_SUPPORTED:   i64 = 16;
const MAX_BEARER_METHODS:     i64 = 4;
const MAX_RATE_LIMIT_BUCKETS: i64 = 256;

const HTTP_STATUS_OK:           u16 = 0;
const HTTP_STATUS_UNAUTHORIZED: u16 = 401;
const HTTP_STATUS_FORBIDDEN:    u16 = 403;
const HTTP_STATUS_RATE_LIMITED: u16 = 429;

extern fn native_mcp_tcp_get_peer_ip(sock_fd: i64, out_ip: u8[:]) -> i32 = "wing_tcp_get_peer_ip";

// ---- Shared String & Buffer Helpers -----------------------------------------

fn sec_trim_ows(s: const u8[:]) -> const u8[:] {
    var start: i64 = s.len;
    for b, i in s {
        if b != ' ' && b != '\t' {
            start = i;
            break;
        }
    }
    guard start >= 0 && start < s.len else { return ""; }
    let tail = s[start..];
    var end: i64 = 0;
    for b, i in tail {
        if b != ' ' && b != '\t' {
            end = i + 1;
        }
    }
    guard end >= 0 && end <= tail.len else { return ""; }
    return tail[..end];
}

inline fn sec_to_lower(b: u8) -> u8 {
    return if b >= 'A' && b <= 'Z' { b + 32 } else { b };
}

fn sec_eq_ascii_fold(a: const u8[:], b: const u8[:]) -> bool {
    guard a.len == b.len else { return false; }
    for i in a.len {
        if sec_to_lower(a[i]) != sec_to_lower(b[i]) {
            return false;
        }
    }
    return true;
}

fn sec_starts_with_ascii_fold(s: const u8[:], prefix: const u8[:]) -> bool {
    guard s.len >= prefix.len else { return false; }
    return sec_eq_ascii_fold(s[..prefix.len], prefix);
}

fn sec_try_set_buf<B>(dst: B&, src: const u8[:]) -> bool {
    guard src.len >= 0 && src.len <= dst.cap else { return false; }
    dst.clear();
    dst.append(src);
    return true;
}

fn sec_append_sanitized_quoted(out: u8[>..]&, val: const u8[:]) {
    for b in val {
        if b >= 0x20 && b != 0x7F && b != '"' && b != '\\' {
            out.push(b);
        }
    }
}

// ---- Origin Allowlist Validation (HTTP 403) ---------------------------------

struct OriginPolicy {
    enforce:                  bool            = true,
    allow_missing_origin:     bool            = true,
    allow_localhost_defaults: bool            = true,
    allowed_origins:          u8[..128][..16] = [],
}

fn new_origin_policy(
    enforce:                  bool = true,
    allow_missing_origin:     bool = true,
    allow_localhost_defaults: bool = true,
) -> OriginPolicy {
    return OriginPolicy {
        enforce:                  enforce,
        allow_missing_origin:     allow_missing_origin,
        allow_localhost_defaults: allow_localhost_defaults,
        ..
    };
}

fn add_allowed_origin(policy: OriginPolicy&, origin: const u8[:]) -> bool {
    let trimmed = sec_trim_ows(origin);
    guard trimmed.len > 0 && policy.allowed_origins.len < MAX_ALLOWED_ORIGINS else { return false; }
    var entry: u8[..128] = [];
    guard sec_try_set_buf(entry, trimmed) else { return false; }
    policy.allowed_origins.push(entry);
    return true;
}

fn is_valid_origin_port_suffix(rest: const u8[:]) -> bool {
    if rest.len == 0 {
        return true;
    }
    guard rest[0] == ':' && rest.len >= 2 && rest.len <= 6 else { return false; }
    var port: i64 = 0;
    for i in 1..rest.len {
        let b = rest[i];
        guard b >= '0' && b <= '9' else { return false; }
        port = port * 10 + (b - '0');
    }
    return port >= 1 && port <= 65535;
}

fn matches_localhost_origin_prefix(origin: const u8[:], prefix: const u8[:]) -> bool {
    guard origin.len >= prefix.len && prefix.len >= 0 else { return false; }
    guard sec_eq_ascii_fold(origin[..prefix.len], prefix) else { return false; }
    return is_valid_origin_port_suffix(origin[prefix.len..]);
}

fn is_default_localhost_origin(origin: const u8[:]) -> bool {
    return matches_localhost_origin_prefix(origin, "http://localhost") ||
        matches_localhost_origin_prefix(origin, "http://127.0.0.1") ||
        matches_localhost_origin_prefix(origin, "http://[::1]");
}

// Validates an incoming `Origin` header against `policy`.
fn is_origin_allowed(policy: const OriginPolicy&, origin: const u8[:], has_origin: bool = true) -> bool {
    if !policy.enforce {
        return true;
    }
    if !has_origin {
        return policy.allow_missing_origin;
    }
    let clean = sec_trim_ows(origin);
    guard clean.len > 0 else { return false; }

    if policy.allow_localhost_defaults && is_default_localhost_origin(clean) {
        return true;
    }
    for &entry in policy.allowed_origins {
        if sec_eq_ascii_fold(clean, entry[..]) {
            return true;
        }
    }
    return false;
}

// Returns `0` when allowed or `403` (`HTTP_STATUS_FORBIDDEN`) when rejected.
fn check_origin_status(policy: const OriginPolicy&, origin: const u8[:], has_origin: bool = true) -> u16 {
    if is_origin_allowed(policy, origin, has_origin) {
        return HTTP_STATUS_OK;
    }
    return HTTP_STATUS_FORBIDDEN;
}

// ---- Constant-Time Bearer Auth & Compile-Time AuthVerifier Hook (HTTP 401) --

// Constant-time byte-slice comparison whose loop count depends only on `expected.len`.
fn ct_eq_bytes(actual: const u8[:], expected: const u8[:]) -> bool {
    var diff: u32 = if actual.len == expected.len { 0 } else { 1 };
    for i in expected.len {
        let ab: u8 = if i < actual.len { actual[i] } else { 0 };
        diff |= ab ^ expected[i];
    }
    return diff == 0;
}

fn is_valid_bearer_token_chars(token: const u8[:]) -> bool {
    guard token.len > 0 else { return false; }
    for b in token {
        guard b >= 0x21 && b <= 0x7E else { return false; }
    }
    return true;
}

// Extracts the token from an HTTP `Authorization: Bearer <token>` header.
fn extract_bearer_token(auth_header: const u8[:]) -> const u8[:], bool {
    let trimmed = sec_trim_ows(auth_header);
    guard trimmed.len > 7 else { return "", false; }
    guard sec_starts_with_ascii_fold(trimmed, "Bearer") else { return "", false; }
    let after_scheme = trimmed[6..];
    guard after_scheme.len > 0 && (after_scheme[0] == ' ' || after_scheme[0] == '\t') else {
        return "", false;
    }
    let token = sec_trim_ows(after_scheme);
    guard is_valid_bearer_token_chars(token) else { return "", false; }
    return token, true;
}

struct AuthConfig {
    required:              bool      = false,
    bearer_token:          u8[..256] = [],
    resource_metadata_url: u8[..256] = [],
    scope:                 u8[..128] = [],
}

struct StaticBearerVerifier {}

fn verify_token(v: const StaticBearerVerifier&, cfg: const AuthConfig&, token: const u8[:]) -> bool {
    let _ = v;
    guard cfg.bearer_token.len > 0 else { return false; }
    return ct_eq_bytes(token, cfg.bearer_token[..]);
}

struct NoOpAuthVerifier {}

fn verify_token(v: const NoOpAuthVerifier&, cfg: const AuthConfig&, token: const u8[:]) -> bool {
    let _ = v;
    let _ = cfg;
    let _ = token;
    return true;
}

fn set_bearer_token(cfg: AuthConfig&, token: const u8[:]) -> bool {
    guard is_valid_bearer_token_chars(token) else { return false; }
    return sec_try_set_buf(cfg.bearer_token, token);
}

fn set_resource_metadata_url(cfg: AuthConfig&, url: const u8[:]) -> bool {
    return sec_try_set_buf(cfg.resource_metadata_url, url);
}

fn set_auth_scope(cfg: AuthConfig&, scope: const u8[:]) -> bool {
    return sec_try_set_buf(cfg.scope, scope);
}

// Verifies an `Authorization` header using a compile-time `Verifier` type (`verifier.verify_token(cfg, token)`).
fn verify_request_auth<Verifier>(
    verifier:    const Verifier&,
    cfg:         const AuthConfig&,
    auth_header: const u8[:],
) -> bool {
    if !cfg.required {
        return true;
    }
    let token, ok = extract_bearer_token(auth_header);
    guard ok else { return false; }
    return verifier.verify_token(cfg, token);
}

// Convenience wrapper using constant-time `StaticBearerVerifier`.
fn verify_bearer_auth(cfg: const AuthConfig&, auth_header: const u8[:]) -> bool {
    let v = StaticBearerVerifier {};
    return verify_request_auth(v, cfg, auth_header);
}

// Returns `0` when authorized or `401` (`HTTP_STATUS_UNAUTHORIZED`) when unauthorized.
fn check_auth_status<Verifier>(
    verifier:    const Verifier&,
    cfg:         const AuthConfig&,
    auth_header: const u8[:],
) -> u16 {
    if verify_request_auth(verifier, cfg, auth_header) {
        return HTTP_STATUS_OK;
    }
    return HTTP_STATUS_UNAUTHORIZED;
}

// Formats `WWW-Authenticate` header value for HTTP 401 responses per RFC 9728 §5.1.
fn format_www_authenticate(cfg: const AuthConfig&, out: u8[>..]&) -> bool {
    out.append("Bearer");
    var has_param = false;
    if cfg.resource_metadata_url.len > 0 {
        out.append(" resource_metadata=\"");
        sec_append_sanitized_quoted(out, cfg.resource_metadata_url[..]);
        out.push('"');
        has_param = true;
    }
    if cfg.scope.len > 0 {
        out.append(if has_param { ", scope=\"" } else { " scope=\"" });
        sec_append_sanitized_quoted(out, cfg.scope[..]);
        out.push('"');
    }
    return true;
}

// ---- RFC 9728 OAuth 2.0 Protected Resource Metadata -------------------------

struct ProtectedResourceMetadata {
    resource:                 u8[..256]      = [],
    authorization_servers:    u8[..256][..8] = [],
    scopes_supported:         u8[..64][..16] = [],
    bearer_methods_supported: u8[..32][..4]  = [],
}

fn new_protected_resource_metadata(resource_url: const u8[:]) -> ProtectedResourceMetadata, bool {
    var meta = ProtectedResourceMetadata { .. };
    guard sec_try_set_buf(meta.resource, resource_url) else {
        return meta, false;
    }
    return meta, true;
}

fn set_protected_resource(meta: ProtectedResourceMetadata&, resource_url: const u8[:]) -> bool {
    return sec_try_set_buf(meta.resource, resource_url);
}

fn add_authorization_server(meta: ProtectedResourceMetadata&, url: const u8[:]) -> bool {
    guard url.len > 0 && meta.authorization_servers.len < MAX_AUTH_SERVERS else { return false; }
    var entry: u8[..256] = [];
    guard sec_try_set_buf(entry, url) else { return false; }
    meta.authorization_servers.push(entry);
    return true;
}

fn add_scope_supported(meta: ProtectedResourceMetadata&, scope: const u8[:]) -> bool {
    guard scope.len > 0 && meta.scopes_supported.len < MAX_SCOPES_SUPPORTED else { return false; }
    var entry: u8[..64] = [];
    guard sec_try_set_buf(entry, scope) else { return false; }
    meta.scopes_supported.push(entry);
    return true;
}

fn add_bearer_method(meta: ProtectedResourceMetadata&, method: const u8[:]) -> bool {
    guard method.len > 0 && meta.bearer_methods_supported.len < MAX_BEARER_METHODS else { return false; }
    var entry: u8[..32] = [];
    guard sec_try_set_buf(entry, method) else { return false; }
    meta.bearer_methods_supported.push(entry);
    return true;
}

fn format_json_string_array<A>(out: u8[>..]&, items: const A&) {
    out.push('[');
    for &item, i in items {
        if i > 0 { out.push(','); }
        json::format_string(out, item[..]);
    }
    out.push(']');
}

// Serializes RFC 9728 `/.well-known/oauth-protected-resource` JSON document into `out`.
fn format_protected_resource_metadata(meta: const ProtectedResourceMetadata&, out: u8[>..]&) -> bool {
    guard meta.resource.len > 0 else { return false; }
    out.push('{');
    json::format_key(out, "resource");
    json::format_string(out, meta.resource[..]);

    out.push(',');
    json::format_key(out, "authorization_servers");
    format_json_string_array(out, meta.authorization_servers);

    if meta.scopes_supported.len > 0 {
        out.push(',');
        json::format_key(out, "scopes_supported");
        format_json_string_array(out, meta.scopes_supported);
    }
    if meta.bearer_methods_supported.len > 0 {
        out.push(',');
        json::format_key(out, "bearer_methods_supported");
        format_json_string_array(out, meta.bearer_methods_supported);
    }
    out.push('}');
    return true;
}

// ---- Per-IP Token-Bucket Rate Limiter (HTTP 429) ----------------------------

struct RateLimitConfig {
    enabled:        bool = true,
    capacity:       i64  = 60,
    refill_per_sec: i64  = 10,
}

struct IpTokenBucket {
    ip:           u8[..64] = [],
    milli_tokens: i64      = 0,
    last_ms:      i64      = 0,
    active:       bool     = false,
}

struct IpRateLimiter {
    config:  RateLimitConfig                       = RateLimitConfig { .. },
    buckets: IpTokenBucket[MAX_RATE_LIMIT_BUCKETS] = [IpTokenBucket { .. }; MAX_RATE_LIMIT_BUCKETS],
}

struct RateLimitVerdict {
    allowed:         bool = true,
    status_code:     u16  = HTTP_STATUS_OK,
    remaining:       i64  = 0,
    retry_after_sec: i64  = 0,
    retry_after_ms:  i64  = 0,
}

fn new_rate_limiter(
    capacity:       i64  = 60,
    refill_per_sec: i64  = 10,
    enabled:        bool = true,
) -> IpRateLimiter {
    return IpRateLimiter {
        config: RateLimitConfig {
            enabled:        enabled,
            capacity:       capacity,
            refill_per_sec: refill_per_sec,
        },
        ..
    };
}

fn rl_mul_sat_i64(a: i64, b: i64) -> i64 {
    let i64_max: i64 = 9223372036854775807;
    if a <= 0 || b <= 0 { return 0; }
    if a > i64_max / b { return i64_max; }
    return a * b;
}

fn rl_add_sat_i64(a: i64, b: i64) -> i64 {
    let i64_max: i64 = 9223372036854775807;
    if b > 0 && a > i64_max - b { return i64_max; }
    return a + b;
}

fn rl_find_or_alloc_bucket(lim: IpRateLimiter&, key: const u8[:], now_ms: i64) -> i64, bool {
    var free_idx: i64 = -1;
    var lru_idx:  i64 = 0;
    var lru_ms:   i64 = 9223372036854775807;

    for &b, i in lim.buckets {
        if b.active {
            if b.ip[..] == key {
                return i, true;
            }
            if b.last_ms < lru_ms {
                lru_ms = b.last_ms;
                lru_idx = i;
            }
        } else if free_idx < 0 {
            free_idx = i;
        }
    }

    let slot = if free_idx >= 0 { free_idx } else { lru_idx };
    guard slot >= 0 && slot < MAX_RATE_LIMIT_BUCKETS else { return -1, false; }
    let cap_milli = rl_mul_sat_i64(lim.config.capacity, 1000);
    let b .= lim.buckets[slot];
    b.active = true;
    let _ = sec_try_set_buf(b.ip, key);
    b.milli_tokens = cap_milli;
    b.last_ms = now_ms;
    return slot, false;
}

fn rl_refill_bucket(b: IpTokenBucket&, cfg: const RateLimitConfig&, now_ms: i64) {
    let cap_milli = rl_mul_sat_i64(cfg.capacity, 1000);
    let elapsed_ms = if now_ms > b.last_ms { now_ms - b.last_ms } else { 0 };
    if elapsed_ms > 0 {
        let add_milli = rl_mul_sat_i64(elapsed_ms, cfg.refill_per_sec);
        let next_milli = rl_add_sat_i64(b.milli_tokens, add_milli);
        b.milli_tokens = min(cap_milli, next_milli);
        b.last_ms = now_ms;
    }
}

// Evaluates and consumes `cost` tokens for `client_ip` at deterministic timestamp `now_ms`.
fn check_rate_limit(
    lim:       IpRateLimiter&,
    client_ip: const u8[:],
    now_ms:    i64,
    cost:      i64 = 1,
) -> RateLimitVerdict {
    if !lim.config.enabled {
        return RateLimitVerdict {
            allowed:   true,
            remaining: max(lim.config.capacity, 0),
            ..
        };
    }
    guard cost > 0 && lim.config.capacity > 0 && lim.config.refill_per_sec > 0 &&
        cost <= lim.config.capacity else {
        return RateLimitVerdict {
            allowed:         false,
            status_code:     HTTP_STATUS_RATE_LIMITED,
            remaining:       0,
            retry_after_sec: 1,
            retry_after_ms:  1000,
        };
    }

    let eff_ip = if client_ip.len == 0 {
        "unknown"
    } else if client_ip.len <= 64 {
        client_ip
    } else {
        client_ip[..64]
    };

    let idx, existed = rl_find_or_alloc_bucket(lim, eff_ip, now_ms);
    guard idx >= 0 && idx < MAX_RATE_LIMIT_BUCKETS else {
        return RateLimitVerdict {
            allowed:         false,
            status_code:     HTTP_STATUS_RATE_LIMITED,
            retry_after_sec: 1,
            retry_after_ms:  1000,
            ..
        };
    }

    let b .= lim.buckets[idx];
    if existed {
        rl_refill_bucket(b, lim.config, now_ms);
    }

    let cost_milli = rl_mul_sat_i64(cost, 1000);
    if b.milli_tokens >= cost_milli {
        b.milli_tokens -= cost_milli;
        return RateLimitVerdict {
            allowed:     true,
            status_code: HTTP_STATUS_OK,
            remaining:   b.milli_tokens / 1000,
            ..
        };
    }

    let deficit_milli = cost_milli - b.milli_tokens;
    let rate = lim.config.refill_per_sec;
    let wait_ms = (deficit_milli + rate - 1) / rate;
    let wait_sec = max((wait_ms + 999) / 1000, 1);
    return RateLimitVerdict {
        allowed:         false,
        status_code:     HTTP_STATUS_RATE_LIMITED,
        remaining:       0,
        retry_after_sec: wait_sec,
        retry_after_ms:  max(wait_ms, 1),
    };
}

// Formats `Retry-After` integer seconds header value into `out`.
fn format_retry_after(verdict: const RateLimitVerdict&, out: u8[>..]&) -> bool {
    guard !verdict.allowed else { return false; }
    format(out, max(verdict.retry_after_sec, 1));
    return true;
}

// Extracts peer IP from a connected TCP socket descriptor, falling back to "127.0.0.1".
fn get_tcp_peer_ip(sock_fd: i64, out_buf: u8[..64]&) -> const u8[:] {
    out_buf.clear();
    if sock_fd > 0 {
        var tmp: u8[64] = [0; 64];
        let n = native_mcp_tcp_get_peer_ip(sock_fd, tmp[..]) as i64;
        if n > 0 && n <= tmp.len && n <= out_buf.cap {
            out_buf.append(tmp[..n]);
            return out_buf[..];
        }
    }
    let _ = sec_try_set_buf(out_buf, "127.0.0.1");
    return out_buf[..];
}
