// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Zero-external-dependency core Model Context Protocol (MCP) umbrella package for Goose.
// Exposes mcp_wire, mcp_schema, mcp_types, mcp_server, mcp_client, and mcp_transport.
namespace mcp;

import std;
import json;
import os;
import base64;

import wire.error;
import wire.json_util;
import wire.jsonrpc;
import wire.codec;

import schema.builder;
import schema.emit;
import schema.validate;

import types.protocol;
import types.content;
import types.tools;
import types.resources;
import types.prompts;
import types.client_reqs;
import types.tasks;

import server.uri_template;
import server.pagination;
import server.registry;
import server.args;
import server.stage;
import server.tasks;
import server.server;
import server.result;
import server.dispatch;

import client.client;
import client.dispatch;

import transport.memory;
import transport.stdio;

import core_v2.ir;
import core_v2.step;
import core_v2.adapter_wire;
import core_v2.adapter_sse;
import core_v2.sim;
