# goose-mcp

[![Goose
Language](https://img.shields.io/badge/lang-goose-blue.svg?style=flat-square)](https://github.com/aardappel/goose)
[![License](https://img.shields.io/badge/license-Apache%202.0-lightgrey.svg?style=flat-square)](LICENSE)
[![CI](https://img.shields.io/github/actions/workflow/status/Lemon4ksan/goose-mcp/ci.yml?branch=main&style=flat-square)](https://github.com/Lemon4ksan/goose-mcp/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Lemon4ksan/goose-mcp?style=flat-square)](https://github.com/Lemon4ksan/goose-mcp/releases)
[![Platform: Linux
x64](https://img.shields.io/badge/platform-Linux%20x64-blue.svg?style=flat-square)](https://github.com/Lemon4ksan/goose-mcp/releases)
[![Platform: macOS
arm64](https://img.shields.io/badge/platform-macOS%20arm64-blue.svg?style=flat-square)](https://github.com/Lemon4ksan/goose-mcp/releases)
[![Platform: Windows
x64](https://img.shields.io/badge/platform-Windows%20x64-blue.svg?style=flat-square)](https://github.com/Lemon4ksan/goose-mcp/releases)

Model Context Protocol (MCP) server library for the [Goose programming
language](https://github.com/aardappel/goose).

## Status

`goose-mcp` is in initial repository setup (`v0.1.0` pre-release). The
architecture and wire surface are being designed before adding Goose source
modules.

## Build and test

Verify types, test suites, source formatting, and SPDX license headers:

```bash
just check
just test
just fmt-check
just license-check
```

## Documentation

- [Contributing](CONTRIBUTING.md) and [Security policy](SECURITY.md):
  Development workflow, coding standards, and vulnerability disclosure.

## License

`goose-mcp` uses the Apache License, Version 2.0. See [LICENSE](LICENSE) for
details.

Copyright (c) 2026 Lemon4ksan (Komolov Arsenii).
