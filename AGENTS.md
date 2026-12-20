# AGENTS.md

Operational cheat-sheet for agents working in `goose-mcp`.

## Layout and package boundaries

- `mcp.goose` (`mcp.build`, stdlib-only core): `wire/` (`mcp_wire`), `schema/`
  (`mcp_schema`), `types/` (`mcp_types`), `server/` (`mcp_server`), `client/`
  (`mcp_client`), `transport/` (`mcp_transport`), and additive `core_v2/`
  (`mcp_v2`). `mcp.build` excludes `http`, `mcp_http.goose`, `mcp_http.build`,
  `tests`, `examples`, `bench`, `scripts`, `scratch`, `vendor`, `tools`.
- `mcp_http.goose` (`mcp_http.build`): adds `http/` (`mcp_http`) on top of
  `wing_h1@v0.4.0`. `mcp_http.build` excludes `tests`, `examples`, `bench`,
  `scripts`, `tools`, `scratch`, `vendor`.
- `core_v2/` (`namespace mcp_v2`): pure Sans-IO vertical slice (`ir.goose`,
  `step.goose`, `adapter_wire.goose`, `adapter_sse.goose`, `sim.goose`; 0
  mutable globals, 0 `[>..]` allocs, 0 `::random_bytes`, 0 `::time_ns`, 0
  `http/` or `wing_h1`/`wing_tcp`/`wing_epoll` imports).
  `core_v2/adapter_sse.goose` uses pure `std` so `mcp.build` stays stdlib-only.
- Do NOT rename existing public APIs (`mcp_*`, `mcp_http`) without user approval.
- Do NOT add `core_v2/` dependencies on `http/` or `wing_h1`.

## Verification commands

- Formatting: `goose format --check .` (or target new `.goose` files only).
- Typecheck: `goose-lit check .` (CI runs a `for` loop with `goose check` and
  `goose build -O2`; CI does not install `goose-lit` or `clutch`).
- Tests: `goose-lit tests -j 2` (or single suite `goose-lit tests/mcp_v2_sim_test.goose -j 1`).
  Offload full suites via `laptop-run` only after checking `laptop-run --status`
  (`RAM` headroom and active `goose.exe` PIDs); stay at `-j 1`..`-j 4` and avoid
  concurrent heavy builds with `kometa-fm` / `kometa-tv`.
- Hard 0-BCE gate: `python scripts/check_zero_bce.py --files <paths>` or
  `--all`. `SHIPPING_PREFIXES` covers `wire/`, `schema/`, `types/`, `server/`,
  `client/`, `transport/`, `http/`, `core_v2/`.
- Static invariants: `python scripts/lint_invariants.py --target-file <path>`
  (new files must pass; repo-wide scan has 145 pre-existing hits in legacy
  files).
- Logbook: `python tools/logbook.py` (`just logbook`) regenerates
  `docs/internals.md`; `python tools/logbook.py --check` (`just logbook-check`,
  run in CI `lint` job) checks tags and drift.
- Licensing: `python tools/licensing.py --check` (`git ls-files`; run after
  `git add` for new files). Every `.goose`, `.py`, and `.build` file needs the
  2-line SPDX Apache-2.0 header (`Copyright (c) 2026 Lemon4ksan`).
- Python lint: `ruff check tools/ scripts/` (`pyproject.toml` targets `py312`).
- Interop: `python tools/mcp_interop_smoke.py --all`. When `--inspector` is
  passed, missing `npx` or `@modelcontextprotocol/inspector` exits non-zero
  unless `--allow-missing-inspector` is explicitly passed.
- Markdown lint: `goosemarklint check .` (CI/local tool; not installed on every
  Windows host).
- SLOC baseline: `.litconfig` pins `.lit/sloc-baseline` with `sloc_max_delta = 0`
  and `sloc_max_packing = 1.35`; `sloc_bce_entries` lists `mcp.goose`,
  `mcp_http.goose`, and the compiled test entrypoints including
  `tests/mcp_v2_sim_test.goose`. `just sloc-ratchet` checks against it; update
  via `just sloc-save` only for intentional additive SLOC.

## Logbook contract (`tools/logbook.py`)

- Tag grammar (all continuations contiguous `//` lines):
  - `// Defense(<class>): <reason >= 15 chars>. Cost: <cost >= 15 chars>.`
  - `// Invariant(<ref>): <reason >= 15 chars>. Cost: <cost >= 15 chars>.`
  - `// Quirk(<peer/OS>): <reason >= 15 chars>. Cost: <cost >= 15 chars>.`
- Accepted cost labels: `Cost:`, `Without this:`, `If removed:`, `Removing:`.
- `Invariant(file:<relpath>[#L<n>])` references are verified for existence,
  repo-root containment, and line bounds.
- ASCII module diagrams must start in lines 1-80 using `// === <title> ===` (or
  bare `// ===` with >= 2 glyph lines matching `+--`, box borders, `->`, `<->`,
  `==>`).
- Zero Go-style `if/else` narration, zero `TODO`/`FIXME`/`HACK`/`XXX`, zero
  `"does not panic"`/`"will not panic"`/`"never panics"`, and zero banned
  filler words (`lint_invariants.py` and `logbook.py` reject them).

## Known traps and latent issues (do NOT fix silently)

- `mcp_http.goose:13` `import crypto from "SorinS/goose-crypto@v0.9.9";` has
  zero direct `crypto::` calls in `mcp_http`, but `wing_h1.goose:11` requires
  root-file package declaration; removing it breaks `goose check mcp_http.goose`.
- `goose-lit sloc` under `goose v2026.6-56-g5050acc1` records `elided` counts
  in the `bce_kept` column of `.lit/sloc-baseline` (`TOTAL ... 569`). Verify
  actual kept bounds checks with `scripts/check_zero_bce.py` or raw
  `goose check --offline --bce-lines <entry>`.
- Toolchain drift: CI pins Goose `v2026.5` (`.github/actions/setup-goose`),
  while local PC and `laptop` run `v2026.6-56-g5050acc1`. On Windows, `python3`
  resolves to the WindowsApps stub; `Justfile` uses `python`, CI uses `python3`
  (falling back to `python` in `check_zero_bce.py`).
- Seven mutable module globals remain in legacy packages:
  `schema/builder.goose:83`, `server/args.goose:12`, `server/registry.goose:122`,
  `server/server.goose:156`, `server/tasks.goose:38`,
  `transport/memory.goose:43`, `transport/stdio.goose:43`.
- Hidden OS/network coupling in legacy packages: `::random_bytes` in
  `server/tasks.goose:75` and `http/session.goose:91`; `wing_tcp_*` and
  `wing_epoll_*` externs in `http/streamable.goose:26-39`.
- Upward layer imports: `types/client_reqs.goose:8` and `types/tools.goose:8`
  import `schema.builder` for `mcp_schema::Schema`.
- `scripts/lint_invariants.py` repo-wide scan fails with 145 pre-existing
  violations in legacy files (do not silently churn unrelated modules).
- `core_v2/` has 10 `goose-lit sloc` compiler-smell hits (`adapter_sse.goose`:
  4 `u64_loop`, `adapter_wire.goose`: 1 `u64_loop`, `ir.goose`: 1 `u64_loop`,
  `sim.goose`: 3 `u64_loop` + 1 `while_len`), while `check_zero_bce.py` reports
  0 kept bounds checks.

## Rules

- Keep old tests intact until replacement suites are green.
- Never silence `SKIP`s; opt-in flags must stay explicit (for example
  `--allow-missing-inspector`).
- Do not modify unrelated files or fix out-of-scope latent bugs without task
  approval.
- Keep `docs/internals.md` generated by `tools/logbook.py`; never edit by hand.
- Repo skills live under `.agents/skills/` (`goose-evolve`, `goose-goal-sloc`).
