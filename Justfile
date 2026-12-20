# Task runner recipes for goose-mcp

set windows-shell := ["powershell.exe", "-NoLogo", "-ExecutionPolicy", "Bypass", "-Command"]

# List available recipes
default:
    @just --list

# Typecheck core libraries, examples, and all test suites
check target=".":
    goose-lit check "{{ target }}"

# Run test suites matching a pattern (defaults to all tests) via goose-lit
test pattern="tests":
    goose-lit "{{ pattern }}"

# Run native Goose LIT test suites matching a pattern
lit pattern="tests":
    goose-lit "{{ pattern }}"

# Run static G-CRAP complexity radar
crap target="." threshold="25.0":
    goose-lit crap "{{ target }}" --threshold {{ threshold }}

# Enforce unified quality gate on a file (format, check, G-CRAP, optional LIT test)
gate target max_gcrap="25":
    goose-lit verify "{{ target }}" --max-gcrap {{ max_gcrap }}

# Run Goose-Evolve analysis, verification gate, and Pareto evolution loop
evolve *args:
    python scripts/goose_evolve.py {{ args }}

# Verify G-CRAP regression ratchet against baseline
ratchet:
    goose-lit crap . --baseline .lit/baseline --delta 5.0

# Run static cycles-vs-SLOC scan with Goose compiler smells breakdown
sloc target=".":
    goose-lit sloc "{{ target }}" --smells --bce

# Enforce local SLOC, anti-packing, and compiler-smell ratchet against .lit/sloc-baseline
sloc-ratchet:
    goose-lit sloc . --baseline .lit/sloc-baseline --bce --check-packing --check-smells --sloc-delta 0

# Save static SLOC baseline
sloc-save:
    goose-lit sloc . --bce --check-packing --save-baseline .lit/sloc-baseline

# Enforce hard 0-BCE (bounds-check elimination) gate on non-test shipping code
bce-check *args="--all":
    python scripts/check_zero_bce.py {{ args }}

# Format all Goose source files
fmt:
    goose format .

# Verify Goose source formatting without modifying files
fmt-check:
    goose format --check .

# Check SPDX Apache-2.0 license headers
license-check:
    python tools/licensing.py --check

# Apply missing SPDX Apache-2.0 license headers
license-fix:
    python tools/licensing.py --fix

# Lint Python tooling with Ruff
lint:
    ruff check tools/ scripts/

# Enforce static code clarity, anti-aliasing, and geometry invariants
lint-invariants *args="":
    python scripts/lint_invariants.py {{ args }}

# Regenerate docs/internals.md from source logbook annotations
logbook:
    python tools/logbook.py

# Validate logbook annotations and verify docs/internals.md matches source
logbook-check:
    python tools/logbook.py --check

# Run goose-mcp microbenchmark suite
bench:
    goose run -O2 bench/mcp_bench.goose

# Run external real-process MCP interop smoke tests
interop *args="--all":
    python tools/mcp_interop_smoke.py {{ args }}

# Lint Markdown documentation with goosemarklint
md-lint *paths=".":
    goosemarklint check {{ paths }}

# Format Markdown documentation with goosemarklint
md-fmt *paths=".":
    goosemarklint fmt {{ paths }}

# Verify Markdown formatting without modifying files
md-fmt-check *paths=".":
    goosemarklint fmt --check {{ paths }}
