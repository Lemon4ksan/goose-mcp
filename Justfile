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

# Run static cycles-vs-SLOC scan with Goose compiler smells breakdown
sloc target=".":
    goose-lit sloc "{{ target }}" --smells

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
    ruff check tools/

# Lint Markdown documentation with goosemarklint
md-lint *paths=".":
    goosemarklint check {{ paths }}

# Format Markdown documentation with goosemarklint
md-fmt *paths=".":
    goosemarklint fmt {{ paths }}

# Verify Markdown formatting without modifying files
md-fmt-check *paths=".":
    goosemarklint fmt --check {{ paths }}
