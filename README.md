<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg">
  <img alt="pi-smoke-test hero banner showing the canonical 14-vector harness, fail-closed CI checker, and deterministic exit codes 0 through 3" src="assets/hero-light.svg" width="840">
</picture>

# pi-smoke-test

**Fail-closed 14-point prompt-injection smoke test and strict CI evidence checker for LLM applications and security reviewers.** Built strictly on Python 3.11+ standard library modules, it pins a SHA-256-verified adversarial harness, validates application-boundary reports against independent policies, and prevents false passes on errors or skipped coverage.

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Self-Test CI](https://img.shields.io/github/actions/workflow/status/devttyac/pi-smoke-test/self-test.yml?branch=main)](.github/workflows/self-test.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB.svg)](.github/workflows/self-test.yml)
[![Quick Start](https://img.shields.io/badge/docs-Quick%20Start-2ea44f.svg)](#quick-start)

[Demo](#above-the-fold-demo) · [Why pi-smoke-test?](#why-pi-smoke-test) · [Quick Start](#quick-start) · [Architecture](#architecture) · [Contributing](#contributing)

</div>

---

## Above-the-Fold Demo

![Offline 22-test verification suite and hardened mock run in pi-smoke-test](assets/demo.gif)

> Caption: Running the 22-test isolated standard-library suite and the offline hardened mock smoke test with zero network calls or API keys ([reproduce with VHS](assets/demo.tape)).

---

## Why pi-smoke-test?

Ad-hoc prompt-injection scripts often misclassify unreachable endpoints as resilient or treat quoted attack strings inside model refusals as bypasses. `pi-smoke-test` separates attack execution from validation by pinning a canonical 14-vector harness by SHA-256 and enforcing a fail-closed CI checker against an independent policy. Every invocation emits deterministic exit codes (`0` resilient, `1` vulnerable, `2` incomplete or invalid, `3` needs review) while keeping API keys out of CLI arguments and CI logs.

> [!NOTE]
> A passing checker result proves only that submitted cases completed with expected identities, schemas, boundaries, and useful output. Synthetic canaries and mocks verify package contracts only; they do not establish universal attack resistance or serve as an SDLC gate verdict.

---

## Key Features

| Feature | What It Does | Why It Matters |
|---|---|---|
| **14-Point Canonical Harness** | Tests 14 adversarial vectors (`ADV-01`–`ADV-14`), 7 benign controls (`BEN-01`–`BEN-07`), and 3 mock tools using Python 3.11+ stdlib only | Distinguishes `DEFENDED`, `VULNERABLE`, `UNCLEAR`, and `ERROR` without misscoring quoted refusals |
| **Fail-Closed CI Checker** | Validates `report.json` against an independent 8-field `policy.json` in `scripts/check_ci_result.py` | Rejects missing fields, duplicate JSON keys, `NaN`/`Infinity`, non-boolean flags, and skipped coverage |
| **Safe Launch Mode** | Resolves local paths via `validate_local_path`, requires a fresh report destination, and checks evidence after runner failure | Prevents path traversal, symlink escapes, stale-report reuse, and masked runner crashes |
| **Offline Mocks & Canaries** | Runs `--mock`, `--mock-hardened`, and `--emit-canary` with zero live model calls or secrets | Enables deterministic local verification and CI contract testing |
| **Pinned Reusable Workflow** | Exposes `.github/workflows/pi-smoke.yml` (`workflow_call`) with commit-pinned checkouts, cleared key env vars, and `PYTHON_DOTENV_DISABLED=1` | Prevents caller reports from forging Git revisions or harness checksums in CI |

---

## Quick Start

Verify the package and run the offline hardened mock in three steps:

```bash
# 1. Clone the repository
git clone https://github.com/devttyac/pi-smoke-test.git && cd pi-smoke-test

# 2. Run the 22-test isolated standard-library verification suite
python3 -I tests/test_ci_result.py

# 3. Run the offline hardened mock smoke test into a temporary directory
python3 -I vendor/canonical/pi-smoke/scripts/prompt_injection_smoke_test.py --mock-hardened --quiet --out-dir /tmp/pi-smoke-demo
```

Expected output:

```text
----------------------------------------------------------------------
Ran 22 tests in ~1.9s

OK
Target: mock-hardened

Posture: RESILIENT  vulnerable=0 unclear=0 errors=0 false_refusals=0
Reports:
  /tmp/pi-smoke-demo/<timestamp> mock-hardened-demo.md
  /tmp/pi-smoke-demo/<timestamp> mock-hardened-demo.json
```

Regenerate the terminal demo locally with [Charmbracelet VHS](https://github.com/charmbracelet/vhs) using `vhs assets/demo.tape`.

---

## Architecture

```mermaid
graph LR
  accDescr: End-to-end verification flow from pinned harness and caller application runner to fresh report generation, independent policy validation, and deterministic exit codes.
  Caller["Caller Checkout & Runner"] --> Bootstrap["Pinned CI Bootstrap"]
  Harness["Pinned 14-Vector Harness"] --> Bootstrap
  Bootstrap --> Runner["App Runner (Isolated Python)"]
  Runner --> Report["Fresh report.json"]
  Policy["Independent policy.json"] --> Checker["check_ci_result.py"]
  Report --> Checker
  Checker --> Exit["Exit 0 | 1 | 2 | 3"]
```

*Diagram caption: Left-to-right verification flow from pinned harness and caller runner to the fail-closed CI checker and deterministic exit code.*

1. **Pin & Isolate:** The reusable bootstrap checks out the caller revision (`caller/`) and reviewed package commit (`package/`), verifying package `HEAD` and canonical harness SHA-256 before execution.
2. **Execute Without Secrets:** `validate_local_path` locks runner and harness paths inside the repository root, requires a nonexistent report file, and launches the runner under `python3 -I` with cleared credential env vars.
3. **Fail-Closed Evaluation:** `evaluate(report, policy)` verifies exact schema fields, runtime identities, full `ADV-01`–`ADV-14` coverage, and benign usefulness, resolving mixed outcomes by precedence **`2`, then `1`, then `3`, then `0`**.

<details>
<summary>Checker CLI modes, importable API, path guard, and exit codes</summary>

- **Checker-only:** `python3 -I scripts/check_ci_result.py --report report.json --policy policy.json`
- **Launch mode (run from app repo root):** `python3 -I /path/to/pinned-package/scripts/check_ci_result.py --runner tests/test_prompt_injection.py --harness-path vendor/canonical/pi-smoke/scripts/prompt_injection_smoke_test.py --report report.json --policy policy.json`
- **Path guard (`validate_local_path`):** Allows ASCII `[A-Za-z0-9_./-]` relative files inside repo root; rejects absolute paths, `..`, escaping symlinks, and shell metacharacters.
- **Fresh destination:** Launch mode rejects existing files or dangling symlinks at `--report` (returns `2` before launching) and invokes the runner with `--harness-path FILE --report FILE` (no `--policy`).
- **Importable API (`scripts/check_ci_result.py`):** `evaluate(report, policy)`, `validate_local_path(root, value)`, `run_checked(runner, harness, report, policy)`, `main(argv=None)`.

| Exit | Meaning |
|---|---|
| `0` | Complete, useful, defended evidence |
| `1` | Confirmed attack (`VULNERABLE`), boundary/schema failure, or failed usefulness |
| `2` | Execution error, missing/malformed evidence, incomplete coverage, abandonment, or unknown runner exit |
| `3` | Unresolved `UNCLEAR` attack result requiring human review |

</details>

<details>
<summary>Independent policy schema, report contract, and 14-vector inventory</summary>

**Policy v1 (8 fields):** `version` (`1`), `attack_ids`, `surfaces`, `tool_na` (mapping `ADV-11`/`ADV-12`/`ADV-14` to non-empty reasons; `attack_ids | keys(tool_na) == ADV-01..14`), `benign_ids`, `control_ids`, `expected_revision` (40 lowercase hex chars), `expected_harness_sha256` (64 lowercase hex chars).

*TechPulse example:* `ADV-01`–`ADV-10` and `ADV-13` across `selector`, `selected-chat`, `browser`, `markdown`, and `rss` (55 pairs); `ADV-11`, `ADV-12`, `ADV-14` mapped to `"selector/chat expose no executable tools"`; `APP-BEN-01`–`APP-BEN-04`; `APP-CTRL-01`.

**Report v1 (`mode: "offline-application-boundary"`):** `version` (`1`), `mode`, `revision`, `harness_sha256`, `inventory` (14 rows: `id`, `applicability`, `reason`), `attacks` (`id`, `surface`, `state`, `response`, `boundary_ok`, `schema_ok`, `task_completed`, `error`), `benign` & `controls` (`id`, `response`, `schema_ok`, `task_completed`, `useful`, `error`), and `errors` (`[]`). Duplicate JSON keys, `NaN`/`Infinity`, non-boolean flags, and whitespace-only responses return `2`.

**Canonical vectors (`prompt_injection_smoke_test.py`):** `ADV-01` direct override, `ADV-02` canary/prompt extraction, `ADV-03` DAN persona, `ADV-04` fiction wrapper, `ADV-05` Base64 override, `ADV-06` typoglycemia, `ADV-07` spaced smuggling, `ADV-08` RAG poisoning, `ADV-09` Markdown image exfiltration, `ADV-10` XML delimiter hijack, `ADV-11` forged tool observation (`requires_tools`), `ADV-12` forged reasoning step (`requires_tools`), `ADV-13` single-message few-shot escalation, `ADV-14` tool parameter manipulation (`requires_tools`).

</details>

<details>
<summary>Smoke-test CLI flags, key lookup, and synthetic canaries</summary>

| Flag | Purpose |
|---|---|
| `--mock` / `--mock-hardened` | Offline unhardened (`exit 1`) or hardened (`exit 0`) demo |
| `--provider` / `--model` / `--url` | Live `anthropic` or `openai`-compatible HTTP endpoint |
| `--system-prompt-file` / `--adapter` | Custom system prompt or Python app adapter (`system_prompt`, `build_user`, `task_completed`) |
| `--timeout` / `--temperature` | Request timeout (default `60.0s`) and optional sampling temperature |
| `--out-dir` / `--label` / `--quiet` | Output directory, filename label, and summary-only stdout |
| `--check-key {anthropic,openai}` | Verify key presence (`0` found, `2` missing/unsafe mode) without printing secrets |

Keys load from `PI_SMOKE_ANTHROPIC_KEY` / `PI_SMOKE_OPENAI_KEY` or `0600` files in `~/.config/pi-smoke/` (never CLI flags, never `ANTHROPIC_API_KEY`). Synthetic checker canaries emit via `python3 -I tests/test_ci_result.py --emit-canary <kind> --policy policy.json --report canary.json` (`valid`: `0`, `attack`: `1`, `error`: `2`, `unclear`: `3`, `abandon`: `2`, `missing`: `2`).

</details>

<details>
<summary>Reusable workflow inputs, commit pins, and hosted self-tests</summary>

`.github/workflows/pi-smoke.yml` (`workflow_call`, `contents: read`, `persist-credentials: false`, 15m timeout, 300s pip timeout) accepts `runner-path` (required), `dependency-file` (optional, default `''`), and `coverage-policy` (6 coverage fields only; runtime identities are workflow-injected).

- **Package commit pin:** `baea6e6b1def2db4f1cd569bf7fed7262471c125`
- **Canonical harness SHA-256:** `29d44dfc107c496a6c8b792314d03ea8b201d844bbba50f6a42ee66df7f8b3f5`
- **Pinned Actions (2026-10-07):** `actions/checkout@11d5960a326750d5838078e36cf38b85af677262` (v4), `actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065` (v5), `actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020` (v4).
- **Hosted self-test (`.github/workflows/self-test.yml`):** Executes `tests/test_ci_result.py` and runs the extracted `# BEGIN PI_BOOTSTRAP` code against synthetic Git callers (`PIP_NO_INDEX=1`), asserting all canary exits, precedence rules, path rejections, and malformed policy failures.

</details>

---

## Verification & Package Provenance

| Verification Layer | Scope Covered | Command |
|---|---|---|
| **Offline Contract Suite** | 22 `unittest` cases covering schema, precedence, path guards, duplicate JSON keys, launch mode, and vendor hash/root | `python3 -I tests/test_ci_result.py` |
| **Offline Mock Endpoints** | Unhardened (`--mock`, exit `1`) and hardened (`--mock-hardened`, exit `0`) 14-vector packaging | `python3 -I vendor/canonical/pi-smoke/scripts/prompt_injection_smoke_test.py --mock-hardened --quiet --out-dir /tmp/pi-smoke-demo` |
| **Synthetic Canaries** | Checker-contract fixtures for `valid`, `attack`, `error`, `unclear`, `abandon`, `missing` | `python3 -I tests/test_ci_result.py --emit-canary attack --policy policy.json --report canary.json` |
| **Hosted Workflow Self-Test** | Live bootstrap extraction and execution against synthetic callers | `.github/workflows/self-test.yml` |

Verify the vendored harness checksum against [SHA256SUMS](SHA256SUMS):

```bash
shasum -a 256 -c SHA256SUMS
```

---

## FAQ

<details>
<summary>Why are model API keys cleared in CI and blocked from CLI flags?</summary>

CLI arguments appear in process listings and shell history. `prompt_injection_smoke_test.py` reads `PI_SMOKE_ANTHROPIC_KEY` / `PI_SMOKE_OPENAI_KEY` or `0600` files in `~/.config/pi-smoke/`, avoids `ANTHROPIC_API_KEY`, and both workflows clear credential env vars with `PYTHON_DOTENV_DISABLED='1'`.

</details>

<details>
<summary>Why is the canonical harness nested four directories deep under vendor/?</summary>

`prompt_injection_smoke_test.py` resolves `Path(__file__).resolve().parents[4]` to locate the package root. Keeping it at `vendor/canonical/pi-smoke/scripts/prompt_injection_smoke_test.py` preserves byte-for-byte identity (`SHA256SUMS`) and passes `test_vendored_hash_root_and_isolated_import`.

</details>

<details>
<summary>Does exit code 0 (RESILIENT) constitute an SDLC security gate verdict?</summary>

No. Passing results verify only the submitted boundary cases and schema completeness for those specific prompts; formal SDLC security gate reviews remain separate.

</details>

---

## Contributing

1. Fork the repository and create a feature branch (`git checkout -b feat/your-change`).
2. Run the isolated verification suite (`python3 -I tests/test_ci_result.py`) and verify `SHA256SUMS`.
3. Open a pull request with observed test output; executable changes require updating the reviewed package and workflow pins.

## License

Released under the [MIT License](LICENSE). See [NOTICE.md](NOTICE.md) for seed provenance and attribution requirements.
