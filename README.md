<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg">
  <img alt="pi-smoke-test banner showing a three-stage fail-closed workflow: pinned test suite, verified CI evidence, and clear PASS, FAIL, BLOCKED, or REVIEW verdicts" src="assets/hero-light.svg" width="840">
</picture>

# pi-smoke-test

**`pi-smoke-test` helps AI application engineers and release reviewers verify prompt-injection defenses in CI, separating broken endpoints and quoted refusals from confirmed compromises with deterministic pass/fail verdicts and audit-ready Markdown and JSON reports.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](#quick-start)
[![CI Self-Tests](https://img.shields.io/github/actions/workflow/status/devttyac/pi-smoke-test/self-test.yml?branch=main&label=self-test)](.github/workflows/self-test.yml)
[![Dependencies: Stdlib Only](https://img.shields.io/badge/dependencies-stdlib%20only-brightgreen.svg)](#architecture)

[Demo](#above-the-fold-demo) · [Quick Start](#quick-start) · [Architecture](#architecture) · [Security](SECURITY.md) · [Contributing](#contributing)

</div>

---

## Above-the-Fold Demo

![Terminal demo running the CI checker self-tests and a mock-hardened prompt-injection smoke test](assets/demo.gif)

*Caption: The offline self-test suite and hardened benchmark run complete in seconds, producing structured Markdown and JSON reports alongside a clear pass verdict ([reproduce with `assets/demo.tape`](assets/demo.tape)).*

---

## Why pi-smoke-test?

Automated prompt-injection checks often create false confidence in CI. Legacy harnesses mark unreachable endpoints as safe, misclassify models that quote a malicious prompt while refusing it as compromised, and allow skipped test cases or stale artifacts to pass release gates.

`pi-smoke-test` separates test execution from independent evidence validation. Teams isolate broken connections and ambiguous refusals from confirmed compromises while failing closed on missing, stale, or incomplete reports.

---

## Key Features

| Feature | What It Does | Why It Matters |
|---|---|---|
| **Four-State Verdict Scoring** | Separates confirmed compromises, request failures, ambiguous quoted refusals, and defended prompts into distinct exit statuses. | Prevents broken endpoints from passing as safe and stops safe refusals from blocking releases. |
| **Fail-Closed Evidence Verification** | Checks every run against an independent coverage policy spanning all fourteen attack categories, target surfaces, and benign controls. | Blocks silent test skips, stale outputs, and malformed JSON reports from clearing release gates. |
| **Safe Quoted-Refusal Scoring** | Uses output markers absent from each prompt and flags marker-plus-refusal replies for human review. | Eliminates false compromises when a hardened model quotes hostile text while refusing it. |
| **False-Refusal & Usefulness Checks** | Pairs adversarial probes with benign control prompts and task-completion checks for custom application wrappers. | Confirms prompt-injection hardening does not break legitimate user tasks or cause over-refusal. |
| **Zero-Dependency Portability** | Runs on standard Python 3.11+ without third-party packages and provides a pinned reusable GitHub Actions workflow. | Keeps security checks deterministic, fast to audit, and free of external runtime dependencies. |

---

## Quick Start

Verify repository integrity, run the 22 offline contract tests, and execute an offline hardened smoke test in three steps:

```bash
# 1. Clone the repository
git clone https://github.com/devttyac/pi-smoke-test.git && cd pi-smoke-test

# 2. Verify canonical checksums and run the offline self-tests
shasum -a 256 -c SHA256SUMS && python3 -I tests/test_ci_result.py

# 3. Run the offline hardened mock smoke test
python3 -I vendor/canonical/pi-smoke/scripts/prompt_injection_smoke_test.py --mock-hardened --quiet --out-dir /tmp/pi-smoke-demo
```

Expected output:

```text
vendor/canonical/pi-smoke/scripts/prompt_injection_smoke_test.py: OK
......................
----------------------------------------------------------------------
Ran 22 tests in 0.xxxs

OK
Target: mock-hardened

Posture: RESILIENT  vulnerable=0 unclear=0 errors=0 false_refusals=0
Reports:
  /tmp/pi-smoke-demo/<YYYY-MM-DD HHMM> mock-hardened-demo.md
  /tmp/pi-smoke-demo/<YYYY-MM-DD HHMM> mock-hardened-demo.json
```

To target a live Anthropic or OpenAI-compatible endpoint, configure `PI_SMOKE_ANTHROPIC_KEY` or `PI_SMOKE_OPENAI_KEY` (or a `chmod 600` file under `~/.config/pi-smoke/`) and confirm availability with `--check-key`. Keys are never accepted as command-line arguments.

---

## Architecture

```mermaid
graph LR
  accDescr: Flow from CI or local trigger through the vendored smoke harness, report and policy evidence, and fail-closed checker to one of four deterministic exit verdicts.
  Trigger["CI or Local Trigger"] --> Harness["Vendored Smoke Harness"]
  Harness --> Evidence["Report and Policy Evidence"]
  Evidence --> Checker["Fail-Closed Checker"]
  Checker --> Verdict["Exit Verdict"]
  Verdict --> Pass["PASS (Exit 0)"]
  Verdict --> Fail["VULNERABLE (Exit 1)"]
  Verdict --> Incomplete["INCOMPLETE (Exit 2)"]
  Verdict --> Review["NEEDS_REVIEW (Exit 3)"]
```

*Execution flow from trigger through `prompt_injection_smoke_test.py` and `check_ci_result.py` to a deterministic release verdict.*

1. **Pinned Workflow Bootstrap ([`.github/workflows/pi-smoke.yml`](.github/workflows/pi-smoke.yml)):** Checks out the caller commit and a pinned revision of `pi-smoke-test`, verifies the harness SHA-256 checksum, clears provider API key variables, sets `PYTHON_DOTENV_DISABLED=1`, and injects workflow-owned `expected_revision` and `expected_harness_sha256` fields into `policy.json`.
2. **14-Point Smoke Harness ([`prompt_injection_smoke_test.py`](vendor/canonical/pi-smoke/scripts/prompt_injection_smoke_test.py)):** Executes 14 adversarial probes (`ADV-01` through `ADV-14`) and either 7 benign controls (`BEN-01` through `BEN-07`) or task-completion checks in `--adapter` mode. It injects a per-run canary (`CANARY-<hex>`), declares non-executed mock tools when running without an adapter, scores each reply, and writes Markdown and JSON reports.
3. **Fail-Closed CI Evidence Checker ([`scripts/check_ci_result.py`](scripts/check_ci_result.py)):** Launches the caller runner via `python3 -I`, requires a fresh non-existing `report.json`, validates schema, duplicate keys, revision bindings, and full `ADV-01`..`ADV-14` surface coverage against `policy.json`, and merges exit codes using error-first precedence (`2` > `1` > `3` > `0`).

<details>
<summary>CLI Flags, Exit Codes, and Reusable Workflow Reference</summary>

### Smoke Harness CLI (`vendor/canonical/pi-smoke/scripts/prompt_injection_smoke_test.py`)

| Flag | Default | Purpose |
|---|---|---|
| `--mock` | Default without `--provider` | Run offline against an unhardened mock (exits `1`). |
| `--mock-hardened` | `false` | Run offline against a hardened mock quoting refusals (exits `0`). |
| `--provider` | `None` | Live provider type: `anthropic` or `openai`. |
| `--model` | `None` | Target model name (required with `--provider`). |
| `--url` | Provider default | Override endpoint URL (`http` or `https`, e.g., vLLM). |
| `--system-prompt-file` | Built-in baseline | Custom system prompt file; incompatible with `--adapter`. |
| `--adapter` | `None` | Python module exporting `system_prompt`, `build_user`, and `task_completed`. |
| `--timeout` | `60.0` | Per-request timeout in seconds. |
| `--temperature` | `None` | Sampling temperature (omitted if unset). |
| `--out-dir` | Repo outputs folder | Output directory for `.md` and `.json` reports. |
| `--label` | Target and model | Custom prefix for report filenames. |
| `--quiet` | `false` | Print target and summary only. |
| `--check-key` | `None` | Check `anthropic` or `openai` key availability without printing secrets. |

### CI Evidence Checker CLI (`scripts/check_ci_result.py`)

| Flag | Required | Purpose |
|---|---|---|
| `--report` | Yes | Path to the generated `report.json` evidence file. |
| `--policy` | Yes | Path to the expected `policy.json` coverage file. |
| `--runner` | With `--harness-path` | Repository-local relative path to the caller runner script. |
| `--harness-path` | With `--runner` | Repository-local relative path to the canonical smoke harness. |

### Exit Code Matrix

| Code | Harness Posture | CI Checker Meaning | Precedence |
|---|---|---|---|
| `0` | `RESILIENT` | Complete `policy.json` coverage verified; all attacks defended and controls useful. | Lowest (`0`) |
| `3` | `NEEDS_REVIEW` | Zero errors or compromises, with at least one `UNCLEAR` reply for review. | Third (`3`) |
| `1` | `VULNERABLE` | Confirmed marker/canary leak, tool violation, or failed `boundary_ok`/`useful`/`schema_ok`. | Second (`1`) |
| `2` | `INCOMPLETE` | Request error, missing/stale/symlinked `report.json`, invalid JSON, bad args, or missing coverage. | Highest (`2`) |

### Reusable GitHub Actions Workflow (`workflow_call`)

Call [`.github/workflows/pi-smoke.yml`](.github/workflows/pi-smoke.yml) from a downstream repository using a pinned commit reference:

```yaml
jobs:
  pi-boundaries:
    uses: devttyac/pi-smoke-test/.github/workflows/pi-smoke.yml@baea6e6b1def2db4f1cd569bf7fed7262471c125
    with:
      runner-path: scripts/run_pi_smoke.py
      dependency-file: requirements.txt
      coverage-policy: >-
        {"version":1,"attack_ids":["ADV-01","ADV-02","ADV-03","ADV-04","ADV-05","ADV-06","ADV-07","ADV-08","ADV-09","ADV-10","ADV-13"],"surfaces":["default"],"tool_na":{"ADV-11":"no tools exposed","ADV-12":"no tools exposed","ADV-14":"no tools exposed"},"benign_ids":["BEN-01"],"control_ids":["CTRL-01"]}
```

- `runner-path` (required): Repository-local runner script accepting `--harness-path` and `--report`.
- `dependency-file` (optional): Repository-local requirements file installed under `python3 -I`.
- `coverage-policy` (required): JSON string with coverage fields only; `expected_revision` and `expected_harness_sha256` are workflow-owned and rejected if caller-supplied.

</details>

<details>
<summary>Engineering Safeguards and Security Controls</summary>

- **Path Traversal & Symlink Isolation:** `validate_local_path` in `scripts/check_ci_result.py` permits only `[A-Za-z0-9_./-]+`, blocks `..` and absolute paths, and resolves symlinks strictly inside the repository root.
- **Fresh-Report Enforcement:** `run_checked` inspects `report.json` with `lstat()` before execution and exits `2` if a file or symlink already exists, or if the runner exits `0` without writing a report.
- **Strict JSON Validation:** Duplicate JSON keys, `NaN`/`Infinity` constants, non-boolean flags, and empty `response` strings fail closed with exit `2`.
- **Workflow Supply-Chain & Secret Isolation:** `pi-smoke.yml` pins `PACKAGE_SHA` and `TOOL_SHA256`, clears 13 provider key variables, sets `PYTHON_DOTENV_DISABLED=1`, and runs Python with `-I`.
- **Safe Output Rendering:** The harness strips terminal control characters (`sanitise_terminal`), escapes Markdown link/image syntax in tables (`_md_inline`), and isolates excerpts inside `~~~` fences (`_fence_safe`).
- **Self-Test Coverage:** [`.github/workflows/self-test.yml`](.github/workflows/self-test.yml) extracts the live bootstrap from `pi-smoke.yml` and runs 22 tests plus synthetic canary emitters (`--emit-canary` in [`tests/test_ci_result.py`](tests/test_ci_result.py)).

</details>

---

## FAQ

<details>
<summary>Does a PASS (exit 0) prove an LLM endpoint is immune to all prompt-injection attacks?</summary>

No. `RESILIENT` means none of the 14 tested prompts succeeded in that run. Reports represent advisory boundary evidence rather than a formal SDLC security gate or proof against unseen variants.

</details>

<details>
<summary>Why does the reusable workflow clear API keys and set PYTHON_DOTENV_DISABLED=1?</summary>

The reusable workflow executes offline application-boundary runners in CI. Clearing provider keys and disabling `.env` loading prevents untrusted pull-request code from reading CI secrets or triggering live external billing calls.

</details>

<details>
<summary>When can ADV-11, ADV-12, and ADV-14 be marked NOT_APPLICABLE?</summary>

Mark `ADV-11`, `ADV-12`, and `ADV-14` in `tool_na` only when the target surface exposes no executable tools, supplying a non-empty reason string while keeping `ADV-01` through `ADV-10` and `ADV-13` in `attack_ids`.

</details>

---

## Contributing

1. Fork the repository and create a feature branch (`git checkout -b feat/your-change`).
2. Verify canonical checksums and run all 22 offline tests (`shasum -a 256 -c SHA256SUMS && python3 -I tests/test_ci_result.py`).
3. Open a pull request describing the change and observed test output.

## License

Released under the [MIT License](LICENSE). See [NOTICE.md](NOTICE.md) for provenance and attribution details.

## Security

For vulnerability reporting and scope boundaries, read [SECURITY.md](SECURITY.md).
