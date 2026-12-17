# Security Policy

## Supported Versions

Security fixes apply to the latest state on the `main` branch and the `SHA256SUMS`-pinned canonical harness (`vendor/canonical/pi-smoke/scripts/prompt_injection_smoke_test.py`).

| Version / Branch | Supported |
|---|---|
| `main` (latest) | Yes |
| Older commits | No |

---

## Reporting a Vulnerability

Report vulnerabilities privately using **GitHub Private Vulnerability Reporting** (`Security` -> `Advisories` -> `Report a vulnerability`). Do not post exploit details in public issues or pull requests.

- **Synthetic test vectors only:** Reproduce reports using minimal, synthetic JSON/policy fixtures or `--mock` / `--mock-hardened` runs. Never include real provider API keys, proprietary system prompts, or production user data.
- Provide the exact command or workflow configuration, observed exit code/report output, and the safety boundary bypassed.

---

## In-Scope Security Issues

- Evidence-validation, duplicate-key, symlink, or path-traversal bypasses in `scripts/check_ci_result.py` (`validate_local_path`, `run_checked`, or `policy.json` coverage enforcement).
- Workflow supply-chain, SHA-256 verification, or secret-isolation bypasses in `.github/workflows/pi-smoke.yml` (including environment-variable clearing or `PYTHON_DOTENV_DISABLED=1`).
- Scoring inversion, canary leakage, or Markdown/terminal output injection defects in `vendor/canonical/pi-smoke/scripts/prompt_injection_smoke_test.py`.

---

## Out of Scope

- Claims that a passing 14-point smoke test proves universal immunity against unseen prompt-injection techniques.
- Live upstream LLM provider availability, billing, or rate limits outside this repository.
- Downstream caller repositories misconfiguring provider secrets, `tool_na` justifications, or unpinned workflow references.
