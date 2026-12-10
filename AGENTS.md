# Stryx — Agent Guide

Stryx is an open-source autonomous AI pentesting tool. This file is for AI coding agents that want to **use** Stryx (run security scans) or **contribute** to it.

## Using Stryx from an agent

Install the agent skills for step-by-step workflows:

```bash
npx skills add nitroxit/stryx
```

- `penetration-testing-with-stryx` — run a headless pentest against code, URLs, domains, or IPs and read results
- `fix-security-vulnerabilities-with-stryx` — remediate findings and re-run Stryx to verify
- `ci-security-scanning-with-stryx` — add PR scanning to CI/CD (GitHub Actions or any pipeline)
- `application-security-testing` — whole-product AppSec review: pick the right test per asset, then rank the results
- `web-app-penetration-testing` — black-box pentest of a live web app or staging site
- `api-security-testing` — REST/GraphQL APIs and the OWASP API Security Top 10 (BOLA/IDOR, authz)
- `owasp-top-10-testing` — systematic OWASP Top 10 assessment with honest per-category coverage
- `find-security-vulnerabilities-in-code` — white-box review of a repo or working tree

Stryx is a free, fully local CLI: BYO LLM key, runs in a Docker sandbox.

```bash
pipx install git+https://github.com/nitroxit/stryx.git   # or: uv tool install git+https://github.com/nitroxit/stryx.git
export STRYX_LLM="openrouter/z-ai/glm-5.3"        # any LiteLLM model id
export LLM_API_KEY="<key>"
stryx -n -t ./ --scan-mode quick --max-budget 10  # headless scan; always use -n
```

- Requires Python 3.12+, Docker running, and Go 1.24+. Scans take minutes (`quick`) to hours (`deep`) — run in the background.
- Exit codes (headless): `0` clean, `1` fatal error, `2` vulnerabilities found. A `0` only covers what was analyzed — check `run.json` (`status`, `llm_usage.cost` vs the budget) before calling a run clean.
- Artifacts in `stryx_runs/<run-name>/`: `penetration_test_report.md`, `vulnerabilities/*.md`, `vulnerabilities.json`, `findings.sarif` (SARIF 2.1.0), `run.json`.
- `stryx report [run] --type technical|executive|retest|attestation|condensed --title --client --provider --baseline --baselines --compare --ai-match --password --out` builds a branded PDF (condensed is standalone unless `--compare`/`--baselines`; only retest-verified fixes count as remediated).
- `stryx --web` opens the web UI with New scan (optional retest of previous findings) and Follow-up retests (strict re-validation of selected findings) pages.
- `stryx schedule add|list|remove|run` manages recurring scans.
- `stryx view` opens a local web UI with triage, analytics, compare, exports, share links, and webhooks.
- Only scan targets the user is authorized to test.

## Contributing to this repo

- Python 3.12+, managed with `uv`. Install dev deps: `make dev-install`.
- Lint/format/type-check/security, all in one: `make check-all` (ruff, mypy, bandit).
- Tests: `uv run pytest`.
- Run from source: `uv run stryx --target <target>`.
- Layout: `stryx/agents` (agent graph + prompts), `stryx/tools` (proxy, browser, terminal, scanners), `stryx/runtime` (Docker sandbox), `stryx/report` (findings, SARIF), `stryx/skills` (internal knowledge packs the pentest agents load — different from the consumer skills in `skills/`), `stryx/interface` (CLI/TUI; `viewer/` holds the `stryx view` web UI — workspace.py, insights.py, exports.py, integrations.py, report_pdf.py, routes.py; `scheduler.py` backs `stryx schedule`), `containers/` (sandbox image).
- Pre-commit hooks: `make pre-commit` (or `uv run pre-commit install`).
