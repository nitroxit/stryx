<div align="center">

# Stryx

### The open-source AI pentesting tool. Autonomous AI hackers that find and fix your app's vulnerabilities.

<a href="https://github.com/nitroxit/stryx"><img src="https://img.shields.io/github/stars/nitroxit/stryx?style=flat-square" alt="GitHub Stars"></a>
<a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache%202.0-3b82f6?style=flat-square" alt="License"></a>

</div>

> [!NOTE]
> Stryx is a fork of the Apache-2.0 licensed [Strix](https://github.com/usestrix/strix). Everything runs locally: there is no account, no sign-up and no hosted tier. Telemetry is off by default.

---

## Stryx Overview

Stryx are autonomous AI penetration testing agents that act just like real hackers - they run your code dynamically, find vulnerabilities, and validate them through actual proofs-of-concept. Built for developers and security teams who need fast, accurate security testing without the overhead of manual pentesting or the false positives of static analysis tools.

**Key Capabilities:**

- **Full pentesting toolkit** - reconnaissance, exploitation, and validation out of the box
- **Multi-agent orchestration** - teams of AI pentesters that collaborate and scale
- **Real exploit validation** - working PoCs, not false positives like legacy vulnerability scanners
- **Developer-first CLI** - actionable findings with remediation guidance
- **Branded PDF reports, triage, analytics, integrations and scheduling** - all built in and local (see [Workspace features](#-workspace-features))

<br>

<div align="center">
  <img src=".github/screenshot.png" alt="Stryx Demo" width="1000" style="border-radius: 16px;">
</div>


## Use Cases

- **Application Security Testing** - Detect and validate critical vulnerabilities in your applications
- **Rapid Penetration Testing** - Get penetration tests done in hours, not weeks, with compliance reports
- **Bug Bounty Automation** - Automate bug bounty research and generate PoCs for faster reporting
- **CI/CD Integration** - Run tests in CI/CD to block vulnerabilities before reaching production

## 🚀 Install

### Requirements

| Requirement | Why |
| --- | --- |
| **Python 3.12+** | Runs Stryx |
| **Docker** (running) | Hosts the pentest sandbox. The first scan pulls the sandbox image `ghcr.io/usestrix/strix-sandbox` (image name kept from upstream) |
| **Go 1.24+** | Compiles the terminal UI when you install or build from source |
| **An LLM API key** | Any [LiteLLM-supported provider](https://docs.litellm.ai/docs/providers) (OpenAI, Anthropic, Google, OpenRouter, local models, ...) or a ChatGPT subscription |
| Node 20+ (optional) | Only to rebuild the web UI. The built UI ships in the repo |

### Option 1 - install as a command (recommended)

With [uv](https://docs.astral.sh/uv/getting-started/installation/):

```bash
uv tool install git+https://github.com/nitroxit/stryx.git
```

or with pipx:

```bash
pipx install git+https://github.com/nitroxit/stryx.git
```

Check it:

```bash
stryx --version
```

> [!NOTE]
> Replace `nitroxit/stryx` with the owner/repo you publish to. To upgrade later, run `uv tool upgrade stryx-agent` (or `pipx upgrade stryx-agent`).

### Option 2 - run from a clone (development)

```bash
git clone https://github.com/nitroxit/stryx.git
cd stryx
uv sync
uv run stryx --help
```

Contributor checks: `make check-all` (ruff, mypy, bandit) and `uv run pytest`.

### Configure your LLM and run a first scan

```bash
export STRYX_LLM="openrouter/z-ai/glm-5.3"   # any LiteLLM model id
export LLM_API_KEY="your-api-key"

stryx --target ./app-directory
```

On Windows PowerShell use `$env:STRYX_LLM = "..."` and `$env:LLM_API_KEY = "..."`.

Results are written to `stryx_runs/<run-name>`. Open them in the web UI:

```bash
stryx view
```

---

## ✨ Workspace features

Everything below lives in the local web viewer (`stryx view`) and in the CLI. Data is stored in `~/.stryx/workspace` and your run folders; nothing is uploaded.

| Feature | Where |
| --- | --- |
| **Branded PDF reports** - technical, executive, retest, attestation and condensed (old / fixed / remaining only) layouts with cover page, risk score, charts, compliance mapping, appendices and optional password encryption | Reports page, `stryx report` |
| **Personalised reports** - report title, client name, provider, prepared-by team, logo, accent colour, classification label, footer note, per-asset display names and section toggles, saved as defaults | Reports page, Settings |
| **Finding triage** - status (open, in progress, snoozed, fixed, ignored, accepted risk), assignee, due date, notes | Issue detail |
| **SLA due dates** - per-severity deadlines with overdue tracking | Settings, Dashboard |
| **Analytics dashboard** - risk score and grade, severity and trend charts across runs | Dashboard |
| **Run comparison / retest** - fixed, persisting and new findings between two runs, or follow findings across up to 5 earlier scans with optional AI-validated matching | Compare runs |
| **Compliance mapping** - OWASP Top 10, PCI DSS, SOC 2, ISO 27001, NIST controls per finding | Findings, PDF |
| **Webhooks** - Slack, Discord, Microsoft Teams and generic JSON on scan completion, report generation and triage | Integrations |
| **Push findings** to a webhook, plus **Jira / Linear compatible CSV export** | Issue detail, exports |
| **Exports** - CSV, JSON, SARIF 2.1.0, Markdown, standalone HTML | Reports page |
| **Read-only share links** - expiring tokens, optional PoC redaction, revocable | Reports page |
| **Audit log** with CSV export | Audit log |
| **Asset inventory** across all runs | Assets |
| **Global search** over every finding in every run | Search |
| **Scheduled scans** - recurring scans with webhook notification | Schedules, `stryx schedule` |
| **Start scans from the browser** - target, mode, instructions and a "retest previous findings" toggle | New scan, `stryx --web` |
| **Follow-up retests** - pick a host, expand its earlier scans, select findings (per scan, or all of a scan) and launch a strict retest run | Follow-up retests, `stryx --web` |

### Start scans and retests from the browser

```bash
stryx --web
```

`stryx --web` opens the web UI on the **New scan** page. Enter a target, choose the scan mode, and leave **Retest previous findings** on to have the scan re-check the open findings from earlier runs of that target as well as look for new ones (tick **Include results of earlier retests** to add retest outcomes as references). **Follow-up retests** lists your hosts: expand a host to see its earlier scans, tick individual findings or **All in this scan** for each scan you want, and start a retest. Retest runs only re-validate the selected findings, are labelled as retests, and record an outcome per finding (fixed, still vulnerable, could not test). Only those verified outcomes mark a finding as remediated in comparisons and condensed reports. Scans started from the browser use the same `STRYX_LLM` / `LLM_API_KEY` environment as the CLI and are written to `./stryx_runs` (you can also name a CLI run with `--run-name`).

### Generate a PDF report

From the web UI, open **Reports**, pick a report type, fill in the names you want on the cover and press **Generate PDF**. From the CLI:

```bash
stryx report                                  # newest run, technical report
stryx report my-run --type executive --title "Q3 Security Assessment" \
  --client "Acme Corp" --provider "Example Security" --out acme-q3.pdf
stryx report new-run --type retest --baseline old-run
stryx report my-run --password "s3cret"       # encrypted PDF
```

Report types: `technical`, `executive`, `retest`, `attestation`, `condensed`.

`condensed` exports a short findings / fixed / remaining summary. On its own it covers just the chosen run (fixed means triaged as fixed). Add `--compare` to follow findings across up to five earlier scans of the same target (the latest earlier runs by default, or pick them with `--baselines RUN [RUN ...]`, which implies `--compare`). A finding is only counted as remediated when a retest verified the fix; a finding that a later scan simply did not report is shown as "not retested", never as fixed. Add `--ai-match` to have your configured LLM validate whether a finding was seen before, instead of relying on fingerprints and similarity alone; judgements are cached in `~/.stryx/workspace/match_cache.json`. The same comparison (with a timeline grid) is on the Compare page of `stryx view`.

### Schedule recurring scans

```bash
stryx schedule add https://staging.example.com --name nightly --interval daily --scan-mode quick
stryx schedule list
stryx schedule run --poll-seconds 60          # keep running; launches scans when due
stryx schedule run --once                     # check once and exit (for cron)
stryx schedule remove <id>          # ids are shown by "schedule list"
```

Schedules can also be managed on the **Schedules** page. `stryx schedule run` must stay running (for example under a service manager or cron) for scans to launch.

---

## 🤖 Use Stryx from Your Coding Agent

Stryx is agent-ready. Give Claude Code, Cursor, Codex, or any [SKILL.md-compatible](https://agentskills.io) agent the ability to run pentests, fix findings, and set up CI scanning:

```bash
npx skills add nitroxit/stryx
```

This installs skills for running pentests, fixing findings, and CI scanning, against code, web apps, APIs, and the OWASP Top 10.

See [`AGENTS.md`](AGENTS.md) for the quick reference.

---

## ✨ Features

### Agentic Pentesting Tools

Stryx agents come equipped with a comprehensive offensive security toolkit - the same tools used by professional penetration testers and ethical hackers:

- **HTTP Interception Proxy** - Full request/response manipulation and analysis with Caido
- **Browser Exploitation** - Automated browser for testing XSS, CSRF, clickjacking, and auth bypass flows
- **Shell & Command Execution** - Interactive terminal for exploit development and post-exploitation
- **Custom Exploit Runtime** - Python sandbox for writing and validating proof-of-concept exploits
- **Reconnaissance & OSINT** - Automated attack surface mapping, subdomain enumeration, and fingerprinting
- **Static & Dynamic Code Analysis** - SAST + DAST capabilities for comprehensive application security testing
- **Vulnerability Knowledge Base** - Structured findings with CVSS scoring and OWASP classification

### Comprehensive Vulnerability Scanner

Stryx identifies, validates, and exploits a wide range of security vulnerabilities across the OWASP Top 10 and beyond:

- **Broken Access Control** - IDOR, privilege escalation, auth bypass
- **Injection Attacks** - SQL injection, NoSQL injection, OS command injection, SSTI
- **Server-Side Vulnerabilities** - SSRF, XXE, insecure deserialization, RCE
- **Client-Side Attacks** - XSS (stored/reflected/DOM), prototype pollution, CSRF
- **Business Logic Flaws** - Race conditions, payment manipulation, workflow bypass
- **Authentication & Session** - JWT attacks, session fixation, credential stuffing vectors
- **Infrastructure & Cloud** - Misconfigurations, exposed services, cloud security issues
- **API Security** - Broken authentication, mass assignment, rate limiting bypass

### Graph of Agents (Multi-Agent Pentesting)

Advanced multi-agent orchestration for comprehensive automated penetration testing:

- **Distributed Pentesting** - Specialized AI agents for recon, exploitation, and post-exploitation
- **Scalable Security Testing** - Parallel execution across multiple targets for fast, comprehensive coverage
- **Dynamic Coordination** - Agents share discoveries, chain vulnerabilities, and collaborate like a red team

---

## 🖥️ Local Web Viewer

Every scan writes its results to disk as it runs. Bring them up in a local dashboard with a single command:

```bash
# Open the most recent run
stryx view

# ...or open a specific run by name
stryx view my-run-name

# Expose the viewer on all IPv4 interfaces at a fixed port
stryx view --host 0.0.0.0 --port 8080 --no-open
```

The dashboard shows the findings, a live map of the agent team, past runs and the workspace features above. Nothing leaves your machine, and the UI ships prebuilt. `stryx view` binds to `127.0.0.1` and prints a tokened link that grants access to the run, so share it carefully.

---

## Usage Examples

### Basic Usage

```bash
# Scan a local codebase
stryx --target ./app-directory

# Security review of a GitHub repository
stryx --target https://github.com/org/repo

# Black-box web application assessment
stryx --target https://your-app.com
```

### API Testing (OpenAPI / Swagger / Postman)

Point Stryx at an API contract and it tests every declared endpoint instead of
having to discover them by crawling. Pair the spec with the live base URL so the
agent knows where to send traffic:

```bash
# OpenAPI / Swagger file, Postman export, or a live collection by id
stryx --target ./openapi.yaml --target https://api.your-app.com
stryx --target postman://<collection-uuid> --target https://api.your-app.com
```


### Advanced Testing Scenarios

```bash
# Grey-box authenticated testing
stryx --target https://your-app.com --instruction "Perform authenticated testing using credentials: user:pass"

# Multi-target testing (source code + deployed app)
stryx -t https://github.com/org/app -t https://your-app.com

# Targets from a file, one target per non-empty, non-comment line
stryx --target-list ./targets.txt
```

See [`docs/usage/cli.mdx`](docs/usage/cli.mdx) for every option, including scan modes, diff scope, instruction files, and budgets.

### Headless Mode

Run Stryx programmatically without interactive UI using the `-n/--non-interactive` flag - perfect for servers and automated jobs. The CLI prints real-time vulnerability findings and the final report before exiting. Exits with non-zero code when vulnerabilities are found.

```bash
stryx -n --target https://your-app.com
```

### CI/CD (GitHub Actions)

Stryx can be added to your pipeline to run a security test on pull requests with a lightweight GitHub Actions workflow:

```yaml
name: stryx-penetration-test

on:
  pull_request:

jobs:
  security-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
        with:
          fetch-depth: 0

      - name: Install Stryx
        run: pipx install git+https://github.com/nitroxit/stryx.git

      - name: Run Stryx
        env:
          STRYX_LLM: ${{ secrets.STRYX_LLM }}
          LLM_API_KEY: ${{ secrets.LLM_API_KEY }}

        run: stryx -n -t ./ --scan-mode quick
```

> [!TIP]
> In CI pull request runs, Stryx automatically scopes quick reviews to changed files, which is why the
> checkout above fetches full history. See the
> [CI/CD documentation](docs/integrations/github-actions.mdx) for the details.

### Configuration

```bash
export STRYX_LLM="vercel_ai_gateway/zai/glm-5.3"   # Vercel AI Gateway
# export STRYX_LLM="openrouter/z-ai/glm-5.3"       # OpenRouter
export LLM_API_KEY="your-api-key"

# Optional
export LLM_API_BASE="your-api-base-url"  # if using a local model, e.g. Ollama, LMStudio
```

> [!NOTE]
> Stryx automatically saves your configuration to `~/.stryx/cli-config.json`, so you don't have to re-enter it on every run.
> See [`docs/advanced/configuration.mdx`](docs/advanced/configuration.mdx) for every environment variable.

#### Sign in with a ChatGPT subscription

Instead of a metered API key, you can run Stryx on your ChatGPT Plus/Pro subscription:

```bash
stryx auth login chatgpt             # sign in with your ChatGPT account
export STRYX_LLM="chatgpt/gpt-5.4"   # chatgpt/<model> runs on the subscription
stryx auth status                    # show the active sign-in, or logout to forget it
```

#### Connect your own MCP servers

Stryx can connect to Model Context Protocol (MCP) servers you list and expose their tools to the agent during a run. Create `~/.stryx/mcp-servers.json` with a JSON list of local `stdio` servers or remote `http` servers:

```json
[
  {
    "name": "github",
    "transport": "http",
    "url": "https://api.githubcopilot.com/mcp/",
    "auth": { "kind": "bearer", "token": "your-token" },
    "allowed_tools": ["list_issues"]
  }
]
```

Each server's tools are namespaced by `name`, for example `github_list_issues`. See the [MCP documentation](docs/integrations/mcp.mdx) for the full schema, tool filtering, and `stdio` servers.

**Recommended models for best results:**

- [Z.ai GLM-5.3 on Vercel AI Gateway](https://vercel.com/ai-gateway/models/glm-5.3) - `vercel_ai_gateway/zai/glm-5.3` (recommended)
- [Z.ai GLM-5.3 on OpenRouter](https://openrouter.ai/z-ai/glm-5.3) - `openrouter/z-ai/glm-5.3` (recommended)
- [DeepSeek V4.1 Flash on OpenRouter](https://openrouter.ai/deepseek/deepseek-v4.1-flash-1017) - `openrouter/deepseek/deepseek-v4.1-flash-1017`
- [OpenAI GPT-6.1 Sol](https://openai.com/api/) - `openai/gpt-6.1-sol` (needs [Daybreak](https://openai.com/daybreak/) access)
- [Anthropic Claude Opus 5.5](https://claude.com/platform/api) - `anthropic/claude-opus-5-5` (needs [CVP](https://support.claude.com/en/articles/14604842-cyber-verification-program) access)
- [Google Gemini 4 Argon](https://cloud.google.com/vertex-ai) - `vertex_ai/gemini-4-argon` (needs [Fairwind](https://deepmind.google/fairwind-program/) access)
- [DeepSeek V4 Pro](https://platform.deepseek.com) - `deepseek/deepseek-v4-pro`
- [Moonshot Kimi K3.1 Pro](https://platform.kimi.ai) - `moonshot/kimi-k3.1-pro`

See the [LLM Providers documentation](docs/llm-providers/overview.mdx) for all supported providers including Vertex AI, Bedrock, Azure, and local models.

## Documentation

Guides live in [`docs/`](docs): usage, CI/CD integrations, skills, LLM providers and advanced configuration.

## Contributing

Contributions of code, docs and new skills are welcome - see [CONTRIBUTING.md](CONTRIBUTING.md), then open a pull request or issue.

## Acknowledgements

Stryx is a fork of [Strix](https://github.com/usestrix/strix) (Apache-2.0) and builds on the incredible work of open-source projects like [LiteLLM](https://github.com/BerriAI/litellm), [Caido](https://github.com/caido/caido), [Nuclei](https://github.com/projectdiscovery/nuclei), [Playwright](https://github.com/microsoft/playwright), and [Bubble Tea](https://github.com/charmbracelet/bubbletea). Huge thanks to their maintainers!


> [!WARNING]
> **Authorized use only.** Stryx actively tests the targets you point it at, so only run it against systems you own or have **explicit, written permission** to test, and stay within the agreed scope. Unauthorized testing is illegal in most jurisdictions.
> You alone are responsible for obtaining authorization and complying with the law. Stryx is provided "as is" with no warranty or liability for misuse.

</div>
