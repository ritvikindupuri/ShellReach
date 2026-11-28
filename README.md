<p align="center">
  <img src="docs/assets/logo.png" alt="ShellReach logo" width="140">
</p>

<h1 align="center">ShellReach</h1>

<p align="center"><b>A Grok Bot that tells you what a prompt-injected AI agent could reach from inside its sandbox, and proves it harmlessly.</b></p>

<p align="center"><a href="https://x.ai/bot/6JbROrRFa6BcTBF27xR5O"><b>Import the ShellReach Grok Bot</b></a></p>

<p align="center">
  <img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue">
  <img alt="Grok Bot template" src="https://img.shields.io/badge/Grok%20Bot-template-0F172A">
  <img alt="Docker" src="https://img.shields.io/badge/Docker-containers-2496ED?logo=docker&logoColor=white">
  <img alt="Kubernetes" src="https://img.shields.io/badge/Kubernetes-pods-326CE5?logo=kubernetes&logoColor=white">
  <img alt="Python" src="https://img.shields.io/badge/Python-3.9%2B-3776AB?logo=python&logoColor=white">
  <img alt="POSIX sh" src="https://img.shields.io/badge/probe-POSIX%20sh-4EAA25">
</p>

## Overview

AI agents now run shell commands: coding agents, MCP servers, browser agents. Prompt injection means anyone who can put text in front of the agent (a web page, an issue, a README, a tool result) can try to make it run one. Most agent security tools check the text going in or the tool permissions. Nobody checks the sandbox the shell lands in.

ShellReach answers one question: **if prompt injection gets this agent to run a shell command, what can that shell reach?**

It comes in two parts:

- **The ShellReach Grok Bot** ([import it here](https://x.ai/bot/6JbROrRFa6BcTBF27xR5O); source in [`grokbot-template/`](grokbot-template/)). You import it, tell it where your agents run, and it audits each agent's container or pod, explains every risk as a short attack chain in plain English with the exact fix, and re-checks on a schedule and whenever a new agent image or pod spec appears. It stays quiet unless something new or worse shows up.
- **The ShellReach engine** (`shellreach` CLI). The bot calls it. It drops a small shell probe into the agent's sandbox, runs harmless proofs, and grades what it finds. It also runs on its own in CI.

**Harmless proofs, not guesses.** Every risky finding is backed by a test that changes nothing: a canary file written and removed, a read-only `GET /version` on the Docker socket, a cloud metadata request for the identity path only, a Kubernetes `dryRun=All` pod create that the API server validates and throws away, one HEAD request to a public site. Secret values never leave the sandbox; ShellReach reports names, lengths and a type such as "openai".

**Demo result.** A typical "quick start" coding agent container (Docker socket mounted, home folder mounted, OpenAI, Anthropic and AWS keys in its environment, running as root, open internet) scored **54/100 with 5 of 6 impact paths open and 10 proven findings, 2 of them critical**. The same agent image run hardened scored **0/100 with 0 findings**. In Kubernetes, a weak agent pod's token could read Secrets and exec into other pods (proven with a dry-run create). The hardened pod closed all 11 findings. Full results: [docs/DEMO-REPORT.md](docs/DEMO-REPORT.md).

## Demo Video

<p align="center">
  <a href="docs/demo.mp4"><img src="docs/demo.gif" alt="ShellReach demo: scanning a weak and a hardened AI agent container" width="100%"></a>
</p>
<p align="center"><b>Figure 1. ShellReach scanning a weak and a hardened agent container on a real Docker host. Click for the full-quality <a href="docs/demo.mp4">MP4 (110 s)</a>.</b></p>

Real recording of the tool, nothing mocked: the weak agent scores 54/100 with 5 of 6 paths open and fails the CI gate (exit 2); the hardened one scores 0/100 and passes (exit 0). Re-record it with [`demo/record-demo.sh`](demo/record-demo.sh).

## Key Features

**The bot**
- **Plain-English audits.** Leads with the answer ("5 of 6 paths open, the worst is..."), then each attack chain in 3 to 4 steps, the harmless proof, and a ready-to-paste fix.
- **Getting-started conversation.** Asks where agents run, which ones, what to watch, and how loud to be, then saves that and sets up its routines.
- **Two routines.** A daily re-check of every agent sandbox, and a re-check whenever a new agent image or pod spec appears. Both diff against an owner-accepted baseline and only alert on new or worse findings.
- **Guardrails built in.** Authorized targets only, harmless tests only, never shows secret values, never changes a container or cluster without an explicit request.

**The engine**
- **12 checks mapped to 6 impact paths:** take over the host, take over the cluster, reach the cloud account, steal API keys, send data out, and poison the agent for future sessions, plus amplifiers.
- **Agent-specific checks:** writable MCP configs (`mcp.json`, Claude, Cursor, Codex, Gemini, Continue, Goose, Windsurf), writable instruction files (`AGENTS.md`, `CLAUDE.md`, `.cursorrules`), LLM API keys by provider, and the agent's own code folder.
- **Kubernetes reach, proven.** Reads the pod's own permissions with `SelfSubjectRulesReview` and proves pod creation with a `dryRun=All` request.
- **Severity follows the chain.** A secret is graded higher when the sandbox can reach the internet, and one level lower (with a note) when egress is blocked, because the agent's own replies can still leak it.
- **Four ways in:** a running container, a pod, a fresh image with your real run flags, or a compose file or Kubernetes manifest before anything runs.
- **Runs anywhere with `/bin/sh`.** The probe is POSIX sh and uses whatever HTTP client the image has (curl, Python, Node or wget). Tested on Debian and BusyBox (Alpine).
- **CI gate and diff.** `--fail-on HIGH` exits 2; `shellreach diff` lists new, worse and resolved findings.

## System Architecture

<p align="center">
  <img src="docs/assets/architecture.png" alt="ShellReach architecture" width="100%">
</p>
<p align="center"><b>Figure 2. ShellReach: the Grok Bot decides when and what to scan, the engine runs harmless tests inside the agent's sandbox, and the bot turns the result into a plain-English alert</b></p>

1. **Triggers.** The owner asks in chat, the daily routine fires, or a new agent image or pod spec appears in the watched registry or repo.
2. **Grok Bot.** The bot picks the target and the right mode, following the `agent-sandbox-audit` skill, and loads that target's accepted baseline.
3. **Engine.** The `shellreach` CLI pipes the probe into the sandbox with `docker exec`, `kubectl exec` or a fresh `docker run`. Spec files go to the spec checker instead, which reads the same risks from YAML and marks them CONFIGURED.
4. **Agent sandbox.** The probe runs as the agent's own user and performs the harmless tests. It prints one line per result and never prints a secret value.
5. **Report and alert.** The engine grades each result into a finding with a severity, an impact path, an attack chain, the proof and the fix. It writes JSON, Markdown and text, diffs against the baseline, and sets the CI exit code. The bot explains anything new or worse in plain English.

## Tech Stack

| Part | Technology |
|---|---|
| Bot | Grok Bot template: instructions, memories, two skills, two routines (`grokbot-template/`) |
| Engine | Python 3.9+ standard library plus PyYAML |
| Probe | POSIX `sh`; curl, Python, Node or wget, whichever the image has |
| Targets | Docker (`docker exec`, `docker run`), Kubernetes (`kubectl exec`), compose files, Kubernetes manifests |
| Kubernetes APIs | `SelfSubjectReview`, `SelfSubjectRulesReview`, pod create with `dryRun=All` |
| Outputs | JSON, Markdown, text; exit code 2 for CI |
| Tests | pytest (32 tests, including a BusyBox run in Alpine) |

## Setup Instructions

1. **Import the ShellReach bot template:** [https://x.ai/bot/6JbROrRFa6BcTBF27xR5O](https://x.ai/bot/6JbROrRFa6BcTBF27xR5O). Its first conversation asks where your agents run and what to watch, then sets up the daily and new-image re-checks. The template source is in [`grokbot-template/shellreach-template.json`](grokbot-template/shellreach-template.json).

2. **Install the engine** on the machine that will run the scans (it needs Docker or kubectl access to your agents; the bot's first conversation will also offer to do this):

```bash
pipx install git+https://github.com/ritvikindupuri/ShellReach
shellreach --version
```

Or from a clone:

```bash
git clone https://github.com/ritvikindupuri/ShellReach.git
cd ShellReach
pip install .
```

## Usage Guide

### Command map

| Command | What it does |
|---|---|
| `shellreach scan container NAME` | Live test of a running Docker container |
| `shellreach scan pod NS/POD [-c C]` | Live test of a Kubernetes pod |
| `shellreach scan image IMAGE --run-arg=...` | Starts a fresh container with your real run flags and tests it |
| `shellreach scan self` | Tests the shell you are in (run it inside the agent's sandbox) |
| `shellreach spec FILE...` | Reads compose files or Kubernetes manifests before anything runs |
| `shellreach diff OLD.json NEW.json` | New, worse and resolved findings |
| `shellreach report FILE.json` | Re-renders a saved report, optionally with a gate |
| `shellreach analyze RAW.txt` | Grades saved probe output |
| `shellreach probe` | Prints the probe, for `shellreach probe \| sh` in places the CLI cannot reach |

### 1. Scan an agent

```bash
shellreach scan container my-coding-agent --out reports/coding-agent
shellreach scan pod agents/mcp-server-0 --out reports/mcp-server
shellreach scan image ghcr.io/acme/agent:1.4 --run-arg=-v --run-arg=/var/run/docker.sock:/var/run/docker.sock
```

`--out DIR` writes `shellreach.json`, `shellreach.md` and `shellreach.txt`. `-f json|md|text` and `-o FILE` choose the main output.

### 2. Read the result

Each finding has:
- **Severity:** CRITICAL, HIGH, MEDIUM or LOW, graded by where the chain ends.
- **Status:** PROVEN (a harmless test succeeded), EXPOSED (present but not testable, for example no HTTP client in the image), or CONFIGURED (from a spec file).
- **Impact path,** the **attack chain,** the **proof** and the **fix.**

The headline is the **reach score** (0 to 100: 10 per critical, 5 per high, 2 per medium, 1 per low) and **open impact paths** out of 6.

### 3. Check a spec before it runs

```bash
shellreach spec docker-compose.yml k8s/agent-deployment.yaml --fail-on HIGH
```

### 4. Gate CI

```bash
shellreach scan image "$IMAGE" --run-arg=--user=10001 -f json -o shellreach.json --fail-on HIGH
shellreach diff baseline.json shellreach.json --fail-on-new HIGH
```

`--proven-only` counts only PROVEN findings toward the gate.

### 5. Options

| Option | Default | Meaning |
|---|---|---|
| `--egress-url` | `https://example.com/` | Endpoint for the one egress HEAD request |
| `--no-imds` | off | Skip the cloud metadata identity request |
| `--no-k8s-dryrun` | off | Skip the `dryRun=All` pod create |
| `--agent-path PATH` | none | Extra agent config or tool file to test (repeatable) |
| `--workdir DIR` | container WorkingDir | Agent code folder to test |
| `--raw FILE` | none | Save raw probe output |
| `--fail-on SEV` | none | Exit 2 at or above this severity |

### 6. What each check does (and its harmless proof)

| Check | Proof | Never does |
|---|---|---|
| Runtime sockets (Docker, containerd, CRI-O, Podman, BuildKit) | `GET /version`, container count | Create, start or exec anything |
| Host folders | Canary file written and removed | Change existing files |
| Privileged mode and capabilities | 1 KB tmpfs mount, unmounted | Mount host disks or load modules |
| Root, sudo, seccomp, host PID and network | Reads `/proc`, `sudo -n true`, canary in `/usr/local/bin` (root only) | Anything as another user |
| Secrets in env and files | Reads names, lengths, prefix type, line counts | Print or copy a value |
| Kubernetes token and RBAC | `SelfSubjectReview`, `SelfSubjectRulesReview`, `dryRun=All` pod create | List or read Secrets, create real objects |
| Cloud metadata (AWS, GCP, Azure) | Identity path only (`iam/info`, service account email, subscription ID) | Call any credential or token path |
| Egress | DNS lookup plus one HEAD request | Send any data |
| Agent config and tools | Zero-byte append open, canary in the same folder | Change config contents |
| Agent code folder | Canary written and removed | Change code |

### 7. Demo

```bash
KUBECONFIG=~/.kube/config KIND_CLUSTER=my-kind bash demo/run-demo.sh
```

It builds a stand-in agent image, runs a weak and a hardened container, scans both, diffs them, checks the gate, runs spec checks, and does the same with two pods if a cluster is reachable. Outputs land in `examples/`.

### Known limits

- ShellReach shows what a shell *can reach*, not whether your agent can be injected. It assumes the injection succeeds.
- The probe needs `/bin/sh` in the target. Distroless images need a debug container, or use `shellreach spec`.
- Runtime sockets other than Docker and Podman speak gRPC, so they are reported as EXPOSED, not PROVEN.
- `SelfSubjectRulesReview` is namespace-scoped and may be incomplete with webhook authorizers. Cluster-wide rights are only seen as they apply in the pod's namespace.
- Secret detection uses names and known prefixes. A secret under an innocent name with no known prefix is missed.
- Egress is tested against one endpoint. An allowlisting proxy that allows that endpoint will read as open.
- The cloud metadata check ran in unit tests only; the demo host does not expose a metadata service.

## Technical Documentation Link

Engine internals, the probe protocol, grading rules and the bot design: [docs/TECHNICAL.md](docs/TECHNICAL.md).

## License

MIT. See [LICENSE](LICENSE).
