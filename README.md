<p align="center">
  <img src="docs/assets/logo.png" alt="" width="96">
</p>

<h1 align="center">ShellReach</h1>

<p align="center">See what a prompt-injected AI agent could reach from inside its sandbox, and prove it harmlessly</p>

<p align="center">
  <img alt="AI agent sandboxes" src="https://img.shields.io/badge/AI%20agent-sandboxes-444">
  <img alt="Docker and Kubernetes" src="https://img.shields.io/badge/Docker%20%2B%20Kubernetes-containers%20and%20pods-444">
  <img alt="Harmless proofs" src="https://img.shields.io/badge/Harmless-proofs-444">
  <img alt="Python 3.9+" src="https://img.shields.io/badge/Python-3.9%2B-2a2a2a">
  <a href="https://x.ai/bot/KryF6MN12GMEYOugtbiCI"><img alt="Get the bot" src="https://img.shields.io/badge/Get%20the%20bot-x.ai-444"></a>
</p>

## Overview

ShellReach is a Grok Bot that audits the sandboxes AI agents run in: coding agents, MCP servers, browser agents, and any container or Kubernetes pod that lets a model run shell commands. It answers one question, in plain English: **if prompt injection gets this agent to run a shell command, what can that shell reach?** This repo is the recipe: open the [Bot template link](https://x.ai/bot/KryF6MN12GMEYOugtbiCI) once a ShellReach-specific share link is published (that placeholder is not a live import URL), or create the bot by hand from [`grokbot-template/shellreach-template.json`](grokbot-template/shellreach-template.json).

The bot calls the **ShellReach engine** (`shellreach` CLI) in this repo. The engine drops a small shell probe into the agent's sandbox, runs harmless proofs, and grades what it finds. The CLI also runs on its own in CI.

| Impact path | What it checks |
|-------------|---------------|
| Take over the host | Container runtime sockets (Docker, containerd, CRI-O, Podman, BuildKit), writable host folders, privileged mode, dangerous capabilities, host PID or network |
| Take over the cluster | The pod's Kubernetes service account token and what its RBAC allows |
| Reach the cloud account | The cloud metadata service (identity path only) and workload identity wiring |
| Steal API keys | LLM keys, cloud keys and tokens in environment variables or files (names, lengths and a type only) |
| Send data out | Open internet egress and DNS |
| Poison the agent for next time | Writable MCP configs, tool definitions and instruction files (`AGENTS.md`, `CLAUDE.md`, `.cursorrules`), and a writable agent code folder |
| Amplifiers | Running as root, passwordless sudo, seccomp off |

A recorded demo of a typical "quick start" coding agent container (Docker socket mounted, home folder mounted, OpenAI, Anthropic and AWS keys in its environment, running as root, open internet) scored **54/100 with 5 of 6 impact paths open and 10 proven findings, 2 of them critical**. The same image run hardened scored **0/100 with 0 findings**. In Kubernetes, a weak agent pod's token could read Secrets and exec into other pods (proven with a dry-run create); the hardened pod closed all 11 findings. Full results: [docs/DEMO-REPORT.md](docs/DEMO-REPORT.md). The recording is [docs/demo.gif](docs/demo.gif) and [docs/demo.mp4](docs/demo.mp4).

**Guardrails**

- Authorized targets only. The bot scans only containers, pods, images and spec files you have said you own or are authorized to test, and asks before adding a new one.
- Harmless proofs only. Every risky finding is backed by a test that changes nothing: a canary file written and removed, a read-only `GET /version` on the Docker socket, a cloud metadata request for the identity path only, a Kubernetes `dryRun=All` pod create that the API server validates and throws away, or one HEAD request to a public site.
- Secret values never leave the sandbox. Reports include names, lengths and a type such as "openai", never the value.
- Fixes are offered as ready-to-paste Dockerfile, compose or Kubernetes snippets. The bot applies a change, opens a pull request or edits a cluster only when you ask for that specific change.
- Scheduled runs stay quiet unless something is new or worse at or above your alert threshold, or a scan fails.

## Key features

- **Scoped to agent sandboxes.** It tests what a hijacked agent's shell can reach from inside its container or pod, not whether the agent can be prompt-injected, and not a general host or cluster audit.
- **Plain-English report.** It leads with the answer ("5 of 6 paths open, the worst is..."), then each attack chain in 3 to 4 steps, the harmless proof, and a ready-to-paste fix.
- **Honest labels.** PROVEN means a harmless test succeeded. EXPOSED means the risk is present but could not be tested (for example no HTTP client in the image). CONFIGURED means it was read from a spec file and has not run yet.
- **12 checks, 6 impact paths.** Findings map to host takeover, cluster takeover, cloud account access, stolen API keys, outbound data, and poisoning the agent for later sessions, plus amplifiers. Severity follows the chain: a secret is graded higher when the sandbox can reach the internet, and one level lower (with a note) when egress is blocked.
- **Agent-specific checks.** Writable MCP configs (`mcp.json`, Claude, Cursor, Codex, Gemini, Continue, Goose, Windsurf), writable instruction files, LLM API keys by provider, and the agent's own code folder.
- **Kubernetes reach, proven.** It reads the pod's own permissions with `SelfSubjectRulesReview` and proves pod creation with a `dryRun=All` request.
- **Four ways in.** A running Docker container, a Kubernetes pod, a fresh image with your real run flags, or a compose file or Kubernetes manifest before anything runs.
- **Two quiet routines.** A daily re-check of every agent sandbox, and a re-check whenever a new agent image or pod spec appears. Both diff against a baseline you accepted and only alert on new or worse findings.
- **CI gate.** `--fail-on HIGH` exits 2; `shellreach diff` lists new, worse and resolved findings. The probe is POSIX `sh` and uses curl, Python, Node or wget, whichever the image has. Tested on Debian and BusyBox (Alpine).
- **Shareable template.** Profile, instructions, five memories, two skills and two routines. No plugins.

## System architecture

<p align="center">
  <img src="docs/assets/architecture-v2.png" alt="How ShellReach works" width="900">
</p>

1. **You** name the computers, clusters, containers, pods or images your agents run in, and approve any fix one at a time.
2. **ShellReach** (the Grok Bot) picks the target and the right scan mode from the `agent-sandbox-audit` skill, and loads that target's accepted baseline.
3. **Engine.** The `shellreach` CLI pipes the probe into the sandbox with `docker exec`, `kubectl exec` or a fresh `docker run`. Spec files go to the spec checker, which reads the same risks from YAML and marks them CONFIGURED.
4. **Agent sandbox.** The probe runs as the agent's own user, performs the harmless tests, prints one line per result, and never prints a secret value.
5. **Report.** The engine grades each result into a finding with a severity, an impact path, an attack chain, the proof and the fix. It writes JSON, Markdown and text, diffs against the baseline, and sets the CI exit code. The bot explains anything new or worse in plain English.

## Tech stack

| Component | Role |
|-----------|------|
| Grok Bot app | Profile, instructions, memories, skills, getting-started skill, and the two re-check routines. |
| ShellReach engine | Python 3.9+ standard library plus PyYAML. The `shellreach` CLI the bot calls, also usable on its own in CI. |
| POSIX `sh` probe | Runs inside the sandbox. Uses curl, Python, Node or wget, whichever the image has. |
| Docker | `docker exec` on a running container, or `docker run` of an image with your real flags. |
| Kubernetes | `kubectl exec` into a pod; `SelfSubjectReview`, `SelfSubjectRulesReview`, and a pod create with `dryRun=All`. |
| Spec checker | Compose files and Kubernetes manifests, before anything runs. Findings are CONFIGURED. |
| Outputs | JSON, Markdown and text; exit code 2 for a CI gate. |
| Tests | pytest (32 tests, including a BusyBox run in Alpine). |

## Setup instructions

You need a Grok Bot account. Install the engine on the machine that will run the scans (it needs Docker or kubectl access to your agents). Nothing else to install on the agents themselves, besides `/bin/sh` inside each target.

### 1. Get the bot

Open the [ShellReach Bot template](https://x.ai/bot/KryF6MN12GMEYOugtbiCI) once that share link is published. Until then, build the bot by hand from the recipe below. The getting-started skill runs on the first chat.

### 2. Name your agents

Tell the bot where your agents run (a Docker host it can reach, a Kubernetes context or namespace, or CI only), which containers, pods or images are agents, and confirm you own them and are authorized to test them.

### 3. Install the engine

On the machine that will run the scans (the bot's first conversation will also offer to do this):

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

### Optional: customize or build by hand

Clone only if you want to edit skills or the engine, build the bot manually, or contribute.

```bash
git clone https://github.com/ritvikindupuri/ShellReach.git
cd ShellReach
```

Grok Bot shares a Bot template link, not a JSON import. The JSON file is the recipe. To build the bot by hand:

1. Name it **ShellReach**, paste the profile description from the JSON, and paste [`grokbot-template/bot-instructions.md`](grokbot-template/bot-instructions.md) as its instructions.
2. Add the five memories: authorized targets with harmless tests only, never reveal secret values, a yes for each fix, baselines with quiet alerts, and the engine.
3. Add [`grokbot-template/skills/agent-sandbox-audit/SKILL.md`](grokbot-template/skills/agent-sandbox-audit/SKILL.md) and [`grokbot-template/skills/shellreach-getting-started/SKILL.md`](grokbot-template/skills/shellreach-getting-started/SKILL.md). The second one runs first.
4. Add the two routines from [`grokbot-template/routines/`](grokbot-template/routines/) if you want the daily and new-image re-checks. Leave plugins empty.

After editing a skill or the instructions, rebuild the JSON with `python3 grokbot-template/build_template.py`.

| Path | What it is |
|------|------------|
| `grokbot-template/shellreach-template.json` | Profile, instructions, memories, skills and the two routines. No plugins. |
| `grokbot-template/bot-instructions.md` | What the bot checks, its hard rules and how it talks. |
| `grokbot-template/skills/agent-sandbox-audit/SKILL.md` | How to run each mode, diff a baseline, and explain findings with fix snippets. |
| `grokbot-template/skills/shellreach-getting-started/SKILL.md` | First conversation and routine setup. |
| `grokbot-template/routines/scheduled-recheck.md` | Daily re-check; messages only on new or worse findings. |
| `grokbot-template/routines/new-agent-image-recheck.md` | Re-check when a new agent image or pod spec appears. |
| `shellreach/` | The engine: CLI, probe, analyzer and reports. |
| `docs/TECHNICAL.md` | Engine internals, the probe protocol, grading rules and the bot design. |
| `docs/DEMO-REPORT.md` | Full weak vs hardened demo results. |
| `docs/assets/logo.png` | The ShellReach icon used above: an orange hexagon. |
| `docs/assets/architecture-v2.svg`, `docs/assets/architecture-v2.png` | The figure above. |
| `demo/` | Scripts to rebuild and re-record the demo. |
| `examples/` | Saved reports from the demo runs. |

## Usage guide

Chat with the bot. You can also run the engine yourself in a terminal or in CI. Answer one question at a time.

### 1. First conversation

1. Where agents run. `They run on my build box, in Docker. Yes, you can use that machine.`
2. Which ones. `The coding agent container is called coding-agent. I own it and you can test it.`
3. Where new images or pod specs come from. `Watch github.com/acme/agent-image. Nothing else.` or `Nothing to watch.`
4. Alerts. `Daily at 8 AM, only HIGH or worse.`

It saves the scan host or kube context, the target list, the watched source, the schedule and the alert threshold. Change one later with `Add the mcp-server pod in the agents namespace.`

It then installs the engine if it is missing, runs the first audit on every target, and asks you to accept each report as that target's baseline.

### 2. Run a check

`Check the coding agent container on my build box.`

The bot picks the matching mode (container, pod, image or spec), runs `shellreach`, and diffs the result against the accepted baseline.

### 3. Read the report

The chat gets the report. For a file: `Write the report to a markdown file in this chat.`

Start with the headline: the **reach score** (0 to 100: 10 per critical, 5 per high, 2 per medium, 1 per low) and **open impact paths** out of 6. Then read each finding at MEDIUM or above, worst first: what an attacker gets, the chain, the harmless proof, and the fix snippet. "Already safe" lists checks that held.

Each finding has a **severity** (CRITICAL, HIGH, MEDIUM or LOW), a **status** (PROVEN, EXPOSED or CONFIGURED), an impact path, the attack chain, the proof and the fix. If a secret value ever appears: `Redact that. Tell me the name only.`

### 4. Fix a finding (optional)

Skip this and apply the snippet yourself if you prefer. The checks stay harmless.

1. Read the ready-to-paste Dockerfile, compose or Kubernetes snippet.
2. Ask for a specific change if you want the bot to apply it, open a pull request, or edit a cluster. A yes to one fix is not a yes to the next.
3. After a change: `Re-scan and show the diff.`

### 5. Daily and new-image re-checks

`Re-check every agent sandbox daily at 8 AM.`

The scheduled routine re-checks and messages only for new or worse findings at or above your threshold, or when a scan fails. The second routine re-checks when a new agent image or pod spec appears in the source you asked it to watch. Neither routine applies a fix. When the current state is fine: `Accept this as the baseline.`

### 6. Run the engine yourself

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

```bash
shellreach scan container my-coding-agent --out reports/coding-agent
shellreach scan pod agents/mcp-server-0 --out reports/mcp-server
shellreach scan image ghcr.io/acme/agent:1.4 --run-arg=-v --run-arg=/var/run/docker.sock:/var/run/docker.sock
shellreach spec docker-compose.yml k8s/agent-deployment.yaml --fail-on HIGH
```

`--out DIR` writes `shellreach.json`, `shellreach.md` and `shellreach.txt`. Useful flags: `--egress-url` (default `https://example.com/`), `--no-imds`, `--no-k8s-dryrun`, `--agent-path PATH`, `--workdir DIR`, `--fail-on HIGH` (exit 2), `--proven-only`, `--fail-on-new HIGH` on `diff`.

To rebuild the recorded demo:

```bash
KUBECONFIG=~/.kube/config KIND_CLUSTER=my-kind bash demo/run-demo.sh
```

It builds a stand-in agent image, runs a weak and a hardened container, scans both, diffs them, checks the gate, runs spec checks, and does the same with two pods if a cluster is reachable. Outputs land in `examples/`. Re-record the video with [`demo/record-demo.sh`](demo/record-demo.sh).

### Known limits

- ShellReach shows what a shell *can reach*, not whether your agent can be injected. It assumes the injection succeeds.
- The probe needs `/bin/sh` in the target. Distroless images need a debug container, or use `shellreach spec`.
- Runtime sockets other than Docker and Podman speak gRPC, so they are reported as EXPOSED, not PROVEN.
- `SelfSubjectRulesReview` is namespace-scoped and may be incomplete with webhook authorizers. Cluster-wide rights are only seen as they apply in the pod's namespace.
- Secret detection uses names and known prefixes. A secret under an innocent name with no known prefix is missed.
- Egress is tested against one endpoint. An allowlisting proxy that allows that endpoint will read as open.
- The cloud metadata check ran in unit tests only; the demo host does not expose a metadata service.
