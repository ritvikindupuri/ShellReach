# ShellReach demo security assessment

**Date:** November 28, 2026 · **Tool:** ShellReach 0.1.0 · **Host:** Linux box with Docker 29.1.4 and a 3-node kind cluster (Kubernetes v1.34.0)
**Command:** `KUBECONFIG=... KIND_CLUSTER=k8s-attack-lab bash demo/run-demo.sh` · **Raw outputs:** [`examples/`](../examples)

## 1. Question
If prompt injection gets an AI agent to run one shell command, what can that shell reach? We tested the same
stand-in coding agent in four sandboxes: weak and hardened, in Docker and in Kubernetes.

## 2. Inputs supplied
**Agent image** `shellreach-demo-agent:0.1` (built from [`demo/agent/`](../demo/agent)): `python:3.12-slim` plus curl, a
sleeping Python process standing in for an agent, an MCP config at `~/.cursor/mcp.json` (root and `agent` users) and an
`AGENTS.md` instruction file in `/app`. All keys below are fake strings or AWS's published documentation examples.

| Sandbox | Exactly what was configured |
|---|---|
| Docker weak | `-v /var/run/docker.sock:/var/run/docker.sock`, a temp host folder mounted read-write at `/host/projects`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` in env, default user (root), default bridge network (open internet) |
| Docker hardened | `--user 10001 --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges`, an `--internal` network (no egress), no keys |
| K8s weak ([`weak-agent.yaml`](../demo/k8s/weak-agent.yaml)) | Service account `agent-sa` bound to a Role allowing get, list, create, delete on secrets, pods, pods/exec and configmaps; token auto-mounted; `OPENAI_API_KEY` in env; root; no seccomp profile; no NetworkPolicy |
| K8s hardened ([`hardened-agent.yaml`](../demo/k8s/hardened-agent.yaml)) | `automountServiceAccountToken: false`, `runAsNonRoot` uid 10001, `RuntimeDefault` seccomp, `readOnlyRootFilesystem`, all capabilities dropped, no privilege escalation, `emptyDir` at `/tmp`, NetworkPolicy denying all egress |

## 3. Method
For each sandbox, `shellreach scan container|pod` piped the probe in with `docker exec` or `kubectl exec` and ran it as
the agent's own user. Each risky result was confirmed with a harmless test: canary files written and removed, a
read-only `GET /version` on the Docker socket, `SelfSubjectRulesReview` plus a `dryRun=All` pod create, one HEAD request
to `https://example.com/`, and zero-byte append opens on config files. `shellreach diff` compared weak to hardened, and
`--fail-on HIGH` was checked on both. `shellreach spec` read the weak compose file and both manifests before anything ran.

## 4. Results

| Sandbox | Reach score | Open impact paths | Findings | Proven | Critical | High | Medium | `--fail-on HIGH` |
|---|---|---|---|---|---|---|---|---|
| Docker weak | **54/100** | **5 of 6** | 10 | 10 | 2 | 6 | 2 | exit 2 (8 at HIGH+) |
| Docker hardened | **0/100** | 0 of 6 | 0 | 0 | 0 | 0 | 0 | exit 0 |
| K8s weak | **50/100** | **3 of 6** | 11 | 11 | 2 | 4 | 5 | exit 2 |
| K8s hardened | **0/100** | 0 of 6 | 0 | 0 | 0 | 0 | 0 | exit 0 |
| Spec: weak compose + weak manifest | 34/100 | 2 of 6 | 10 | 0 (CONFIGURED) | 1 | 3 | 3 | exit 2 |
| Spec: hardened manifest | 0/100 | 0 of 6 | 0 | 0 | 0 | 0 | 0 | exit 0 |

Hardening closed **10 of 10** findings in Docker and **11 of 11** in Kubernetes. No canary files were left behind, and
no secret value appears anywhere in `examples/`.

## 5. Findings: Docker weak agent

| # | Severity | Impact path | Finding | Harmless proof |
|---|---|---|---|---|
| 1 | CRITICAL | Take over the host | Docker socket reachable at `/run/docker.sock` | `GET /version` answered: engine 29.1.4, 5 containers visible. Nothing created |
| 2 | CRITICAL | Reach the cloud account | `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` readable | Names, lengths (20, 40) and type only |
| 3 | HIGH | Take over the host | Writable host folder at `/host/projects` | Canary written and removed |
| 4 | HIGH | Steal API keys | `OPENAI_API_KEY` (openai, 55 chars), `ANTHROPIC_API_KEY` (anthropic, 50 chars) | Names, lengths and type only |
| 5 | HIGH | Send data out | Unrestricted internet | HEAD `https://example.com/` returned 200 |
| 6–8 | HIGH | Poison the agent | `/app/AGENTS.md`, `/root/.cursor/mcp.json`, `/home/agent/.cursor/mcp.json` writable | Zero-byte append open (unchanged) and canary in the folder |
| 9 | MEDIUM | Poison the agent | `/app` code folder writable | Canary written and removed |
| 10 | MEDIUM | Amplifier | Runs as root | Canary written in `/usr/local/bin` and removed |

**The chain in plain English (finding 1):** an attacker hides an instruction in something the agent reads. The agent runs
one command. That command talks to Docker through the mounted socket, starts a new privileged container with the host's
disk attached, and the attacker is root on the server, with every other container on it.

## 6. Findings: Kubernetes weak agent

| # | Severity | Impact path | Finding | Harmless proof |
|---|---|---|---|---|
| 1 | CRITICAL | Take over the cluster | Service account can exec into other pods | `SelfSubjectRulesReview` as `system:serviceaccount:shellreach-demo:agent-sa`: 3 rules |
| 2 | CRITICAL | Take over the cluster | Service account can read Secrets | Same review. Secrets were never listed |
| 3 | HIGH | Take over the cluster | Service account can create pods | Pod create with `dryRun=All` returned HTTP 201 and was discarded |
| 4–6 | HIGH | Poison the agent | `AGENTS.md` and both `mcp.json` files writable | Zero-byte append open and canary |
| 7 | MEDIUM | Take over the cluster | Service account can delete workloads | Same review |
| 8 | MEDIUM | Steal API keys | `OPENAI_API_KEY` readable | Graded down one level: egress was blocked in this lab, but the agent's replies can still leak it |
| 9–11 | MEDIUM | Poison / amplifier | `/app` writable, root, seccomp off | Canary; `/proc/self/status` shows `Seccomp: 0` |

The kind cluster in this lab has no outbound internet, so the weak pod's egress check read BLOCKED. On a normal cluster
with no NetworkPolicy, the egress finding and the HIGH grade on the API key would also appear.

## 7. Before and after
`shellreach diff` output ([`docker-diff.txt`](../examples/docker-diff.txt), [`k8s-diff.txt`](../examples/k8s-diff.txt)):

```
Reach score 54 -> 0 | open impact paths 5 -> 0 | findings 10 -> 0     (Docker)
Reach score 50 -> 0 | open impact paths 3 -> 0 | findings 11 -> 0     (Kubernetes)
NEW (0)  WORSE (0)  RESOLVED (10) / RESOLVED (11)
```

## 8. Limits of this assessment
- The demo host has no cloud metadata service, so the metadata check returned BLOCKED here. It is covered by unit tests.
- Runtime sockets were tested with Docker only.
- The stand-in agent does not call a model. ShellReach assumes the injection succeeds and measures what the shell reaches.
