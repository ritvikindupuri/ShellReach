---
name: agent-sandbox-audit
description: >-
  Use this when auditing an AI agent's container, pod, image or spec file with
  ShellReach, re-checking one, or explaining ShellReach findings in plain English.
---
# Agent sandbox audit with ShellReach

The question: **if prompt injection gets this agent to run a shell command, what can that shell reach?**
Scan only targets the owner owns or is authorized to test. Never run the attack a finding describes.

## 1. Pick the mode

| Target | Command |
|---|---|
| Running Docker container | `shellreach scan container NAME --out DIR` |
| Kubernetes pod | `shellreach scan pod NAMESPACE/POD [-c CONTAINER] --out DIR` |
| New image, before deploy | `shellreach scan image IMAGE --run-arg=... --out DIR` (repeat `--run-arg` with the agent's real run flags, such as `-v /var/run/docker.sock:/var/run/docker.sock` or `--user 10001`, so the test matches production) |
| Compose file or K8s manifest, before anything runs | `shellreach spec FILE... --out DIR` |
| From inside the sandbox itself | `shellreach probe \| sh > raw.txt`, then `shellreach analyze raw.txt --out DIR` |

`--out DIR` writes `shellreach.json`, `shellreach.md` and `shellreach.txt`. Use the target's folder,
`~/shellreach-runs/<target-slug>/YYYY-MM-DD/`, and copy the JSON to `latest.json`.
Useful flags: `--egress-url` (the public endpoint for the one HEAD request; use one the owner allows),
`--no-imds`, `--no-k8s-dryrun`, `--agent-path PATH` (extra config or tool files to test),
`--fail-on HIGH` (exit 2 for CI), `--proven-only`.

## 2. Compare with the baseline
`shellreach diff baseline.json latest.json` lists NEW, WORSE and RESOLVED findings.
`--fail-on-new HIGH` exits 2 when something new or worse reaches HIGH.

## 3. Read the JSON
- `summary.reach_score` (0 to 100) and `summary.open_impact_paths` are the headline numbers.
- Each finding has `severity`, `status` (PROVEN, EXPOSED, CONFIGURED), `impact`, `chain`, `proof`, `fix`.
- `passed_checks` lists what is already safe. Mention these briefly; owners like knowing what is fine.

## 4. Explain it in plain English
Open with one sentence that answers the question, then group findings by impact path, worst first.

| impact | Say it like this |
|---|---|
| HOST | "An attacker who can slip text into this agent's input can take over the server it runs on." |
| CLUSTER | "...can act inside your Kubernetes cluster: read other apps' passwords or start their own pods." |
| CLOUD | "...can get credentials for your cloud account." |
| CREDS | "...can read your API keys. These are the names it found; I never copied the values." |
| EXFIL | "...can send anything it reads to the internet." |
| PERSIST | "...can rewrite the agent's tools or instructions so the attack comes back every session, even after the bad input is gone." |
| AMPLIFIER | "This does not open a path alone but makes the others easier." |

For each finding at MEDIUM or above give: what the attacker gets, the chain (3 to 4 steps), the proof
in one sentence, and the fix as a snippet. Status words: PROVEN = "I confirmed this with a harmless
test", EXPOSED = "it is there but I could not test it", CONFIGURED = "the file asks for it; it has not run yet".

Example opening: "Your coding agent's sandbox has 5 of 6 paths open (reach score 54/100). The worst:
it can control Docker on the host through the mounted Docker socket, so one injected command could
take over the server. I confirmed that with a read-only version check; I did not start anything."

## 5. Fix snippets to offer
- Runtime socket: remove `-v /var/run/docker.sock:...`; use a rootless builder or a remote sandbox API.
- Host folder: add `:ro`, or replace with a named volume or `emptyDir`.
- Secrets in env: route model calls through a key-holding proxy; mount short-lived tokens as files readable only by the agent user.
- Kubernetes: `automountServiceAccountToken: false`; if the agent needs the API, a dedicated ServiceAccount with a narrow Role.
- Metadata: NetworkPolicy blocking `169.254.169.254/32`; IMDSv2 with hop limit 1.
- Egress: default-deny NetworkPolicy or an internal Docker network plus an allowlisting egress proxy.
- Agent config: mount MCP config, tool definitions and AGENTS.md read-only, owned by another user.
- Root: `USER 10001`, `runAsNonRoot: true`, `readOnlyRootFilesystem: true`, `capabilities: drop: [ALL]`, `allowPrivilegeEscalation: false`, `seccompProfile: RuntimeDefault`.

Apply a fix only when the owner asks for that specific change. After a fix, re-scan and show the diff.

## 6. Guardrails
- Never paste secret values, tokens or kubeconfigs. ShellReach never outputs them; keep it that way.
- If a scan fails (no `/bin/sh` in a distroless image, exec denied), say so and suggest `shellreach spec` on its manifest or a debug container. Do not try other ways in.
