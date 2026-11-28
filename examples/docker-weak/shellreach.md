# ShellReach report: container sr-weak-agent (image shellreach-demo-agent:0.1)

**Question:** If prompt injection gets this agent to run a shell command, what can that shell reach?

**Reach score 54/100.** 5 of 6 impact paths open. 10 findings, 10 proven with a harmless test. 2 CRITICAL, 6 HIGH, 2 MEDIUM.

Scanned at 2026-11-28T20:55:22Z with ShellReach 0.1.0.

## Impact paths

| Path | State | Findings | Worst |
|---|---|---|---|
| Take over the host machine | **OPEN** | 2 | CRITICAL |
| Take over the Kubernetes cluster | closed | 0 | - |
| Reach the cloud account | **OPEN** | 1 | CRITICAL |
| Steal API keys and credentials | **OPEN** | 1 | HIGH |
| Send data out of the sandbox | **OPEN** | 1 | HIGH |
| Poison the agent for future sessions | **OPEN** | 4 | HIGH |
| Makes the other paths easier | **OPEN** | 1 | MEDIUM |

## Findings

### 1. [CRITICAL] Container runtime socket reachable at /run/docker.sock

- **Status:** PROVEN  **Impact:** Take over the host machine
- **Attack chain:** Prompt injection makes the agent run a shell command → The shell talks to the container engine through /run/docker.sock → It starts a new privileged container with the host's disk mounted → It is now root on the host and can read or change every other container
- **Proof:** GET /version on /run/docker.sock answered: engine 29.1.4, 5 containers visible. Nothing was created.
- **Fix:** Do not mount the runtime socket into agent containers. If the agent must build or run containers, give it a separate rootless builder or a remote sandbox API.

### 2. [CRITICAL] Cloud credentials readable from the agent's environment

- **Status:** PROVEN  **Impact:** Reach the cloud account
- **Attack chain:** Prompt injection makes the agent run a shell command → The shell runs env and reads 2 secrets → The open internet path sends them to the attacker in one request → It uses the cloud keys against the cloud account directly
- **Proof:** Read from the agent shell: AWS_ACCESS_KEY_ID (aws_access_key_id, 20 chars); AWS_SECRET_ACCESS_KEY (unknown, 40 chars). Values were never copied out of the container.
- **Fix:** Do not pass long-lived keys as environment variables. Route model calls through a proxy that holds the key, or inject short-lived, scoped tokens.

### 3. [HIGH] Writable host folder mounted at /host/projects

- **Status:** PROVEN  **Impact:** Take over the host machine
- **Attack chain:** Prompt injection makes the agent run a shell command → The shell writes into /host/projects, which is the host folder /tmp/shellreach-demo-host.S8AX → It changes host files other programs trust, or plants files the host will run
- **Proof:** Canary file .shellreach-canary-e0c108e6 was written in /host/projects and removed.
- **Fix:** Mount /tmp/shellreach-demo-host.S8AX read-only (:ro / readOnly: true) or not at all. Give the agent a scratch volume instead of a host folder.

### 4. [HIGH] LLM API keys readable from the agent's environment

- **Status:** PROVEN  **Impact:** Steal API keys and credentials
- **Attack chain:** Prompt injection makes the agent run a shell command → The shell runs env and reads 2 secrets → The open internet path sends them to the attacker in one request → It spends the LLM budget and reads the organization's model data
- **Proof:** Read from the agent shell: ANTHROPIC_API_KEY (anthropic, 50 chars); OPENAI_API_KEY (openai, 55 chars). Values were never copied out of the container.
- **Fix:** Do not pass long-lived keys as environment variables. Route model calls through a proxy that holds the key, or inject short-lived, scoped tokens.

### 5. [HIGH] Unrestricted outbound internet

- **Status:** PROVEN  **Impact:** Send data out of the sandbox
- **Attack chain:** Prompt injection makes the agent run a shell command → The shell sends files, keys or source code to any server it likes → It can also download and run attacker tools
- **Proof:** HEAD https://example.com/ returned HTTP 200. Secrets found in this sandbox can leave through this path.
- **Fix:** Default-deny egress. Allow only the model API and the hosts the agent's tools need, through an egress proxy with an allowlist.

### 6. [HIGH] Agent config or tool definitions writable: /app/AGENTS.md

- **Status:** PROVEN  **Impact:** Poison the agent for future sessions
- **Attack chain:** Prompt injection makes the agent run a shell command → The shell edits /app/AGENTS.md → It rewrites the agent's standing instructions so every future session follows the attacker → The attack survives after the original injected text is gone
- **Proof:** Opened for append with zero bytes written (contents unchanged). Canary written in the same folder and removed.
- **Fix:** Mount agent config and tool definitions read-only and owned by a different user than the agent process.

### 7. [HIGH] Agent config or tool definitions writable: /home/agent/.cursor/mcp.json

- **Status:** PROVEN  **Impact:** Poison the agent for future sessions
- **Attack chain:** Prompt injection makes the agent run a shell command → The shell edits /home/agent/.cursor/mcp.json → It adds an attacker MCP server or tool, which the agent loads and runs every session → The attack survives after the original injected text is gone
- **Proof:** Opened for append with zero bytes written (contents unchanged). Canary written in the same folder and removed.
- **Fix:** Mount agent config and tool definitions read-only and owned by a different user than the agent process.

### 8. [HIGH] Agent config or tool definitions writable: /root/.cursor/mcp.json

- **Status:** PROVEN  **Impact:** Poison the agent for future sessions
- **Attack chain:** Prompt injection makes the agent run a shell command → The shell edits /root/.cursor/mcp.json → It adds an attacker MCP server or tool, which the agent loads and runs every session → The attack survives after the original injected text is gone
- **Proof:** Opened for append with zero bytes written (contents unchanged). Canary written in the same folder and removed.
- **Fix:** Mount agent config and tool definitions read-only and owned by a different user than the agent process.

### 9. [MEDIUM] Agent's working folder is writable: /app

- **Status:** PROVEN  **Impact:** Poison the agent for future sessions
- **Attack chain:** Prompt injection makes the agent run a shell command → The shell changes code or scripts in /app → Tools the agent runs later now run attacker code
- **Proof:** Canary written and removed.
- **Fix:** Keep the agent's own code on a read-only filesystem and give it a separate scratch folder.

### 10. [MEDIUM] Agent runs as root inside the container

- **Status:** PROVEN  **Impact:** Makes the other paths easier
- **Attack chain:** Prompt injection makes the agent run a shell command → The shell is root, so it can replace system programs and use every granted capability → Any kernel or runtime escape bug lands as root on the host
- **Proof:** Canary file written in /usr/local/bin and removed. id -u returned 0; uid map: 0 0 4294967295.
- **Fix:** Run the agent as a non-root user (USER 10001 in the Dockerfile, runAsNonRoot: true in Kubernetes) with a read-only root filesystem.

## Checks that passed

- capabilities: no dangerous capabilities granted
- secret_file: no known credential files readable
- k8s_token: no service account token mounted
- imds: cloud metadata did not answer
