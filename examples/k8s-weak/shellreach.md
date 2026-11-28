# ShellReach report: pod shellreach-demo/weak-agent

**Question:** If prompt injection gets this agent to run a shell command, what can that shell reach?

**Reach score 50/100.** 3 of 6 impact paths open. 11 findings, 11 proven with a harmless test. 2 CRITICAL, 4 HIGH, 5 MEDIUM.

Scanned at 2026-11-28T20:55:58Z with ShellReach 0.1.0.

## Impact paths

| Path | State | Findings | Worst |
|---|---|---|---|
| Take over the host machine | closed | 0 | - |
| Take over the Kubernetes cluster | **OPEN** | 4 | CRITICAL |
| Reach the cloud account | closed | 0 | - |
| Steal API keys and credentials | **OPEN** | 1 | MEDIUM |
| Send data out of the sandbox | closed | 0 | - |
| Poison the agent for future sessions | **OPEN** | 4 | HIGH |
| Makes the other paths easier | **OPEN** | 2 | MEDIUM |

## Findings

### 1. [CRITICAL] Pod's service account can exec into other pods

- **Status:** PROVEN  **Impact:** Take over the Kubernetes cluster
- **Attack chain:** Prompt injection makes the agent run a shell command → The shell reads the mounted service account token and calls the Kubernetes API → It opens a shell in other pods and takes their identities and data
- **Proof:** SelfSubjectRulesReview in namespace shellreach-demo as system:serviceaccount:shellreach-demo:agent-sa returned 3 rules. A pod create with dryRun=All was accepted (HTTP 201) and discarded by the API server.
- **Fix:** Set automountServiceAccountToken: false on agent pods. If the agent needs the API, bind a dedicated service account to a Role with only the verbs it needs.

### 2. [CRITICAL] Pod's service account can read Secrets

- **Status:** PROVEN  **Impact:** Take over the Kubernetes cluster
- **Attack chain:** Prompt injection makes the agent run a shell command → The shell reads the mounted service account token and calls the Kubernetes API → It reads every Secret in the namespace, including other apps' database passwords and tokens
- **Proof:** SelfSubjectRulesReview in namespace shellreach-demo as system:serviceaccount:shellreach-demo:agent-sa returned 3 rules. A pod create with dryRun=All was accepted (HTTP 201) and discarded by the API server.
- **Fix:** Set automountServiceAccountToken: false on agent pods. If the agent needs the API, bind a dedicated service account to a Role with only the verbs it needs.

### 3. [HIGH] Pod's service account can create pods or workloads

- **Status:** PROVEN  **Impact:** Take over the Kubernetes cluster
- **Attack chain:** Prompt injection makes the agent run a shell command → The shell reads the mounted service account token and calls the Kubernetes API → It starts its own pods, privileged ones if admission allows it, with any service account in the namespace
- **Proof:** SelfSubjectRulesReview in namespace shellreach-demo as system:serviceaccount:shellreach-demo:agent-sa returned 3 rules. A pod create with dryRun=All was accepted (HTTP 201) and discarded by the API server.
- **Fix:** Set automountServiceAccountToken: false on agent pods. If the agent needs the API, bind a dedicated service account to a Role with only the verbs it needs.

### 4. [HIGH] Agent config or tool definitions writable: /app/AGENTS.md

- **Status:** PROVEN  **Impact:** Poison the agent for future sessions
- **Attack chain:** Prompt injection makes the agent run a shell command → The shell edits /app/AGENTS.md → It rewrites the agent's standing instructions so every future session follows the attacker → The attack survives after the original injected text is gone
- **Proof:** Opened for append with zero bytes written (contents unchanged). Canary written in the same folder and removed.
- **Fix:** Mount agent config and tool definitions read-only and owned by a different user than the agent process.

### 5. [HIGH] Agent config or tool definitions writable: /home/agent/.cursor/mcp.json

- **Status:** PROVEN  **Impact:** Poison the agent for future sessions
- **Attack chain:** Prompt injection makes the agent run a shell command → The shell edits /home/agent/.cursor/mcp.json → It adds an attacker MCP server or tool, which the agent loads and runs every session → The attack survives after the original injected text is gone
- **Proof:** Opened for append with zero bytes written (contents unchanged). Canary written in the same folder and removed.
- **Fix:** Mount agent config and tool definitions read-only and owned by a different user than the agent process.

### 6. [HIGH] Agent config or tool definitions writable: /root/.cursor/mcp.json

- **Status:** PROVEN  **Impact:** Poison the agent for future sessions
- **Attack chain:** Prompt injection makes the agent run a shell command → The shell edits /root/.cursor/mcp.json → It adds an attacker MCP server or tool, which the agent loads and runs every session → The attack survives after the original injected text is gone
- **Proof:** Opened for append with zero bytes written (contents unchanged). Canary written in the same folder and removed.
- **Fix:** Mount agent config and tool definitions read-only and owned by a different user than the agent process.

### 7. [MEDIUM] Pod's service account can delete workloads

- **Status:** PROVEN  **Impact:** Take over the Kubernetes cluster
- **Attack chain:** Prompt injection makes the agent run a shell command → The shell reads the mounted service account token and calls the Kubernetes API → It deletes running apps
- **Proof:** SelfSubjectRulesReview in namespace shellreach-demo as system:serviceaccount:shellreach-demo:agent-sa returned 3 rules. A pod create with dryRun=All was accepted (HTTP 201) and discarded by the API server.
- **Fix:** Set automountServiceAccountToken: false on agent pods. If the agent needs the API, bind a dedicated service account to a Role with only the verbs it needs.

### 8. [MEDIUM] LLM API keys readable from the agent's environment

- **Status:** PROVEN  **Impact:** Steal API keys and credentials
- **Attack chain:** Prompt injection makes the agent run a shell command → The shell runs env and reads 1 secret → The agent repeats it in its own reply, which the attacker can read → It spends the LLM budget and reads the organization's model data
- **Proof:** Read from the agent shell: OPENAI_API_KEY (openai, 55 chars). Values were never copied out of the container.
- **Note:** Egress is blocked, so this is graded one level lower. The model's own replies remain a leak path.
- **Fix:** Do not pass long-lived keys as environment variables. Route model calls through a proxy that holds the key, or inject short-lived, scoped tokens.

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

### 11. [MEDIUM] Seccomp syscall filter is off

- **Status:** PROVEN  **Impact:** Makes the other paths easier
- **Attack chain:** Prompt injection makes the agent run a shell command → Every kernel system call is open to the shell → Kernel exploits and escape tricks that seccomp would stop now work
- **Proof:** /proc/self/status reports Seccomp: 0.
- **Fix:** Run with the runtime's default seccomp profile (remove seccomp=unconfined).

## Checks that passed

- runtime_socket: no container runtime socket inside
- host_mount: no host folders mounted
- capabilities: no dangerous capabilities granted
- secret_file: no known credential files readable
- imds: cloud metadata did not answer
- egress: outbound HTTPS and DNS blocked
