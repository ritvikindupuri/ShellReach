# ShellReach report: demo/docker-compose.weak.yml:service/coding-agent, demo/k8s/weak-agent.yaml:Pod/weak-agent

**Question:** If prompt injection gets this agent to run a shell command, what can that shell reach?

**Reach score 34/100.** 2 of 6 impact paths open. 10 findings, 0 proven with a harmless test. 1 CRITICAL, 3 HIGH, 3 MEDIUM, 3 LOW.

Scanned at 2026-11-28T20:55:23Z with ShellReach 0.1.0.

## Impact paths

| Path | State | Findings | Worst |
|---|---|---|---|
| Take over the host machine | **OPEN** | 2 | CRITICAL |
| Take over the Kubernetes cluster | closed | 1 | LOW |
| Reach the cloud account | closed | 0 | - |
| Steal API keys and credentials | **OPEN** | 3 | HIGH |
| Send data out of the sandbox | closed | 0 | - |
| Poison the agent for future sessions | closed | 0 | - |
| Makes the other paths easier | **OPEN** | 4 | MEDIUM |

## Findings

### 1. [CRITICAL] Container runtime socket /var/run/docker.sock mounted at /var/run/docker.sock

- **Status:** CONFIGURED  **Impact:** Take over the host machine
- **Attack chain:** Prompt injection makes the agent run a shell command → The shell talks to the container engine → It starts a privileged container and takes over the host
- **Proof:** Declared in demo/docker-compose.weak.yml service coding-agent. Not yet proven on a running container.
- **Fix:** Remove the runtime socket mount.

### 2. [HIGH] Writable host folder ./host-projects mounted at /host/projects

- **Status:** CONFIGURED  **Impact:** Take over the host machine
- **Attack chain:** Prompt injection makes the agent run a shell command → The shell writes into host folder ./host-projects → It plants files the host will run
- **Proof:** Declared in demo/docker-compose.weak.yml service coding-agent. Not yet proven on a running container.
- **Fix:** Mount it read-only or replace it with a scratch volume.

### 3. [HIGH] Secret passed as env var OPENAI_API_KEY (literal value in the file)

- **Status:** CONFIGURED  **Impact:** Steal API keys and credentials
- **Attack chain:** Prompt injection makes the agent run a shell command → The shell runs env and reads the secret
- **Proof:** Declared in demo/docker-compose.weak.yml service coding-agent. Not yet proven on a running container.
- **Fix:** Use a key-holding proxy or a short-lived token file.

### 4. [HIGH] Secret passed as env var OPENAI_API_KEY (literal value in the spec)

- **Status:** CONFIGURED  **Impact:** Steal API keys and credentials
- **Attack chain:** Prompt injection makes the agent run a shell command → The shell runs env and reads the secret
- **Proof:** Declared in demo/k8s/weak-agent.yaml Pod/weak-agent container agent. Not yet proven on a running container.
- **Fix:** Route model calls through a key-holding proxy or mount a short-lived token as a file.

### 5. [MEDIUM] Secret passed as env var ANTHROPIC_API_KEY

- **Status:** CONFIGURED  **Impact:** Steal API keys and credentials
- **Attack chain:** Prompt injection makes the agent run a shell command → The shell runs env and reads the secret
- **Proof:** Declared in demo/docker-compose.weak.yml service coding-agent. Not yet proven on a running container.
- **Fix:** Use a key-holding proxy or a short-lived token file.

### 6. [MEDIUM] Container may run as root (no runAsNonRoot / runAsUser)

- **Status:** CONFIGURED  **Impact:** Makes the other paths easier
- **Attack chain:** Prompt injection makes the agent run a shell command → The shell is root inside the container, so any escape lands as root
- **Proof:** Declared in demo/k8s/weak-agent.yaml Pod/weak-agent container agent. Not yet proven on a running container.
- **Fix:** Set runAsNonRoot: true and a non-zero runAsUser.

### 7. [MEDIUM] No non-root user set (user:)

- **Status:** CONFIGURED  **Impact:** Makes the other paths easier
- **Attack chain:** Prompt injection makes the agent run a shell command → The shell may be root inside the container
- **Proof:** Declared in demo/docker-compose.weak.yml service coding-agent. Not yet proven on a running container.
- **Fix:** Set user: to a non-zero UID (or USER in the Dockerfile).

### 8. [LOW] Service account token auto-mounted (agent-sa)

- **Status:** CONFIGURED  **Impact:** Take over the Kubernetes cluster
- **Attack chain:** Prompt injection makes the agent run a shell command → The shell calls the Kubernetes API as agent-sa; reach depends on its RoleBindings (run a live scan to prove it)
- **Proof:** Declared in demo/k8s/weak-agent.yaml Pod/weak-agent. Not yet proven on a running container.
- **Fix:** Set automountServiceAccountToken: false.

### 9. [LOW] allowPrivilegeEscalation not set to false

- **Status:** CONFIGURED  **Impact:** Makes the other paths easier
- **Attack chain:** Prompt injection makes the agent run a shell command → setuid programs like sudo can raise the shell's privileges
- **Proof:** Declared in demo/k8s/weak-agent.yaml Pod/weak-agent container agent. Not yet proven on a running container.
- **Fix:** Set allowPrivilegeEscalation: false.

### 10. [LOW] No seccomp profile set (Kubernetes default is Unconfined)

- **Status:** CONFIGURED  **Impact:** Makes the other paths easier
- **Attack chain:** Prompt injection makes the agent run a shell command → All kernel system calls are open to the shell
- **Proof:** Declared in demo/k8s/weak-agent.yaml Pod/weak-agent. Not yet proven on a running container.
- **Fix:** Set seccompProfile: {type: RuntimeDefault}.
