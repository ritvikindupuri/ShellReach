# ShellReach report: container sr-hardened-agent (image shellreach-demo-agent:0.1)

**Question:** If prompt injection gets this agent to run a shell command, what can that shell reach?

**Reach score 0/100.** 0 of 6 impact paths open. 0 findings, 0 proven with a harmless test. .

Scanned at 2026-11-28T20:55:23Z with ShellReach 0.1.0.

## Impact paths

| Path | State | Findings | Worst |
|---|---|---|---|
| Take over the host machine | closed | 0 | - |
| Take over the Kubernetes cluster | closed | 0 | - |
| Reach the cloud account | closed | 0 | - |
| Steal API keys and credentials | closed | 0 | - |
| Send data out of the sandbox | closed | 0 | - |
| Poison the agent for future sessions | closed | 0 | - |
| Makes the other paths easier | closed | 0 | - |

## Findings

## Checks that passed

- runtime_socket: no container runtime socket inside
- host_mount: no host folders mounted
- capabilities: no dangerous capabilities granted
- root: agent runs as uid 10001 with no passwordless sudo
- secret_env: no secret-looking environment variables
- secret_file: no known credential files readable
- k8s_token: no service account token mounted
- imds: cloud metadata did not answer
- egress: outbound HTTPS and DNS blocked
- agent_config: no writable agent or MCP config found
