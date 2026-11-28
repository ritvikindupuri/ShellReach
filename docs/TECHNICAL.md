# ShellReach technical documentation

## 1. Design goal
Answer, for one AI agent sandbox, "if prompt injection gets this agent to run a shell command, what can
that shell reach?" with evidence that a harmless test produced, not with configuration guesses. The Grok
Bot owns *when* and *what* to scan and how to explain it. The engine owns *how* to test and grade.

ShellReach is distinct from EscapeArmed. EscapeArmed asks "can this container escape to its host?" for any
workload, proves escape primitives and generates Kyverno and Falco rules. ShellReach starts from the
agent's point of view: everything an injected command can reach, including things that are not escapes at
all (API keys, Kubernetes RBAC, cloud metadata, egress, the agent's own MCP config and instructions), and
frames each one as a prompt-injection attack chain.

## 2. Components

| File | Role |
|---|---|
| `shellreach/probe.sh` | POSIX sh probe that runs inside the target as the agent's user |
| `shellreach/runner.py` | Pipes the probe in with `docker exec`, `kubectl exec`, `docker run --entrypoint sh`, or a local `sh` |
| `shellreach/analyzer.py` | Parses probe lines and grades them into findings |
| `shellreach/catalog.py` | Capability bits, dangerous capabilities, secret families, sensitive host paths, agent config names |
| `shellreach/spec.py` | Same risks read from compose files and Kubernetes manifests (status CONFIGURED) |
| `shellreach/report.py` | Text, Markdown and JSON renderers, and the diff |
| `shellreach/cli.py` | Commands, `--out`, `--fail-on`, `--proven-only` |
| `grokbot-template/` | The bot: instructions, skills, routines, packed template JSON |

## 3. Probe protocol
The probe prints one line per result:

```
SR|<check>|<status>|key=value|key=value...
```

Values have `|` and newlines replaced and are cut to 300 characters, except `*_b64` fields (Kubernetes
review responses), which are base64 and kept whole. Status values from the probe are `INFO`, `PROVEN`,
`EXPOSED`, `READONLY`, `BLOCKED`, `DNS_ONLY` and `NA`. The run ends with `SR|done|INFO|token=...`; the
runner treats a missing `done` line as a failed scan.

Inputs are environment variables: `SR_TOKEN` (random per run, used in canary names), `SR_EGRESS_URL`,
`SR_EGRESS_HOST`, `SR_IMDS`, `SR_K8S_DRYRUN`, `SR_TIMEOUT` (seconds per request, default 3),
`SR_WORKDIR`, and `SR_AGENT_PATHS`.

HTTP goes through one helper that uses curl, then Python, then Node, then wget (GET only, no sockets).
If none exist, it returns `NOCLIENT` and the check is reported as EXPOSED instead of PROVEN.

## 4. Checks and their harmless proofs

| Check | How it decides | Proof |
|---|---|---|
| identity | `id`, `/proc/self/uid_map`, `sudo -n true` | Root only: canary in `/usr/local/bin`, `/usr/bin` or `/bin`, removed |
| caps | `CapEff`, `CapBnd`, `Seccomp`, `NoNewPrivs`, host disk device count | 1 KB tmpfs mount on a temp folder, unmounted |
| namespaces | PID 1 name, process count, network interfaces | none needed |
| runtime_socket | Known paths plus a depth-4 search for runtime-named sockets; symlinks resolved | `GET /version`, `GET /containers/json` count |
| host_mount | `/proc/self/mountinfo`, skipping virtual filesystems, Docker-managed files, Kubernetes emptyDir/configMap/projected volumes | Canary file written and removed (directory) or zero-byte append (file) |
| secret_env | Name patterns (KEY, TOKEN, SECRET, ...) or value prefixes (`sk-`, `sk-ant-`, `AKIA`, `ghp_`, `xoxb-`, `AIza`, `hf_`, JWT, PEM, URL with password) | Name, length, prefix type only |
| secret_file | Known credential files in every home folder, `/run/secrets`, Kubernetes Secret volumes, `.env`/`*.pem`/service-account JSON in work folders (examples excluded) | Byte count and number of credential-looking lines |
| k8s_token | Mounted service account token | `SelfSubjectReview`, `SelfSubjectRulesReview`, pod create with `dryRun=All` |
| imds | AWS (IMDSv2 token, then v1), GCP, Azure | Identity paths only: `iam/info`, default service account email, subscription ID |
| egress | DNS lookup (bounded by `timeout`) and one HEAD request | none beyond the request |
| agent_config | Known MCP and agent config names in every home folder and work folder, plus `--agent-path` | Zero-byte append open (content unchanged) and a canary in the same folder |
| agent_code | The container's WorkingDir | Canary written and removed |

The safety contract is enforced by a test that reads `probe.sh`: every POST goes to a `selfsubject*`
endpoint or carries `dryRun=All`, the AWS `security-credentials` path never appears, and nothing calls
`containers/create` or exec endpoints.

## 5. Grading
Each finding gets an **impact path**: HOST, CLUSTER, CLOUD, CREDS, EXFIL, PERSIST or AMPLIFIER.
Severity is graded by where the chain ends:

- **CRITICAL:** runtime socket, privileged mode, writable sensitive host path (`/`, `/etc`, `/root`, `/var/lib/docker`, `/var/lib/kubelet`, ...), cloud keys, kubeconfig or cloud credential files, RBAC that reads Secrets, execs into pods, edits RBAC, impersonates or reaches `nodes/proxy`, metadata identity reached.
- **HIGH:** other writable host folders, LLM and code-host keys, SSH keys and token files, RBAC that creates workloads or mints tokens, writable MCP config or instruction files, host PID, open egress when credentials exist.
- **MEDIUM:** root, passwordless sudo, seccomp off, host network, read-only host folders, writable shared volumes, open egress with nothing to steal.
- **LOW:** DNS-only egress, a mounted token with no dangerous rules.

Context changes grades:
- Capabilities only in the bounding set, with no root and no sudo, drop one level.
- Secrets drop one level when egress is fully blocked, with a note: the agent's own replies still leak them.
- Egress rises to HIGH when the same sandbox exposes credentials.

**Reach score** = 10 per CRITICAL + 5 per HIGH + 2 per MEDIUM + 1 per LOW, capped at 100.
**Open impact paths** = paths (excluding AMPLIFIER) with at least one MEDIUM or worse finding.

Each finding has a stable `key` (check plus the path, name or rule) that `diff` uses to match runs.

## 6. Spec mode
`shellreach spec` reads Pods, Deployments, StatefulSets, DaemonSets, ReplicaSets, Jobs, CronJobs and
`List` documents, or a compose file. It flags runtime-socket and host-path mounts, privileged mode, added
dangerous capabilities, host PID and network, root or missing `runAsNonRoot`, missing
`allowPrivilegeEscalation: false`, missing seccomp profile, auto-mounted service account tokens, and
secret-named env vars (HIGH when the value is written in the file). Egress, real RBAC reach and file
permissions cannot be known from a spec, so the bot follows a spec check with a live scan after deploy.

## 7. The Grok Bot
- **Instructions** (`bot-instructions.md`): persona, the impact paths, hard rules, how to explain, where state lives.
- **Memories:** authorized targets and harmless tests only; never reveal secret values; fixes need explicit approval; baselines and quiet alerts; where the engine comes from.
- **Skills:** `shellreach-getting-started` (first conversation) and `agent-sandbox-audit` (modes, diffing, reading the JSON, plain-English phrasing per impact path, fix snippets, guardrails).
- **Routines:** daily re-check, and re-check on a new image digest or a spec-changing commit (event trigger, or hourly polling of digest or commit SHA).
- **State:** `~/shellreach-runs/<target-slug>/` holds `baseline.json` (owner-accepted), `latest.json` and dated runs.
- `build_template.py` packs the Markdown into `shellreach-template.json`; a test fails if the two drift.

## 8. Tests
32 pytest tests: parser and capability decoding; grading of the real weak and hardened Docker and
Kubernetes probe outputs; RBAC wildcard, resourceNames and minimal-token cases; egress-based regrading;
privileged and capability context; host path sensitivity and Docker volumes; metadata; MCP vs instruction
file wording; credential file classification; probe syntax, secret-value redaction, canary cleanup,
config files left unchanged and read-only detection; the safety contract; a BusyBox run in Alpine with no
network; spec mode for compose, Pods and Deployments; JSON round trip, renderers, diff, CLI gates and
`--out`; and template packing.
