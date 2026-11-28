# ShellReach Grok Bot template

This folder is the bot. Import it and you get an AI agent sandbox auditor that answers, in plain English:
**if prompt injection got your AI agent to run one shell command, what could it reach?**

| File | What it is |
|---|---|
| `shellreach-template.json` | The packed template (profile, instructions, memories, skills, getting-started, routines). Rebuild with `python3 build_template.py` after editing the Markdown. |
| `bot-instructions.md` | The bot's persona, the six impact paths, hard rules (authorized targets, harmless tests, no secret values, no unapproved fixes) and how it talks. |
| `skills/shellreach-getting-started/SKILL.md` | The first conversation: where agents run, which ones, what to watch, schedule and alert threshold. |
| `skills/agent-sandbox-audit/SKILL.md` | How to run each ShellReach mode, diff against a baseline, read the JSON and explain every finding in plain English with fix snippets. |
| `routines/scheduled-recheck.md` | Daily re-check of every agent sandbox; messages only on new or worse findings. |
| `routines/new-agent-image-recheck.md` | Re-check when a new agent image or pod spec appears (event trigger, or hourly digest/commit polling). |

## What a conversation looks like

> **Owner:** Check the coding agent container on my build box.
>
> **Bot:** Your coding agent's sandbox has 5 of 6 paths open (reach score 54/100, 10 findings, all proven). The worst three:
> 1. **Take over the server (critical, proven).** The Docker control socket is mounted inside. One injected
>    command could start a privileged container and become root on the host. I confirmed it with a read-only
>    version check (engine 29.1.4, 5 containers visible); I did not start anything.
>    *Fix:* remove `-v /var/run/docker.sock:/var/run/docker.sock`.
> 2. **Cloud keys readable (critical, proven).** `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` are in the
>    environment, and the sandbox can reach the internet, so they can leave in one request. I never copied the values.
> 3. **Agent can be poisoned for next time (high, proven).** `/root/.cursor/mcp.json` and `/app/AGENTS.md` are
>    writable, so an attacker could add their own MCP tool that loads every session.
>
> Already safe: no cloud metadata access, no Kubernetes token.

## Engine
The bot calls the ShellReach CLI in the parent folder. Install it on the machine that will run the scans:
`pipx install git+https://github.com/ritvikindupuri/ShellReach`.
