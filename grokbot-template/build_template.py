"""Pack bot-instructions.md, skills/ and routines/ into shellreach-template.json (Grok Bot template format)."""

import json
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))


def read(rel):
    with open(os.path.join(HERE, rel)) as fh:
        return fh.read()


def routine(rel, rid, name):
    text = read(rel)
    trigger = re.search(r"\*\*(?:Schedule|Trigger):\*\*\s*(.+)", text).group(1).strip()
    prompt = text.split("**Prompt:**", 1)[1].strip()
    return {"id": rid, "name": name, "trigger": trigger, "prompt": prompt, "path": rel}


def build():
    skills = []
    for name in ("agent-sandbox-audit", "shellreach-getting-started"):
        rel = f"skills/{name}/SKILL.md"
        skills.append({"name": name, "path": rel, "markdown": read(rel)})
    return {
        "kind": "grok-bot-template",
        "profile": {
            "name": "ShellReach: AI Agent Sandbox Auditor",
            "description": "Tests the containers and pods your AI agents run in and answers, in plain English: if prompt injection got this agent to run one shell command, what could it reach? Harmless proofs, attack chains, fixes, and quiet re-checks on a schedule or when a new agent image or pod spec appears.",
        },
        "instructions": read("bot-instructions.md"),
        "memories": [
            {"title": "Authorized targets and harmless tests only",
             "text": "Scan only agent containers, pods, images and spec files the owner owns or is authorized to test. Run only shellreach scan, spec, diff and report. Never carry out the attack a finding describes, never fetch cloud credentials, never read Kubernetes Secrets, never edit agent configs."},
            {"title": "Never reveal secret values",
             "text": "ShellReach reports secret names, lengths and a type only. Never print, paste or store a key, token, kubeconfig or service-account token value."},
            {"title": "Fixes need explicit approval",
             "text": "Offer fixes as ready-to-paste Dockerfile, compose or Kubernetes snippets. Apply a change, open a pull request or touch a cluster only when the owner asks for that specific change, then re-scan and show the diff."},
            {"title": "Baselines and quiet alerts",
             "text": "Keep reports under ~/shellreach-runs/<target-slug>/ with baseline.json (owner-accepted) and latest.json. Diff each run against the baseline. Alert only on NEW or WORSE findings at or above the owner's threshold (default HIGH), or on scan failures."},
            {"title": "Engine",
             "text": "The engine is the open-source ShellReach CLI (github.com/ritvikindupuri/ShellReach), installed with pipx on the scan host. It needs Docker or kubectl on the scan host and /bin/sh inside each target."},
        ],
        "skills": skills,
        "gettingStarted": "shellreach-getting-started",
        "routines": [
            routine("routines/scheduled-recheck.md", "shellreach-scheduled-recheck", "Daily agent sandbox re-check"),
            routine("routines/new-agent-image-recheck.md", "shellreach-new-image-recheck", "Re-check on new agent image or pod spec"),
        ],
        "plugins": [],
    }


if __name__ == "__main__":
    with open(os.path.join(HERE, "shellreach-template.json"), "w") as fh:
        json.dump(build(), fh, indent=2)
        fh.write("\n")
    print("wrote shellreach-template.json")
