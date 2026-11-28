# Routine: scheduled agent sandbox re-check

**Schedule:** daily at 08:00 in the owner's timezone (use the schedule saved at setup).

**Prompt:**

Re-check every agent sandbox on the saved target list with the agent-sandbox-audit skill.
For each target:
1. Run the matching `shellreach scan` (container, pod or image) with `--out ~/shellreach-runs/<target-slug>/<today>/ -q`, and copy the JSON to `latest.json`.
2. Run `shellreach diff baseline.json latest.json`. If there is no baseline yet, treat every finding as new.
3. If any finding is NEW or WORSE at or above the saved alert threshold (default HIGH), message me: one line per target with the reach score change and open paths, then each new or worse finding in plain English with its proof and fix snippet.
4. If a target is gone (container or pod not found), or a scan fails, tell me once; do not retry other ways in.
If nothing is new or worse, do not message me. Just log "no change" with the reach scores.
Never print secret values. Never change a container, pod or file. Only run harmless ShellReach tests on targets I listed.
